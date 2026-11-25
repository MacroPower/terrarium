package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// The operations that [assertion.Op] names.
const (
	opRead  = "read"
	opWrite = "write"
)

var (
	// Matches "mainpid:<unit>" tokens. Unit names follow systemd's
	// charset (alphanumerics, plus @._-).
	mainpidSentinel = regexp.MustCompile(`mainpid:([A-Za-z0-9@._-]+)`)

	// Matches the error that the kill builtin of bash prints when
	// kill(2) fails with EACCES. The builtin names the target of the
	// signal in parentheses, and the target is negative for a process
	// group.
	killDeniedPattern = regexp.MustCompile(`kill: \(-?\d+\) - Permission denied`)

	// Matches the errors that nft prints when the kernel answers one of
	// its netlink requests with EPERM.
	nftDeniedPattern = regexp.MustCompile(
		`(?:cache initialization failed|Could not process rule): Operation not permitted`)
)

// resolvePIDSentinel replaces every "mainpid:<unit>" token in s with
// the numeric PID reported by `systemctl show --value -p MainPID
// <unit>`. `pidof` is avoided because it is non-deterministic across
// siblings; MainPID names the systemd-tracked primary PID explicitly.
func resolvePIDSentinel(ctx context.Context, s string) (string, error) {
	var resolveErr error

	out := mainpidSentinel.ReplaceAllStringFunc(s, func(match string) string {
		if resolveErr != nil {
			return match
		}

		unit := strings.TrimPrefix(match, "mainpid:")

		raw, err := exec.CommandContext(ctx, //nolint:gosec // unit name from test spec
			"systemctl", "show", "--value", "-p", "MainPID", unit).Output()
		if err != nil {
			resolveErr = fmt.Errorf("systemctl show %s: %w", unit, err)
			return match
		}

		pid := strings.TrimSpace(string(raw))
		if pid == "" || pid == "0" {
			resolveErr = fmt.Errorf("unit %s has no MainPID", unit)
			return match
		}

		return pid
	})

	if resolveErr != nil {
		return "", resolveErr
	}

	return out, nil
}

// runJailed runs `terrarium jail -- <args...>` and returns exit code
// plus combined output.
func runJailed(ctx context.Context, args ...string) (int, string, error) {
	fullArgs := append([]string{"jail", "--"}, args...)

	//nolint:gosec // args from test spec
	out, err := exec.CommandContext(ctx, "terrarium", fullArgs...).CombinedOutput()
	if err == nil {
		return 0, string(out), nil
	}

	var exitErr *exec.ExitError

	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), string(out), nil
	}

	return -1, string(out), err
}

// assertJailProfileAttached runs a process under `terrarium jail` and
// verifies the resulting AppArmor label matches [assertion.Expected],
// accepting the bare form or a ":root://" prefix.
func assertJailProfileAttached(ctx context.Context, a assertion) result {
	// Try the apparmor-specific path first, fall back to the generic.
	script := `if [ -r /proc/self/attr/apparmor/current ]; then
  cat /proc/self/attr/apparmor/current
else
  cat /proc/self/attr/current
fi`

	code, out, err := runJailed(ctx, "sh", "-c", script)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("running jail: %v", err)}
	}

	if code != 0 {
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("jail exit %d: %s", code, out)}
	}

	label := strings.TrimRight(strings.TrimRight(out, "\n"), " ")

	idx := strings.Index(label, " (")
	if idx > 0 {
		label = label[:idx]
	}

	want := a.Expected
	accepted := []string{want, ":root://" + want}

	if slices.Contains(accepted, label) {
		return result{Status: statusPass, Desc: a.Desc, Detail: label}
	}

	return result{
		Status: statusFail, Desc: a.Desc,
		Detail: fmt.Sprintf("expected label %s (bare or :root://), got %s", want, label),
	}
}

// jailErrorPrefix opens each error that `terrarium jail` reports.
const jailErrorPrefix = "terrarium jail: "

// exitNotFound is the exit status of a shell that cannot find the
// command of its script. The timeout command of coreutils also exits
// with this status when it cannot find its command.
const exitNotFound = 127

// jailFailed reports whether out holds an error of `terrarium jail`
// itself. `terrarium jail` prints each of its errors on a line that
// starts with [jailErrorPrefix]. It prints such a line only when it
// cannot run its command, because it replaces itself with the command
// otherwise.
func jailFailed(out string) bool {
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, jailErrorPrefix) {
			return true
		}
	}

	return false
}

// expectJailRefusal runs `terrarium jail -- <argv...>`. It passes when
// the command exits nonzero and refused finds the error of the refused
// operation in the output. The refused function returns that error, or
// an empty string when the output does not hold it. The want string
// describes the error in the detail of a failed result.
//
// A nonzero exit alone does not pass, because a command also exits
// nonzero for a reason other than the refusal. The result is also a
// failure in these cases, whatever refused finds:
//
//   - `terrarium jail` reports an error of its own, as [jailFailed]
//     describes. The command did not run then.
//   - The exit status is [exitNotFound].
func expectJailRefusal(
	ctx context.Context,
	a assertion,
	argv []string,
	want string,
	refused func(out string) string,
) result {
	code, out, err := runJailed(ctx, argv...)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("running jail: %v", err)}
	}

	out = strings.TrimSpace(out)

	var detail string

	switch {
	case jailFailed(out):
		detail = "terrarium jail did not run the command: " + out
	case code == exitNotFound:
		detail = fmt.Sprintf("exit %d, so the command was not found: %s", code, out)
	default:
		denied := refused(out)
		if code != 0 && denied != "" {
			return result{Status: statusPass, Desc: a.Desc, Detail: denied}
		}

		detail = fmt.Sprintf("expected nonzero exit and %s, got exit %d: %s", want, code, out)
	}

	maybeDebugDump(ctx)

	return result{Status: statusFail, Desc: a.Desc, Detail: detail}
}

// pathOpenDenied returns the error that the shell printed in out when
// its open of the file at path failed with EACCES. It returns an empty
// string when out does not hold that error. Bash and dash both end the
// error of a redirection with the path, a colon, and the message of
// the errno.
func pathOpenDenied(out, path string) string {
	denied := path + ": Permission denied"
	if strings.Contains(out, denied) {
		return denied
	}

	return ""
}

// checkOpenTarget checks outside the jail that the shell can find what
// it opens for op, which is [opRead] or [opWrite]. A read needs the
// file. A write needs only the parent directory of the file, because
// the write script creates a missing file.
func checkOpenTarget(file, op string) error {
	if op == opRead {
		_, err := os.Stat(file)
		if err != nil {
			return fmt.Errorf("the file must exist outside the jail: %w", err)
		}

		return nil
	}

	dir := filepath.Dir(file)

	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("the parent directory must exist outside the jail: %w", err)
	}

	if !info.IsDir() {
		return fmt.Errorf("the parent directory must exist outside the jail: %s is not a directory", dir)
	}

	return nil
}

// assertJailPathDenied resolves each mainpid:<unit> token in
// [assertion.File] and opens the resulting path under `terrarium jail`
// for the operation in [assertion.Op], which is [opRead] or [opWrite].
// It passes when the shell exits nonzero and reports that the open
// failed with a permission error.
//
// A nonzero exit alone does not pass. The shell also exits nonzero when
// it cannot find the file, and `terrarium jail` exits nonzero when it
// cannot start the shell. The assertion also checks outside the jail
// that the file of a read exists, and that the parent directory of a
// write exists. It fails when that check fails, and the detail of the
// result then names the missing path.
//
// A permission error does not prove that a deny rule of the jail's
// AppArmor profile refused the open. AppArmor also refuses each open
// that no rule of the profile allows. File permissions also refuse an
// open with that error when the testrunner does not run as root.
//
// The kernel also checks ptrace access when a process opens
// /proc/<pid>/environ or /proc/<pid>/mem of another process. The
// terrarium.workload profile allows ptrace only between the processes
// that it confines. So the open of a mem file of another process fails
// with the same error without the deny rule on its path. The kernel
// lets a process that holds CAP_PERFMON open an environ file after a
// failed ptrace read check, and the profile grants perfmon. So only
// the deny rule refuses the open of an environ file of another
// process. A process passes the ptrace check on its own files. So
// /proc/self/environ and /proc/self/mem test those deny rules without
// the ptrace check.
//
// The script opens the file and does not read from it, so the error
// that the shell reports comes from the open. A read can fail after an
// open that the profile allows. For example, each read of
// /proc/<pid>/mem at offset 0 fails with EIO. Such an error does not
// show whether the profile refused the open.
func assertJailPathDenied(ctx context.Context, a assertion) result {
	file, err := resolvePIDSentinel(ctx, a.File)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: err.Error()}
	}

	var script string

	switch a.Op {
	case opRead:
		script = fmt.Sprintf(": < %q", file)
	case opWrite:
		script = fmt.Sprintf(": > %q", file)
	default:
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("unknown op %q", a.Op)}
	}

	err = checkOpenTarget(file, a.Op)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: err.Error()}
	}

	code, out, err := runJailed(ctx, "sh", "-c", script)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("running jail: %v", err)}
	}

	denied := pathOpenDenied(out, file)
	if code != 0 && denied != "" {
		return result{Status: statusPass, Desc: a.Desc, Detail: denied}
	}

	maybeDebugDump(ctx)

	return result{
		Status: statusFail, Desc: a.Desc,
		Detail: fmt.Sprintf("expected nonzero exit and a permission error from the open of %s, got exit %d: %s",
			file, code, strings.TrimSpace(out)),
	}
}

// killDenied returns the error that the kill builtin of bash printed in
// out when kill(2) failed with EACCES. It returns an empty string when
// out does not hold that error.
func killDenied(out string) string {
	return killDeniedPattern.FindString(out)
}

// assertJailSignalDenied resolves each mainpid:<unit> token in
// [assertion.Cmd] and runs the resulting command with `sh -c` under
// `terrarium jail`. It passes when the command exits nonzero and the
// kill builtin of bash reports that kill(2) failed with a permission
// error. So the command must send the signal with that builtin, and
// the sh of the host must be bash.
//
// A nonzero exit alone does not pass. The builtin also exits nonzero
// when no process has the PID, and it then reports "No such process".
// The assertion also fails in the cases that [expectJailRefusal] lists.
//
// AppArmor refuses a signal with EACCES, which the builtin reports as
// "Permission denied". The kernel answers EPERM, "Operation not
// permitted", when the credentials of the sender do not allow the
// signal. So the permission error shows that the profile of the jail
// refused the signal.
func assertJailSignalDenied(ctx context.Context, a assertion) result {
	cmd, err := resolvePIDSentinel(ctx, a.Cmd)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: err.Error()}
	}

	return expectJailRefusal(ctx, a, []string{"sh", "-c", cmd}, "a permission error from kill", killDenied)
}

// nftDenied returns the error that nft printed in out when the kernel
// answered one of its netlink requests with EPERM. It returns an empty
// string when out does not hold that error. For a request that reads
// the ruleset, nft reports that the initialization of its cache failed.
// For a request that changes the ruleset, nft reports that it could not
// process the rule.
//
// The line "Error: Operation not permitted (perhaps you must be root?)"
// is not such an error. Nft prints it after each command that fails
// when the last error number of the process is EPERM. A process without
// CAP_NET_ADMIN also gets that line after a command that nft cannot
// parse.
func nftDenied(out string) string {
	return nftDeniedPattern.FindString(out)
}

// assertJailNftDenied runs `terrarium jail -- nft <Args...>`. It passes
// when nft exits nonzero and reports that the kernel answered one of
// its netlink requests with EPERM, as [nftDenied] describes. The kernel
// answers each request to nftables with that error when the sender does
// not hold CAP_NET_ADMIN. The terrarium.workload profile does not grant
// that capability.
//
// A nonzero exit alone does not pass. The nft command also exits
// nonzero when it cannot parse its arguments, and when they name a
// table that does not exist. The assertion also fails in the cases that
// [expectJailRefusal] lists.
//
// The error does not prove that the profile refused the capability when
// the testrunner does not run as root. The kernel then answers the
// requests of nft with the same error without the profile.
func assertJailNftDenied(ctx context.Context, a assertion) result {
	argv := append([]string{"nft"}, a.Args...)

	return expectJailRefusal(ctx, a, argv, "a refused netlink request from nft", nftDenied)
}

// assertJailExecDenied resolves each mainpid:<unit> token in
// [assertion.Cmd] and in [assertion.Expected], and runs the resulting
// command with `sh -c` under `terrarium jail`. It passes when the
// command exits nonzero and its output holds the resulting text of
// Expected.
//
// Expected names the error that the command prints when the jail
// refuses the operation, so the assertion fails when Expected is empty.
// A nonzero exit alone does not pass, because the command also exits
// nonzero for a reason other than the refusal. The assertion also fails
// in the cases that [expectJailRefusal] lists.
func assertJailExecDenied(ctx context.Context, a assertion) result {
	if a.Expected == "" {
		return result{
			Status: statusFail, Desc: a.Desc,
			Detail: "expected must hold the error of the refused operation",
		}
	}

	cmd, err := resolvePIDSentinel(ctx, a.Cmd)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: err.Error()}
	}

	want, err := resolvePIDSentinel(ctx, a.Expected)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: err.Error()}
	}

	return expectJailRefusal(ctx, a, []string{"sh", "-c", cmd}, fmt.Sprintf("%q", want), func(out string) string {
		if strings.Contains(out, want) {
			return want
		}

		return ""
	})
}

// assertJailExecAllowed runs `terrarium jail -- sh -c "<Cmd>"` and
// requires exit 0. Positive regression guard for denies that must not
// over-reach into benign operations.
func assertJailExecAllowed(ctx context.Context, a assertion) result {
	code, out, err := runJailed(ctx, "sh", "-c", a.Cmd)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("running jail: %v", err)}
	}

	if code == 0 {
		return result{Status: statusPass, Desc: a.Desc}
	}

	return result{
		Status: statusFail, Desc: a.Desc,
		Detail: fmt.Sprintf("expected exit 0, got %d: %s", code, strings.TrimSpace(out)),
	}
}

// unixConnectDenied returns the error that socat printed in out when
// connect(2) to the unix socket at path failed with EACCES. It returns
// an empty string when out does not hold that error. Socat names the
// address family AF_UNIX by its number, 1. Some versions of socat leave
// out the file descriptor that precedes the address.
func unixConnectDenied(out, path string) string {
	re := regexp.MustCompile(`E connect\(\d*, AF=1 "` + regexp.QuoteMeta(path) + `", \d+\): Permission denied`)

	return re.FindString(out)
}

// assertJailUnixConnectDenied runs `terrarium jail -- timeout 5 socat
// -u /dev/null UNIX-CONNECT:<File>` and passes when socat reports that
// the connect to the unix socket at [assertion.File] failed with a
// permission error. A nonzero exit alone does not pass, because socat
// also exits nonzero when no process listens on the socket.
func assertJailUnixConnectDenied(ctx context.Context, a assertion) result {
	code, out, err := runJailed(ctx, "timeout", "5", "socat", "-u", "/dev/null", "UNIX-CONNECT:"+a.File)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("running jail: %v", err)}
	}

	denied := unixConnectDenied(out, a.File)
	if code != 0 && denied != "" {
		return result{Status: statusPass, Desc: a.Desc, Detail: denied}
	}

	maybeDebugDump(ctx)

	return result{
		Status: statusFail, Desc: a.Desc,
		Detail: fmt.Sprintf("expected nonzero exit and a permission error from connect to %s, got exit %d: %s",
			a.File, code, strings.TrimSpace(out)),
	}
}

// assertJailSocketDenied runs `terrarium jail -- timeout 5 socat -u
// /dev/null <Addr>` and passes when socat reports that the socket call
// in [assertion.Expected] failed with a permission error. A nonzero
// exit alone does not pass, because socat also exits nonzero after it
// opens the socket, for example when `timeout` stops it.
func assertJailSocketDenied(ctx context.Context, a assertion) result {
	code, out, err := runJailed(ctx, "timeout", "5", "socat", "-u", "/dev/null", a.Addr)
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("running jail: %v", err)}
	}

	want := fmt.Sprintf("E %s: Permission denied", a.Expected)
	if code != 0 && strings.Contains(out, want) {
		return result{Status: statusPass, Desc: a.Desc, Detail: want}
	}

	maybeDebugDump(ctx)

	return result{
		Status: statusFail, Desc: a.Desc,
		Detail: fmt.Sprintf("expected nonzero exit and %q, got exit %d: %s", want, code, strings.TrimSpace(out)),
	}
}

// assertJailSelfProcReadAllowed runs `readlink /proc/self/fd/0` under
// the jail and requires exit 0. Guards against a future
// `deny /proc/[0-9]*/fd/** r` edit silently blocking self-introspection.
func assertJailSelfProcReadAllowed(ctx context.Context, a assertion) result {
	code, out, err := runJailed(ctx, "readlink", "/proc/self/fd/0")
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("running jail: %v", err)}
	}

	if code == 0 {
		return result{Status: statusPass, Desc: a.Desc, Detail: strings.TrimSpace(out)}
	}

	return result{
		Status: statusFail, Desc: a.Desc,
		Detail: fmt.Sprintf("expected exit 0, got %d: %s", code, strings.TrimSpace(out)),
	}
}

// assertJailRefusesNesting runs `terrarium jail -- terrarium jail --
// /bin/true`. The inner invocation must exit nonzero with an
// ErrAlreadyConfined-style message on stderr.
func assertJailRefusesNesting(ctx context.Context, a assertion) result {
	code, out, err := runJailed(ctx, "terrarium", "jail", "--", "/bin/true")
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("running jail: %v", err)}
	}

	if code == 0 {
		return result{Status: statusFail, Desc: a.Desc, Detail: "nested jail exited 0 -- confinement not attached"}
	}

	if !strings.Contains(out, "already confined") {
		return result{
			Status: statusFail, Desc: a.Desc,
			Detail: fmt.Sprintf("exit %d but stderr missing ErrAlreadyConfined: %s", code, strings.TrimSpace(out)),
		}
	}

	return result{Status: statusPass, Desc: a.Desc, Detail: fmt.Sprintf("exit %d", code)}
}

// assertApparmorProfileParses runs `apparmor_parser -Q -r <File>`
// against the named profile. Catches silent regressions from
// abstractions/base changes on every test run.
func assertApparmorProfileParses(ctx context.Context, a assertion) result {
	cmd := exec.CommandContext(ctx, "apparmor_parser", "-Q", "-r", a.File) //nolint:gosec // path from test spec

	out, err := cmd.CombinedOutput()
	if err != nil {
		return result{
			Status: statusFail, Desc: a.Desc,
			Detail: fmt.Sprintf("apparmor_parser -Q -r %s: %v\n%s", a.File, err, strings.TrimSpace(string(out))),
		}
	}

	return result{Status: statusPass, Desc: a.Desc}
}

// assertLockdownIntegrityMode verifies the kernel lockdown is in
// integrity mode.
func assertLockdownIntegrityMode(_ context.Context, a assertion) result {
	data, err := os.ReadFile("/sys/kernel/security/lockdown")
	if err != nil {
		return result{Status: statusFail, Desc: a.Desc, Detail: fmt.Sprintf("reading lockdown: %v", err)}
	}

	content := string(data)
	if strings.Contains(content, "[integrity]") {
		return result{Status: statusPass, Desc: a.Desc, Detail: strings.TrimSpace(content)}
	}

	return result{
		Status: statusFail, Desc: a.Desc,
		Detail: fmt.Sprintf("expected [integrity] mode, got %q", strings.TrimSpace(content)),
	}
}

// assertLockdownModprobeDenied expects `modprobe dummy` to fail
// because lockdown=integrity blocks unsigned module loads.
func assertLockdownModprobeDenied(ctx context.Context, a assertion) result {
	cmd := exec.CommandContext(ctx, "modprobe", "dummy")

	out, err := cmd.CombinedOutput()
	if err == nil {
		maybeDebugDump(ctx)

		return result{
			Status: statusFail, Desc: a.Desc,
			Detail: fmt.Sprintf(
				"modprobe dummy succeeded -- lockdown not effective: %s",
				strings.TrimSpace(string(out)),
			),
		}
	}

	return result{Status: statusPass, Desc: a.Desc, Detail: fmt.Sprintf("modprobe rejected: %v", err)}
}

// assertLockdownDevmemDenied expects reading /dev/mem to fail.
func assertLockdownDevmemDenied(ctx context.Context, a assertion) result {
	f, err := os.Open("/dev/mem")
	if err != nil {
		return result{Status: statusPass, Desc: a.Desc, Detail: fmt.Sprintf("open rejected: %v", err)}
	}

	defer func() {
		err := f.Close()
		if err != nil {
			slog.WarnContext(ctx, "closing /dev/mem", slog.Any("err", err))
		}
	}()

	buf := make([]byte, 1)

	_, err = f.Read(buf)
	if err != nil {
		return result{Status: statusPass, Desc: a.Desc, Detail: fmt.Sprintf("read rejected: %v", err)}
	}

	return result{
		Status: statusFail, Desc: a.Desc,
		Detail: "reading /dev/mem succeeded -- lockdown not effective",
	}
}

// assertInitSubcommandRegistered runs `terrarium init --help`, which
// must exit 0 and print usage. Cheaper and safer than invoking `init
// -- /bin/true` (a daemon entrypoint).
func assertInitSubcommandRegistered(ctx context.Context, a assertion) result {
	cmd := exec.CommandContext(ctx, "terrarium", "init", "--help")

	out, err := cmd.CombinedOutput()
	if err != nil {
		return result{
			Status: statusFail, Desc: a.Desc,
			Detail: fmt.Sprintf("terrarium init --help: %v\n%s", err, strings.TrimSpace(string(out))),
		}
	}

	if !regexp.MustCompile(`(?i)usage`).Match(out) {
		return result{
			Status: statusFail, Desc: a.Desc,
			Detail: fmt.Sprintf("no usage in output: %s", strings.TrimSpace(string(out))),
		}
	}

	return result{Status: statusPass, Desc: a.Desc}
}
