package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// stubUnit is the unit that has a main PID in the stub systemctl
	// of [stubCommands].
	stubUnit = "terrarium"

	// stubMainPID is the main PID of [stubUnit].
	stubMainPID = "4242"
)

// stubJailHeader opens each stub terrarium that reads the command after
// `jail --`. It leaves the words of that command in the positional
// parameters of the script.
const stubJailHeader = "#!/bin/sh\n" +
	"[ \"$1 $2\" = 'jail --' ] || exit 64\n" +
	"shift 2\n"

// stubJailNoProfile is a stub terrarium that runs the command after
// `jail --` without an AppArmor profile. The command fails only when
// the test host refuses it.
const stubJailNoProfile = stubJailHeader + "exec \"$@\"\n"

// The errors that `terrarium jail` prints when it cannot run its
// command.
const (
	// jailNotLoaded is the error for a kernel that does not hold the
	// profile.
	jailNotLoaded = "terrarium jail: apparmor profile not loaded: terrarium.workload"

	// jailNotArmed is the error for a refused write of the profile
	// transition.
	jailNotArmed = "terrarium jail: arming profile transition: writing exec attr: permission denied"
)

// The output of nft 1.1.7 for a process without CAP_NET_ADMIN.
const (
	// nftRootHint is the line that nft prints after each command that
	// fails when the last error number of the process is EPERM.
	nftRootHint = "Error: Operation not permitted (perhaps you must be root?)"

	// nftListRefused is the output of `nft list tables`.
	nftListRefused = "netlink: Error: cache initialization failed: Operation not permitted\n" + nftRootHint

	// nftFlushRefused is the output of `nft flush table inet terrarium`.
	nftFlushRefused = "Error: Could not process rule: Operation not permitted\n" +
		"flush table inet terrarium\n" +
		"^^^^^^^^^^^^^^^^^^^^^^^^^^^\n" +
		nftRootHint

	// nftSyntaxError is the output of `nft list no-such-object`. The
	// kernel does not refuse a request of this command, because nft
	// cannot parse the command.
	nftSyntaxError = "Error: syntax error, unexpected string\n" +
		"expected any of: synproxy, hooks, table, tables, chain, chains, sets, set, map, maps, " +
		"flowtable, ruleset, flow, meter, meters, flowtables, ct, counter, tunnel, counters, " +
		"quotas, limits, tunnels, synproxys, limit, quota, secmark, secmarks\n" +
		"list no-such-object\n" +
		"     ^^^^^^^^^^^^^^\n" +
		nftRootHint
)

// stubCommands puts a stub systemctl and a stub terrarium first on
// PATH. The terrarium argument holds the script of the stub terrarium.
//
// The stub systemctl answers `show --value -p MainPID <unit>`. It
// prints [stubMainPID] for [stubUnit] and 0 for every other unit, as
// systemctl does for a unit without a main process.
func stubCommands(t *testing.T, terrarium string) {
	t.Helper()

	binDir := t.TempDir()

	systemctl := "#!/bin/sh\n" +
		"[ \"$1 $2 $3 $4\" = 'show --value -p MainPID' ] || exit 64\n" +
		"if [ \"$5\" = '" + stubUnit + "' ]; then echo " + stubMainPID + "; else echo 0; fi\n"

	require.NoError(t, os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctl), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "terrarium"), []byte(terrarium), 0o755))

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// shellQuote quotes s as one word of a shell script.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// stubJailFails returns a stub terrarium that fails as `terrarium jail`
// does when it cannot run its command. The stub prints out, which holds
// the error of the launcher, and exits 1.
func stubJailFails(out string) string {
	return "#!/bin/sh\n" +
		"printf '%s\\n' " + shellQuote(out) + " >&2\n" +
		"exit 1\n"
}

// stubJailPrints returns a stub terrarium that does not run the command
// after `jail --`. When the words of that command are argv, the stub
// prints out and exits with status. So a test can give an assertion the
// output of a command that an AppArmor profile refuses. The test host
// does not refuse that command. For every other command, the stub
// reports the command and exits 64.
func stubJailPrints(argv, out string, status int) string {
	return stubJailHeader +
		"if [ \"$*\" != " + shellQuote(argv) + " ]; then\n" +
		"\techo \"unexpected command: $*\" >&2\n" +
		"\texit 64\n" +
		"fi\n" +
		"printf '%s\\n' " + shellQuote(out) + " >&2\n" +
		"exit " + strconv.Itoa(status) + "\n"
}

// stubJailCommands puts the stub commands of [stubCommands] first on
// PATH, with a stub terrarium that stands in for a profile on two
// directories.
//
// The stub terrarium runs the command after `jail --` without an
// AppArmor profile, so the command fails only when the test host
// refuses it. The test host does not refuse an open to a root process.
// So the stub stands in for a profile that denies each file under
// denyDir. For a script that names such a file, the stub does not run
// the script. It prints the error that bash prints when open(2) fails
// with EACCES, and it exits 1.
//
// For a script that names a file under zeroDir, the stub prints the
// same error and exits 0. A test can then tell whether the assertion
// checks the exit status as well as the output.
func stubJailCommands(t *testing.T, denyDir, zeroDir string) {
	t.Helper()

	stubCommands(t, stubJailHeader+
		"case \"$3\" in\n"+
		"*'\""+denyDir+"/'*) status=1 ;;\n"+
		"*'\""+zeroDir+"/'*) status=0 ;;\n"+
		"*) exec \"$@\" ;;\n"+
		"esac\n"+
		"path=${3#*\\\"}\n"+
		"echo \"sh: line 1: ${path%\\\"}: Permission denied\" >&2\n"+
		"exit \"$status\"\n")
}

// TestAssertJailPathDenied runs the assertion with the stub commands
// of [stubJailCommands]. The stub terrarium refuses the opens of the
// script in the denied directories of the main PID. It exits 0 for the
// opens in one of them. The assertion must fail for each file that
// the test host lets the script open. It must also fail for each file
// that the script cannot find, and for each refused open that exits 0.
//
// The test sets PATH, which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestAssertJailPathDenied(t *testing.T) {
	// The directory of the main PID holds the file environ and the
	// directory mem. A process can open mem for reading, and each read
	// of it fails. /proc/<pid>/mem acts the same way where a profile
	// allows the read, so the directory stands for that file.
	//
	// The directory of the main PID also holds the directories denied
	// and denied-exit-0, each with a file named key. The stub terrarium
	// of [stubJailCommands] refuses the opens under them. It exits 1
	// for the opens under denied and 0 for the opens under
	// denied-exit-0.
	root := t.TempDir()
	pidDir := filepath.Join(root, stubMainPID)
	deniedDir := filepath.Join(pidDir, "denied")
	zeroDir := filepath.Join(pidDir, "denied-exit-0")

	require.NoError(t, os.MkdirAll(filepath.Join(pidDir, "mem"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pidDir, "environ"), []byte("KEY=value\x00"), 0o644))

	for _, dir := range []string{deniedDir, zeroDir} {
		require.NoError(t, os.Mkdir(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "key"), []byte("secret"), 0o600))
	}

	stubJailCommands(t, deniedDir, zeroDir)

	tokenDir := filepath.Join(root, "mainpid:"+stubUnit)
	tokenDenied := filepath.Join(tokenDir, "denied")
	tokenZero := filepath.Join(tokenDir, "denied-exit-0")

	// Each detail is a regular expression.
	const (
		opened  = `got exit 0:`
		noFile  = `^the file must exist outside the jail: stat \S+/missing: no such file or directory$`
		noDir   = `^the parent directory must exist outside the jail: stat \S+/missing: no such file or directory$`
		refused = `^\S+/` + stubMainPID + `/denied/%s: Permission denied$`

		refusedExit0 = `got exit 0: sh: line 1: \S+/` + stubMainPID + `/denied-exit-0/key: Permission denied$`
	)

	tests := map[string]struct {
		file    string
		op      string
		want    string
		detail  string
		creates string
	}{
		"read opens a file of the main PID": {
			file:   filepath.Join(tokenDir, "environ"),
			op:     opRead,
			want:   statusFail,
			detail: opened,
		},
		"read opens a file whose reads fail": {
			file:   filepath.Join(tokenDir, "mem"),
			op:     opRead,
			want:   statusFail,
			detail: opened,
		},
		"read opens a file whose path holds no token": {
			file:   filepath.Join(pidDir, "environ"),
			op:     opRead,
			want:   statusFail,
			detail: opened,
		},
		"read of a missing file": {
			file:   filepath.Join(tokenDir, "missing"),
			op:     opRead,
			want:   statusFail,
			detail: noFile,
		},
		"read of a missing file that the profile denies": {
			file:   filepath.Join(tokenDenied, "missing"),
			op:     opRead,
			want:   statusFail,
			detail: noFile,
		},
		"read of a file that the profile denies": {
			file:   filepath.Join(tokenDenied, "key"),
			op:     opRead,
			want:   statusPass,
			detail: fmt.Sprintf(refused, "key"),
		},
		"write opens a file of the main PID": {
			file:    filepath.Join(tokenDir, "created"),
			op:      opWrite,
			want:    statusFail,
			detail:  opened,
			creates: filepath.Join(pidDir, "created"),
		},
		"write under a missing directory": {
			file:   filepath.Join(tokenDir, "missing", "created"),
			op:     opWrite,
			want:   statusFail,
			detail: noDir,
		},
		"write under a missing directory that the profile denies": {
			file:   filepath.Join(tokenDenied, "missing", "created"),
			op:     opWrite,
			want:   statusFail,
			detail: noDir,
		},
		"write under a file": {
			file:   filepath.Join(tokenDir, "environ", "created"),
			op:     opWrite,
			want:   statusFail,
			detail: `^the parent directory must exist outside the jail: \S+/environ is not a directory$`,
		},
		"write that fails without a permission error": {
			file:   filepath.Join(tokenDir, "mem"),
			op:     opWrite,
			want:   statusFail,
			detail: `permission error from the open of \S+/mem, got exit [1-9]`,
		},
		"write of a file that the profile denies": {
			file:   filepath.Join(tokenDenied, "key"),
			op:     opWrite,
			want:   statusPass,
			detail: fmt.Sprintf(refused, "key"),
		},
		"write of a missing file that the profile denies": {
			file:   filepath.Join(tokenDenied, "created"),
			op:     opWrite,
			want:   statusPass,
			detail: fmt.Sprintf(refused, "created"),
		},
		"read with a permission error and exit 0": {
			file:   filepath.Join(tokenZero, "key"),
			op:     opRead,
			want:   statusFail,
			detail: refusedExit0,
		},
		"write with a permission error and exit 0": {
			file:   filepath.Join(tokenZero, "key"),
			op:     opWrite,
			want:   statusFail,
			detail: refusedExit0,
		},
		"unit without a main PID": {
			file:   filepath.Join(root, "mainpid:stopped", "environ"),
			op:     opRead,
			want:   statusFail,
			detail: `^unit stopped has no MainPID$`,
		},
		"unknown op": {
			file:   filepath.Join(tokenDir, "environ"),
			op:     "append",
			want:   statusFail,
			detail: `^unknown op "append"$`,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := assertJailPathDenied(t.Context(), assertion{
				Type: "jail_path_denied", File: tc.file, Op: tc.op, Desc: name,
			})

			assert.Equal(t, tc.want, got.Status, got.Detail)
			assert.Equal(t, name, got.Desc)
			assert.Regexp(t, tc.detail, got.Detail)

			if tc.creates != "" {
				assert.FileExists(t, tc.creates)
			}
		})
	}
}

// jailRefusalCase is one case of [runJailRefusalCases].
type jailRefusalCase struct {
	// jail is the script of the stub terrarium.
	jail string
	// cmd is the Cmd field of the assertion.
	cmd string
	// expected is the Expected field of the assertion.
	expected string
	// want is the status of the result.
	want string
	// detail is a regular expression for the detail of the result.
	detail string
	// args is the Args field of the assertion.
	args []string
}

// runJailRefusalCases runs one assertion of the type kind for each
// case, with the stub systemctl of [stubCommands] and the stub
// terrarium of the case.
//
// Each case sets PATH, so the test that calls this function must not
// call t.Parallel().
func runJailRefusalCases(t *testing.T, kind string, tests map[string]jailRefusalCase) {
	t.Helper()

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			stubCommands(t, tc.jail)

			spec := assertion{Type: kind, Cmd: tc.cmd, Args: tc.args, Expected: tc.expected, Desc: name}

			got := runAssertion(t.Context(), spec)

			assert.Equal(t, tc.want, got.Status, got.Detail)
			assert.Equal(t, name, got.Desc)
			assert.Regexp(t, tc.detail, got.Detail)
		})
	}
}

// jailDidNotRun returns the regular expression for the detail of a
// result when the stub terrarium is [stubJailFails] with out.
func jailDidNotRun(out string) string {
	return "^terrarium jail did not run the command: " + regexp.QuoteMeta(out) + "$"
}

// TestAssertJailSignalDenied runs the assertion with one stub terrarium
// for each case. The assertion must pass only when the kill builtin
// exits nonzero with a permission error. It must fail for each other
// error of the builtin, and when `terrarium jail` does not run the
// shell.
//
// The test sets PATH, which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestAssertJailSignalDenied(t *testing.T) {
	const (
		argv         = "sh -c kill -9 " + stubMainPID
		denied       = "sh: line 1: kill: (" + stubMainPID + ") - Permission denied"
		notPermitted = "sh: line 1: kill: (" + stubMainPID + ") - Operation not permitted"
		otherError   = "^expected nonzero exit and a permission error from kill, got exit "
		kill         = "kill -9 mainpid:" + stubUnit
	)

	runJailRefusalCases(t, "jail_signal_denied", map[string]jailRefusalCase{
		"signal that the profile refuses": {
			jail:   stubJailPrints(argv, denied, 1),
			cmd:    kill,
			want:   statusPass,
			detail: `^kill: \(` + stubMainPID + `\) - Permission denied$`,
		},
		"signal that the credentials of the sender refuse": {
			jail:   stubJailPrints(argv, notPermitted, 1),
			cmd:    kill,
			want:   statusFail,
			detail: otherError + "1: " + regexp.QuoteMeta(notPermitted) + "$",
		},
		"permission error and exit 0": {
			jail:   stubJailPrints(argv, denied, 0),
			cmd:    kill,
			want:   statusFail,
			detail: otherError + "0: " + regexp.QuoteMeta(denied) + "$",
		},
		"signal to a PID that no process has": {
			jail:   stubJailNoProfile,
			cmd:    "kill -9 999999999",
			want:   statusFail,
			detail: otherError + `[1-9]\d*: .*No such process$`,
		},
		"signal that the kernel delivers": {
			jail:   stubJailNoProfile,
			cmd:    "kill -0 $$",
			want:   statusFail,
			detail: otherError + "0: $",
		},
		"jail without the profile": {
			jail:   stubJailFails(jailNotLoaded),
			cmd:    "kill -9 999999999",
			want:   statusFail,
			detail: jailDidNotRun(jailNotLoaded),
		},
		"jail error after another line": {
			jail:   stubJailFails("WARN closing apparmor exec attr fd\n" + jailNotArmed),
			cmd:    kill,
			want:   statusFail,
			detail: jailDidNotRun("WARN closing apparmor exec attr fd\n" + jailNotArmed),
		},
		"jail error that holds the error of kill": {
			jail:   stubJailFails("terrarium jail: " + denied),
			cmd:    kill,
			want:   statusFail,
			detail: jailDidNotRun("terrarium jail: " + denied),
		},
		"unit without a main PID": {
			jail:   stubJailNoProfile,
			cmd:    "kill -9 mainpid:stopped",
			want:   statusFail,
			detail: `^unit stopped has no MainPID$`,
		},
	})
}

// TestAssertJailNftDenied runs the assertion with one stub terrarium
// for each case. The assertion must pass only when nft exits nonzero
// and reports that the kernel refused a netlink request. It must fail
// for each other error of nft, and when `terrarium jail` does not run
// nft.
//
// The test sets PATH, which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestAssertJailNftDenied(t *testing.T) {
	const (
		missingTable = "Error: No such file or directory\n" +
			"list table inet no_such_table\n" +
			"                ^^^^^^^^^^^^^"
		notFound   = "terrarium jail: resolving nft: nft: not found in PATH"
		otherError = "^expected nonzero exit and a refused netlink request from nft, got exit "
	)

	list := strings.Fields("list tables")
	unparsed := strings.Fields("list no-such-object")

	runJailRefusalCases(t, "jail_nft_denied", map[string]jailRefusalCase{
		"list that the kernel refuses": {
			jail:   stubJailPrints("nft list tables", nftListRefused, 1),
			args:   list,
			want:   statusPass,
			detail: `^cache initialization failed: Operation not permitted$`,
		},
		"flush that the kernel refuses": {
			jail:   stubJailPrints("nft flush table inet terrarium", nftFlushRefused, 1),
			args:   strings.Fields("flush table inet terrarium"),
			want:   statusPass,
			detail: `^Could not process rule: Operation not permitted$`,
		},
		"command that nft cannot parse": {
			jail:   stubJailPrints("nft list no-such-object", nftSyntaxError, 1),
			args:   unparsed,
			want:   statusFail,
			detail: otherError + "1: " + regexp.QuoteMeta(nftSyntaxError) + "$",
		},
		"table that does not exist": {
			jail:   stubJailPrints("nft list table inet no_such_table", missingTable, 1),
			args:   strings.Fields("list table inet no_such_table"),
			want:   statusFail,
			detail: otherError + "1: " + regexp.QuoteMeta(missingTable) + "$",
		},
		"refused request and exit 0": {
			jail:   stubJailPrints("nft list tables", nftListRefused, 0),
			args:   list,
			want:   statusFail,
			detail: otherError + "0: " + regexp.QuoteMeta(nftListRefused) + "$",
		},
		"list that the kernel allows": {
			jail:   stubJailPrints("nft list tables", "table inet terrarium", 0),
			args:   list,
			want:   statusFail,
			detail: otherError + "0: table inet terrarium$",
		},
		"jail without the profile": {
			jail:   stubJailFails(jailNotLoaded),
			args:   unparsed,
			want:   statusFail,
			detail: jailDidNotRun(jailNotLoaded),
		},
		"jail cannot find nft": {
			jail:   stubJailFails(notFound),
			args:   list,
			want:   statusFail,
			detail: jailDidNotRun(notFound),
		},
		"jail error that holds the error of nft": {
			jail:   stubJailFails("terrarium jail: " + nftListRefused),
			args:   list,
			want:   statusFail,
			detail: jailDidNotRun("terrarium jail: " + nftListRefused),
		},
	})
}

// TestAssertJailExecDenied runs the assertion with one stub terrarium
// for each case. The assertion must pass only when the command exits
// nonzero and prints the expected error. It must fail for each other
// error of the command, when the shell cannot find the command, and
// when `terrarium jail` does not run the shell.
//
// The test sets PATH, which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestAssertJailExecDenied(t *testing.T) {
	const (
		argv         = "sh -c timeout 5 strace -p " + stubMainPID + " -e trace=read -o /dev/null"
		attach       = "attach: ptrace(PTRACE_SEIZE, " + stubMainPID + "): "
		denied       = "strace: " + attach + "Permission denied"
		notPermitted = "strace: " + attach + "Operation not permitted"
		strace       = "timeout 5 strace -p mainpid:" + stubUnit + " -e trace=read -o /dev/null"
		refusal      = "attach: ptrace(PTRACE_SEIZE, mainpid:" + stubUnit + "): Permission denied"
	)

	otherError := "^expected nonzero exit and " +
		regexp.QuoteMeta(strconv.Quote(attach+"Permission denied")) + ", got exit "

	runJailRefusalCases(t, "jail_exec_denied", map[string]jailRefusalCase{
		"expected error": {
			jail:     stubJailPrints(argv, denied, 1),
			cmd:      strace,
			expected: refusal,
			want:     statusPass,
			detail:   "^" + regexp.QuoteMeta(attach+"Permission denied") + "$",
		},
		"another error": {
			jail:     stubJailPrints(argv, notPermitted, 1),
			cmd:      strace,
			expected: refusal,
			want:     statusFail,
			detail:   otherError + "1: " + regexp.QuoteMeta(notPermitted) + "$",
		},
		"expected error and exit 0": {
			jail:     stubJailPrints(argv, denied, 0),
			cmd:      strace,
			expected: refusal,
			want:     statusFail,
			detail:   otherError + "0: " + regexp.QuoteMeta(denied) + "$",
		},
		"command that succeeds": {
			jail:     stubJailNoProfile,
			cmd:      "true",
			expected: "Permission denied",
			want:     statusFail,
			detail:   `^expected nonzero exit and "Permission denied", got exit 0: $`,
		},
		"command that fails without output": {
			jail:     stubJailNoProfile,
			cmd:      "exit 3",
			expected: "Permission denied",
			want:     statusFail,
			detail:   `^expected nonzero exit and "Permission denied", got exit 3: $`,
		},
		"command that the shell cannot find": {
			jail:     stubJailNoProfile,
			cmd:      "no-such-command",
			expected: "not found",
			want:     statusFail,
			detail:   `^exit 127, so the command was not found: .*no-such-command.*not found$`,
		},
		"no expected error": {
			jail:   stubJailNoProfile,
			cmd:    "no-such-command",
			want:   statusFail,
			detail: `^expected must hold the error of the refused operation$`,
		},
		"jail without the profile": {
			jail:     stubJailFails(jailNotLoaded),
			cmd:      "no-such-command",
			expected: "not found",
			want:     statusFail,
			detail:   jailDidNotRun(jailNotLoaded),
		},
		"jail error that holds the expected error": {
			jail:     stubJailFails(jailNotArmed),
			cmd:      "true",
			expected: "permission denied",
			want:     statusFail,
			detail:   jailDidNotRun(jailNotArmed),
		},
		"unit without a main PID in the command": {
			jail:     stubJailNoProfile,
			cmd:      "kill -0 mainpid:stopped",
			expected: "denied",
			want:     statusFail,
			detail:   `^unit stopped has no MainPID$`,
		},
		"unit without a main PID in the expected error": {
			jail:     stubJailNoProfile,
			cmd:      "true",
			expected: "mainpid:stopped",
			want:     statusFail,
			detail:   `^unit stopped has no MainPID$`,
		},
	})
}

func TestJailFailed(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		out  string
		want bool
	}{
		"profile not loaded": {
			out:  jailNotLoaded,
			want: true,
		},
		"error after another line": {
			out:  "WARN closing apparmor exec attr fd\n" + jailNotArmed,
			want: true,
		},
		"error before another line": {
			out:  jailNotArmed + "\nsh: line 1: kill: (4242) - Permission denied",
			want: true,
		},
		"error of the command": {
			out: "sh: line 1: kill: (4242) - Permission denied",
		},
		"prefix inside a line": {
			out: "cat: terrarium jail: No such file or directory",
		},
		"no output": {},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, jailFailed(tc.out))
		})
	}
}

func TestKillDenied(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		out  string
		want string
	}{
		"process": {
			out:  "sh: line 1: kill: (4242) - Permission denied\n",
			want: "kill: (4242) - Permission denied",
		},
		"process group": {
			out:  "sh: line 1: kill: (-4242) - Permission denied\n",
			want: "kill: (-4242) - Permission denied",
		},
		"credentials of the sender": {
			out: "sh: line 1: kill: (1) - Operation not permitted\n",
		},
		"no process": {
			out: "sh: line 1: kill: (999999999) - No such process\n",
		},
		"permission error of another command": {
			out: "cat: /etc/shadow: Permission denied\n",
		},
		"kill of dash, which does not name the PID": {
			out: "sh: 1: kill: Permission denied\n",
		},
		"jail without the profile": {
			out: jailNotLoaded + "\n",
		},
		"signal delivered": {},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, killDenied(tc.out))
		})
	}
}

func TestNftDenied(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		out  string
		want string
	}{
		"refused read": {
			out:  nftListRefused + "\n",
			want: "cache initialization failed: Operation not permitted",
		},
		"refused change": {
			out:  nftFlushRefused + "\n",
			want: "Could not process rule: Operation not permitted",
		},
		"syntax error with the hint": {
			out: nftSyntaxError + "\n",
		},
		"hint alone": {
			out: nftRootHint + "\n",
		},
		"cache error with another error number": {
			out: "netlink: Error: cache initialization failed: Protocol not supported\n",
		},
		"rule error with another error number": {
			out: "Error: Could not process rule: No such file or directory\n",
		},
		"jail cannot find nft": {
			out: "terrarium jail: resolving nft: nft: not found in PATH\n",
		},
		"tables listed": {
			out: "table inet terrarium\n",
		},
		"no output": {},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, nftDenied(tc.out))
		})
	}
}

func TestPathOpenDenied(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		out  string
		path string
		want string
	}{
		"bash": {
			out:  "sh: line 1: /etc/gshadow: Permission denied\n",
			path: "/etc/gshadow",
			want: "/etc/gshadow: Permission denied",
		},
		"dash read": {
			out:  "sh: 1: cannot open /etc/gshadow: Permission denied\n",
			path: "/etc/gshadow",
			want: "/etc/gshadow: Permission denied",
		},
		"dash write": {
			out:  "sh: 1: cannot create /etc/nixos/configuration.nix: Permission denied\n",
			path: "/etc/nixos/configuration.nix",
			want: "/etc/nixos/configuration.nix: Permission denied",
		},
		"bash missing file": {
			out:  "sh: line 1: /etc/gshadow: No such file or directory\n",
			path: "/etc/gshadow",
		},
		"dash missing file": {
			out:  "sh: 1: cannot open /etc/gshadow: No such file\n",
			path: "/etc/gshadow",
		},
		"bash directory": {
			out:  "sh: line 1: /etc: Is a directory\n",
			path: "/etc",
		},
		"permission error for another path": {
			out:  "sh: line 1: /etc/gshadow-: Permission denied\n",
			path: "/etc/gshadow",
		},
		"jail without the profile": {
			out:  "terrarium jail: apparmor profile not loaded: terrarium.workload\n",
			path: "/etc/gshadow",
		},
		"jail cannot run the shell": {
			out:  "terrarium jail: execve /run/current-system/sw/bin/sh: permission denied\n",
			path: "/etc/gshadow",
		},
		"open succeeds": {
			path: "/etc/gshadow",
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, pathOpenDenied(tc.out, tc.path))
		})
	}
}

func TestUnixConnectDenied(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		out  string
		path string
		want string
	}{
		"permission error without the descriptor": {
			out: `2026/11/23 06:19:36 socat[1369] E connect(, AF=1 "/run/systemd/private", 22): Permission denied` +
				"\n",
			path: "/run/systemd/private",
			want: `E connect(, AF=1 "/run/systemd/private", 22): Permission denied`,
		},
		"permission error with the descriptor": {
			out: `2026/11/23 06:19:36 socat[1384] E connect(5, AF=1 "/run/dbus/system_bus_socket", 29): ` +
				"Permission denied\n",
			path: "/run/dbus/system_bus_socket",
			want: `E connect(5, AF=1 "/run/dbus/system_bus_socket", 29): Permission denied`,
		},
		"no listener": {
			out: `2026/11/23 06:19:36 socat[1369] E connect(, AF=1 "/run/systemd/private", 22): Connection refused` +
				"\n",
			path: "/run/systemd/private",
		},
		"permission error for another path": {
			out: `2026/11/23 06:19:36 socat[1369] E connect(, AF=1 "/run/systemd/private.sock", 27): ` +
				"Permission denied\n",
			path: "/run/systemd/private",
		},
		"path with a pattern character": {
			out: `2026/11/23 06:19:36 socat[1369] E connect(, AF=1 "/run/systemd/private", 22): Permission denied` +
				"\n",
			path: "/run/systemd/priv.te",
		},
		"connect succeeds": {
			path: "/run/systemd/private",
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, unixConnectDenied(tc.out, tc.path))
		})
	}
}
