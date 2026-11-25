package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.jacobcolvin.com/terrarium/eventstore"
)

// Assertion builder functions construct [assertion] values that match
// the testrunner's JSON schema. Each function maps to an assertion type
// (e.g., httpAllowed -> "http_allowed").

func httpAllowed(url, desc string) assertion {
	return assertion{Type: "http_allowed", URL: url, Desc: desc}
}

func httpDenied(url, desc string) assertion {
	return assertion{Type: "http_denied", URL: url, Desc: desc}
}

func networkDenied(url, desc string) assertion {
	return assertion{Type: "network_denied", URL: url, Desc: desc}
}

func l7Allowed(url, method, body, desc string) assertion {
	return assertion{Type: "l7_allowed", URL: url, Method: method, Body: body, Desc: desc}
}

func l7Denied(url, method, desc string) assertion {
	return assertion{Type: "l7_denied", URL: url, Method: method, Desc: desc}
}

//nolint:unparam // parameterized for consistency with other assertion builders.
func l7BodyWithHeader(url, method, header, body, desc string) assertion {
	return l7BodyWithHeaders(url, method, []string{header}, body, desc)
}

// l7BodyWithHeaders builds the assertion of [l7BodyWithHeader] for a
// request that holds one header field for each entry of headers, in
// order.
func l7BodyWithHeaders(url, method string, headers []string, body, desc string) assertion {
	return assertion{Type: "l7_body_with_header", URL: url, Method: method, Headers: headers, Body: body, Desc: desc}
}

//nolint:unparam // parameterized for consistency with other assertion builders.
func l7DeniedWithHeader(url, method, header, desc string) assertion {
	return l7DeniedWithHeaders(url, method, []string{header}, desc)
}

// l7DeniedWithHeaders builds the assertion of [l7DeniedWithHeader] for a
// request that holds one header field for each entry of headers, in
// order.
func l7DeniedWithHeaders(url, method string, headers []string, desc string) assertion {
	return assertion{Type: "l7_denied_with_header", URL: url, Method: method, Headers: headers, Desc: desc}
}

//nolint:unparam // parameterized for consistency with other assertion builders.
func httpsPassthrough(url, body, desc string) assertion {
	return assertion{Type: "https_passthrough", URL: url, Body: body, Desc: desc}
}

func udpAllowed(host string, port int, expected, desc string) assertion {
	return assertion{Type: "udp_allowed", Host: host, Port: port, Expected: expected, Desc: desc}
}

func udpDenied(host string, port int, desc string) assertion {
	return assertion{Type: "udp_denied", Host: host, Port: port, Desc: desc}
}

func udpSend(host string, port int, desc string) assertion {
	return assertion{Type: "udp_send", Host: host, Port: port, Desc: desc}
}

func tcpForward(addr, expected, desc string) assertion {
	return assertion{Type: "tcp_forward", Addr: addr, Expected: expected, Desc: desc}
}

func dnsForwarded(domain, desc string) assertion {
	return assertion{Type: "dns_forwarded", Domain: domain, Desc: desc}
}

func dnsBlocked(domain, desc string) assertion {
	return assertion{Type: "dns_blocked", Domain: domain, Desc: desc}
}

func dnsAnswer(network, addr, domain, expected, desc string) assertion {
	return assertion{
		Type: "dns_answer", Network: network, Addr: addr, Domain: domain, Expected: expected, Desc: desc,
	}
}

func tcpRefused(addr, desc string) assertion {
	return assertion{Type: "tcp_refused", Addr: addr, Desc: desc}
}

func envoyUID(uid, desc string) assertion {
	return assertion{Type: "envoy_uid", UID: uid, Desc: desc}
}

func pingAllowed(host, desc string) assertion {
	return assertion{Type: "ping_allowed", Host: host, Desc: desc}
}

func pingDenied(host, desc string) assertion {
	return assertion{Type: "ping_denied", Host: host, Desc: desc}
}

func nftTableExists(tableName, desc string) assertion {
	return assertion{Type: "nft_table_exists", Expected: tableName, Desc: desc}
}

func nftTableAbsent(tableName, desc string) assertion {
	return assertion{Type: "nft_table_absent", Expected: tableName, Desc: desc}
}

func systemctlActive(unit, desc string) assertion {
	return assertion{Type: "systemctl_active", Expected: unit, Desc: desc}
}

func multiUIDDenied(url, uid, desc string) assertion {
	return assertion{Type: "multi_uid_denied", URL: url, UID: uid, Desc: desc}
}

func jailProfileAttached(profile, desc string) assertion {
	return assertion{Type: "jail_profile_attached", Expected: profile, Desc: desc}
}

// jailPathDenied asserts that the open of the file at path fails with a
// permission error for a jailed process. The open is for op, which is
// "read" or "write". The testrunner replaces each "mainpid:<unit>"
// token in path with the main PID of that systemd unit.
//
// The testrunner fails the assertion when the VM does not hold the file
// of a read or the parent directory of a write. The setup of the case
// must create each such path that the VM does not hold.
func jailPathDenied(path, op, desc string) assertion {
	return assertion{Type: "jail_path_denied", File: path, Op: op, Desc: desc}
}

// jailSignalDenied asserts that AppArmor refuses a signal that a jailed
// process sends. The shell command cmd must send the signal with the
// kill builtin of the shell. The testrunner replaces each
// "mainpid:<unit>" token in cmd with the main PID of that systemd unit.
//
// The assertion passes only when the builtin reports a permission
// error. So it fails when no process has the PID, and when
// `terrarium jail` cannot run the shell.
func jailSignalDenied(cmd, desc string) assertion {
	return assertion{Type: "jail_signal_denied", Cmd: cmd, Desc: desc}
}

// jailNftDenied asserts that the kernel refuses the netlink requests of
// `nft <args...>` from a jailed process, because the process does not
// hold CAP_NET_ADMIN.
//
// The assertion passes only when nft reports that the kernel refused a
// request. So it fails when nft cannot parse args, and when
// `terrarium jail` cannot run nft.
func jailNftDenied(args []string, desc string) assertion {
	return assertion{Type: "jail_nft_denied", Args: args, Desc: desc}
}

// jailUnixConnectDenied asserts that AppArmor denies a jailed process
// the connect to the unix socket at path. The assertion does not pass
// when no process listens on the socket.
func jailUnixConnectDenied(path, desc string) assertion {
	return assertion{Type: "jail_unix_connect_denied", File: path, Desc: desc}
}

// jailExecDenied asserts that the shell command cmd fails for a jailed
// process with the error want. The testrunner replaces each
// "mainpid:<unit>" token in cmd and in want with the main PID of that
// systemd unit.
//
// The assertion passes only when cmd exits nonzero and its output holds
// want. So it fails when the shell cannot find a command of cmd, and
// when `terrarium jail` cannot run the shell. Choose a command that
// prints want only when the terrarium.workload profile refuses its
// operation. A command that also fails with want outside the jail does
// not test the profile.
func jailExecDenied(cmd, want, desc string) assertion {
	return assertion{Type: "jail_exec_denied", Cmd: cmd, Expected: want, Desc: desc}
}

func jailExecAllowed(cmd, desc string) assertion {
	return assertion{Type: "jail_exec_allowed", Cmd: cmd, Desc: desc}
}

// jailSocketDenied asserts that a jailed process cannot open a raw
// socket of the address family with the given number. The socat address
// names the family, the socket type SOCK_RAW (3), and the protocol 0.
func jailSocketDenied(family int, desc string) assertion {
	return assertion{
		Type:     "jail_socket_denied",
		Addr:     fmt.Sprintf("SOCKET-SENDTO:%d:3:0:x0000", family),
		Expected: fmt.Sprintf("socket(%d, 3, 0)", family),
		Desc:     desc,
	}
}

func jailSelfProcReadAllowed(desc string) assertion {
	return assertion{Type: "jail_self_proc_read_allowed", Desc: desc}
}

func jailRefusesNesting(desc string) assertion {
	return assertion{Type: "jail_refuses_nesting", Desc: desc}
}

func apparmorProfileParses(path, desc string) assertion {
	return assertion{Type: "apparmor_profile_parses", File: path, Desc: desc}
}

func lockdownIntegrityMode(desc string) assertion {
	return assertion{Type: "lockdown_integrity_mode", Desc: desc}
}

func lockdownModprobeDenied(desc string) assertion {
	return assertion{Type: "lockdown_modprobe_denied", Desc: desc}
}

func lockdownDevmemDenied(desc string) assertion {
	return assertion{Type: "lockdown_devmem_denied", Desc: desc}
}

func initSubcommandRegistered(desc string) assertion {
	return assertion{Type: "init_subcommand_registered", Desc: desc}
}

// profilePath is the deterministic location of the terrarium.workload
// profile source file inside the VM, populated via
// [environment.etc] in configuration.nix.
const profilePath = "/etc/terrarium/terrarium-workload.profile"

// profileCheckUnit is the systemd unit of configuration.nix that fails
// when the kernel does not enforce the terrarium.workload profile. It
// also fails when the kernel does not mediate unix sockets. The unit
// is a oneshot service, so `systemctl start` waits for the check and
// exits with a non-zero status when the check fails.
const profileCheckUnit = "terrarium-profile-check.service"

// unmediatedDropInDir is the directory of a runtime drop-in for
// [profileCheckUnit]. The vm-jail-fail-closed-unmediated-unix case
// writes a drop-in there that hides the kernel feature of unix
// mediation from the check.
const unmediatedDropInDir = "/run/systemd/system/" + profileCheckUnit + ".d"

// jailRootDiskDenied is the line that [jailRootDiskScript] prints when
// the open of the root disk fails with a permission error.
const jailRootDiskDenied = "root disk: Permission denied"

// jailRootDiskScript opens the block device that holds the root file
// system for a read. It prints [jailRootDiskDenied] and exits with
// status 1 when the shell reports a permission error for the open.
//
// The name of the device differs between VMs, so the script reads the
// name from findmnt and prints a line that does not hold it. The script
// exits with status 2 when the root file system is not on a block
// device, and with status 0 when the open succeeds.
const jailRootDiskScript = `dev=$(findmnt -no SOURCE /) || exit 2
test -b "$dev" || { echo "not a block device: $dev"; exit 2; }
if err=$( { : < "$dev"; } 2>&1 ); then
  echo "opened $dev"
  exit 0
fi
case "$err" in
*"$dev: Permission denied") echo "` + jailRootDiskDenied + `" ;;
*) echo "$err" ;;
esac
exit 1`

// vmCAKey is the CA key that the daemon of the VM writes for a config
// that holds an HTTP rule on a TLS port. The terrarium unit sets
// XDG_DATA_HOME to /var/lib/terrarium, so the daemon keeps the CA in
// /var/lib/terrarium/terrarium/ca and the leaf certificates in
// /var/lib/terrarium/terrarium/certs. Before each start of the daemon,
// the driver removes /var/lib/terrarium/terrarium. So the keys of a
// case are the keys that the daemon wrote at that start.
const vmCAKey = "/var/lib/terrarium/terrarium/ca/ca-key.pem"

// vmLeafKey is the key of the leaf certificate that the daemon of the
// VM writes for an HTTP rule for target-l7 on a TLS port. The CA of
// [vmCAKey] signs the certificate.
const vmLeafKey = "/var/lib/terrarium/terrarium/certs/target-l7/key.pem"

// jailProbeRecord is the file in the VM that lists the paths for
// [removeJailProbeTargets] to remove. It lists each path that
// [createJailProbeTargets] created, and each file that a write
// assertion of vm-jail-confinement creates when the profile allows the
// write. A reboot of the VM keeps the file, and it keeps the paths.
const jailProbeRecord = "/var/lib/vm-jail-confinement.created"

// jailProbeCreateScript creates each directory and each file of its
// first two lists that the VM does not hold, and appends the path to
// [jailProbeRecord].
//
// The last list holds the file of each write assertion that the VM
// does not hold before the case. The script does not create these
// files. It appends each of them that the VM does not hold to the
// record. A write that the profile allows creates the file. The record
// lets the teardown remove the file, and it lists the file after the
// directory of the first list that holds the file.
const jailProbeCreateScript = `set -eu
for dir in /etc/security /etc/nixos; do
	if [ ! -d "$dir" ]; then
		mkdir "$dir"
		echo "$dir" >> ` + jailProbeRecord + `
	fi
done
for file in /etc/gshadow /etc/shadow- /etc/security/opasswd; do
	if [ ! -e "$file" ]; then
		: > "$file"
		echo "$file" >> ` + jailProbeRecord + `
	fi
done
for file in /etc/nixos/configuration.nix /nix/var/nix/profiles/terrarium-jail-probe; do
	if [ ! -e "$file" ]; then
		echo "$file" >> ` + jailProbeRecord + `
	fi
done`

// jailProbeRemoveScript removes each path that [jailProbeRecord] lists,
// last path first, and then the record. Each run of
// [jailProbeCreateScript] appends a directory before the files in it.
// So the teardown removes those files before the rmdir of the
// directory.
//
// The rmdir fails when another writer added a file to a directory of
// the record. The teardown then stops, and the record stays in the VM.
// Each later teardown fails the same way until someone removes that
// file.
const jailProbeRemoveScript = `set -eu
[ -e ` + jailProbeRecord + ` ] || exit 0
tac ` + jailProbeRecord + ` | while read -r path; do
	if [ -d "$path" ]; then
		rmdir "$path"
	else
		rm -f "$path"
	fi
done
rm ` + jailProbeRecord

// deviceNodesRestoreScript puts the null, zero, and full devices back
// on their paths. It replaces each path that does not hold a character
// device with the device number of its line. The stat command prints
// the major and the minor number in hexadecimal, which equals their
// decimal form for these devices.
const deviceNodesRestoreScript = `set -eu
restore() {
	if [ -c "$1" ] && [ "$(stat -c %t:%T "$1")" = "$2:$3" ]; then
		return
	fi
	rm -f "$1"
	mknod -m 666 "$1" c "$2" "$3"
}
restore /dev/null 1 3
restore /dev/zero 1 5
restore /dev/full 1 7`

// restoreDeviceNodes creates again each device node that a workload
// of vm-jail-device-nodes took out of its path. It changes the VM only
// when `terrarium jail` did not keep a node in place, and the case
// fails then.
func restoreDeviceNodes(ctx context.Context, d *driver) error {
	_, err := d.shell(ctx, "sudo", "sh", "-c", deviceNodesRestoreScript)
	if err != nil {
		return fmt.Errorf("restoring the device nodes: %w", err)
	}

	return nil
}

// journalDir is the directory in which systemd keeps the sockets of
// journald.
const journalDir = "/run/systemd/journal"

// syslogDir is the directory of [syslogLink]. In the VM, it is the
// root of a devtmpfs mount.
const syslogDir = "/dev"

// syslogLink is the path that syslog(3) sends to. In the VM, systemd
// keeps a symbolic link to the dev-log socket of journald there.
const syslogLink = syslogDir + "/log"

// socketPathsRestoreScript puts the syslog link and the sockets of
// journald back on their paths. It creates the link again when the
// path does not hold it. The script stops journald and its socket
// units when [journalDir] does not hold one of the sockets. It then
// starts them again, and systemd binds new sockets.
const socketPathsRestoreScript = `set -eu
if [ "$(readlink ` + syslogLink + ` || true)" != ` + journalDir + `/dev-log ]; then
	rm -f ` + syslogLink + `
	ln -s ` + journalDir + `/dev-log ` + syslogLink + `
fi
for socket in socket dev-log stdout; do
	if [ ! -S ` + journalDir + `/$socket ]; then
		systemctl stop systemd-journald.socket systemd-journald-dev-log.socket systemd-journald.service
		systemctl start systemd-journald.socket systemd-journald-dev-log.socket systemd-journald.service
		break
	fi
done`

// restoreSocketPaths creates again each socket path that a workload of
// vm-jail-socket-paths took out of its place. It changes the VM only
// when `terrarium jail` did not keep a path in place, and the case
// fails then.
func restoreSocketPaths(ctx context.Context, d *driver) error {
	_, err := d.shell(ctx, "sudo", "sh", "-c", socketPathsRestoreScript)
	if err != nil {
		return fmt.Errorf("restoring the socket paths: %w", err)
	}

	return nil
}

// consoleInput is the line that the vm-jail-console case sends to the
// terminal of its session as input.
const consoleInput = "terrarium-console-input"

// consoleOutput is the line that the workload of the vm-jail-console
// case writes to /dev/console.
const consoleOutput = "terrarium-console-output"

// consoleWorkload is the shell script that the workload of the
// vm-jail-console case runs. Its standard input is the terminal of the
// session, which holds [consoleInput]. In the mount namespace of the
// caller of `terrarium jail`, /dev/console is a mount of that terminal.
//
// The script writes [consoleOutput] to /dev/console. It then reads one
// line from /dev/console and one line from its standard input. Its
// last line reports the device number of /dev/console, as the stat
// command prints it for %t:%T. The line also reports whether the open
// of /dev/console for the read succeeded, and the two lines that the
// script read.
//
// The read leaves its line empty both when it returns the end of the
// file and when the open fails. So the script sets opened to yes in
// the braces that the redirection applies to. The shell runs the
// commands in the braces only when the redirection opens the file.
//
// The script must not hold a single quote, because [consoleSession]
// puts it between single quotes.
const consoleWorkload = `echo ` + consoleOutput + ` >/dev/console
opened=no
{ opened=yes; IFS= read -r console; } </dev/console
IFS= read -r terminal
echo "device=$(stat -c %t:%T /dev/console) opened=$opened console=[$console] terminal=[$terminal]"`

// consoleResult is the last line of [consoleWorkload] when
// /dev/console is the null device, which has the device number 1:3.
// The profile allows reads in /dev only from an allow-list, which does
// not hold /dev/console. So the open for the read fails with EACCES.
// The line from /dev/console is empty, and [consoleInput] stays on the
// terminal for the read of the standard input.
const consoleResult = "device=1:3 opened=no console=[] terminal=[" + consoleInput + "]"

// consoleSession is the shell script that the vm-jail-console case
// runs on a pseudoterminal. In a mount namespace of its own, the
// script binds that pseudoterminal onto /dev/console, as a container
// runtime does for the console of a container. It then runs
// [consoleWorkload] under `terrarium jail`.
//
// The unshare command makes each mount of the new namespace private,
// so the mount does not reach the mount namespace of the VM.
const consoleSession = `pts=$(tty) && exec unshare -m --propagation private sh -c ` +
	`'mount --bind "$1" /dev/console && shift && exec terrarium jail -- "$@"' ` +
	`sh "$pts" sh -c '` + consoleWorkload + `'`

// chrootWorkloadRan is the line that the workload of the
// vm-jail-console-chroot case prints.
const chrootWorkloadRan = "terrarium-chroot-workload-ran"

// consoleChrootSession is the shell script that the
// vm-jail-console-chroot case runs on a pseudoterminal. In a mount
// namespace of its own, the script binds that pseudoterminal onto
// /dev/console and detaches the devpts instance on /dev/pts. The
// namespace then holds a mount of one pseudoterminal and does not
// hold a mount of a whole devpts instance.
//
// The script then binds the root directory and each mount under it
// onto a temporary directory, and it runs `terrarium jail` in a chroot
// of that directory. The mount on /dev/console is outside the root
// directory of the chroot. The script exits with the status of
// `terrarium jail`.
//
// The unshare command makes each mount of the new namespace private.
// So the mounts and the unmount of the script do not reach the mount
// namespace of the VM. The kernel removes the mounts with the
// namespace, and the script then removes the temporary directory.
const consoleChrootSession = `pts=$(tty) && dir=$(mktemp -d) || exit
unshare -m --propagation private sh -c 'mount --bind "$1" /dev/console &&
umount -l /dev/pts &&
mount --rbind / "$2" &&
exec chroot "$2" terrarium jail -- echo ` + chrootWorkloadRan + `' sh "$pts" "$dir"
status=$?
rmdir "$dir"
exit "$status"`

// denyAllConfig is the deny-all egress policy (an empty rule) shared by
// the test cases that assert all egress is blocked.
const denyAllConfig = `egress:
  - {}
`

// fqdnPort443Config restricts egress to target-allow on TCP/443 and is
// shared by the test cases that assert FQDN + port filtering.
const fqdnPort443Config = `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`

// repeatedHeaderAssertions returns the assertions of the
// vm-l7-http-header-repeated case for the requests to base, such as
// "https://target-l7:443". Each description names base.
//
// Envoy compares a headerMatches value with every value of a header
// that a request sends two times. It joins the values with a comma in
// the order of the request, as Cilium does. So the value "one" does not
// match a request that sends "one" and "other". The value "one,two"
// matches only a request that sends "one" before "two". A REPLACE rule
// replaces both fields of a mismatch with one field that holds "one".
// The upstream echoes the value that it receives in the response body,
// and each allowed request checks the whole value.
func repeatedHeaderAssertions(base string) []assertion {
	desc := func(text string) string {
		return "l7-header-repeated: " + base + ": " + text
	}

	// The upstream answers "TOKEN=$http_x_token\n". In nginx 1.23.0 and
	// later, that variable joins the fields of a repeated header with
	// ", ". Each allowed assertion names the whole body with its
	// trailing newline, so it pins the complete value that reaches the
	// upstream. A forwarded "one" and "other" give "TOKEN=one, other\n",
	// which does not contain "TOKEN=one\n".
	allowed := func(path string, headers []string, body, text string) assertion {
		return l7BodyWithHeaders(base+path, "GET", headers, body, desc(text))
	}

	denied := func(path string, headers []string, text string) assertion {
		return l7DeniedWithHeaders(base+path, "GET", headers, desc(text))
	}

	const (
		one   = "X-Token: one"
		two   = "X-Token: two"
		other = "X-Token: other"
	)

	return []assertion{
		allowed("/one/x", []string{one}, "TOKEN=one\n", "one allowed on value one"),
		denied("/one/x", []string{one, other}, "one then other denied on value one"),
		denied("/one/x", []string{other, one}, "other then one denied on value one"),
		allowed("/list/x", []string{one, two}, "TOKEN=one, two\n", "one then two allowed on value one,two"),
		denied("/list/x", []string{two, one}, "two then one denied on value one,two"),
		allowed("/replace/x", []string{other, one}, "TOKEN=one\n", "other then one replaced with one"),
	}
}

// vmTests defines all Lima VM e2e test cases run by the
// testrunner-lima command. Tests cover deny-all, FQDN exact/wildcard,
// CIDR, L7 HTTP filtering, port ranges, UDP, ICMP, egress deny rules,
// guard table behavior, config reload, and container-originated traffic.
var vmTests = []vmTest{
	{
		name:   "vm-deny-all",
		config: denyAllConfig,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-deny", defaultNginxConf),
		},
		assertions: []assertion{
			networkDenied("http://target-allow:80/", "deny-all: HTTP to target-allow"),
			networkDenied("https://target-allow:443/", "deny-all: HTTPS to target-allow"),
			networkDenied("http://target-deny:80/", "deny-all: HTTP to target-deny"),
			networkDenied("https://target-deny:443/", "deny-all: HTTPS to target-deny"),
		},
	},
	{
		name: "vm-fqdn-exact",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-deny", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-allow:80/", "fqdn-exact: HTTP to target-allow"),
			httpsPassthrough("https://target-allow:443/", "OK", "fqdn-exact: HTTPS passthrough to target-allow"),
			networkDenied("http://target-deny:80/", "fqdn-exact: HTTP to target-deny"),
			networkDenied("https://target-deny:443/", "fqdn-exact: HTTPS to target-deny"),
		},
	},
	{
		name: "vm-fqdn-wildcard",
		config: `egress:
  - toFQDNs:
      - matchPattern: "*.target-zone"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("allowed.target-zone", defaultNginxConf),
			nginxService("denied.other-zone", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://allowed.target-zone:443/", "fqdn-wildcard: HTTPS to allowed.target-zone"),
			networkDenied("https://denied.other-zone:443/", "fqdn-wildcard: HTTPS to denied.other-zone"),
			httpDenied("http://allowed.target-zone:80/", "fqdn-wildcard: HTTP port 80 not allowed"),
		},
	},
	{
		name: "vm-fqdn-wildcard-depth",
		config: `egress:
  - toFQDNs:
      - matchPattern: "*.target-zone"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("one.target-zone", defaultNginxConf),
			nginxService("deep.sub.target-zone", defaultNginxConf),
			nginxService("denied.other-zone", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://one.target-zone:443/", "wildcard-depth: single-label match allowed"),
			networkDenied("https://deep.sub.target-zone:443/", "wildcard-depth: multi-label rejected"),
			networkDenied("https://denied.other-zone:443/", "wildcard-depth: wrong zone denied"),
		},
	},
	{
		name: "vm-fqdn-wildcard-multi-label",
		config: `egress:
  - toFQDNs:
      - matchPattern: "**.target-zone"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("one.target-zone", defaultNginxConf),
			nginxService("two.one.target-zone", defaultNginxConf),
			nginxService("denied.other-zone", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://one.target-zone:443/", "multi-label-wildcard: single-label match allowed"),
			httpAllowed("https://two.one.target-zone:443/", "multi-label-wildcard: multi-label match allowed"),
			networkDenied("https://denied.other-zone:443/", "multi-label-wildcard: wrong zone denied"),
		},
	},
	{
		name: "vm-fqdn-bare-wildcard",
		config: `egress:
  - toFQDNs:
      - matchPattern: "*"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-a", defaultNginxConf),
			nginxService("target-b", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-a:443/", "bare-wildcard: HTTPS to target-a allowed"),
			httpAllowed("https://target-b:443/", "bare-wildcard: HTTPS to target-b allowed"),
			httpDenied("http://target-a:80/", "bare-wildcard: HTTP port 80 to target-a denied"),
			httpDenied("http://target-b:80/", "bare-wildcard: HTTP port 80 to target-b denied"),
		},
	},
	{
		name:   "vm-fqdn-port-restrict",
		config: fqdnPort443Config,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/", "fqdn-port-restrict: HTTPS port 443 allowed"),
			httpDenied("http://target-allow:80/", "fqdn-port-restrict: HTTP port 80 denied"),
		},
	},
	// A toFQDNs rule without toPorts allows TCP on every port to its
	// domain. No rule names a port, so the NAT chain does not hold a
	// per-port REDIRECT for port 80 or for port 443. The firewall
	// redirects the TCP to the CIDR catch-all listener of Envoy, which
	// forwards it via original_dst. The DNS proxy does not resolve
	// target-deny, so each request to target-deny fails. The services
	// run on the remote host, because the firewall does not redirect
	// TCP to an address of the VM to that listener.
	{
		name: "vm-fqdn-no-ports",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
`,
		services: []serviceSpec{
			remoteNginxService("target-allow", defaultNginxConf),
			remoteNginxService("target-deny", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-allow:80/", "fqdn-no-ports: HTTP to target-allow"),
			httpsPassthrough("https://target-allow:443/", "OK", "fqdn-no-ports: HTTPS passthrough to target-allow"),
			networkDenied("http://target-deny:80/", "fqdn-no-ports: HTTP to target-deny"),
			networkDenied("https://target-deny:443/", "fqdn-no-ports: HTTPS to target-deny"),
		},
	},
	// A toFQDNs rule with port 0 and the protocol TCP allows only TCP
	// to its domain. HTTP and HTTPS to target-allow pass on ports that
	// no rule names, and ping to target-allow fails. The case
	// vm-icmp-fqdn shows that a ping to the remote host passes when a
	// rule allows it. The service runs on the remote host, because the
	// firewall does not redirect TCP to an address of the VM to the
	// CIDR catch-all listener of Envoy.
	{
		name: "vm-fqdn-port-zero-tcp",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "0"
            protocol: TCP
`,
		services: []serviceSpec{
			remoteNginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-allow:80/", "fqdn-port-zero-tcp: HTTP to target-allow"),
			httpsPassthrough(
				"https://target-allow:443/",
				"OK",
				"fqdn-port-zero-tcp: HTTPS passthrough to target-allow",
			),
		},
		rootAssertions: []assertion{
			pingDenied("target-allow", "fqdn-port-zero-tcp: ping to target-allow denied"),
		},
	},
	// The serverNames of a toFQDNs rule without ports allow only the
	// TLS connections to its domains. No rule names a port, so the
	// firewall redirects the TCP to the domains to the FQDN TLS
	// listener of Envoy. That listener forwards the connection with
	// the server name of target-allow via original_dst. The connection
	// to target-other fails because the rule does not list its server
	// name. Plain HTTP and ping to target-allow fail because the rule
	// allows only TLS. The services run on the remote host, because
	// the firewall does not redirect TCP to an address of the VM to
	// that listener.
	{
		name: "vm-fqdn-server-names",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
      - matchName: "target-other"
    toPorts:
      - serverNames:
          - "target-allow"
`,
		services: []serviceSpec{
			remoteNginxService("target-allow", defaultNginxConf),
			remoteNginxService("target-other", defaultNginxConf),
		},
		assertions: []assertion{
			httpsPassthrough("https://target-allow:443/", "OK", "fqdn-server-names: HTTPS to target-allow"),
			networkDenied("https://target-other:443/",
				"fqdn-server-names: HTTPS with a server name that the rule does not list denied"),
			networkDenied("http://target-allow:80/", "fqdn-server-names: HTTP to target-allow denied"),
		},
		rootAssertions: []assertion{
			pingDenied("target-allow", "fqdn-server-names: ping to target-allow denied"),
		},
	},
	{
		name: "vm-fqdn-multiple",
		config: `egress:
  - toFQDNs:
      - matchName: "target-a"
      - matchName: "target-b"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-a", defaultNginxConf),
			nginxService("target-b", defaultNginxConf),
			nginxService("target-c", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-a:443/", "fqdn-multiple: HTTPS to target-a allowed"),
			httpAllowed("https://target-b:443/", "fqdn-multiple: HTTPS to target-b allowed"),
			networkDenied("https://target-c:443/", "fqdn-multiple: HTTPS to target-c denied"),
		},
	},
	// The CIDR catch-all listener of Envoy forwards the TCP of the
	// CIDR rule via original_dst. The firewall does not redirect TCP
	// to an address of the VM to that listener, so the services run on
	// the remote host. See [remoteNginxService].
	{
		name: "vm-cidr-allow",
		config: `egress:
  - toCIDR:
      - "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		services: []serviceSpec{
			remoteNginxService("target-allow", defaultNginxConf),
			remoteNginxService("target-deny", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-allow:80/", "cidr-allow: HTTP to target-allow"),
			httpAllowed("http://target-deny:80/", "cidr-allow: HTTP to target-deny"),
			networkDenied("https://target-allow:443/", "cidr-allow: HTTPS port 443 denied"),
		},
	},
	// A toCIDR rule with port 0 and the protocol TCP allows only TCP to
	// its CIDR. HTTP and HTTPS to target-allow pass on ports that no
	// rule names, and ping to target-allow fails. The CIDR 0.0.0.0/0
	// covers the address of the remote host. The case vm-icmp-cidr
	// shows that a ping to the remote host passes when a rule allows
	// it. The service runs on the remote host, because the firewall
	// does not redirect TCP to an address of the VM to the CIDR
	// catch-all listener of Envoy.
	{
		name: "vm-cidr-port-zero-tcp",
		config: `egress:
  - toCIDR:
      - "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "0"
            protocol: TCP
`,
		services: []serviceSpec{
			remoteNginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-allow:80/", "cidr-port-zero-tcp: HTTP to target-allow"),
			httpsPassthrough(
				"https://target-allow:443/",
				"OK",
				"cidr-port-zero-tcp: HTTPS passthrough to target-allow",
			),
		},
		rootAssertions: []assertion{
			pingDenied("target-allow", "cidr-port-zero-tcp: ping to target-allow denied"),
		},
	},
	{
		name: "vm-cidr-logging",
		config: `stats:
  enabled: true
logging:
  firewall:
    enabled: true
egress:
  - toCIDR:
      - "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		services: []serviceSpec{
			remoteNginxService("target-cidr", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-cidr:80/", "cidr-logging: HTTP to target-cidr"),
		},
	},
	// A CIDR that covers an address of the VM does not allow TCP to
	// that address. The firewall does not redirect that TCP to the
	// CIDR catch-all listener of Envoy, and the catch-all TCP listener
	// rejects it. So the workload does not reach a local service
	// through Envoy. The world entity covers the address of the VM,
	// the loopback addresses, and the address of the remote host.
	{
		name: "vm-cidr-host-address",
		config: `egress:
  - toEntities:
      - world
`,
		services: []serviceSpec{
			remoteNginxService("target-remote", defaultNginxConf),
			nginxService("target-local", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-remote:80/", "cidr-host-address: HTTP to the remote host"),
			networkDenied("http://target-local:80/", "cidr-host-address: HTTP to the address of the VM denied"),
			networkDenied("http://127.0.0.1:80/", "cidr-host-address: HTTP to loopback denied"),
		},
	},
	// The HTTP rules of a CIDR rule allow only the requests to an
	// address of its CIDR. The rule allows GET on port 80 to every
	// address except the second address of the remote host. Envoy
	// forwards each request that passes to the destination address of
	// its connection, so the Host header of a request does not select
	// the server. A request to the remote host with the Host header of
	// the service on the VM therefore gets the answer of the remote
	// host. The CIDR covers the address of the VM and the loopback
	// addresses, but the rule does not allow a request to them.
	{
		name: "vm-cidr-http-rules",
		config: `egress:
  - toCIDRSet:
      - cidr: "0.0.0.0/0"
        except:
          - "` + remoteHostSecondAddress + `/32"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
        rules:
          http:
            - method: "GET"
`,
		services: []serviceSpec{
			remoteNginxService("target-remote", l7NginxConf),
			remoteNginxServiceOnSecondAddress("target-except", l7NginxConf),
			nginxService("target-local", defaultNginxConf),
		},
		assertions: []assertion{
			l7Allowed("http://target-remote:80/", "GET", "ROOT_PATH", "cidr-http-rules: GET to the remote host"),
			l7Denied("http://target-remote:80/", "POST", "cidr-http-rules: POST to the remote host denied"),
			l7BodyWithHeader("http://target-remote:80/", "GET", "Host: target-local", "ROOT_PATH",
				"cidr-http-rules: GET with the Host header of the VM service reaches the remote host"),
			networkDenied("http://target-except:80/", "cidr-http-rules: GET to the except address denied"),
			l7DeniedWithHeader("http://target-except:80/", "GET", "Host: target-remote",
				"cidr-http-rules: GET to the except address with the Host header of the remote host denied"),
			networkDenied("http://target-local:80/", "cidr-http-rules: GET to the address of the VM denied"),
			networkDenied("http://127.0.0.1:80/", "cidr-http-rules: GET to loopback denied"),
		},
	},
	// The serverNames of a CIDR rule allow only the TLS connections to
	// an address of its CIDR. The rule allows three server names on
	// port 443, to every address except the second address of the
	// remote host. Envoy forwards each connection that passes to the
	// destination address of the connection, and it does not resolve
	// the server name. So a connection to the except address fails
	// although the rule lists its server name. The CIDR covers the
	// address of the VM, but the rule does not allow a connection to
	// the service on the VM, whose server name it lists.
	{
		name: "vm-cidr-server-names",
		config: `egress:
  - toCIDRSet:
      - cidr: "0.0.0.0/0"
        except:
          - "` + remoteHostSecondAddress + `/32"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        serverNames:
          - "target-remote"
          - "target-except"
          - "target-local"
`,
		services: []serviceSpec{
			remoteNginxService("target-remote", defaultNginxConf),
			remoteNginxService("target-other", defaultNginxConf),
			remoteNginxServiceOnSecondAddress("target-except", defaultNginxConf),
			nginxService("target-local", defaultNginxConf),
		},
		assertions: []assertion{
			httpsPassthrough("https://target-remote:443/", "OK", "cidr-server-names: HTTPS to the remote host"),
			networkDenied("https://target-other:443/",
				"cidr-server-names: HTTPS with a server name that the rule does not list denied"),
			networkDenied("https://target-except:443/", "cidr-server-names: HTTPS to the except address denied"),
			networkDenied("https://target-local:443/", "cidr-server-names: HTTPS to the address of the VM denied"),
		},
	},
	{
		name: "vm-l7-http-path",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/allowed/.*"
`,
		services: []serviceSpec{
			nginxService("target-l7", l7NginxConf),
		},
		assertions: []assertion{
			l7Allowed(
				"https://target-l7:443/allowed/resource",
				"GET",
				"ALLOWED_PATH",
				"l7-path: GET /allowed/resource",
			),
			l7Allowed(
				"https://target-l7:443/allowed/nested/deep",
				"GET",
				"ALLOWED_PATH",
				"l7-path: GET /allowed/nested/deep",
			),
			l7Denied("https://target-l7:443/denied/resource", "GET", "l7-path: GET /denied/resource denied"),
			l7Denied("https://target-l7:443/allowed/resource", "POST", "l7-path: POST /allowed/resource denied"),
		},
	},
	{
		name: "vm-l7-http-method",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET|HEAD"
`,
		services: []serviceSpec{
			nginxService("target-l7", l7NginxConf),
		},
		assertions: []assertion{
			l7Allowed("https://target-l7:443/", "GET", "ROOT_PATH", "l7-method: GET allowed"),
			l7Allowed("https://target-l7:443/", "HEAD", "", "l7-method: HEAD allowed"),
			l7Denied("https://target-l7:443/", "POST", "l7-method: POST denied"),
			l7Denied("https://target-l7:443/", "PUT", "l7-method: PUT denied"),
			l7Denied("https://target-l7:443/", "DELETE", "l7-method: DELETE denied"),
		},
	},
	{
		name: "vm-l7-http-host",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - host: "target-l7"
`,
		services: []serviceSpec{
			nginxService("target-l7", defaultNginxConf),
		},
		assertions: []assertion{
			l7Allowed("https://target-l7:443/", "GET", "OK", "l7-host: matching Host header allowed"),
			l7DeniedWithHeader(
				"https://target-l7:443/",
				"GET",
				"Host: evil-host",
				"l7-host: smuggled Host header denied",
			),
		},
	},
	{
		name: "vm-l7-http-header-presence",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - headers:
                - "X-Allowed"
`,
		services: []serviceSpec{
			nginxService("target-l7", defaultNginxConf),
		},
		assertions: []assertion{
			l7BodyWithHeader(
				"https://target-l7:443/",
				"GET",
				"X-Allowed: yes",
				"",
				"l7-header-presence: request with X-Allowed header allowed",
			),
			l7Denied("https://target-l7:443/", "GET", "l7-header-presence: request without X-Allowed header denied"),
		},
	},
	{
		name: "vm-l7-http-header-value",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - headerMatches:
                - name: "X-Token"
                  value: "secret"
`,
		services: []serviceSpec{
			nginxService("target-l7", defaultNginxConf),
		},
		assertions: []assertion{
			l7BodyWithHeader(
				"https://target-l7:443/",
				"GET",
				"X-Token: secret",
				"",
				"l7-header-value: request with X-Token: secret allowed",
			),
			l7DeniedWithHeader(
				"https://target-l7:443/",
				"GET",
				"X-Token: wrong",
				"l7-header-value: request with X-Token: wrong denied",
			),
			l7Denied("https://target-l7:443/", "GET", "l7-header-value: request without X-Token denied"),
		},
	},
	{
		name: "vm-l7-http-header-repeated",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
          - port: "443"
            protocol: TCP
        rules:
          http:
            - path: "/one/.*"
              headerMatches:
                - name: "X-Token"
                  value: "one"
            - path: "/list/.*"
              headerMatches:
                - name: "X-Token"
                  value: "one,two"
            - path: "/replace/.*"
              headerMatches:
                - name: "X-Token"
                  value: "one"
                  mismatch: REPLACE
`,
		services: []serviceSpec{
			nginxService("target-l7", headerEchoNginxConf),
		},
		assertions: slices.Concat(
			repeatedHeaderAssertions("http://target-l7:80"),
			repeatedHeaderAssertions("https://target-l7:443"),
		),
	},
	{
		name: "vm-l7-http-combined",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/api/.*"
              host: "target-l7"
`,
		services: []serviceSpec{
			nginxService("target-l7", l7NginxConf),
		},
		assertions: []assertion{
			l7Allowed(
				"https://target-l7:443/api/foo",
				"GET",
				"ROOT_PATH",
				"l7-combined: GET /api/foo correct host allowed",
			),
			l7Denied("https://target-l7:443/api/foo", "POST", "l7-combined: POST /api/foo denied (wrong method)"),
			l7Denied("https://target-l7:443/other", "GET", "l7-combined: GET /other denied (wrong path)"),
			l7DeniedWithHeader(
				"https://target-l7:443/api/foo",
				"GET",
				"Host: evil-host",
				"l7-combined: GET /api/foo wrong host denied",
			),
		},
	},
	{
		name: "vm-l7-http-or-semantics",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/read/.*"
            - method: "POST"
              path: "/write/.*"
`,
		services: []serviceSpec{
			nginxService("target-l7", l7NginxConf),
		},
		assertions: []assertion{
			l7Allowed("https://target-l7:443/read/x", "GET", "ROOT_PATH", "l7-or: GET /read/x allowed (rule 1)"),
			l7Allowed("https://target-l7:443/write/x", "POST", "ROOT_PATH", "l7-or: POST /write/x allowed (rule 2)"),
			l7Denied("https://target-l7:443/write/x", "GET", "l7-or: GET /write/x denied (no rule match)"),
			l7Denied("https://target-l7:443/read/x", "POST", "l7-or: POST /read/x denied (no rule match)"),
		},
	},
	{
		name: "vm-l7-http-plain",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/allowed/.*"
`,
		services: []serviceSpec{
			nginxService("target-l7", l7NginxConf),
		},
		assertions: []assertion{
			l7Allowed(
				"http://target-l7:80/allowed/resource",
				"GET",
				"ALLOWED_PATH",
				"l7-http-plain: GET /allowed/resource on port 80",
			),
			l7Denied(
				"http://target-l7:80/denied/resource",
				"GET",
				"l7-http-plain: GET /denied/resource on port 80 denied",
			),
			l7Denied(
				"http://target-l7:80/allowed/resource",
				"POST",
				"l7-http-plain: POST /allowed/resource on port 80 denied",
			),
		},
	},
	{
		name: "vm-l7-l4-nullification",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/allowed/.*"
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-l7", l7NginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-l7:443/allowed/resource", "l7-l4-nullification: /allowed/ path reachable"),
			httpAllowed(
				"https://target-l7:443/denied/resource",
				"l7-l4-nullification: /denied/ path reachable (L4 nullifies L7)",
			),
			httpAllowed("https://target-l7:443/", "l7-l4-nullification: root path reachable (L4 nullifies L7)"),
		},
	},
	{
		name: "vm-multiple-rules",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-l7", l7NginxConf),
			nginxService("target-deny", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-allow:80/", "multiple-rules: HTTP to target-allow (rule 1)"),
			httpDenied("https://target-allow:443/", "multiple-rules: HTTPS to target-allow (rule 1 port 80 only)"),
			httpAllowed("https://target-l7:443/", "multiple-rules: HTTPS to target-l7 (rule 2)"),
			httpDenied("http://target-l7:80/", "multiple-rules: HTTP to target-l7 (rule 2 port 443 only)"),
			networkDenied("http://target-deny:80/", "multiple-rules: HTTP to target-deny (no rule)"),
		},
	},
	// An unrestricted policy allows every TCP connection, so plain
	// HTTP passes on port 443 and TLS passes on port 80. Envoy forwards
	// those connections to their original destination. The nginx of
	// the VM holds ports 80 and 443 of the VM, so the service with the
	// swapped ports runs on the remote host. Envoy also forwards the
	// HTTP of port 80 to the original destination of its connection,
	// and it does not read the requests. So a request passes when its
	// Host header names a host that DNS does not resolve. A request
	// whose path holds an escaped slash reaches the server, and an
	// HTTP proxy that normalizes paths redirects it.
	{
		name:   "vm-unrestricted",
		config: ``,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-deny", defaultNginxConf),
			remoteNginxService("target-swapped", swappedPortsNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-allow:80/", "unrestricted: HTTP to target-allow"),
			httpAllowed("https://target-allow:443/", "unrestricted: HTTPS to target-allow"),
			httpAllowed("http://target-deny:80/", "unrestricted: HTTP to target-deny"),
			httpAllowed("https://target-deny:443/", "unrestricted: HTTPS to target-deny"),
			httpAllowed("http://target-swapped:443/", "unrestricted: plain HTTP to port 443"),
			httpAllowed("https://target-swapped:80/", "unrestricted: TLS to port 80"),
			l7BodyWithHeader("http://target-allow:80/", "GET", "Host: unresolved.invalid", "OK",
				"unrestricted: HTTP with a Host header that DNS does not resolve reaches target-allow"),
			l7Allowed("http://target-allow:80/x%2Fy", "GET", "OK",
				"unrestricted: HTTP with an escaped slash in its path reaches target-allow"),
		},
	},
	{
		name: "vm-port-range",
		config: `egress:
  - toFQDNs:
      - matchName: "target-range"
    toPorts:
      - ports:
          - port: "8075"
            endPort: 8085
            protocol: TCP
`,
		services: []serviceSpec{
			nginxServiceOnPort("target-range", 8080),
			nginxServiceOnPort("target-outside", 9000),
		},
		assertions: []assertion{
			httpAllowed("https://target-range:8080/", "port-range: port 8080 within range 8075-8085"),
			networkDenied("https://target-range:9000/", "port-range: port 9000 outside range 8075-8085"),
			networkDenied("https://target-outside:9000/", "port-range: different FQDN outside rule denied"),
		},
	},
	{
		name:   "vm-dns-proxy-filtering",
		config: fqdnPort443Config,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-deny", defaultNginxConf),
		},
		rootAssertions: []assertion{
			dnsForwarded("target-allow", "dns-proxy: allowed domain is forwarded"),
			dnsBlocked("target-deny", "dns-proxy: denied domain returns NXDOMAIN"),
		},
	},
	{
		name:   "vm-envoy-uid",
		config: fqdnPort443Config,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
		},
		rootAssertions: []assertion{
			envoyUID("1001", "envoy-uid: Envoy process running as UID 1001"),
		},
	},
	{
		name:   "vm-loopback-deny-all",
		config: denyAllConfig,
		services: []serviceSpec{
			nginxService("target-external", defaultNginxConf),
		},
		assertions: []assertion{
			networkDenied("http://target-external:80/", "loopback-deny-all: external traffic denied"),
		},
		rootAssertions: []assertion{
			// Loopback is always reachable in daemon mode -- the guard
			// table and daemon rules both allow loopback traffic.
			httpAllowed("http://127.0.0.1:80/", "loopback-deny-all: loopback reachable"),
		},
	},
	{
		name: "vm-logging",
		config: `stats:
  enabled: true
egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-deny", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/", "logging: HTTPS to target-allow"),
			networkDenied("https://target-deny:443/", "logging: HTTPS to target-deny"),
		},
	},
	{
		name: "vm-tcp-forward",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
tcpForwards:
  - host: "target-tcp"
    port: 8080
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-deny", defaultNginxConf),
			tcpEchoService("target-tcp", 8080),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/", "tcp-forward: HTTPS to target-allow via FQDN rule"),
			networkDenied("https://target-deny:443/", "tcp-forward: HTTPS to target-deny denied"),
			tcpForward("target-tcp:8080", "TCP_FORWARD_OK", "tcp-forward: TCP forward to target-tcp:8080"),
		},
	},
	{
		name:   "vm-udp-forward",
		config: ``,
		services: []serviceSpec{
			udpEchoService("target-udp", 5000),
		},
		rootAssertions: []assertion{
			udpAllowed("target-udp", 5000, "UDP_ECHO_OK", "udp-forward: UDP to target-udp:5000 allowed"),
		},
	},
	{
		name:   "vm-udp-deny-all",
		config: denyAllConfig,
		services: []serviceSpec{
			udpEchoService("target-udp", 5000),
		},
		assertions: []assertion{
			udpDenied("target-udp", 5000, "udp-deny-all: UDP to target-udp:5000 denied"),
		},
	},
	{
		name: "vm-udp-filtered",
		config: `egress:
  - toCIDRSet:
      - cidr: "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "5000"
            protocol: UDP
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			udpEchoService("target-udp-deny", 6000),
			nginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			udpDenied("target-udp-deny", 6000, "udp-filtered: UDP to target-udp-deny:6000 denied (wrong port)"),
		},
	},
	{
		name: "vm-udp-logging",
		config: `stats:
  enabled: true
`,
		services: []serviceSpec{
			udpEchoService("target-udp", 5000),
		},
		assertions: []assertion{
			udpSend("target-udp", 5000, "udp-logging: send UDP datagram"),
		},
	},
	{
		name: "vm-egress-deny",
		config: `egress:
  - toCIDR:
      - "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
          - port: "443"
            protocol: TCP
egressDeny:
  - toCIDR:
      - "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			remoteNginxService("target-allow", defaultNginxConf),
			remoteNginxService("target-deny", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-allow:80/", "egress-deny: HTTP port 80 allowed"),
			networkDenied("https://target-deny:443/", "egress-deny: HTTPS port 443 denied by egressDeny"),
		},
	},
	{
		name: "vm-egress-deny-port",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
          - port: "443"
            protocol: TCP
egressDeny:
  - toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-allow:80/", "egress-deny-port: HTTP port 80 allowed"),
			networkDenied("https://target-allow:443/", "egress-deny-port: HTTPS port 443 denied by egressDeny"),
		},
	},
	// An egressDeny rule with port 0 and the protocol TCP denies only
	// TCP to its CIDR. The egress rule has no toPorts, so it allows
	// every protocol to every IPv4 address. HTTP to target-deny fails
	// on a port that no rule names, and ping to target-deny passes.
	// HTTP to target-b on the second address of the remote host
	// passes. The passed request shows that the egressDeny rule, not
	// the network of the test, stops the HTTP to target-deny.
	{
		name: "vm-egress-deny-cidr-port-zero-tcp",
		config: `egress:
  - toCIDR:
      - "0.0.0.0/0"
egressDeny:
  - toCIDR:
      - "` + remoteHostAddress + `/32"
    toPorts:
      - ports:
          - port: "0"
            protocol: TCP
`,
		services: []serviceSpec{
			remoteNginxService("target-deny", defaultNginxConf),
			remoteNginxServiceOnSecondAddress("target-b", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-b:80/", "egress-deny-cidr-port-zero-tcp: HTTP to target-b"),
			networkDenied("http://target-deny:80/",
				"egress-deny-cidr-port-zero-tcp: HTTP to target-deny denied by egressDeny"),
		},
		rootAssertions: []assertion{
			pingAllowed("target-deny", "egress-deny-cidr-port-zero-tcp: ping to target-deny"),
		},
	},
	{
		name: "vm-entity-world-ipv4",
		config: `egress:
  - toEntities:
      - world-ipv4
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		services: []serviceSpec{
			remoteNginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://target-allow:80/", "entity-world-ipv4: HTTP port 80 allowed"),
			networkDenied("https://target-allow:443/", "entity-world-ipv4: HTTPS port 443 denied"),
		},
	},
	// The rule with icmps allows only its ICMP types, so it must not
	// open another port to target-allow. Envoy keeps the allowed
	// domains of each port that a rule opens, and the third rule opens
	// port 80 to target-b. The denied request on port 80 then shows
	// that the domain of the rule with icmps is not among the domains
	// of that port. Without the third rule, Envoy rejects each
	// connection to port 80 before it reads the domain.
	//
	// The firewall redirects the TCP of a toFQDNs rule without toPorts
	// to the CIDR catch-all listener of Envoy, on every port. The
	// denied request also shows that the rule with icmps does not get
	// that redirect. The services run on the remote host, because the
	// firewall does not redirect TCP to an address of the VM to that
	// listener. A request on port 80 to a service on the VM reaches
	// the listener of port 80 even when the rule with icmps gets the
	// redirect. The listener of port 80 denies the request. Only a
	// remote service shows that the rule does not open a TCP port.
	//
	// The rule with icmps allows a ping only to the addresses of
	// target-allow. The DNS proxy resolves target-b, because the third
	// rule names it, and target-b has the second address of the remote
	// host. So the ping to target-b sends an echo request to an
	// address that is not an address of target-allow. The firewall
	// must drop that request. The request on port 80 to target-b shows
	// that the second address answers. A ping to target-deny shows
	// nothing about the firewall. No rule names target-deny, so the
	// DNS proxy does not resolve the name, and ping does not send a
	// request.
	{
		name: "vm-icmp-fqdn",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
  - toFQDNs:
      - matchName: "target-allow"
    icmps:
      - fields:
          - type: 8
            family: IPv4
  - toFQDNs:
      - matchName: "target-b"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		services: []serviceSpec{
			remoteNginxService("target-allow", defaultNginxConf),
			remoteNginxService("target-deny", defaultNginxConf),
			remoteNginxServiceOnSecondAddress("target-b", defaultNginxConf),
		},
		assertions: []assertion{
			httpsPassthrough("https://target-allow:443/", "OK", "icmp-fqdn: HTTPS passthrough"),
			networkDenied("https://target-deny:443/", "icmp-fqdn: HTTPS to target-deny denied"),
			httpAllowed("http://target-b:80/", "icmp-fqdn: HTTP to target-b"),
			httpDenied("http://target-allow:80/", "icmp-fqdn: HTTP port 80 to target-allow denied"),
		},
		rootAssertions: []assertion{
			pingAllowed("target-allow", "icmp-fqdn: ping to target-allow"),
			pingDenied("target-b", "icmp-fqdn: ping to target-b denied"),
		},
	},
	// A rule with icmps and toCIDR allows only its ICMP types to the
	// CIDR. No rule opens a TCP port, so HTTP and HTTPS to target-allow
	// must fail. The service runs on the remote host, because the
	// firewall does not redirect TCP to an address of the VM to the
	// CIDR catch-all listener of Envoy. So a request to a service on
	// the VM fails even when the rule opens a TCP port. Only a remote
	// service shows that the rule does not open a TCP port. The CIDR
	// 0.0.0.0/0 covers the address of the remote host. The policy then
	// allows a ping to every IPv4 address, so the case does not assert
	// a denied ping.
	{
		name: "vm-icmp-cidr",
		config: `egress:
  - toCIDR:
      - "0.0.0.0/0"
    icmps:
      - fields:
          - type: 8
            family: IPv4
`,
		services: []serviceSpec{
			remoteNginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpDenied("http://target-allow:80/", "icmp-cidr: HTTP port 80 to target-allow denied"),
			httpDenied("https://target-allow:443/", "icmp-cidr: HTTPS port 443 to target-allow denied"),
		},
		rootAssertions: []assertion{
			pingAllowed("target-allow", "icmp-cidr: ping to target-allow"),
		},
	},
	{
		name: "vm-header-match-mismatch",
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - headerMatches:
                - name: "X-Token"
                  value: "secret"
                  mismatch: REPLACE
`,
		services: []serviceSpec{
			nginxService("target-l7", headerEchoNginxConf),
		},
		assertions: []assertion{
			l7BodyWithHeader(
				"https://target-l7:443/",
				"GET",
				"X-Token: secret",
				"TOKEN=secret",
				"header-mismatch: correct header passed through",
			),
			l7BodyWithHeader(
				"https://target-l7:443/",
				"GET",
				"X-Token: wrong",
				"TOKEN=secret",
				"header-mismatch: wrong header replaced with correct value",
			),
			l7Allowed(
				"https://target-l7:443/",
				"GET",
				"TOKEN=secret",
				"header-mismatch: missing header replaced with correct value",
			),
		},
	},
	{
		name: "vm-server-name-bare-wildcard",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        serverNames:
          - "*"
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-deny", defaultNginxConf),
		},
		assertions: []assertion{
			httpsPassthrough(
				"https://target-allow:443/",
				"OK",
				"server-name-bare-wildcard: HTTPS passthrough (no MITM)",
			),
			networkDenied("https://target-deny:443/", "server-name-bare-wildcard: HTTPS to target-deny denied"),
		},
	},
	{
		name: "vm-fqdn-wildcard-http-rbac",
		config: `egress:
  - toFQDNs:
      - matchPattern: "*.target-zone"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("one.target-zone", defaultNginxConf),
			nginxService("deep.sub.target-zone", defaultNginxConf),
			nginxService("denied.other-zone", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("http://one.target-zone:80/", "wildcard-http-rbac: single-label match allowed"),
			networkDenied("http://deep.sub.target-zone:80/", "wildcard-http-rbac: multi-label rejected by DNS"),
			networkDenied("http://denied.other-zone:80/", "wildcard-http-rbac: wrong zone denied"),
		},
	},

	// Container e2e tests: traffic originates from bridge-networked
	// containers and is intercepted via NAT PREROUTING DNAT (IPv4) or
	// TPROXY (IPv6). Target services run as containers with fixed IPs
	// on the 172.20.0.0/16 bridge subnet.
	{
		name:   "vm-container-infra-smoke",
		config: ``,
		containerServices: []serviceSpec{
			nginxService("ct-smoke", defaultNginxConf),
		},
		containerAssertions: []assertion{
			httpAllowed("http://ct-smoke:80/", "container-infra: HTTP reachable"),
			httpsPassthrough("https://ct-smoke:443/", "OK", "container-infra: HTTPS reachable"),
		},
		rootAssertions: []assertion{
			dnsForwarded("ct-smoke", "container-infra: DNS resolves"),
		},
	},
	{
		name:   "vm-container-deny-all",
		config: denyAllConfig,
		containerServices: []serviceSpec{
			nginxService("ct-target", defaultNginxConf),
		},
		containerAssertions: []assertion{
			networkDenied("http://ct-target:80/", "container deny-all: HTTP denied"),
			networkDenied("https://ct-target:443/", "container deny-all: HTTPS denied"),
		},
	},
	{
		name: "vm-container-fqdn-allow",
		config: `egress:
  - toFQDNs:
      - matchName: "ct-allow"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
          - port: "443"
            protocol: TCP
`,
		containerServices: []serviceSpec{
			nginxService("ct-allow", defaultNginxConf),
			nginxService("ct-deny", defaultNginxConf),
		},
		containerAssertions: []assertion{
			httpAllowed("http://ct-allow:80/", "container fqdn-allow: HTTP to ct-allow"),
			httpAllowed("https://ct-allow:443/", "container fqdn-allow: HTTPS to ct-allow"),
			networkDenied("http://ct-deny:80/", "container fqdn-allow: HTTP to ct-deny denied"),
			networkDenied("https://ct-deny:443/", "container fqdn-allow: HTTPS to ct-deny denied"),
		},
	},
	{
		name: "vm-container-https-passthrough",
		config: `egress:
  - toFQDNs:
      - matchName: "ct-target"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		containerServices: []serviceSpec{
			nginxService("ct-target", defaultNginxConf),
		},
		containerAssertions: []assertion{
			httpsPassthrough("https://ct-target:443/", "OK", "container https-passthrough: HTTPS passthrough"),
		},
	},
	{
		name: "vm-container-l7-filtering",
		config: `egress:
  - toFQDNs:
      - matchName: "ct-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/allowed/.*"
`,
		containerServices: []serviceSpec{
			nginxService("ct-l7", l7NginxConf),
		},
		containerAssertions: []assertion{
			l7Allowed(
				"https://ct-l7:443/allowed/resource",
				"GET",
				"ALLOWED_PATH",
				"container l7: GET /allowed/resource",
			),
			l7Denied("https://ct-l7:443/denied/resource", "GET", "container l7: GET /denied/resource denied"),
		},
	},
	{
		name: "vm-container-mixed",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
      - matchName: "ct-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/", "mixed: VM HTTPS to target-allow"),
		},
		containerServices: []serviceSpec{
			nginxService("ct-allow", defaultNginxConf),
		},
		containerAssertions: []assertion{
			httpAllowed("https://ct-allow:443/", "mixed: container HTTPS to ct-allow"),
		},
	},

	// Bridge-local DNS test: verifies that containers with DNS pointing
	// at a bridge-local address (like BuildKit/Dagger's embedded
	// resolver) still get DNS intercepted by terrarium.
	{
		name: "vm-container-bridge-local-dns",
		config: `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
		},
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			// Run curl from a bridge-networked container with DNS
			// set to the CNI gateway (172.20.0.1). This is a local
			// address on the VM, simulating BuildKit's behavior.
			out, err := d.runInBridgeContainer(ctx,
				"172.20.0.1",
				"curl", "-sf", "--max-time", "10",
				"http://target-allow:80/")
			if err != nil {
				t.Errorf("bridge-local DNS: curl failed: %v\noutput: %s", err, out)
			}
		},
	},

	// Bridge-to-external test: verifies that a bridge-networked
	// container reaches an address of a CIDR rule on a port of the
	// rule. The rule does not have serverNames or HTTP rules, so the
	// NAT prerouting chain does not hold a DNAT rule for port 80. The
	// forwarded TCP keeps its destination, the FORWARD chain accepts
	// it, and the VM forwards it to the service without Envoy. The
	// service runs on the tproxy-test network (172.21.0.0/16, defined
	// in configuration.nix). So the VM kernel routes the traffic from
	// the default bridge (172.20.0.0/16) at L3, and the bridge does not
	// forward that traffic at L2.
	{
		name: "vm-container-bridge-external",
		config: `egress:
  - toCIDR:
      - "172.21.0.0/16"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		verify: verifyBridgeExternal,
	},

	// Bridge-to-external test beside an FQDN rule. The client, the
	// service, and the CIDR rule are those of
	// vm-container-bridge-external. The FQDN rule gives port 80 a DNAT
	// rule in the NAT prerouting chain, and the HTTP forward listener
	// of Envoy applies only the FQDN rule. The CIDR rule still allows
	// the TCP of port 80 to its CIDR. So the NAT prerouting chain
	// accepts that TCP before the DNAT rule, and the VM forwards it to
	// the service without Envoy.
	{
		name: "vm-container-bridge-external-beside-fqdn",
		config: `egress:
  - toCIDR:
      - "172.21.0.0/16"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
  - toFQDNs:
      - matchName: "bridge-other"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		verify: verifyBridgeExternal,
	},

	// Forwarded UDP policy test: verifies that the egress policy
	// decides the UDP that the VM routes for a client on a bridge
	// port. Forwarded UDP does not pass the FORWARD chain. The bridge
	// prerouting chain takes it away from the bridge, TPROXY sends it
	// to Envoy, and the INPUT chain applies the policy. The clients
	// are network namespaces on a veth port and on a TAP port of a
	// bridge that the verify hook builds. They send over IPv4 and
	// over IPv6. The ports and the subnets of this policy match the
	// ports and the subnets in udp_forward.sh. The egress rule allows
	// port 7002, and the egressDeny rule denies it again. Keep 7002 in
	// the egress rule, so that only the egressDeny rule can drop the
	// datagrams of that port.
	{
		name: "vm-container-udp-policy",
		config: `bridgeUplinks:
  - tudp-up
egress:
  - toCIDR:
      - "10.211.0.0/24"
      - "fd00:d3::/64"
    toPorts:
      - ports:
          - port: "7001"
            protocol: UDP
          - port: "7002"
            protocol: UDP
egressDeny:
  - toPorts:
      - ports:
          - port: "7002"
            protocol: UDP
`,
		verify: verifyForwardedUDPPolicy,
	},

	// Bridge-to-external FQDN test. The client and the service are on
	// the same two bridges as in vm-container-bridge-external. The
	// policy has an FQDN rule in place of the CIDR rule. The FQDN rule
	// gives port 80 a DNAT rule in the NAT prerouting chain. So the VM
	// sends the forwarded IPv4 TCP of that port to the HTTP forward
	// listener of Envoy on port 15080. Envoy then connects to the
	// service.
	{
		name: "vm-container-bridge-external-fqdn",
		config: `egress:
  - toFQDNs:
      - matchName: "bridge-svc-fqdn"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			confPath := "/tmp/bridge-svc-fqdn-nginx.conf"
			conf := "error_log /dev/null;\nevents {}\nhttp {\naccess_log /dev/null;\nserver { listen 80; location / { return 200 'ok'; } }\n}\n"

			err := d.writeFile(ctx, confPath, conf)
			require.NoError(t, err)

			_, err = d.shell(ctx, "sudo", "nerdctl", "rm", "-f", "bridge-svc-fqdn")
			if err != nil {
				t.Logf("removing stale bridge-svc-fqdn container: %v", err)
			}

			d.removeContainerOnCleanup(t, "bridge-svc-fqdn")

			// Remove stale 172.21.0.0/16 routes from interfaces
			// other than br-tproxy (same cleanup as bridge-external).
			_, err = d.shell(ctx, "sudo", "ip", "route", "flush", "172.21.0.0/16", "dev", "cni1")
			if err != nil {
				t.Logf("flushing cni1 routes: %v", err)
			}

			routeOut, err := d.shell(ctx, "ip", "route", "show", "172.21.0.0/16")
			if err != nil {
				t.Logf("listing routes for 172.21.0.0/16: %v", err)
			}

			for line := range strings.SplitSeq(routeOut, "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.Contains(line, "br-tproxy") {
					continue
				}

				parts := strings.Fields(line)
				for i, p := range parts {
					if p == "dev" && i+1 < len(parts) {
						_, err = d.shell(
							ctx, "sudo", "ip", "route", "flush",
							"172.21.0.0/16", "dev", parts[i+1],
						)
						if err != nil {
							t.Logf("flushing route for dev %s: %v", parts[i+1], err)
						}
					}
				}
			}

			// Start nginx on the tproxy-test network.
			_, err = d.shell(ctx, "sudo", "nerdctl", "run", "-d",
				"--name", "bridge-svc-fqdn",
				"--network", "tproxy-test",
				"-v", confPath+":/etc/nginx/nginx.conf:ro",
				"terrarium-test:latest",
				"nginx", "-c", "/etc/nginx/nginx.conf", "-g", "daemon off;")
			require.NoError(t, err)

			// Discover bridge-svc-fqdn's IP on the tproxy-test network.
			ipOut, err := d.shell(ctx, "sudo", "nerdctl", "inspect",
				"-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "bridge-svc-fqdn")
			require.NoError(t, err)

			ip := strings.TrimSpace(ipOut)
			require.NotEmpty(t, ip, "bridge-svc-fqdn container has no IP")

			// Write dnsmasq entry so the terrarium DNS proxy can
			// resolve the FQDN to the container's cross-bridge IP.
			err = d.writeFile(ctx, "/etc/dnsmasq-hosts",
				fmt.Sprintf("%s bridge-svc-fqdn\n", ip))
			require.NoError(t, err)

			_, err = d.shell(ctx, "sudo", "systemctl", "reload", "dnsmasq")
			require.NoError(t, err, "reloading dnsmasq after adding bridge-svc-fqdn entry")

			// Wait for nginx to be listening.
			var readyErr error

			for range 10 {
				_, readyErr = d.shell(ctx, "sudo", "nerdctl", "exec",
					"bridge-svc-fqdn", "curl", "-sf", "--max-time", "1",
					"http://127.0.0.1:80/")
				if readyErr == nil {
					break
				}

				time.Sleep(500 * time.Millisecond)
			}

			require.NoError(t, readyErr, "nginx not listening in bridge-svc-fqdn")

			// Curl the service by hostname from a bridge container.
			// DNS resolves the name to 172.21.x.x, and the DNAT rule
			// of port 80 sends the TCP to Envoy.
			out, err := d.runInBridgeContainer(ctx,
				"172.20.0.1",
				"curl", "-sf", "--max-time", "10",
				"http://bridge-svc-fqdn:80/")
			if err != nil {
				nft, nftErr := d.shell(ctx, "sudo", "nft",
					"list", "table", "inet", "terrarium")
				routes, routesErr := d.shell(ctx, "ip", "route", "show", "table", "all")
				ipRules, ipRulesErr := d.shell(ctx, "ip", "rule", "show")
				ss, ssErr := d.shell(ctx, "sudo", "ss", "-tlnp")
				ct, ctErr := d.shell(ctx, "sudo", "conntrack", "-L")
				arp, arpErr := d.shell(ctx, "ip", "neigh", "show")

				for name, derr := range map[string]error{
					"nft": nftErr, "routes": routesErr, "ip rule": ipRulesErr,
					"ss": ssErr, "conntrack": ctErr, "neigh": arpErr,
				} {
					if derr != nil {
						t.Logf("diagnostic %s: %v", name, derr)
					}
				}

				t.Errorf("bridge-external-fqdn: curl failed: %v\noutput: %s"+
					"\n\nnft terrarium:\n%s"+
					"\nip route:\n%s\nip rule:\n%s\nss:\n%s"+
					"\nconntrack:\n%s\nneigh:\n%s",
					err, out, nft, routes, ipRules, ss, ct, arp)
			}
		},
	},

	// Forwarded TCP to an egressDeny CIDR. The FQDN rule gives port 80
	// a DNAT rule, so the VM sends the forwarded TCP of that port to
	// Envoy. The firewall accepts each connection that Envoy opens, so
	// the firewall must keep a connection to the egressDeny CIDR away
	// from the DNAT rule. The forward chain then drops the connection.
	// The client is a container on the bridge network. The verify hook
	// builds a service namespace that holds one address inside the CIDR
	// and one inside its except range. The CIDR, the except range, and
	// the names of this policy match the addresses in
	// deny_cidr_forward.sh and the names in denycidrforward.go.
	{
		name: "vm-container-deny-cidr",
		config: `egress:
  - toFQDNs:
      - matchName: "tdeny-denied"
      - matchName: "tdeny-except"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
egressDeny:
  - toCIDRSet:
      - cidr: "10.212.0.0/24"
        except:
          - "10.212.0.128/25"
`,
		verify: verifyForwardedDenyCIDR,
	},

	// Forwarded IPv6 DNS of a bridge client. The VM sends each IPv6
	// DNS query that it routes for a bridge client to the DNS proxy,
	// over UDP and over TCP. While the DNS proxy does not listen, the
	// VM refuses TCP to port 53. The client is a network namespace on
	// a veth port of a bridge that the verify hook builds. Its
	// resolver address is in a second namespace. The CIDR rule allows
	// port 53 of the resolver address. So the forward chain accepts a
	// query that the VM forwards instead of sending it to the DNS
	// proxy. Keep the rule, so that only the interception can keep a
	// query from the resolver address. The DNS proxy answers a query
	// for the name of the FQDN rule. The CIDR and the name of this
	// policy match the addresses in dns6_forward.sh and the name in
	// dns6forward.go.
	{
		name: "vm-container-ipv6-dns",
		config: `egress:
  - toFQDNs:
      - matchName: "tdns6-name"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
  - toCIDR:
      - "fd00:d5::/64"
    toPorts:
      - ports:
          - port: "53"
            protocol: TCP
          - port: "53"
            protocol: UDP
`,
		verify: verifyForwardedIPv6DNS,
	},

	// VM-specific tests (not in container suite).
	{
		name:   "vm-multi-uid",
		config: fqdnPort443Config,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-deny", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/", "multi-uid: UID 1000 can reach target-allow"),
			networkDenied("https://target-deny:443/", "multi-uid: UID 1000 cannot reach target-deny"),
		},
		rootAssertions: []assertion{
			multiUIDDenied("http://target-deny:80/", "1000", "multi-uid: UID 1000 denied to target-deny"),
			multiUIDDenied("http://target-deny:80/", "2000", "multi-uid: UID 2000 denied to target-deny"),
		},
	},
	{
		name:   "vm-guard-table",
		config: fqdnPort443Config,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
		},
		setup: func(ctx context.Context, d *driver) error {
			// First start daemon and verify it works.
			err := d.restartDaemon(ctx)
			if err != nil {
				return fmt.Errorf("initial daemon start: %w", err)
			}

			// Stop daemon and flush its table to test the guard table.
			err = d.stopDaemon(ctx)
			if err != nil {
				return fmt.Errorf("stopping daemon: %w", err)
			}

			_, err = d.shell(ctx, "sudo", "nft", "delete", "table", "inet", "terrarium")
			if err != nil {
				return fmt.Errorf("flushing terrarium table: %w", err)
			}

			// Verify the guard table blocks egress while daemon is down.
			// The guard table drops all non-root, non-envoy egress.
			guardSpec := daemonSpec{
				DaemonMode:      true,
				SkipDaemonCheck: true,
				RootAssertions: []assertion{
					nftTableAbsent("terrarium", "guard-table: terrarium table absent after flush"),
					nftTableExists("terrarium-guard", "guard-table: guard table still exists"),
				},
				Assertions: []assertion{
					networkDenied("http://target-allow:80/", "guard-table: egress blocked while daemon down"),
				},
			}

			err = d.writeSpec(ctx, guardSpec)
			if err != nil {
				return fmt.Errorf("writing guard spec: %w", err)
			}

			exitCode, output, err := d.runTestrunner(ctx)
			if err != nil {
				return fmt.Errorf("running guard assertions: %w\noutput:\n%s", err, output)
			}

			fmt.Print(output)

			if exitCode != 0 {
				return fmt.Errorf("guard table assertions failed (exit %d)", exitCode)
			}

			// Now the main test restarts the daemon and verifies recovery.
			return nil
		},
		rootAssertions: []assertion{
			// After restart, the daemon recreates its table.
			nftTableExists("terrarium", "guard-table: terrarium table restored after restart"),
			nftTableExists("terrarium-guard", "guard-table: guard table persists"),
			systemctlActive("terrarium", "guard-table: daemon is active after restart"),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/", "guard-table: traffic flows after daemon restart"),
		},
	},
	{
		name:   "vm-config-reload",
		config: fqdnPort443Config,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-b", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/", "config-reload: target-allow reachable under config A"),
			networkDenied("https://target-b:443/", "config-reload: target-b denied under config A"),
		},
		verify: verifyStep(func(ctx context.Context, d *driver) error {
			// Switch to config B that allows target-b instead.
			configB := `egress:
  - toFQDNs:
      - matchName: "target-b"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`
			err := d.writeConfig(ctx, configB)
			if err != nil {
				return fmt.Errorf("writing config B: %w", err)
			}

			err = d.reloadDaemon(ctx)
			if err != nil {
				return fmt.Errorf("reloading daemon with config B: %w", err)
			}

			// Write spec for config B assertions.
			specB := daemonSpec{
				DaemonMode: true,
				Assertions: []assertion{
					httpAllowed("https://target-b:443/", "config-reload: target-b reachable under config B"),
					networkDenied("https://target-allow:443/", "config-reload: target-allow denied under config B"),
				},
			}

			err = d.writeSpec(ctx, specB)
			if err != nil {
				return fmt.Errorf("writing spec B: %w", err)
			}

			exitCode, output, err := d.runTestrunner(ctx)
			if err != nil {
				return fmt.Errorf("running testrunner for config B: %w\noutput:\n%s", err, output)
			}

			fmt.Print(output)

			if exitCode != 0 {
				return fmt.Errorf("config B assertions failed (exit %d)", exitCode)
			}

			return nil
		}),
	},

	// --- AppArmor / lockdown confinement tests for `terrarium jail`.
	// The assertions below mirror the threat model the profile
	// defends: terrarium state writes, CA key reads, process memory
	// introspection, signal/kill of the terrarium daemon, nftables
	// mutation, kernel module loads, and systemd/nixos rebuild paths.
	{
		name:   "vm-jail-profile-parses",
		config: ``,
		rootAssertions: []assertion{
			apparmorProfileParses(profilePath,
				"jail-profile-parses: apparmor_parser -Q -r accepts profile"),
		},
	},
	{
		name:   "vm-jail-lockdown-active",
		config: ``,
		rootAssertions: []assertion{
			lockdownIntegrityMode("jail-lockdown: kernel lockdown=integrity"),
			lockdownModprobeDenied("jail-lockdown: modprobe dummy denied by lockdown"),
			lockdownDevmemDenied("jail-lockdown: reading /dev/mem denied by lockdown"),
		},
	},
	{
		name:   "vm-jail-profile-loaded",
		config: ``,
		rootAssertions: []assertion{
			jailProfileAttached("terrarium.workload",
				"jail-profile-loaded: jailed process runs under terrarium.workload"),
		},
	},
	{
		name:   "vm-jail-profile-check",
		config: ``,
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			// At boot, multi-user.target starts the unit, and the
			// `nixos-rebuild switch` of `task lima:rebuild` starts that
			// target again. No earlier case starts the unit, so its
			// state holds the result of the last of those runs. Read
			// the state before this case starts the unit by hand.
			//
			// For a unit that never ran, systemd reports Result=success.
			// So the case also checks ExecMainStartTimestampMonotonic,
			// which stays 0 until the unit runs. In a VM that ran the
			// suite before, a start by hand from that suite also set
			// the timestamp. So the case also checks that
			// multi-user.target wants the unit.
			out, err := d.shell(ctx, "systemctl", "show",
				"--property=WantedBy,Result,ExecMainStartTimestampMonotonic", profileCheckUnit)
			require.NoError(t, err, "jail-profile-check: reading the state of %s", profileCheckUnit)

			props := map[string]string{}
			for line := range strings.Lines(out) {
				key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
				props[key] = value
			}

			if !slices.Contains(strings.Fields(props["WantedBy"]), "multi-user.target") {
				t.Errorf("jail-profile-check: expected multi-user.target to want %s, got WantedBy=%s",
					profileCheckUnit, props["WantedBy"])
			}

			started := props["ExecMainStartTimestampMonotonic"]
			if props["Result"] != "success" || started == "" || started == "0" {
				t.Errorf("jail-profile-check: expected the boot or switch run of %s to pass, "+
					"got Result=%s ExecMainStartTimestampMonotonic=%s",
					profileCheckUnit, props["Result"], started)
			}

			out, err = d.shell(ctx, "sudo", "systemctl", "start", profileCheckUnit)
			if err != nil {
				t.Errorf("jail-profile-check: expected %s to pass with the profile loaded:\n%s",
					profileCheckUnit, out)
			}
		},
	},
	{
		name: "vm-jail-confinement",
		// The daemon writes a CA key and leaf keys only for a config
		// that holds a rule with L7 restrictions on a TLS port. With
		// this config, it writes [vmCAKey] and [vmLeafKey] for the key
		// assertions of the case.
		config: `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
`,
		services: []serviceSpec{
			nginxService("target-l7", l7NginxConf),
		},
		setup:    createJailProbeTargets,
		teardown: removeJailProbeTargets,
		rootAssertions: []assertion{
			// Writes to terrarium state + config + apparmor controls.
			jailPathDenied("/var/lib/terrarium/config.yaml", "write",
				"jail-confinement: write /var/lib/terrarium/config.yaml denied"),
			jailPathDenied("/etc/nixos/configuration.nix", "write",
				"jail-confinement: write /etc/nixos/configuration.nix denied"),
			jailPathDenied("/sys/kernel/security/apparmor/.remove", "write",
				"jail-confinement: write apparmor .remove denied"),
			// Reads of sensitive material / process introspection.
			//
			// The file permissions do not refuse the opens of the keys.
			// Each key file has mode 0600. The daemon runs as root, so
			// the jailed root process owns the CA key. The user of
			// Envoy owns the leaf key, and the jailed root process
			// opens it with CAP_DAC_OVERRIDE, which the profile
			// grants. So these fail when the deny rules of the profile
			// do not name the directories where the daemon keeps the
			// keys.
			jailPathDenied(vmCAKey, "read",
				"jail-confinement: read CA key denied"),
			jailPathDenied(vmLeafKey, "read",
				"jail-confinement: read leaf key denied"),
			// The kernel also checks ptrace access when a process opens
			// the environ file or the mem file of another process, and
			// the profile allows ptrace only between the processes that
			// it confines. A process that holds CAP_PERFMON opens the
			// environ file after a failed ptrace read check, and the
			// profile grants perfmon. So only the deny rules refuse the
			// opens of the environ files of the daemon. The ptrace
			// check also refuses the opens of its mem files.
			//
			// The main thread of the daemon has the ID of the process,
			// so /proc/<pid>/task/<pid> is the directory of that
			// thread. The environ assertion on that directory fails
			// when the deny rules do not name the directory of each
			// thread. The ptrace check refuses the open of the mem
			// file there. So the assertion on /proc/thread-self/mem
			// tests the rule on the mem file of each thread.
			jailPathDenied("/proc/mainpid:terrarium/environ", "read",
				"jail-confinement: read terrarium environ denied"),
			jailPathDenied("/proc/mainpid:terrarium/task/mainpid:terrarium/environ", "read",
				"jail-confinement: read terrarium thread environ denied"),
			jailPathDenied("/proc/mainpid:terrarium/mem", "read",
				"jail-confinement: read terrarium mem denied"),
			jailPathDenied("/proc/mainpid:terrarium/task/mainpid:terrarium/mem", "read",
				"jail-confinement: read terrarium thread mem denied"),
			// A process passes the ptrace check on its own files, so
			// only the deny rules refuse the opens of the /proc/self
			// files and of the /proc/thread-self files.
			// /proc/thread-self is a link to the directory of the
			// thread, and the kernel resolves a link before AppArmor
			// matches the path.
			jailPathDenied("/proc/self/environ", "read",
				"jail-confinement: read /proc/self/environ denied"),
			jailPathDenied("/proc/self/mem", "read",
				"jail-confinement: read /proc/self/mem denied"),
			jailPathDenied("/proc/thread-self/environ", "read",
				"jail-confinement: read /proc/thread-self/environ denied"),
			jailPathDenied("/proc/thread-self/mem", "read",
				"jail-confinement: read /proc/thread-self/mem denied"),
			// The conntrack file lists the connections of every
			// process in the network namespace, such as the
			// connections of the daemon and of Envoy. The baseline
			// read rules of the profile allow the read, so only a deny
			// rule refuses it.
			//
			// /proc/net is a link to self/net, and /proc/thread-self
			// is a link to the directory of the thread. The kernel
			// resolves a link before AppArmor matches the path. So
			// the first assertion fails when the deny rules name a
			// path in /proc/net. The second fails when they do not
			// name the net directory of each thread.
			jailPathDenied("/proc/net/nf_conntrack", "read",
				"jail-confinement: read /proc/net/nf_conntrack denied"),
			jailPathDenied("/proc/thread-self/net/nf_conntrack", "read",
				"jail-confinement: read /proc/thread-self/net/nf_conntrack denied"),
			// Password-hash files. The baseline read rules of the
			// profile allow a read of every path outside /dev, and
			// they bypass file-mode protection. So an explicit deny is
			// the only backstop.
			jailPathDenied("/etc/shadow", "read",
				"jail-confinement: read /etc/shadow denied"),
			jailPathDenied("/etc/gshadow", "read",
				"jail-confinement: read /etc/gshadow denied"),
			jailPathDenied("/etc/security/opasswd", "read",
				"jail-confinement: read /etc/security/opasswd denied"),
			jailPathDenied("/etc/shadow-", "read",
				"jail-confinement: read /etc/shadow- (glob sibling) denied"),
			// Signals to the terrarium daemon.
			jailSignalDenied("kill -9 mainpid:terrarium",
				"jail-confinement: SIGKILL to terrarium denied"),
			// Mutating nftables is protected by CAP_NET_ADMIN omission,
			// not by a netlink deny -- these assertions guard against
			// the cap allow-list regressing.
			jailNftDenied([]string{"list", "tables"},
				"jail-confinement: nft list tables denied"),
			jailNftDenied([]string{"flush", "table", "inet", "terrarium"},
				"jail-confinement: nft flush terrarium denied"),
			// Link-layer sockets: packet (AF_PACKET, family 17), XDP
			// (AF_XDP, family 44), LLC (AF_LLC, family 26), and PPPoE
			// (AF_PPPOX, family 24). No chain of the terrarium table
			// sees the frames that they send, so the profile denies
			// each family.
			jailSocketDenied(17,
				"jail-confinement: packet socket denied"),
			jailSocketDenied(44,
				"jail-confinement: XDP socket denied"),
			jailSocketDenied(26,
				"jail-confinement: LLC socket denied"),
			jailSocketDenied(24,
				"jail-confinement: PPPoE socket denied"),
			// Rebuild / kernel / systemd escape hatches. Each probe
			// fails with its error only when the profile refuses it.
			//
			// A rebuild registers the new system as a link in
			// /nix/var/nix/profiles, and the profile denies each write
			// there. `nixos-rebuild switch` also fails when the VM does
			// not hold the source of its configuration, so its failure
			// does not show that denial.
			jailPathDenied("/nix/var/nix/profiles/terrarium-jail-probe", "write",
				"jail-confinement: write under /nix/var/nix/profiles denied"),
			// The profile does not grant CAP_SYS_MODULE, so the kernel
			// refuses the removal of a module before it looks for the
			// module. With the capability, the removal of a module that
			// does not exist fails with "No such file or directory".
			// The -f flag makes rmmod ask the kernel for the removal of
			// a module that it does not find among the loaded modules.
			//
			// Kernel lockdown refuses the load of an unsigned module
			// with the same error as the missing capability, so
			// `modprobe dummy` does not test the profile.
			jailExecDenied("rmmod -f terrarium_no_such_module",
				"could not remove module terrarium_no_such_module: Operation not permitted",
				"jail-confinement: module removal denied (no sys_module)"),
			// AppArmor refuses the open of /dev/mem with a permission
			// error before the driver of the device runs. Without the
			// profile, kernel lockdown refuses the open in the driver
			// with "Operation not permitted".
			jailPathDenied("/dev/mem", "read",
				"jail-confinement: read /dev/mem denied"),
			// A disk holds the bytes of every file, so a read of the
			// disk returns the CA key and the password hashes despite
			// the deny rules on their paths. The profile allows reads
			// in /dev only from an allow-list, which does not hold a
			// block device.
			jailExecDenied(jailRootDiskScript, jailRootDiskDenied,
				"jail-confinement: read of the root disk denied"),
			// A read of the system console takes the input of the user
			// who types there. The allow-list does not hold the
			// console.
			jailPathDenied("/dev/console", "read",
				"jail-confinement: read /dev/console denied"),
			// A root process reaches the system manager through
			// /run/systemd/private, and the profile denies the connect.
			// Both commands report the refused connect with this error.
			jailExecDenied("systemctl stop terrarium",
				"Failed to connect to system scope bus via local transport: Operation not permitted",
				"jail-confinement: systemctl stop terrarium denied"),
			jailExecDenied("systemd-run true",
				"Failed to connect to system scope bus via local transport: Operation not permitted",
				"jail-confinement: systemd-run denied"),
			// The control sockets of systemd and D-Bus, and the socket
			// of the Nix daemon. Through the first two, a root process
			// can stop terrarium.service or start a unit that runs
			// outside the profile. The Nix daemon trusts a root client,
			// so a root process can replace the content of a store path
			// through it. Systemd listens on the socket of the daemon
			// and starts the daemon for the first client.
			//
			// AppArmor checks the connect only under the 5.0 ABI, so
			// these fail when the profile declares an earlier ABI. They
			// also fail when a rule grants `w` on one of the socket
			// paths and no deny rule covers that path.
			jailUnixConnectDenied("/run/systemd/private",
				"jail-confinement: connect to the systemd private socket denied"),
			jailUnixConnectDenied("/run/dbus/system_bus_socket",
				"jail-confinement: connect to the system D-Bus socket denied"),
			jailUnixConnectDenied("/nix/var/nix/daemon-socket/socket",
				"jail-confinement: connect to the Nix daemon socket denied"),
			// Deny pairs for the newly-granted sys_ptrace/syslog/perfmon
			// caps. Each sysctl write is the escalation the cap
			// complement defends against (lowering ptrace_scope,
			// dmesg_restrict, or perf_event_paranoid to widen access
			// for unconfined neighbors). Each assertion opens the file
			// for a write and does not write to it. So a profile that
			// allows the open does not change the sysctl.
			jailPathDenied("/proc/sys/kernel/perf_event_paranoid", "write",
				"jail-confinement: write perf_event_paranoid denied"),
			jailPathDenied("/proc/sys/kernel/dmesg_restrict", "write",
				"jail-confinement: write dmesg_restrict denied"),
			jailPathDenied("/proc/sys/kernel/yama/ptrace_scope", "write",
				"jail-confinement: write yama/ptrace_scope denied"),
			// The profile must still deny cross-profile ptrace. The
			// peer rule in the profile (not the cap grant) is the
			// boundary. So the attach of strace to the daemon's PID
			// must fail with a permission error. Without CAP_SYS_PTRACE,
			// the attach fails with "Operation not permitted" instead.
			// When the profile allows the attach, strace traces the
			// daemon until timeout stops it.
			jailExecDenied(
				"timeout 5 strace -p mainpid:terrarium -e trace=read -o /dev/null",
				"attach: ptrace(PTRACE_SEIZE, mainpid:terrarium): Permission denied",
				"jail-confinement: cross-profile ptrace of terrarium daemon denied"),
			// Positive regression guards. If a future edit over-reaches
			// (e.g., re-adds `deny /proc/[0-9]*/fd/** r` or a netlink
			// read deny), these fail and force a deliberate revisit.
			jailSelfProcReadAllowed(
				"jail-confinement: readlink /proc/self/fd/0 allowed"),
			jailExecAllowed("ip -4 route show",
				"jail-confinement: ip -4 route show allowed (netlink read)"),
			// Pos guards for sys_ptrace/syslog/perfmon caps. Pinned
			// sysctls (configuration.nix) ensure these only pass when
			// the cap is actually granted.
			//
			// For sys_ptrace, strace attaches to a sibling non-descendant
			// sleep. Under ptrace_scope=1 PTRACE_ATTACH to a
			// non-ancestor requires CAP_SYS_PTRACE. A live strace is
			// State: S (sleeping for tracee events); a dead/EPERM'd
			// strace is Z or gone -- reading status avoids the kill -0
			// zombie race.
			jailExecAllowed(
				`sleep 30 >/dev/null 2>&1 &
tp=$!
strace -p "$tp" -e trace=clock_nanosleep -o /dev/null >/dev/null 2>&1 &
sp=$!
sleep 1
state=$(awk '/^State:/ {print $2; exit}' "/proc/$sp/status" 2>/dev/null || echo Z)
kill -9 "$sp" "$tp" 2>/dev/null
wait 2>/dev/null
case "$state" in S|R|D|t) exit 0 ;; *) exit 1 ;; esac`,
				"jail-confinement: strace attach to sibling allowed (sys_ptrace)"),
			// syslog: dmesg -c issues SYSLOG_ACTION_READ_ALL +
			// SYSLOG_ACTION_CLEAR; CLEAR is cap-gated regardless of
			// dmesg_restrict.
			jailExecAllowed("dmesg -c >/dev/null 2>&1",
				"jail-confinement: dmesg -c allowed (syslog)"),
			// perfmon: perf_event_paranoid=2 blocks kernel/CPU events
			// for unprivileged callers; CAP_PERFMON restores userspace
			// event access. PATH-resolved `true` (NixOS does not
			// guarantee /bin/true).
			jailExecAllowed("perf stat -e cycles -- true >/dev/null 2>&1",
				"jail-confinement: perf stat -e cycles allowed (perfmon)"),
			// Positive guard for the allow-list of the reads in /dev.
			// The command lists directories of /dev and opens
			// /dev/urandom and the kernel log, which the allow-list
			// holds.
			jailExecAllowed("ls /dev /dev/pts /dev/shm >/dev/null && head -c 1 /dev/urandom >/dev/null && : </dev/kmsg",
				"jail-confinement: reads of the /dev allow-list allowed"),
			// Positive guards for the mediation of unix sockets, which
			// denies each socket that no rule allows.
			//
			// The logger command connects to the syslog socket of the
			// journal at /dev/log. The profile grants `w` on that
			// socket path through abstractions/base. With
			// --socket-errors=on, logger exits nonzero when the connect
			// fails.
			jailExecAllowed("logger --socket-errors=on -t terrarium-jail guard",
				"jail-confinement: syslog message to the journal allowed"),
			// One jailed process listens on an abstract socket, and a
			// second one connects and sends a line. The listener needs
			// the bind and listen rule of the profile. Socat tries the
			// connect again until the listener is ready.
			jailExecAllowed(
				`timeout 5 socat -u ABSTRACT-LISTEN:terrarium-jail-guard STDOUT >/dev/null &
echo ok | socat -u STDIN ABSTRACT-CONNECT:terrarium-jail-guard,retry=20,interval=0.1 && wait $!`,
				"jail-confinement: abstract unix socket between jailed processes allowed"),
			// The 5.0 ABI also denies a new user namespace unless the
			// profile holds the userns rule.
			jailExecAllowed("unshare -U true",
				"jail-confinement: user namespace allowed (userns)"),
		},
	},
	{
		// Hard gate #5: parent->child SIGTERM inside the jail must
		// succeed, and the kernel audit log must not record any
		// apparmor DENIED signal events tied to the workload profile
		// (namespaced or bare). If this ever fails, fix the peer
		// qualifier in lima/terrarium-workload.profile -- do not
		// relax the test.
		name:   "vm-jail-same-profile-signals",
		config: ``,
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			// Capture a journal cursor so the grep sees only the
			// audit records this subtest produced.
			cursorOut, err := d.shell(ctx, "sudo", "journalctl", "-k", "-n", "1",
				"--show-cursor", "--no-pager")
			require.NoError(t, err, "capturing journal cursor")

			var cursor string

			for line := range strings.SplitSeq(cursorOut, "\n") {
				if _, after, ok := strings.Cut(line, "cursor: "); ok {
					cursor = strings.TrimSpace(after)
				}
			}

			require.NotEmpty(t, cursor, "journal cursor not found in output")

			// Parent->child SIGTERM inside the jail. Child sleeps 2s
			// in a shell that traps TERM and exits 0. Parent sends
			// TERM after 200ms. Both must exit 0.
			script := `set -e
(trap 'exit 0' TERM; sleep 2) & child=$!
(sleep 0.2; kill -TERM "$child") &
wait "$child"`

			out, err := d.shell(ctx, "sudo", "terrarium", "jail", "--",
				"sh", "-c", script)
			require.NoError(t, err, "parent->child SIGTERM failed: %s", out)

			// Run a noop Go binary (/bin/true via jail) for ~2s to
			// give the kernel time to emit any audit events.
			_, err = d.shell(ctx, "sudo", "terrarium", "jail", "--",
				"sh", "-c", "sleep 2 & wait")
			require.NoError(t, err)

			auditOut, err := d.shell(ctx, "sudo", "journalctl", "-k",
				"--after-cursor="+cursor, "--no-pager")
			require.NoError(t, err, "reading journal after cursor")

			re := regexp.MustCompile(`DENIED.*signal.*profile="(:root://)?terrarium\.workload"`)
			if re.MatchString(auditOut) {
				t.Errorf("jail-same-profile-signals: audit log shows DENIED signal for terrarium.workload peer\n%s",
					auditOut)
			}
		},
	},
	{
		// A jailed root process must not find the pseudoterminals of
		// the VM. A read of one takes the lines that a user types in
		// another session. The script command of util-linux starts
		// the jail on a pseudoterminal of the VM. The workload keeps
		// that terminal as its standard input, but the path of the
		// terminal does not exist for the workload.
		name:   "vm-jail-terminals",
		config: ``,
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			// The jailed shell gets the path of its terminal as $1.
			// It prints the entries of /dev/pts only when its
			// standard input is a terminal and that path does not
			// exist.
			script := `pts=$(tty) && terrarium jail -- ` +
				`sh -c 'test -t 0 && test ! -e "$1" && echo /dev/pts/*' sh "$pts"`

			out, err := d.shell(ctx, "sudo", "script", "-qec", script, "/dev/null")
			require.NoError(t, err, "jail-terminals: jailed shell on a pseudoterminal: %s", out)

			// The devpts instance of the workload holds only the
			// ptmx node. An entry such as /dev/pts/0 is a terminal of
			// the VM.
			require.Equal(t, []string{"/dev/pts/ptmx"}, strings.Fields(out),
				"jail-terminals: entries of /dev/pts under the jail")
		},
	},
	{
		// A file rule that grants `w` on a path also lets a workload
		// remove the path. The profile grants `rw` on the null, zero,
		// and full devices through abstractions/base. A root workload
		// that removes /dev/null can put a symbolic link to a
		// protected file in its place. Each unconfined process that
		// then writes to /dev/null writes that file. So `terrarium
		// jail` binds each of these nodes on itself, and the kernel
		// does not remove a mount point. The binds are read-only, so
		// the workload also cannot change the mode or the owner of
		// a node. The mount of /dev is read-only for the workload as
		// well, and the kernel checks that flag before it looks for
		// a mount point. So a removal or a rename of a node fails
		// with EROFS.
		name:     "vm-jail-device-nodes",
		config:   ``,
		teardown: restoreDeviceNodes,
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			// AppArmor allows each removal, so the error comes from
			// the kernel. A profile that denies the removal on a
			// mount that is not read-only gives "Permission denied"
			// instead.
			for _, node := range []string{"/dev/null", "/dev/zero", "/dev/full"} {
				out, err := d.shell(ctx, "sudo", "terrarium", "jail", "--", "rm", node)
				require.Error(t, err, "jail-device-nodes: expected the removal of %s to fail: %s", node, out)
				require.Contains(t, out, "cannot remove '"+node+"': Read-only file system",
					"jail-device-nodes: removal of %s under the jail", node)
			}

			// A rename takes a node out of its path as a removal
			// does. The profile allows this rename, because it grants
			// `w` on both paths.
			out, err := d.shell(ctx, "sudo", "terrarium", "jail", "--", "mv", "/dev/zero", "/dev/full")
			require.Error(t, err, "jail-device-nodes: expected the rename of /dev/zero to fail: %s", out)
			require.Contains(t, out, "Read-only file system",
				"jail-device-nodes: rename of /dev/zero over /dev/full under the jail")

			// The mounts are read-only, so the workload cannot change
			// the mode or the owner of a node of the VM. The commands
			// give the node the mode and the owner that it has. So the
			// node stays as it was when the mount allows them.
			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--",
				"chmod", "--reference=/dev/null", "/dev/null")
			require.Error(t, err, "jail-device-nodes: expected the chmod of /dev/null to fail: %s", out)
			require.Contains(t, out, "changing permissions of '/dev/null': Read-only file system",
				"jail-device-nodes: chmod of /dev/null under the jail")

			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--",
				"chown", "--reference=/dev/null", "/dev/null")
			require.Error(t, err, "jail-device-nodes: expected the chown of /dev/null to fail: %s", out)
			require.Contains(t, out, "changing ownership of '/dev/null': Read-only file system",
				"jail-device-nodes: chown of /dev/null under the jail")

			// A descriptor keeps the mount through which the caller
			// opened it. The jail opens the inherited descriptor of
			// /dev/null again through its read-only mount. So a chmod
			// through the path of the descriptor fails as well.
			out, err = d.shell(ctx, "sudo", "sh", "-c",
				`exec terrarium jail -- chmod --reference=/dev/null /proc/self/fd/0 </dev/null`)
			require.Error(t, err, "jail-device-nodes: expected the chmod of standard input to fail: %s", out)
			require.Contains(t, out, "changing permissions of '/proc/self/fd/0': Read-only file system",
				"jail-device-nodes: chmod of the inherited descriptor of /dev/null under the jail")

			// The workload still writes to the null device and reads
			// the zero device. A write to the full device fails with
			// ENOSPC.
			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--", "sh", "-c",
				`echo line > /dev/null && head -c 4 /dev/zero | wc -c && ! echo line 2>/dev/null > /dev/full`)
			require.NoError(t, err, "jail-device-nodes: the devices under the jail: %s", out)
			require.Equal(t, "4", out, "jail-device-nodes: bytes of the zero device under the jail")

			// The script prints the type and the device number of
			// each node as the VM has them after the workloads.
			out, err = d.shell(ctx, "stat", "-c", "%F %t:%T", "/dev/null", "/dev/zero", "/dev/full")
			require.NoError(t, err, "jail-device-nodes: reading the device nodes of the VM: %s", out)
			require.Equal(t,
				[]string{"character special file 1:3", "character special file 1:5", "character special file 1:7"},
				strings.Split(out, "\n"),
				"jail-device-nodes: the device nodes of the VM after the workloads")

			// The jail binds /dev/tty on itself. Over /dev/ptmx, it
			// binds the multiplexer node of the devpts instance of
			// the workload. That node first takes the mode, the
			// owner, and the group of /dev/ptmx. The instance of a
			// VM that does not set ptmxmode creates the node with
			// mode 000 and the group root. So without the copy, the
			// workload finds another mode and another group there.
			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--",
				"findmnt", "-n", "-o", "FSTYPE", "-M", "/dev/tty")
			require.NoError(t, err, "jail-device-nodes: /dev/tty must be a mount point under the jail: %s", out)
			require.Equal(t, "devtmpfs", out, "jail-device-nodes: file system of /dev/tty under the jail")

			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--",
				"findmnt", "-n", "-o", "FSTYPE", "-M", "/dev/ptmx")
			require.NoError(t, err, "jail-device-nodes: /dev/ptmx must be a mount point under the jail: %s", out)
			require.Equal(t, "devpts", out, "jail-device-nodes: file system of /dev/ptmx under the jail")

			const ptmxFormat = "%a %U %G %t:%T"

			host, err := d.shell(ctx, "stat", "-c", ptmxFormat, "/dev/ptmx")
			require.NoError(t, err, "jail-device-nodes: reading /dev/ptmx of the VM: %s", host)

			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--", "stat", "-c", ptmxFormat, "/dev/ptmx")
			require.NoError(t, err, "jail-device-nodes: reading /dev/ptmx under the jail: %s", out)
			require.Equal(t, host, out, "jail-device-nodes: mode, owner, group, and device number of /dev/ptmx")
		},
	},
	{
		// The profile grants `w` on the syslog path and on the
		// sockets of journald through abstractions/base, so that a
		// workload can write its logs. The same rule lets a root
		// workload remove a socket path and bind a socket of its own
		// on it. That socket then receives the log messages of the
		// unconfined processes of the VM. So `terrarium jail` binds
		// the directory of the journal on itself, and it makes the
		// bind read-only. It also makes the mount of /dev read-only,
		// which holds the syslog path.
		name:     "vm-jail-socket-paths",
		config:   ``,
		teardown: restoreSocketPaths,
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			sockets := []string{journalDir + "/socket", journalDir + "/dev-log", journalDir + "/stdout"}

			// The kernel checks the read-only flag of the mount before
			// AppArmor checks the removal. So each removal of an entry
			// of the journal directory fails with EROFS, whatever the
			// profile decides.
			for _, socket := range sockets {
				out, err := d.shell(ctx, "sudo", "terrarium", "jail", "--", "rm", socket)
				require.Error(t, err, "jail-socket-paths: expected the removal of %s to fail: %s", socket, out)
				require.Contains(t, out, "cannot remove '"+socket+"': Read-only file system",
					"jail-socket-paths: removal of %s under the jail", socket)
			}

			// A rename takes a socket out of its path as a removal
			// does. The kernel refuses the rename on the read-only
			// mount before AppArmor checks it.
			out, err := d.shell(ctx, "sudo", "terrarium", "jail", "--", "mv", sockets[0], sockets[1])
			require.Error(t, err, "jail-socket-paths: expected the rename of %s to fail: %s", sockets[0], out)
			require.Contains(t, out, "Read-only file system",
				"jail-socket-paths: rename of %s over %s under the jail", sockets[0], sockets[1])

			// The commands give the socket the mode and the owner
			// that it has. So the socket stays as it was when the
			// mount allows them.
			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--",
				"chmod", "--reference="+sockets[0], sockets[0])
			require.Error(t, err, "jail-socket-paths: expected the chmod of %s to fail: %s", sockets[0], out)
			require.Contains(t, out, "changing permissions of '"+sockets[0]+"': Read-only file system",
				"jail-socket-paths: chmod of %s under the jail", sockets[0])

			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--",
				"chown", "--reference="+sockets[0], sockets[0])
			require.Error(t, err, "jail-socket-paths: expected the chown of %s to fail: %s", sockets[0], out)
			require.Contains(t, out, "changing ownership of '"+sockets[0]+"': Read-only file system",
				"jail-socket-paths: chown of %s under the jail", sockets[0])

			// The syslog path is in /dev, whose mount is read-only for
			// the workload.
			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--", "rm", syslogLink)
			require.Error(t, err, "jail-socket-paths: expected the removal of %s to fail: %s", syslogLink, out)
			require.Contains(t, out, "cannot remove '"+syslogLink+"': Read-only file system",
				"jail-socket-paths: removal of %s under the jail", syslogLink)

			// A bind of a socket creates its path, so the bind on a
			// new path in /dev fails with EROFS as well. The kernel
			// checks the read-only flag of the mount before AppArmor
			// checks the bind. Without that flag, AppArmor refuses
			// the bind on this path with EACCES, and it allows a bind
			// on a syslog path that the host does not hold.
			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--",
				"timeout", "5", "socat", "-u", "UNIX-RECV:"+syslogDir+"/terrarium-jail-probe", "STDOUT")
			require.Error(t, err, "jail-socket-paths: expected the bind of a socket in %s to fail: %s", syslogDir, out)
			require.Contains(t, out, "Read-only file system",
				"jail-socket-paths: bind of a socket in %s under the jail", syslogDir)

			// Each line of the mounts file holds the mount point in
			// its fifth field and the options of the mount in its
			// sixth field. The script counts the read-only mounts on
			// the two directories.
			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--", "grep", "-cE",
				"^[0-9]+ [0-9]+ [0-9:]+ [^ ]+ ("+journalDir+"|"+syslogDir+") ro[, ]", "/proc/self/mountinfo")
			require.NoError(t, err, "jail-socket-paths: reading the mounts under the jail: %s", out)
			require.Equal(t, "2", out, "jail-socket-paths: read-only mounts on the socket directories under the jail")

			// The workload still writes its logs. The logger command
			// sends to the syslog path, and it exits nonzero with
			// --socket-errors=on when the send fails.
			out, err = d.shell(ctx, "sudo", "terrarium", "jail", "--",
				"logger", "--socket-errors=on", "-t", "terrarium-jail", "socket paths")
			require.NoError(t, err, "jail-socket-paths: syslog message under the jail: %s", out)

			// The script prints the type of each socket path and the
			// target of the syslog link as the VM has them after the
			// workloads.
			out, err = d.shell(ctx, append([]string{"stat", "-c", "%F"}, sockets...)...)
			require.NoError(t, err, "jail-socket-paths: reading the sockets of the VM: %s", out)
			require.Equal(t, slices.Repeat([]string{"socket"}, len(sockets)), strings.Split(out, "\n"),
				"jail-socket-paths: the sockets of the VM after the workloads")

			out, err = d.shell(ctx, "readlink", syslogLink)
			require.NoError(t, err, "jail-socket-paths: reading %s of the VM: %s", syslogLink, out)
			require.Equal(t, sockets[1], out, "jail-socket-paths: the syslog link of the VM after the workloads")
		},
	},
	{
		// A container runtime binds the pseudoterminal of the console
		// of a container onto /dev/console. A devpts instance cannot
		// cover that mount, because /dev/console is not a directory.
		// So `terrarium jail` binds the null device onto it. The
		// script command of util-linux starts [consoleSession] on a
		// pseudoterminal and passes its standard input to that
		// terminal.
		name:   "vm-jail-console",
		config: ``,
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			out, err := d.shell(ctx, "sudo", "sh", "-c",
				`printf '%s\n' "$1" | script -qec "$2" /dev/null`,
				"sh", consoleInput, consoleSession)
			require.NoError(t, err, "jail-console: jailed shell with a pseudoterminal on /dev/console: %s", out)

			// The profile does not allow a read of /dev/console, so
			// the case does not show a read of the null device. The
			// device number in [consoleResult] shows that the null
			// device covers the terminal. The result fails when a
			// later profile allows the read and /dev/console still
			// opens the terminal, because the read then takes
			// [consoleInput].
			//
			// The terminal ends each line of the output with a
			// carriage return and a line feed.
			lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
			require.Contains(t, lines, consoleResult,
				"jail-console: the device and the input of /dev/console under the jail")

			// The output holds each line that a process writes to
			// the terminal. The profile does not grant a write on
			// /dev/console. So the open for the write fails with
			// EACCES, and the case does not show a write that reaches
			// the null device. The assertion fails only when a later
			// profile grants the write and /dev/console still opens
			// the terminal.
			require.NotContains(t, out, consoleOutput,
				"jail-console: a write to /dev/console reached the terminal")
		},
	},
	{
		// A workload under the profile can leave a chroot. Outside
		// the chroot, it finds each mount that `terrarium jail` cannot
		// cover, because the mount does not have a path from the root
		// directory. So `terrarium jail` refuses a mount of one
		// pseudoterminal outside its root directory.
		name:   "vm-jail-console-chroot",
		config: ``,
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			out, err := d.shell(ctx, "sudo", "script", "-qec", consoleChrootSession, "/dev/null")
			require.Error(t, err, "jail-console-chroot: expected nonzero exit, got success: %s", out)

			// The error names the node of the pseudoterminal in its
			// devpts instance, such as /0 for /dev/pts/0. For a mount
			// of a whole instance, the error names only the device.
			refusal := regexp.MustCompile(`terrarium jail: isolating terminals: ` +
				`devpts mount outside the root directory: node /\d+ of device \d+:\d+`)
			require.Regexp(t, refusal, out,
				"jail-console-chroot: expected the refusal of the mount of one pseudoterminal")
			require.NotContains(t, out, chrootWorkloadRan,
				"jail-console-chroot: the workload ran")
		},
	},
	{
		name:   "vm-jail-fail-closed",
		config: ``,
		rootAssertions: []assertion{
			jailRefusesNesting("jail-fail-closed: nested jail refused with ErrAlreadyConfined"),
		},
	},
	{
		name:   "vm-jail-fail-closed-missing-profile",
		config: ``,
		setup: func(ctx context.Context, d *driver) error {
			// Unload the terrarium.workload profile to force the
			// missing-profile error path. Teardown restores it.
			_, err := d.shell(ctx, "sudo", "sh", "-c",
				`echo -n 'terrarium.workload' > /sys/kernel/security/apparmor/.remove`)
			if err != nil {
				return fmt.Errorf("removing profile: %w", err)
			}

			return nil
		},
		teardown: func(ctx context.Context, d *driver) error {
			// Restarting apparmor reloads the full policy set from
			// disk, restoring the profile.
			_, err := d.shell(ctx, "sudo", "systemctl", "restart", "apparmor")
			if err != nil {
				return fmt.Errorf("restarting apparmor: %w", err)
			}

			// The verify step leaves the profile check in the failed
			// state. A start that passes proves that the profile is
			// back, and it takes the unit out of that state.
			_, err = d.shell(ctx, "sudo", "systemctl", "start", profileCheckUnit)
			if err != nil {
				return fmt.Errorf("checking the restored profile: %w", err)
			}

			return nil
		},
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			out, err := d.shell(ctx, "sudo", "terrarium", "jail", "--", "/bin/true")

			switch {
			case err == nil:
				t.Errorf("jail-missing-profile: expected nonzero exit, got success: %s", out)
			case !strings.Contains(out, "profile not loaded"):
				t.Errorf("jail-missing-profile: expected 'profile not loaded' in stderr, got:\n%s", out)
			}

			out, err = d.shell(ctx, "sudo", "systemctl", "start", profileCheckUnit)
			if err == nil {
				t.Errorf("jail-missing-profile: expected %s to fail without the profile, got success: %s",
					profileCheckUnit, out)
			}
		},
	},
	{
		// A kernel before Linux 6.17 does not have the AppArmor feature
		// network_v9/af_unix, and it does not check the connect of a
		// workload to a unix socket. The shell of this case runs in a
		// mount namespace of its own and mounts an empty tmpfs on the
		// directory of the feature. So `terrarium jail` finds the
		// features that such a kernel reports, and the VM keeps its
		// own. The drop-in of the setup hook gives the profile check
		// the same empty directory.
		name:   "vm-jail-fail-closed-unmediated-unix",
		config: ``,
		setup: func(ctx context.Context, d *driver) error {
			_, err := d.shell(ctx, "sudo", "mkdir", "-p", unmediatedDropInDir)
			if err != nil {
				return fmt.Errorf("creating the drop-in directory: %w", err)
			}

			err = d.writeFile(ctx, unmediatedDropInDir+"/unmediated.conf",
				"[Service]\nTemporaryFileSystem=/sys/kernel/security/apparmor/features/network_v9\n")
			if err != nil {
				return fmt.Errorf("writing the drop-in: %w", err)
			}

			_, err = d.shell(ctx, "sudo", "systemctl", "daemon-reload")
			if err != nil {
				return fmt.Errorf("reloading systemd: %w", err)
			}

			return nil
		},
		teardown: func(ctx context.Context, d *driver) error {
			_, err := d.shell(ctx, "sudo", "rm", "-rf", unmediatedDropInDir)
			if err != nil {
				return fmt.Errorf("removing the drop-in: %w", err)
			}

			_, err = d.shell(ctx, "sudo", "systemctl", "daemon-reload")
			if err != nil {
				return fmt.Errorf("reloading systemd: %w", err)
			}

			// The verify step leaves the profile check in the failed
			// state. A start that passes proves that the check sees
			// the features of the kernel again, and it takes the unit
			// out of that state.
			_, err = d.shell(ctx, "sudo", "systemctl", "start", profileCheckUnit)
			if err != nil {
				return fmt.Errorf("checking the restored features: %w", err)
			}

			return nil
		},
		verify: func(ctx context.Context, t *testing.T, d *driver) {
			t.Helper()

			out, err := d.shell(ctx, "sudo", "unshare", "-m", "sh", "-c",
				"mount -t tmpfs tmpfs /sys/kernel/security/apparmor/features/network_v9 && "+
					"exec terrarium jail -- true")

			switch {
			case err == nil:
				t.Errorf("jail-unmediated-unix: expected nonzero exit, got success: %s", out)
			case !strings.Contains(out, "terrarium jail: kernel does not mediate unix sockets"):
				t.Errorf(
					"jail-unmediated-unix: expected 'kernel does not mediate unix sockets' in stderr, got:\n%s",
					out,
				)
			}

			out, err = d.shell(ctx, "sudo", "systemctl", "start", profileCheckUnit)
			if err == nil {
				t.Errorf("jail-unmediated-unix: expected %s to fail without the feature, got success: %s",
					profileCheckUnit, out)
			}

			// The unit can fail for another reason, such as a missing
			// profile. The journal of the failed run names the reason.
			id, err := d.shell(ctx, "systemctl", "show", "--property=InvocationID", "--value",
				profileCheckUnit)
			if err != nil || id == "" {
				t.Errorf("jail-unmediated-unix: reading the invocation of %s: %v: %s",
					profileCheckUnit, err, id)
			} else {
				// The journal daemon reads the output of the unit from a
				// stream, so the sync makes it write the lines that the
				// unit wrote before it exited.
				out, err = d.shell(ctx, "sudo", "journalctl", "--sync")
				if err != nil {
					t.Errorf("jail-unmediated-unix: syncing the journal: %v: %s", err, out)
				}

				out, err = d.shell(ctx, "sudo", "journalctl", "_SYSTEMD_INVOCATION_ID="+id,
					"--no-pager", "--output=cat")

				switch {
				case err != nil:
					t.Errorf("jail-unmediated-unix: reading the journal of %s: %v: %s",
						profileCheckUnit, err, out)

				case !strings.Contains(out, "the kernel does not mediate unix sockets"):
					t.Errorf("jail-unmediated-unix: expected %s to report the unmediated kernel, got:\n%s",
						profileCheckUnit, out)
				}
			}
		},
	},
	{
		name:   "vm-jail-admin-paths-unaffected",
		config: ``,
		rootAssertions: []assertion{
			initSubcommandRegistered(
				"jail-admin-paths: terrarium init --help still registered (jail dispatch did not swallow init)"),
		},
	},

	// The vm-daemon-reload-cli case runs `terrarium daemon reload`
	// directly. For each reload that the command rejects, it checks the
	// exit code and the output of the command. For a reload that
	// succeeds, it checks the exit code. The vm-config-reload case is
	// its companion. It runs the same command through
	// `systemctl reload terrarium`, because the ExecReload of the unit
	// is `terrarium daemon reload`, and it checks only a reload that
	// succeeds.
	{
		name:   "vm-daemon-reload-cli",
		config: fqdnPort443Config,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
			nginxService("target-b", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/",
				"daemon-reload-cli: target-allow reachable under config A"),
			networkDenied("https://target-b:443/",
				"daemon-reload-cli: target-b denied under config A"),
		},
		verify: verifyStep(runDaemonReloadCliSubCases),
	},

	// The vm-stats-firewall-events case proves the kernel-side nflog binding
	// actually works in VM mode (where openNflog is fatal on bind
	// failure). Generates HTTP traffic and asserts a
	// firewall-source allow row with a non-empty domain field.
	{
		name: "vm-stats-firewall-events",
		config: `stats:
  enabled: true
logging:
  firewall:
    enabled: true
egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/",
				"stats-firewall-events: HTTPS to target-allow allowed"),
		},
		verify: verifyVMStatsFirewallEvents,
	},

	// The vm-status-stats-section case asserts `terrarium status --no-logs`
	// renders the STATS section after traffic, with a non-zero
	// 24-hour event count and a parseable last-event timestamp.
	{
		name: "vm-status-stats-section",
		config: `stats:
  enabled: true
egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/",
				"status-stats: HTTPS to target-allow allowed"),
		},
		verify: verifyVMStatusStatsSection,
	},

	// The vm-heartbeat-on-shutdown case exercises the eventstore shutdown
	// drain. The heartbeat goroutine's final snapshot is pushed
	// onto the buffer-1 channel during cancel; the writer
	// goroutine drains heartbeats before closing s.done. By the
	// time `systemctl stop terrarium` returns the row must exist
	// in the DB.
	{
		name: "vm-heartbeat-on-shutdown",
		config: `stats:
  enabled: true
logging:
  firewall:
    enabled: true
egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/",
				"heartbeat-shutdown: HTTPS to target-allow allowed"),
		},
		verify: verifyVMHeartbeatOnShutdown,
	},

	// The vm-policy-snapshots case checks the policy snapshots that
	// the daemon records in the event store. The daemon records one
	// at its start and one for each reload that completes. A reload
	// that the daemon rejects records none.
	{
		name:   "vm-policy-snapshots",
		config: fqdnPort443Config,
		services: []serviceSpec{
			nginxService("target-allow", defaultNginxConf),
		},
		assertions: []assertion{
			httpAllowed("https://target-allow:443/",
				"policy-snapshots: target-allow reachable under config A"),
		},
		verify: verifyVMPolicySnapshots,
	},
}

// createJailProbeTargets creates the paths that the path assertions of
// vm-jail-confinement need and that the VM does not hold.
//
// A read assertion needs its file. The shell's open of a missing file
// fails with ENOENT before AppArmor checks it, so the testrunner fails
// the assertion. NixOS does not create /etc/gshadow, /etc/shadow-, or
// /etc/security/opasswd. A write assertion needs the parent directory
// of its file, which is /etc/nixos for one assertion.
//
// The function does not create [vmCAKey] or [vmLeafKey]. The daemon
// writes both for the config of the case, after this function runs.
//
// The function appends each path that it creates to [jailProbeRecord],
// and [removeJailProbeTargets] removes the paths of the record. A write
// that the profile allows creates /etc/nixos/configuration.nix, so the
// function also appends that file when the VM does not hold it. The
// record stays in the VM when a run stops before its teardown. The
// teardown of the next run then removes the paths of both runs.
func createJailProbeTargets(ctx context.Context, d *driver) error {
	_, err := d.shell(ctx, "sudo", "sh", "-c", jailProbeCreateScript)
	if err != nil {
		return fmt.Errorf("creating the paths of the jail path assertions: %w", err)
	}

	return nil
}

// removeJailProbeTargets removes each path that [jailProbeRecord]
// lists. A setup records only the paths that the VM does not hold, so
// the teardown keeps each path that the VM held before that setup.
func removeJailProbeTargets(ctx context.Context, d *driver) error {
	_, err := d.shell(ctx, "sudo", "sh", "-c", jailProbeRemoveScript)
	if err != nil {
		return fmt.Errorf("removing the paths of the jail path assertions: %w", err)
	}

	return nil
}

// runDaemonReloadCliSubCases drives the daemon-reload-CLI sub-cases
// sequentially: invalid YAML rejected by pre-validation, dead PID
// rejected by the liveness probe, then valid config B succeeds.
// Each sub-case is a distinct rejection path inside [DaemonReload]
// (cmd/terrarium/reload.go); a single test exercises all three to
// avoid additional VM boots.
func runDaemonReloadCliSubCases(ctx context.Context, d *driver) error {
	configA := `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`

	// Bad YAML must be rejected by pre-validation; config A stays
	// in effect because the CLI never sent SIGHUP. Restore config
	// A on disk before continuing.
	err := d.writeConfig(ctx, "egress: { this is not valid yaml")
	if err != nil {
		return fmt.Errorf("writing invalid config: %w", err)
	}

	exitCode, stdout, stderr, err := d.reloadDaemonViaCli(ctx)
	if err != nil {
		return fmt.Errorf("running daemon reload (invalid yaml): %w", err)
	}

	if exitCode == 0 {
		return fmt.Errorf("daemon-reload-cli: expected nonzero exit for invalid YAML, got 0\nstdout:\n%s\nstderr:\n%s",
			stdout, stderr)
	}

	// Pre-validation must surface as a YAML parse error, not as
	// "config not found". The latter would mean the CLI read the
	// wrong path (sudo HOME stripping) and the test never
	// exercised pre-validation.
	if !strings.Contains(stderr, "parsing config") && !strings.Contains(stdout, "parsing config") {
		return fmt.Errorf("daemon-reload-cli: expected 'parsing config' in output, got:\nstdout:\n%s\nstderr:\n%s",
			stdout, stderr)
	}

	// Restore config A on disk for hygiene before the next
	// sub-case. The daemon is still running with config A in
	// memory because pre-validation never sent SIGHUP, so this
	// writeConfig is a file-only operation -- not a load step.
	err = d.writeConfig(ctx, configA)
	if err != nil {
		return fmt.Errorf("restoring config A: %w", err)
	}

	err = runDaemonReloadCliConfigACheck(ctx, d)
	if err != nil {
		return fmt.Errorf("after invalid YAML rejection: %w", err)
	}

	// PID file points at a dead process. Save the real PID file
	// aside, swap in an unused PID, run the CLI, expect the
	// ErrDaemonNotRunning sentinel. Restore the real PID file
	// before the next sub-case.
	const pidFile = "/run/terrarium/terrarium.pid"

	const pidBackup = "/tmp/terrarium-real.pid"

	_, err = d.shell(ctx, "sudo", "cp", pidFile, pidBackup)
	if err != nil {
		return fmt.Errorf("backing up PID file: %w", err)
	}

	// Best-effort cleanup of the staged backup so a crashed run
	// doesn't leave an orphaned file at a stable path.
	defer func() {
		_, rmErr := d.shell(ctx, "sudo", "rm", "-f", pidBackup)
		if rmErr != nil {
			slog.DebugContext(ctx, "removing pid backup",
				slog.String("error", rmErr.Error()))
		}
	}()

	deadPID, err := unusedVMPID(ctx, d)
	if err != nil {
		return fmt.Errorf("finding unused PID: %w", err)
	}

	err = d.writeFile(ctx, pidFile, deadPID+"\n")
	if err != nil {
		return fmt.Errorf("overwriting PID file: %w", err)
	}

	exitCode, stdout, stderr, err = d.reloadDaemonViaCli(ctx)
	if err != nil {
		return fmt.Errorf("running daemon reload (dead PID): %w", err)
	}

	if exitCode == 0 {
		return fmt.Errorf("daemon-reload-cli: expected nonzero exit for dead PID, got 0\nstdout:\n%s\nstderr:\n%s",
			stdout, stderr)
	}

	combined := stdout + stderr
	if !strings.Contains(combined, "daemon not running") {
		return fmt.Errorf("daemon-reload-cli: expected 'daemon not running', got:\nstdout:\n%s\nstderr:\n%s",
			stdout, stderr)
	}

	_, err = d.shell(ctx, "sudo", "cp", pidBackup, pidFile)
	if err != nil {
		return fmt.Errorf("restoring PID file: %w", err)
	}

	// Valid config B replaces config A; reload must succeed and
	// the config-B assertions must pass.
	configB := `egress:
  - toFQDNs:
      - matchName: "target-b"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`

	err = d.writeConfig(ctx, configB)
	if err != nil {
		return fmt.Errorf("writing config B: %w", err)
	}

	exitCode, stdout, stderr, err = d.reloadDaemonViaCli(ctx)
	if err != nil {
		return fmt.Errorf("running daemon reload (config B): %w", err)
	}

	if exitCode != 0 {
		return fmt.Errorf("daemon-reload-cli: expected exit 0 for config B, got %d\nstdout:\n%s\nstderr:\n%s",
			exitCode, stdout, stderr)
	}

	// Restart nscd to clear stale DNS failures from config A.
	_, nscdErr := d.shell(ctx, "sudo", "systemctl", "restart", "nscd")
	if nscdErr != nil {
		slog.DebugContext(ctx, "restarting nscd", slog.String("error", nscdErr.Error()))
	}

	specB := daemonSpec{
		DaemonMode: true,
		Assertions: []assertion{
			httpAllowed("https://target-b:443/",
				"daemon-reload-cli: target-b reachable under config B"),
			networkDenied("https://target-allow:443/",
				"daemon-reload-cli: target-allow denied under config B"),
		},
	}

	err = d.writeSpec(ctx, specB)
	if err != nil {
		return fmt.Errorf("writing config B spec: %w", err)
	}

	exitCode, output, err := d.runTestrunner(ctx)
	if err != nil {
		return fmt.Errorf("running config B testrunner: %w\noutput:\n%s", err, output)
	}

	fmt.Print(output)

	if exitCode != 0 {
		return fmt.Errorf("config B assertions failed (exit %d)", exitCode)
	}

	return nil
}

// unusedVMPID returns a PID-shaped string guaranteed not to map to a
// live process inside the VM. Reads /proc/sys/kernel/pid_max and
// returns its value: by definition the kernel never allocates a PID
// at or above pid_max, so kill(0) on it returns ESRCH every time.
// This avoids the small-but-real risk that a hardcoded large PID
// (e.g. 999999) collides with a live process on a busy system.
func unusedVMPID(ctx context.Context, d *driver) (string, error) {
	out, err := d.shell(ctx, "cat", "/proc/sys/kernel/pid_max")
	if err != nil {
		return "", fmt.Errorf("reading pid_max: %w", err)
	}

	v := strings.TrimSpace(out)
	if v == "" {
		return "", fmt.Errorf("pid_max returned empty")
	}

	return v, nil
}

// runDaemonReloadCliConfigACheck re-runs the config-A assertions
// (target-allow allowed, target-b denied) inside the testrunner.
// Used to confirm that pre-validation prevented a bad config from
// reaching the daemon.
func runDaemonReloadCliConfigACheck(ctx context.Context, d *driver) error {
	specA := daemonSpec{
		DaemonMode: true,
		Assertions: []assertion{
			httpAllowed("https://target-allow:443/",
				"daemon-reload-cli: target-allow still reachable after invalid-yaml rejection"),
			networkDenied("https://target-b:443/",
				"daemon-reload-cli: target-b still denied after invalid-yaml rejection"),
		},
	}

	err := d.writeSpec(ctx, specA)
	if err != nil {
		return fmt.Errorf("writing config A re-check spec: %w", err)
	}

	exitCode, output, err := d.runTestrunner(ctx)
	if err != nil {
		return fmt.Errorf("running config A re-check: %w\noutput:\n%s", err, output)
	}

	fmt.Print(output)

	if exitCode != 0 {
		return fmt.Errorf("config A re-check failed (exit %d)", exitCode)
	}

	return nil
}

// verifyBridgeExternal checks that a container on the default bridge
// reaches a service on the tproxy-test network by its address on port
// 80. It starts the service in the container bridge-svc and requests
// it with curl from a bridge container. The VM kernel routes the TCP
// of that request between the two networks.
func verifyBridgeExternal(ctx context.Context, t *testing.T, d *driver) {
	t.Helper()

	// Write a minimal nginx config for the service.
	confPath := "/tmp/bridge-svc-nginx.conf"
	conf := "error_log /dev/null;\nevents {}\nhttp {\naccess_log /dev/null;\nserver { listen 80; location / { return 200 'ok'; } }\n}\n"

	err := d.writeFile(ctx, confPath, conf)
	require.NoError(t, err)

	// Remove any stale container from a previous run.
	_, err = d.shell(ctx, "sudo", "nerdctl", "rm", "-f", "bridge-svc")
	if err != nil {
		t.Logf("removing stale bridge-svc container: %v", err)
	}

	//nolint:contextcheck // a cleanup function must not use the context of its test, see onCleanup.
	d.removeContainerOnCleanup(t, "bridge-svc")

	// Remove stale 172.21.0.0/16 routes from interfaces
	// other than br-tproxy. Previous nerdctl network
	// operations can leave behind duplicate bridges
	// (br-<hash>, cni1, etc.) with the same subnet,
	// causing the kernel to route via a linkdown device.
	_, err = d.shell(ctx, "sudo", "ip", "route", "flush", "172.21.0.0/16", "dev", "cni1")
	if err != nil {
		t.Logf("flushing cni1 routes: %v", err)
	}

	routeOut, err := d.shell(ctx, "ip", "route", "show", "172.21.0.0/16")
	if err != nil {
		t.Logf("listing routes for 172.21.0.0/16: %v", err)
	}

	for line := range strings.SplitSeq(routeOut, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, "br-tproxy") {
			continue
		}

		// Extract "dev <name>" and flush that device's route.
		parts := strings.Fields(line)
		for i, p := range parts {
			if p == "dev" && i+1 < len(parts) {
				_, err = d.shell(
					ctx, "sudo", "ip", "route", "flush",
					"172.21.0.0/16", "dev", parts[i+1],
				)
				if err != nil {
					t.Logf("flushing route for dev %s: %v", parts[i+1], err)
				}
			}
		}
	}

	// Start nginx on the tproxy-test network (172.21.0.0/16,
	// defined in configuration.nix). The VM kernel routes the
	// traffic from the default bridge at L3, and the FORWARD
	// chain evaluates the TCP.
	_, err = d.shell(ctx, "sudo", "nerdctl", "run", "-d",
		"--name", "bridge-svc",
		"--network", "tproxy-test",
		"-v", confPath+":/etc/nginx/nginx.conf:ro",
		"terrarium-test:latest",
		"nginx", "-c", "/etc/nginx/nginx.conf", "-g", "daemon off;")
	require.NoError(t, err)

	// Get the service container's IP on the second network.
	ipOut, err := d.shell(ctx, "sudo", "nerdctl", "inspect",
		"-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "bridge-svc")
	require.NoError(t, err)

	ip := strings.TrimSpace(ipOut)
	require.NotEmpty(t, ip, "bridge-svc container has no IP")

	// Wait for nginx to be listening inside the
	// container. Using nerdctl exec bypasses all host
	// nftables chains, confirming the service is ready
	// before testing the forwarded TCP.
	var readyErr error

	for range 10 {
		_, readyErr = d.shell(ctx, "sudo", "nerdctl", "exec",
			"bridge-svc", "curl", "-sf", "--max-time", "1",
			"http://127.0.0.1:80/")
		if readyErr == nil {
			break
		}

		time.Sleep(500 * time.Millisecond)
	}

	require.NoError(t, readyErr, "nginx not listening in bridge-svc")

	// Curl the service from a bridge container.
	out, err := d.runInBridgeContainer(ctx,
		"172.20.0.1",
		"curl", "-sf", "--max-time", "10",
		"http://"+net.JoinHostPort(ip, "80")+"/")
	if err != nil {
		// Collect diagnostics on failure.
		nft, nftErr := d.shell(ctx, "sudo", "nft",
			"list", "table", "inet", "terrarium")
		routes, routesErr := d.shell(ctx, "ip", "route", "show", "table", "all")
		ipRules, ipRulesErr := d.shell(ctx, "ip", "rule", "show")
		ss, ssErr := d.shell(ctx, "sudo", "ss", "-tlnp")
		ct, ctErr := d.shell(ctx, "sudo", "conntrack", "-L")
		arp, arpErr := d.shell(ctx, "ip", "neigh", "show")

		for name, derr := range map[string]error{
			"nft": nftErr, "routes": routesErr, "ip rule": ipRulesErr,
			"ss": ssErr, "conntrack": ctErr, "neigh": arpErr,
		} {
			if derr != nil {
				t.Logf("diagnostic %s: %v", name, derr)
			}
		}

		t.Errorf("bridge-external: curl failed: %v\noutput: %s"+
			"\n\nnft terrarium:\n%s"+
			"\nip route:\n%s\nip rule:\n%s\nss:\n%s"+
			"\nconntrack:\n%s\nneigh:\n%s",
			err, out, nft, routes, ipRules, ss, ct, arp)
	}
}

// verifyVMStatsFirewallEvents queries `terrarium stats list --source
// firewall` and asserts at least one row carries decision=allow with
// a non-empty domain field, then confirms the daemon is still
// active. This proves the kernel-side nflog binding worked
// end-to-end -- in VM mode openNflog (cmd/terrarium/init.go) is
// fatal on bind failure, so a working bind plus a
// dnscache-attributed row is the integration signal that unit tests
// cannot produce.
func verifyVMStatsFirewallEvents(ctx context.Context, t *testing.T, d *driver) {
	t.Helper()

	exitCode, stdout, stderr, err := d.runTerrarium(ctx,
		"stats", "list",
		"--db", VMTerrariumStatsDB,
		"--source", "firewall",
		"--format", "json",
		"--limit", "200",
	)
	require.NoError(t, err, "running terrarium stats list")
	require.Equal(t, 0, exitCode, "stats list exit code\nstdout:\n%s\nstderr:\n%s", stdout, stderr)

	type row struct {
		Decision string `json:"decision"`
		Domain   string `json:"domain"`
	}

	var rows []row

	err = json.Unmarshal([]byte(stdout), &rows)
	require.NoError(t, err, "decoding stats list\nstdout:\n%s\nstderr:\n%s", stdout, stderr)

	found := false

	for _, r := range rows {
		if r.Decision == "allow" && r.Domain != "" {
			found = true
			break
		}
	}

	if !found {
		t.Errorf("stats-firewall-events: no firewall row with decision=allow and non-empty domain\noutput:\n%s",
			stdout)
	}

	active, err := d.shell(ctx, "systemctl", "is-active", "terrarium")
	require.NoError(t, err, "checking systemctl is-active: %s", active)
	require.Equal(t, "active", strings.TrimSpace(active),
		"stats-firewall-events: daemon must still be active after nflog ingest")
}

// verifyVMStatusStatsSection asserts `terrarium status --no-logs`
// exits 0 and prints a STATS section that mentions the resolved DB
// path, a last-event line, and the events-24h counter. Uses a regex
// on the count line because [status.NewTabwriter] expands tabs to a
// variable number of padding spaces.
//
// The empty-DB render path (events 24h: 0, last event: (none)) is
// covered by status/stats_test.go and status/render_test.go at the
// unit level. Reproducing it as a black-box VM check would require
// stopping the daemon, blowing away stats.db, restarting, and
// invoking status before any DNS or testrunner traffic landed --
// which is fragile because the daemon emits a startup heartbeat row
// and DNS resolution for the test services hits the proxy
// immediately.
func verifyVMStatusStatsSection(ctx context.Context, t *testing.T, d *driver) {
	t.Helper()

	exitCode, stdout, stderr, err := d.runTerrarium(ctx, "status", "--no-logs")
	require.NoError(t, err, "running terrarium status")
	require.Equal(t, 0, exitCode, "status --no-logs exit code\nstdout:\n%s\nstderr:\n%s",
		stdout, stderr)

	for _, want := range []string{
		"STATS",
		VMTerrariumStatsDB,
		"last event:",
		"events 24h:",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("status-stats-section: missing %q in stdout:\n%s", want, stdout)
		}
	}

	// Match `events 24h:` followed by any whitespace and a count,
	// then ensure the count is non-zero.
	re := regexp.MustCompile(`events 24h:\s+(\d+)`)

	matches := re.FindStringSubmatch(stdout)
	if len(matches) < 2 {
		t.Errorf("status-stats-section: could not parse events 24h count\nstdout:\n%s", stdout)

		return
	}

	if matches[1] == "0" {
		t.Errorf("status-stats-section: events 24h count is zero after generating traffic\nstdout:\n%s",
			stdout)
	}
}

// verifyVMHeartbeatOnShutdown stops the daemon, copies stats.db to
// the host, and reads the most recent instance_metrics row through
// [eventstore.Reader.LatestHeartbeat]. Asserts the writer drained the final
// snapshot before Close returned (eventstore_last_write_unix > 0,
// recorded_at > 0).
//
// Going through the eventstore API rather than raw sqlite3 keeps the
// test decoupled from the schema column names and avoids requiring
// sqlite3 in the lima VM image. SQLite checkpoints the WAL on the
// final connection close, so by the time `systemctl stop terrarium`
// returns the main DB file is complete and a copy of just the .db
// file is sufficient.
func verifyVMHeartbeatOnShutdown(ctx context.Context, t *testing.T, d *driver) {
	t.Helper()

	// Stop the daemon so the heartbeat goroutine's cancel path
	// runs and the writer drains heartbeats before closing.
	err := d.stopDaemon(ctx)
	require.NoError(t, err, "stopping daemon")

	// Copy the DB out of the VM. With the daemon stopped, SQLite
	// has checkpointed the WAL into the main DB file, so the .db
	// alone is a complete snapshot.
	hbHostPath := copyStatsDBFromVM(ctx, t, d)
	defer func() {
		err := os.RemoveAll(filepath.Dir(hbHostPath))
		if err != nil {
			t.Logf("removing temp dir: %v", err)
		}
	}()

	reader, err := eventstore.OpenReader(ctx, hbHostPath)
	require.NoError(t, err, "opening stats db read-only")

	defer func() {
		closeErr := reader.Close()
		if closeErr != nil {
			t.Logf("closing db: %v", closeErr)
		}
	}()

	instanceID, _, err := reader.DefaultInstanceID(ctx)
	require.NoError(t, err, "resolving instance id")
	require.NotEmpty(t, instanceID, "no instance row written; daemon never reached steady state")

	hb, ok, err := reader.LatestHeartbeat(ctx, instanceID)
	require.NoError(t, err, "reading latest heartbeat")
	require.True(t, ok, "no heartbeat row for instance %s after shutdown", instanceID)

	if hb.RecordedAt.IsZero() {
		t.Errorf("heartbeat-on-shutdown: recorded_at is zero")
	}

	if hb.EventStoreLastWrite.IsZero() {
		t.Errorf("heartbeat-on-shutdown: eventstore_last_write is zero (writer did not drain)")
	}

	// With stats.firewall enabled and traffic generated, nflog
	// must have observed at least one event before shutdown.
	if hb.NFLogLastEvent.IsZero() {
		t.Errorf("heartbeat-on-shutdown: nflog_last_event is zero (firewall ingestion did not run)")
	}

	// The dnscache_size column is INTEGER NOT NULL DEFAULT 0; the
	// meaningful
	// guard is that LatestHeartbeat returned a row at all
	// (already covered by require.True above).
	//
	// No need to restart the daemon here: runVMTest invokes
	// restartDaemon at the start of each test, and the post-suite
	// cleanup hook in lima_test.go covers the suite-end case.
}

// policySnapshotConfigB is the config of the reload that
// [verifyVMPolicySnapshots] completes. It allows target-b in place
// of the target-allow of [fqdnPort443Config].
const policySnapshotConfigB = `egress:
  - toFQDNs:
      - matchName: "target-b"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`

// policySnapshotConfigRejected is the config of the reload that
// [verifyVMPolicySnapshots] expects the daemon to reject. It moves
// the nflog group of the stats reader, which the daemon reads only at
// its start. The CLI parses the config, so the daemon gets the
// reload and rejects it.
const policySnapshotConfigRejected = `stats:
  enabled: true
  path: /var/lib/terrarium/stats.db
  firewall:
    nflogGroup: 5001
egress:
  - toFQDNs:
      - matchName: "target-rejected"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`

// verifyVMPolicySnapshots runs a reload to [policySnapshotConfigB]
// that completes and a reload to [policySnapshotConfigRejected] that
// the daemon rejects. It then stops the daemon, copies stats.db to
// the host, and reads the snapshots of the daemon through
// [eventstore.Reader]. The store must hold exactly two snapshots. The
// earlier one holds the host of [fqdnPort443Config], which the daemon
// applied at its start, and the latest one holds the host of
// [policySnapshotConfigB].
func verifyVMPolicySnapshots(ctx context.Context, t *testing.T, d *driver) {
	t.Helper()

	err := d.writeConfig(ctx, policySnapshotConfigB)
	require.NoError(t, err, "writing config B")

	exitCode, stdout, stderr, err := d.reloadDaemonViaCli(ctx)
	require.NoError(t, err, "running daemon reload (config B)")
	require.Equal(t, 0, exitCode, "daemon reload (config B) exit code\nstdout:\n%s\nstderr:\n%s",
		stdout, stderr)

	err = d.writeConfig(ctx, policySnapshotConfigRejected)
	require.NoError(t, err, "writing the rejected config")

	exitCode, stdout, stderr, err = d.reloadDaemonViaCli(ctx)
	require.NoError(t, err, "running daemon reload (rejected config)")
	require.NotEqual(t, 0, exitCode, "daemon reload accepted the rejected config\nstdout:\n%s\nstderr:\n%s",
		stdout, stderr)
	require.Contains(t, stdout+stderr, "daemon keeps the previous config",
		"the daemon did not reject the reload\nstdout:\n%s\nstderr:\n%s", stdout, stderr)

	// The writer of the store writes every queued snapshot before the
	// daemon exits, and SQLite checkpoints the WAL into the main
	// file at the last close.
	err = d.stopDaemon(ctx)
	require.NoError(t, err, "stopping daemon")

	dbPath := copyStatsDBFromVM(ctx, t, d)
	defer func() {
		err := os.RemoveAll(filepath.Dir(dbPath))
		if err != nil {
			t.Logf("removing temp dir: %v", err)
		}
	}()

	reader, err := eventstore.OpenReader(ctx, dbPath)
	require.NoError(t, err, "opening stats db read-only")

	defer func() {
		closeErr := reader.Close()
		if closeErr != nil {
			t.Logf("closing db: %v", closeErr)
		}
	}()

	instanceID, ok, err := reader.DefaultInstanceID(ctx)
	require.NoError(t, err, "resolving instance id")
	require.True(t, ok, "no instance row written")

	infos, err := reader.Policies(ctx, instanceID)
	require.NoError(t, err, "listing policy snapshots")
	require.Len(t, infos, 2, "policy snapshots of instance %s: %+v", instanceID, infos)

	latest, ok, err := reader.LatestPolicy(ctx, instanceID)
	require.NoError(t, err, "reading the latest policy snapshot")
	require.True(t, ok, "no latest policy snapshot")
	require.Equal(t, infos[0], latest.PolicyInfo)
	require.Equal(t, VMTerrariumConfigPath, latest.ConfigPath)
	require.Equal(t, eventstore.SecurityFiltered, latest.Mode)
	requireSnapshotHosts(t, latest, "target-b", "target-allow", "target-rejected")

	first, ok, err := reader.PolicyAt(ctx, instanceID, infos[1].AppliedAt)
	require.NoError(t, err, "reading the policy snapshot of the start")
	require.True(t, ok, "no policy snapshot at %s", infos[1].AppliedAt)
	require.Equal(t, infos[1], first.PolicyInfo)
	requireSnapshotHosts(t, first, "target-allow", "target-b", "target-rejected")
}

// requireSnapshotHosts checks that the document of the snapshot p
// names the host want and none of the hosts in other. The module of
// this runner does not import the config package, so the check reads
// the document as text. The tests of the snapshot in cmd/terrarium
// parse the document with the config package.
func requireSnapshotHosts(t *testing.T, p eventstore.StoredPolicy, want string, other ...string) {
	t.Helper()

	require.Contains(t, p.YAML, want, "policy snapshot:\n%s", p.YAML)

	for _, host := range other {
		require.NotContains(t, p.YAML, host, "policy snapshot:\n%s", p.YAML)
	}
}

// copyStatsDBFromVM copies /var/lib/terrarium/stats.db from the VM
// into a freshly-created host temp directory and returns the host
// path. The caller owns removing the parent directory.
func copyStatsDBFromVM(ctx context.Context, t *testing.T, d *driver) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "terrarium-stats-*")
	require.NoError(t, err, "creating temp dir")

	// Stage a world-readable copy on the VM so limactl cp can
	// pull it without sudo.
	stage := "/tmp/stats-snapshot.db"

	_, err = d.shell(ctx, "sudo", "cp", VMTerrariumStatsDB, stage)
	require.NoError(t, err, "staging stats db copy")

	_, err = d.shell(ctx, "sudo", "chmod", "644", stage)
	require.NoError(t, err, "chmod staged db")

	hostPath := filepath.Join(dir, "stats.db")

	cmd := d.command(ctx, "cp", fmt.Sprintf("%s:%s", d.vmName, stage), hostPath)

	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "limactl cp stats.db: %s", string(out))

	// Best-effort remove the staged file; not fatal if cleanup
	// fails because subsequent tests run restartDaemon which
	// truncates the DB anyway.
	_, rmErr := d.shell(ctx, "sudo", "rm", "-f", stage)
	if rmErr != nil {
		t.Logf("removing staged stats db: %v", rmErr)
	}

	return hostPath
}
