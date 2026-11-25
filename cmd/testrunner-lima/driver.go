package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.jacobcolvin.com/terrarium/internal/testspec"
)

// cleanupTimeout limits each cleanup function that [onCleanup]
// registers.
const cleanupTimeout = 1 * time.Minute

// driver orchestrates test execution inside a Lima VM via limactl.
// It provides helpers for file transfer, service lifecycle, daemon
// management, and running the testrunner binary over limactl shell.
//
// Create instances with [newDriver].
type driver struct {
	// Creates the command that runs limactl with args. The tests of
	// the driver replace it to run without a VM.
	command func(ctx context.Context, args ...string) *exec.Cmd

	vmName string
	ip     string
}

// newDriver creates a new [driver] for the Lima VM vmName.
func newDriver(vmName string) *driver {
	return &driver{vmName: vmName, command: limactlCommand}
}

// limactlCommand creates the command that runs limactl with args.
func limactlCommand(ctx context.Context, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "limactl", args...) //nolint:gosec // args are controlled by test code.
}

// onCleanup registers fn as a cleanup function of t. The context of
// fn expires [cleanupTimeout] after fn starts.
//
// A cleanup function must not use the context of its test. The
// testing package cancels [testing.T.Context] before the cleanup
// functions run, and the per-test context of a VM case ends with the
// case. A limactl command does not start with a canceled context.
func onCleanup(t *testing.T, fn func(ctx context.Context)) {
	t.Helper()

	t.Cleanup(func() {
		//nolint:usetesting // t.Context() is canceled before the cleanup functions run.
		ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()

		fn(ctx)
	})
}

// shell runs a command inside the VM via limactl shell.
func (d *driver) shell(ctx context.Context, args ...string) (string, error) {
	cmd := d.command(ctx, append([]string{"shell", d.vmName, "--"}, args...)...)

	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("limactl shell %s: %w\noutput: %s",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}

	return strings.TrimSpace(string(out)), nil
}

// writeFile writes content to a path inside the VM.
func (d *driver) writeFile(ctx context.Context, vmPath, content string) error {
	cmd := d.command(ctx, "shell", d.vmName, "--", "sudo", "tee", vmPath)
	cmd.Stdin = strings.NewReader(content)
	cmd.Stdout = nil
	cmd.Stderr = os.Stderr

	return cmd.Run()
}

// copyFile copies a local file into the VM via limactl cp, then
// moves it to the final destination with sudo.
func (d *driver) copyFile(ctx context.Context, localPath, vmPath string) error {
	home, err := d.shell(ctx, "sh", "-c", "echo $HOME")
	if err != nil {
		return fmt.Errorf("resolving VM home directory: %w", err)
	}

	tmpDest := home + "/lima-cp-tmp"

	cmd := d.command(ctx, "cp", localPath, fmt.Sprintf("%s:%s", d.vmName, tmpDest))

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("limactl cp: %w\n%s", err, string(out))
	}

	_, err = d.shell(ctx, "sudo", "mkdir", "-p", filepath.Dir(vmPath))
	if err != nil {
		return fmt.Errorf("creating directory for %s: %w", vmPath, err)
	}

	_, err = d.shell(ctx, "sudo", "mv", tmpDest, vmPath)
	if err != nil {
		return fmt.Errorf("moving to %s: %w", vmPath, err)
	}

	return nil
}

// vmIP returns the VM's primary interface IP address.
func (d *driver) vmIP(ctx context.Context) (string, error) {
	out, err := d.shell(ctx, "hostname", "-I")
	if err != nil {
		return "", err
	}

	fields := strings.Fields(out)
	if len(fields) == 0 {
		return "", fmt.Errorf("no IP address found")
	}

	return fields[0], nil
}

// defaultLoggingBlock is prepended to test configs that lack a
// `logging:` section so every test has access to DNS / Envoy /
// firewall sub-process logs.
const defaultLoggingBlock = `logging:
  dns:
    enabled: true
    path: /var/lib/terrarium/dns.log
  envoy:
    level: info
    path: /var/lib/terrarium/envoy.log
  firewall:
    enabled: true
`

// defaultStatsBlock is prepended to test configs that lack a
// `stats:` section so access events land in the SQLite event store
// at a known path. Tests inspect events via `terrarium stats`.
const defaultStatsBlock = `stats:
  enabled: true
  path: /var/lib/terrarium/stats.db
`

// writeConfig writes a terrarium YAML config to the mutable config
// path inside the VM. The default logging and stats blocks are
// prepended independently when the test YAML lacks them, so a test
// that only overrides `stats:` still gets the default sub-process
// log paths (and vice versa).
func (d *driver) writeConfig(ctx context.Context, yaml string) error {
	if !strings.Contains(yaml, "logging:") {
		yaml = defaultLoggingBlock + yaml
	}

	if !strings.Contains(yaml, "stats:") {
		yaml = defaultStatsBlock + yaml
	}

	return d.writeFile(ctx, "/var/lib/terrarium/config.yaml", yaml)
}

// restartDaemon restarts the terrarium systemd service and polls until
// it reports "active", or returns an error after 30 seconds.
func (d *driver) restartDaemon(ctx context.Context) error {
	// Clear logs from previous test runs so failure logs only
	// contain output from the current test.
	_, err := d.shell(ctx, "sudo", "journalctl", "--rotate")
	if err != nil {
		slog.DebugContext(ctx, "rotating journal", slog.String("error", err.Error()))
	}

	_, err = d.shell(ctx, "sudo", "journalctl", "--vacuum-time=1s")
	if err != nil {
		slog.DebugContext(ctx, "vacuuming journal", slog.String("error", err.Error()))
	}

	_, err = d.shell(ctx, "sudo", "truncate", "-s", "0",
		"/var/lib/terrarium/envoy.log",
		"/var/lib/terrarium/dns.log")
	if err != nil {
		slog.DebugContext(ctx, "truncating log files", slog.String("error", err.Error()))
	}

	_, err = d.shell(ctx, "sudo", "rm", "-f",
		"/var/lib/terrarium/stats.db",
		"/var/lib/terrarium/stats.db-wal",
		"/var/lib/terrarium/stats.db-shm")
	if err != nil {
		slog.DebugContext(ctx, "removing stats db", slog.String("error", err.Error()))
	}

	_, err = d.shell(ctx, "sudo", "dmesg", "--clear")
	if err != nil {
		slog.DebugContext(ctx, "clearing dmesg", slog.String("error", err.Error()))
	}

	// Remove the files that the daemon of the previous test
	// generated, such as its CA and its leaf certificates. The daemon
	// generates the Envoy bootstrap again on every start, also
	// without this removal.
	_, err = d.shell(ctx, "sudo", "rm", "-rf", "/var/lib/terrarium/terrarium")
	if err != nil {
		slog.DebugContext(ctx, "removing generated configs", slog.String("error", err.Error()))
	}

	// Flush conntrack entries so stale NAT/DNAT state from the
	// previous test does not affect connection routing.
	_, err = d.shell(ctx, "sudo", "conntrack", "-F")
	if err != nil {
		slog.DebugContext(ctx, "flushing conntrack", slog.String("error", err.Error()))
	}

	// Reload nftables service to restore the guard table and
	// boot-time terrarium table. Tests that flush or delete tables
	// (e.g. vm-guard-table) leave the nftables state dirty; reload
	// ensures a known-good baseline before the daemon replaces the
	// terrarium table with policy rules.
	_, err = d.shell(ctx, "sudo", "systemctl", "reload", "nftables")
	if err != nil {
		slog.DebugContext(ctx, "reloading nftables", slog.String("error", err.Error()))
	}

	_, err = d.shell(ctx, "sudo", "systemctl", "restart", terrariumName)
	if err != nil {
		return fmt.Errorf("systemctl restart: %w", err)
	}

	// Poll for active status, respecting both a 30-second wall-clock
	// deadline and the caller's context (e.g. per-test timeout).
	pollCtx, pollCancel := context.WithTimeout(ctx, 30*time.Second)
	defer pollCancel()

	for pollCtx.Err() == nil {
		out, err := d.shell(pollCtx, "systemctl", "is-active", terrariumName)
		if err == nil && strings.TrimSpace(out) == "active" {
			// Restart nscd (nsncd) after the daemon is active so
			// stale DNS failures from a previous daemon run do not
			// persist. The nsncd daemon proxies NSS lookups over a
			// Unix socket; restarting it clears any in-flight failures.
			_, nscdErr := d.shell(ctx, "sudo", "systemctl", "restart", "nscd")
			if nscdErr != nil {
				slog.DebugContext(ctx, "restarting nscd", slog.String("error", nscdErr.Error()))
			}

			return nil
		}

		time.Sleep(500 * time.Millisecond)
	}

	return fmt.Errorf("terrarium daemon did not become active within 30s")
}

// reloadDaemon signals the terrarium daemon to reload its configuration
// via `systemctl reload` and restarts nscd to clear stale DNS state.
// The ExecReload of the unit runs `terrarium daemon reload`, so the
// reload makes the same checks as [driver.reloadDaemonViaCli]. The
// returned error does not carry the exit code or the stderr of that
// command.
func (d *driver) reloadDaemon(ctx context.Context) error {
	_, err := d.shell(ctx, "sudo", "systemctl", "reload", terrariumName)
	if err != nil {
		return fmt.Errorf("systemctl reload: %w", err)
	}

	// Verify the daemon is still active after reload, respecting both
	// a 10-second wall-clock deadline and the caller's context.
	pollCtx, pollCancel := context.WithTimeout(ctx, 10*time.Second)
	defer pollCancel()

	for pollCtx.Err() == nil {
		out, err := d.shell(pollCtx, "systemctl", "is-active", terrariumName)
		if err == nil && strings.TrimSpace(out) == "active" {
			// Restart nscd so stale DNS failures from the previous
			// config do not persist.
			_, nscdErr := d.shell(ctx, "sudo", "systemctl", "restart", "nscd")
			if nscdErr != nil {
				slog.DebugContext(ctx, "restarting nscd", slog.String("error", nscdErr.Error()))
			}

			return nil
		}

		time.Sleep(500 * time.Millisecond)
	}

	return fmt.Errorf("terrarium daemon did not become active within 10s after reload")
}

// stopDaemon stops the terrarium daemon.
func (d *driver) stopDaemon(ctx context.Context) error {
	_, err := d.shell(ctx, "sudo", "systemctl", "stop", terrariumName)
	return err
}

// terrariumName is the terrarium binary and systemd unit name used by
// the driver for both `terrarium` CLI invocations and `systemctl`
// service control inside the lima VM.
const terrariumName = "terrarium"

// VMTerrariumConfigPath is the canonical mutable terrarium config
// path inside the lima VM. The systemd unit and the testrunner
// driver both reference this so `sudo terrarium ...` invocations
// pick up the same YAML the daemon was started with.
const VMTerrariumConfigPath = "/var/lib/terrarium/config.yaml"

// VMTerrariumStatsDB is the canonical SQLite event store path inside
// the lima VM. Tests pass it explicitly so `terrarium stats` does
// not have to consult the YAML to discover it.
const VMTerrariumStatsDB = "/var/lib/terrarium/stats.db"

// reloadDaemonViaCli runs `sudo terrarium daemon reload` inside the
// VM and returns its exit code along with captured stdout and stderr.
// [driver.reloadDaemon] runs the same command through
// `systemctl reload`, which hides the exit code and the stderr of the
// command. Tests that assert on either one call this method.
//
// The CLI returns after the daemon finished the reload. On success
// the daemon runs the new config. On failure the CLI returns a
// non-zero exit code and prints a message on stderr. The message
// describes what stopped the reload, such as invalid YAML, a missing
// PID file, a dead daemon, a config that the daemon rejected, or a
// reload that ended the daemon.
func (d *driver) reloadDaemonViaCli(ctx context.Context) (int, string, string, error) {
	return d.runTerrarium(ctx, "daemon", "reload")
}

// runTerrarium executes a `sudo terrarium <args>` invocation inside
// the VM and returns its exit code, captured stdout, and captured
// stderr. The driver injects `--config <VMTerrariumConfigPath>` as a
// persistent root flag so the CLI does not resolve usr.ConfigPath
// against `/root/.config/...` (sudo scrubs HOME / XDG_CONFIG_HOME by
// default, so without this flag every `terrarium status` and
// `terrarium daemon reload` reads a non-existent path).
//
// Stdout and stderr are kept separate so callers can parse JSON or
// regex against stdout without a slog line on stderr breaking the
// match. The returned err is non-nil only on non-exec failures (limactl
// missing, context canceled); a non-zero terrarium exit is reported via
// the returned exitCode, not err.
func (d *driver) runTerrarium(ctx context.Context, args ...string) (int, string, string, error) {
	full := append([]string{"sudo", terrariumName, "--config", VMTerrariumConfigPath}, args...)
	cmd := d.command(ctx, append([]string{"shell", d.vmName, "--"}, full...)...)

	var stdoutBuf, stderrBuf strings.Builder

	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	runErr := cmd.Run()

	stdout := stdoutBuf.String()
	stderr := stderrBuf.String()

	if runErr != nil {
		var exitErr *exec.ExitError

		if errors.As(runErr, &exitErr) {
			return exitErr.ExitCode(), stdout, stderr, nil
		}

		return -1, stdout, stderr, runErr
	}

	return 0, stdout, stderr, nil
}

// assertion is an alias for the shared JSON shape in [testspec]. The
// canonical definition lives there; aliasing keeps builder signatures
// terse while guaranteeing the driver and testrunner cannot drift.
type assertion = testspec.Assertion

// daemonSpec is the JSON test specification written to the VM for the
// testrunner to execute. Assertions run as a non-root user;
// RootAssertions run as root to test infrastructure-level behavior
// (nftables state, DNS proxy, process UIDs).
type daemonSpec struct {
	Assertions      []assertion `json:"assertions"`
	RootAssertions  []assertion `json:"rootAssertions"`
	DaemonMode      bool        `json:"daemonMode"`
	SkipDaemonCheck bool        `json:"skipDaemonCheck,omitempty"`
	Debug           bool        `json:"debug,omitempty"`
}

// writeSpec marshals the spec to JSON and writes it to /tmp/spec.json
// inside the VM.
func (d *driver) writeSpec(ctx context.Context, s daemonSpec) error {
	data, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("marshaling spec: %w", err)
	}

	return d.writeFile(ctx, "/tmp/spec.json", string(data))
}

// runTestrunner executes the testrunner inside the VM and returns
// its exit code and combined output.
func (d *driver) runTestrunner(ctx context.Context) (int, string, error) {
	cmd := d.command(ctx, "shell", d.vmName, "--", "sudo", "/usr/local/bin/testrunner", "--spec", "/tmp/spec.json")

	out, err := cmd.CombinedOutput()
	if err != nil {
		var exitErr *exec.ExitError

		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), string(out), nil
		}

		return -1, string(out), err
	}

	return 0, string(out), nil
}

// vmTest defines a single VM e2e test case. The test lifecycle is:
// start services, write config, run setup hook, restart daemon, run
// assertions, run verify hook, run teardown hook, stop services.
// A step that ends the test skips the later steps up to the teardown
// hook. The teardown hook runs only after the config write succeeded.
type vmTest struct {
	// Runs after services start but before the daemon restarts.
	// Used for tests that need custom pre-conditions.
	setup func(ctx context.Context, d *driver) error

	// Runs after testrunner assertions complete. It receives
	// the per-test timeout context and testing.T so it can call
	// driver methods and assert results directly -- used for tests
	// that need to run commands inside ephemeral containers or other
	// actions the testrunner spec cannot express.
	verify func(ctx context.Context, t *testing.T, d *driver)

	// Removes the state that the case leaves in the VM, such as the
	// state that the setup hook creates. It runs as a cleanup function
	// of the test, which the lifecycle registers before the setup
	// hook runs. So it also runs after a step that ends the test,
	// such as a setup hook that returns an error. It receives the
	// context of [onCleanup], which the per-test timeout does not
	// cancel. A step that checks the daemon belongs in verify instead.
	teardown func(ctx context.Context, d *driver) error

	// Identifies the test in output and --test filtering.
	name string

	// The terrarium YAML config written to the VM.
	config string

	// Assertions that run as a non-root user inside the VM.
	assertions []assertion

	// Assertions that run as root inside the VM.
	rootAssertions []assertion

	// The nginx/socat targets started on the VM host. Each remote
	// target runs on the remote host of [remoteHostScript] instead.
	services []serviceSpec

	// The nginx targets started as bridge-networked containers with
	// fixed IPs.
	containerServices []serviceSpec

	// Assertions that run from ephemeral bridge-networked containers
	// to test intercepted container traffic.
	containerAssertions []assertion
}

// tailLogs fetches recent terrarium daemon and sub-process logs for
// debugging. It collects the systemd journal (daemon + DNS proxy
// stderr), the on-disk Envoy and DNS log files, the active nftables
// ruleset, and kernel log entries from nftables LOG targets.
func (d *driver) tailLogs(ctx context.Context) string {
	// Per-command timeout so one hung log source does not consume the
	// entire cleanup budget. 15 seconds accounts for limactl shell
	// SSH overhead on a loaded VM.
	const perCmd = 15 * time.Second

	var buf strings.Builder

	cmdCtx, cancel := context.WithTimeout(ctx, perCmd)
	journal, err := d.shell(cmdCtx, "sudo", "journalctl", "-u", terrariumName, "-n", "50", "--no-pager")

	cancel()

	if err != nil {
		slog.DebugContext(ctx, "fetching journal", slog.String("error", err.Error()))
	}

	if journal != "" {
		buf.WriteString("  --- terrarium journal ---\n")
		buf.WriteString(journal)
		buf.WriteString("\n")
	}

	logFiles := []struct {
		label string
		path  string
	}{
		{"envoy log", "/var/lib/terrarium/envoy.log"},
		{"dns log", "/var/lib/terrarium/dns.log"},
	}

	for _, logFile := range logFiles {
		cmdCtx, cancel := context.WithTimeout(ctx, perCmd)
		content, err := d.shell(cmdCtx, "sudo", "cat", logFile.path)

		cancel()

		switch {
		case err != nil:
			fmt.Fprintf(&buf, "  --- %s (not found) ---\n", logFile.label)
		case content == "":
			fmt.Fprintf(&buf, "  --- %s (empty) ---\n", logFile.label)
		default:
			lines := strings.Split(content, "\n")
			if len(lines) > 50 {
				lines = lines[len(lines)-50:]
			}

			fmt.Fprintf(&buf, "  --- %s ---\n%s\n", logFile.label, strings.Join(lines, "\n"))
		}
	}

	// Dump the nftables ruleset for firewall debugging.
	cmdCtx, cancel = context.WithTimeout(ctx, perCmd)
	nft, err := d.shell(cmdCtx, "sudo", "nft", "list", "ruleset")

	cancel()

	if err != nil {
		slog.DebugContext(ctx, "fetching nftables ruleset", slog.String("error", err.Error()))
	}

	if nft != "" {
		buf.WriteString("  --- nftables ruleset ---\n")
		buf.WriteString(nft)
		buf.WriteString("\n")
	}

	// Kernel log entries from nftables LOG targets (TERRARIUM_* prefixed).
	cmdCtx, cancel = context.WithTimeout(ctx, perCmd)
	klog, err := d.shell(cmdCtx, "sudo", "dmesg", "--time-format=reltime", "-l", "warn")

	cancel()

	if err != nil {
		slog.DebugContext(ctx, "fetching dmesg", slog.String("error", err.Error()))
	}

	if klog != "" {
		var filtered []string

		for line := range strings.SplitSeq(klog, "\n") {
			if strings.Contains(line, "TERRARIUM_") {
				filtered = append(filtered, line)
			}
		}

		if len(filtered) > 0 {
			if len(filtered) > 50 {
				filtered = filtered[len(filtered)-50:]
			}

			buf.WriteString("  --- firewall log ---\n")
			buf.WriteString(strings.Join(filtered, "\n"))
			buf.WriteString("\n")
		}
	}

	// Connection tracking state for NAT/DNAT debugging.
	cmdCtx, cancel = context.WithTimeout(ctx, perCmd)
	conntrack, err := d.shell(cmdCtx, "sudo", "conntrack", "-L")

	cancel()

	if err != nil {
		slog.DebugContext(ctx, "fetching conntrack", slog.String("error", err.Error()))
	}

	if conntrack != "" {
		lines := strings.Split(conntrack, "\n")
		if len(lines) > 50 {
			lines = lines[len(lines)-50:]
		}

		buf.WriteString("  --- conntrack ---\n")
		buf.WriteString(strings.Join(lines, "\n"))
		buf.WriteString("\n")
	}

	// DNS configuration.
	cmdCtx, cancel = context.WithTimeout(ctx, perCmd)
	resolvConf, err := d.shell(cmdCtx, "cat", "/etc/resolv.conf")

	cancel()

	if err != nil {
		slog.DebugContext(ctx, "fetching resolv.conf", slog.String("error", err.Error()))
	}

	if resolvConf != "" {
		buf.WriteString("  --- resolv.conf ---\n")
		buf.WriteString(resolvConf)
		buf.WriteString("\n")
	}

	// Listening sockets.
	cmdCtx, cancel = context.WithTimeout(ctx, perCmd)
	ss, err := d.shell(cmdCtx, "ss", "-tlnp")

	cancel()

	if err != nil {
		slog.DebugContext(ctx, "fetching ss", slog.String("error", err.Error()))
	}

	if ss != "" {
		buf.WriteString("  --- ss -tlnp ---\n")
		buf.WriteString(ss)
		buf.WriteString("\n")
	}

	// Container logs for debugging container test failures.
	cmdCtx, cancel = context.WithTimeout(ctx, perCmd)
	ctList, err := d.shell(cmdCtx, "sudo", "nerdctl", "ps", "-aq")

	cancel()

	if err == nil && ctList != "" {
		for id := range strings.FieldsSeq(ctList) {
			cmdCtx, cancel := context.WithTimeout(ctx, perCmd)
			ctLogs, err := d.shell(cmdCtx, "sudo", "nerdctl", "logs", "--tail", "20", id)

			cancel()

			if err != nil {
				continue
			}

			if ctLogs != "" {
				fmt.Fprintf(&buf, "  --- container %s logs ---\n%s\n", id, ctLogs)
			}
		}
	}

	return buf.String()
}

// startContainerService generates TLS certs, writes an nginx config,
// and starts a named container with a fixed IP on the bridge network.
func (d *driver) startContainerService(ctx context.Context, svc serviceSpec) error {
	tag := sanitizeHostname(svc.hostname)
	certPath := fmt.Sprintf("/tmp/nginx-%s-cert.pem", tag)
	keyPath := fmt.Sprintf("/tmp/nginx-%s-key.pem", tag)
	csrPath := fmt.Sprintf("/tmp/nginx-%s-csr.pem", tag)
	extPath := fmt.Sprintf("/tmp/nginx-%s-ext.cnf", tag)
	confPath := fmt.Sprintf("/tmp/nginx-%s.conf", tag)

	// Generate a TLS cert signed by the test CA.
	_, err := d.shell(ctx, "sudo", "sh", "-c", fmt.Sprintf(
		`openssl req -newkey rsa:2048 -keyout %s `+
			`-out %s -nodes -subj "/CN=%s" 2>/dev/null && `+
			`echo "subjectAltName=DNS:%s" > %s && `+
			`openssl x509 -req -in %s `+
			`-CA /tmp/test-ca.pem -CAkey /tmp/test-ca-key.pem `+
			`-CAcreateserial -out %s -days 1 `+
			`-extfile %s 2>/dev/null`,
		keyPath, csrPath, svc.hostname, svc.hostname, extPath,
		csrPath, certPath, extPath))
	if err != nil {
		return fmt.Errorf("generating TLS cert: %w", err)
	}

	// Write nginx config wrapped in required top-level directives.
	// The container volume-mounts certs to /tmp/nginx-cert.pem and
	// /tmp/nginx-key.pem, matching the paths in the config templates.
	fullConf := "error_log /dev/null;\nevents {}\nhttp {\naccess_log /dev/null;\n" + svc.nginxConf + "\n}\n"
	err = d.writeFile(ctx, confPath, fullConf)
	if err != nil {
		return fmt.Errorf("writing nginx config: %w", err)
	}

	// Remove any stale container with this name from a previous test
	// run whose cleanup may not have completed yet.
	_, err = d.shell(ctx, "sudo", "nerdctl", "rm", "-f", svc.hostname)
	if err != nil {
		slog.DebugContext(ctx, "removing stale container", slog.String("error", err.Error()))
	}

	// Start the container with host networking so it listens on
	// the VM's IP. Host networking avoids br_netfilter issues where
	// NAT REDIRECT fails for bridge subnet destinations.
	_, err = d.shell(ctx, "sudo", "nerdctl", "run", "-d",
		"--name", svc.hostname,
		"--network", "host",
		"-v", certPath+":/tmp/nginx-cert.pem:ro",
		"-v", keyPath+":/tmp/nginx-key.pem:ro",
		"-v", confPath+":/etc/nginx/nginx.conf:ro",
		"terrarium-test:latest",
		"nginx", "-c", "/etc/nginx/nginx.conf", "-g", "daemon off;")
	if err != nil {
		return fmt.Errorf("starting container %s: %w", svc.hostname, err)
	}

	return nil
}

// runInBridgeContainer runs a command inside an ephemeral
// bridge-networked container with the given DNS server and returns
// the combined output. The container is removed after the command
// completes.
func (d *driver) runInBridgeContainer(ctx context.Context, dns string, args ...string) (string, error) {
	cmdArgs := []string{
		"sudo", "nerdctl", "run", "--rm",
		"--network", "bridge",
		"--dns", dns,
		"terrarium-test:latest",
	}
	cmdArgs = append(cmdArgs, args...)

	return d.shell(ctx, cmdArgs...)
}

// removeContainerOnCleanup registers a cleanup function of t that
// removes the container name from the VM. A verify hook calls it for
// a container that the hook starts itself, so that the container does
// not run during the later cases.
func (d *driver) removeContainerOnCleanup(t *testing.T, name string) {
	t.Helper()

	onCleanup(t, func(ctx context.Context) {
		_, err := d.shell(ctx, "sudo", "nerdctl", "rm", "-f", name)
		if err != nil {
			t.Logf("cleanup: removing %s container: %v", name, err)
		}
	})
}

// verifyStep returns a verify hook that runs step and ends the test
// when step returns an error.
func verifyStep(step func(ctx context.Context, d *driver) error) func(context.Context, *testing.T, *driver) {
	return func(ctx context.Context, t *testing.T, d *driver) {
		t.Helper()

		err := step(ctx, d)
		require.NoError(t, err, "custom verify")
	}
}

// stopContainerServices kills and removes all test containers.
func (d *driver) stopContainerServices(ctx context.Context) {
	_, err := d.shell(ctx, "sudo", "sh", "-c",
		`nerdctl rm -f $(nerdctl ps -aq) 2>/dev/null || true`)
	if err != nil {
		slog.DebugContext(ctx, "stopping containers", slog.String("error", err.Error()))
	}
}

// setupContainerDNS writes dnsmasq host entries mapping all service
// hostnames to the VM's IP. Container services run with host
// networking so they listen on the VM's IP alongside VM services. The
// hostname of each remote service maps to the address of the remote
// host that the service names instead.
func (d *driver) setupContainerDNS(ctx context.Context, vmServices, containerServices []serviceSpec) error {
	var lines []string

	for _, svc := range vmServices {
		lines = append(lines, fmt.Sprintf("%s %s", d.serviceAddress(svc), svc.hostname))
	}

	for _, svc := range containerServices {
		lines = append(lines, fmt.Sprintf("%s %s", d.ip, svc.hostname))
	}

	if len(lines) == 0 {
		return nil
	}

	content := strings.Join(lines, "\n") + "\n"

	err := d.writeFile(ctx, "/etc/dnsmasq-hosts", content)
	if err != nil {
		return fmt.Errorf("writing dnsmasq-hosts: %w", err)
	}

	_, err = d.shell(ctx, "sudo", "systemctl", "reload", "dnsmasq")
	if err != nil {
		_, err = d.shell(ctx, "sudo", "systemctl", "restart", "dnsmasq")
		if err != nil {
			return fmt.Errorf("reloading dnsmasq: %w", err)
		}
	}

	return nil
}
