//go:build linux

package main

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/accesslog"
	"go.jacobcolvin.com/terrarium/certs"
	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/dnscache"
	"go.jacobcolvin.com/terrarium/dnstest"
	"go.jacobcolvin.com/terrarium/eventstore"
	"go.jacobcolvin.com/terrarium/firewall"
)

// requireUDPPortReleased fails the test unless the UDP address addr
// can be bound again within a few seconds.
//
// The bind can fail for a moment after the owner closes its socket. A
// parallel test that starts a child process copies every open
// descriptor into the child at fork. The copy keeps the port bound
// until the child calls exec. SO_REUSEADDR does not help, because the
// kernel honors it for UDP only when both sockets set it.
func requireUDPPortReleased(t *testing.T, addr string) {
	t.Helper()

	lc := net.ListenConfig{}

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		ln, err := lc.ListenPacket(t.Context(), "udp", addr)
		if !assert.NoError(c, err) {
			return
		}

		assert.NoError(c, ln.Close())
	}, 5*time.Second, 10*time.Millisecond)
}

func TestParseUpstreamDNS(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		resolvConf string
		want       string
	}{
		"standard": {
			resolvConf: "nameserver 8.8.8.8\nnameserver 8.8.4.4\n",
			want:       "8.8.8.8",
		},
		"multiple nameservers": {
			resolvConf: "search example.com\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n",
			want:       "1.1.1.1",
		},
		"skip ipv6 loopback": {
			resolvConf: "nameserver ::1\nnameserver 8.8.8.8\n",
			want:       "8.8.8.8",
		},
		"ipv6 non-loopback": {
			resolvConf: "nameserver 2001:4860:4860::8888\n",
			want:       "2001:4860:4860::8888",
		},
		"skip loopback": {
			resolvConf: "nameserver 127.0.0.1\nnameserver ::1\nnameserver 127.0.0.53\n",
			want:       "127.0.0.53",
		},
		"all loopback": {
			resolvConf: "nameserver 127.0.0.1\nnameserver ::1\n",
		},
		"empty": {
			resolvConf: "search example.com\n",
		},
		"comments and whitespace": {
			resolvConf: "# comment\n  nameserver  10.0.0.1  \n",
			want:       "10.0.0.1",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, ParseUpstreamDNS(tt.resolvConf))
		})
	}
}

// TestUserCommandResult names each test case after the way that the
// user command ends. Each case runs its script in a shell and passes
// the error from the wait to userCommandResult.
func TestUserCommandResult(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		script string
		// want is the code of the [*ExitError], or 0 for a nil result.
		want int
	}{
		"exits with status 0": {
			script: "exit 0",
			want:   0,
		},
		"exits with status 42": {
			script: "exit 42",
			want:   42,
		},
		// A shell exits with this status after SIGKILL ends one of
		// its own commands, so the code matches the SIGKILL case.
		"exits with status 137": {
			script: "exit 137",
			want:   137,
		},
		"ends on SIGKILL": {
			script: "kill -KILL $$",
			want:   137,
		},
		"ends on SIGTERM": {
			script: "kill -TERM $$",
			want:   143,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cmd := exec.CommandContext(t.Context(), "sh", "-c", tt.script)

			err := userCommandResult(t.Context(), cmd.Run())
			if tt.want == 0 {
				require.NoError(t, err)

				return
			}

			var exitErr *ExitError

			require.ErrorAs(t, err, &exitErr)
			assert.Equal(t, tt.want, exitErr.Code)
		})
	}
}

// TestUserCommandResultLogsSignal checks that userCommandResult logs
// a warning only for a user command that a signal ends. It replaces
// the default logger, which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestUserCommandResultLogsSignal(t *testing.T) {
	const msg = "user command ended on a signal"

	tests := map[string]struct {
		script string
		// want is the signal attribute of the warning, or empty
		// when userCommandResult must log no warning.
		want string
	}{
		"exits with status 0": {
			script: "exit 0",
		},
		"exits with status 42": {
			script: "exit 42",
		},
		// A shell exits with this status after a signal ends one of
		// its own commands.
		"exits with status 137": {
			script: "exit 137",
		},
		"ends on SIGKILL": {
			script: "kill -KILL $$",
			want:   "signal=killed",
		},
		"ends on SIGTERM": {
			script: "kill -TERM $$",
			want:   "signal=terminated",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)

			cmd := exec.CommandContext(t.Context(), "sh", "-c", tt.script)

			//nolint:errcheck // TestUserCommandResult checks the result.
			userCommandResult(t.Context(), cmd.Run())

			if tt.want == "" {
				assert.NotContains(t, logs.String(), msg)

				return
			}

			assert.Contains(t, logs.String(), "level=WARN")
			assert.Contains(t, logs.String(), msg)
			assert.Contains(t, logs.String(), tt.want)
		})
	}
}

// TestEndingSignal names each test case after the way that the
// process ends. Each case runs its script in a shell and passes the
// error from the wait to endingSignal.
func TestEndingSignal(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		script string
		// want is the signal that ended the process, or 0 for a
		// process that exited on its own.
		want syscall.Signal
	}{
		"exits with status 42": {
			script: "exit 42",
		},
		// A shell exits with this status after a signal ends one of
		// its own commands.
		"exits with status 137": {
			script: "exit 137",
		},
		"ends on SIGKILL": {
			script: "kill -KILL $$",
			want:   syscall.SIGKILL,
		},
		"ends on SIGTERM": {
			script: "kill -TERM $$",
			want:   syscall.SIGTERM,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cmd := exec.CommandContext(t.Context(), "sh", "-c", tt.script)

			var exitErr *exec.ExitError

			require.ErrorAs(t, cmd.Run(), &exitErr)

			got, ok := endingSignal(exitErr)
			assert.Equal(t, tt.want != 0, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestUserCommandResultWaitError(t *testing.T) {
	t.Parallel()

	waitErr := errors.New("no child processes")

	err := userCommandResult(t.Context(), waitErr)
	require.ErrorIs(t, err, waitErr)
	require.ErrorContains(t, err, "waiting for user command")

	var exitErr *ExitError

	assert.NotErrorAs(t, err, &exitErr)
}

func TestDNSProxyShutdownOnInitFailure(t *testing.T) {
	t.Parallel()

	// Start a mock upstream DNS server.
	upstream := dnstest.StartServer(t, "1.2.3.4")

	cfg := &config.Config{
		Egress: egressRules(config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
		}),
	}

	// Start the DNS proxy (simulates the Init step that succeeds).
	proxy := dnstest.StartProxy(t, cfg, upstream)

	// Verify the proxy is serving queries.
	client := &dns.Client{Net: "udp"}
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)

	resp, _, err := client.Exchange(msg, proxy.Addr)
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)

	// Simulate Init failure cleanup: shut down the DNS proxy (what
	// the defer in Init does on error return).
	require.NoError(t, proxy.Shutdown())

	// Verify that Shutdown released the port.
	requireUDPPortReleased(t, proxy.Addr)
}

func TestShutdownOrder(t *testing.T) {
	t.Parallel()

	// Start a mock upstream DNS server and a DNS proxy.
	upstream := dnstest.StartServer(t, "1.2.3.4")

	cfg := &config.Config{
		Egress: egressRules(config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
		}),
	}

	proxy := dnstest.StartProxy(t, cfg, upstream)

	// Start a long-running subprocess to simulate Envoy.
	envoyCmd := exec.CommandContext(t.Context(), "sleep", "60")

	envoyProc, err := startEnvoyProcess(t.Context(), envoyCmd)
	require.NoError(t, err)

	// Verify DNS proxy is serving before shutdown.
	client := &dns.Client{Net: "udp"}
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)

	resp, _, err := client.Exchange(msg, proxy.Addr)
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)

	// DNS should still be resolvable while Envoy is draining.
	// We verify this by checking that after shutdown returns,
	// the Envoy process has already exited (was waited on) and
	// the DNS proxy port is released.
	shutdown(t.Context(), &infra{
		envoyProc:    envoyProc,
		dnsProxy:     proxy,
		drainTimeout: config.DefaultEnvoyDrainTimeout,
	})

	// Envoy process should have been terminated and waited on.
	assert.NotNil(t, envoyCmd.ProcessState, "envoy process should have been waited on")

	// The shutdown must release the DNS proxy port.
	requireUDPPortReleased(t, proxy.Addr)
}

// tableDeletes is a [firewall.Conn] that records the name of each
// table that a caller deletes. It does not send a message to the
// kernel.
type tableDeletes struct {
	names []string
}

func (c *tableDeletes) AddTable(t *nftables.Table) *nftables.Table { return t }

func (c *tableDeletes) AddChain(ch *nftables.Chain) *nftables.Chain { return ch }

func (c *tableDeletes) AddRule(r *nftables.Rule) *nftables.Rule { return r }

func (c *tableDeletes) AddSet(*nftables.Set, []nftables.SetElement) error { return nil }

func (c *tableDeletes) DelTable(t *nftables.Table) { c.names = append(c.names, t.Name) }

func (c *tableDeletes) Flush() error { return nil }

// storeInstance returns the one instance that the stats database at
// dbPath holds.
func storeInstance(t *testing.T, dbPath string) eventstore.Instance {
	t.Helper()

	r, err := eventstore.OpenReader(t.Context(), dbPath)
	require.NoError(t, err)

	defer func() { assert.NoError(t, r.Close()) }()

	instances, err := r.Instances(t.Context())
	require.NoError(t, err)
	require.Len(t, instances, 1)

	return instances[0]
}

// TestSignalReady checks the ready file of a start of init or of the
// daemon, and the cleanup of a start that cannot create the file.
// [setupInfrastructure] does not return its infra after that error.
// So the Envoy and the DNS proxy of the start must not keep running,
// and the firewall tables must not stay. The event store must close
// with the policy snapshot that the start queued.
func TestSignalReady(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// Ready returns the path of the ready file inside dir. An
		// empty path means that the start has no ready file.
		ready func(dir string) string

		// The message of the expected error. Empty means that the
		// start succeeds.
		err string
	}{
		"no ready file": {
			ready: func(string) string { return "" },
		},
		"ready file created": {
			ready: func(dir string) string { return filepath.Join(dir, "ready") },
		},
		"ready file not created": {
			// The directory of the file does not exist.
			ready: func(dir string) string { return filepath.Join(dir, "missing", "ready") },
			err:   "creating ready file",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			dbPath := filepath.Join(dir, "stats.db")
			readyFile := tt.ready(dir)

			cfg := &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}),
			}

			store, err := eventstore.Open(t.Context(), dbPath)
			require.NoError(t, err)

			conn := &tableDeletes{}

			inf := &infra{
				envoyProc:    startEnvoyStub(t, false),
				dnsProxy:     dnstest.StartProxy(t, cfg, dnstest.StartServer(t, "1.2.3.4")),
				eventStore:   store,
				conn:         conn,
				drainTimeout: 30 * time.Second,
			}

			// The start queues the snapshot before the ready file.
			recordPolicySnapshot(t.Context(), store, cfg, filepath.Join(dir, "config.yaml"))

			err = signalReady(t.Context(), readyFile, inf)

			if tt.err == "" {
				require.NoError(t, err)

				if readyFile != "" {
					assert.FileExists(t, readyFile)
				}

				// The caller owns the infra, and every part still
				// runs.
				assert.False(t, envoyExited(inf.envoyProc), "envoy must keep running")
				assert.Empty(t, conn.names, "the firewall tables must stay")
				assert.Zero(t, storeInstance(t, dbPath).EndedAt, "the event store must stay open")

				shutdown(t.Context(), inf)

				return
			}

			require.ErrorContains(t, err, tt.err)
			assert.NoFileExists(t, readyFile)

			assert.True(t, envoyExited(inf.envoyProc), "envoy must not keep running")
			requireUDPPortReleased(t, inf.dnsProxy.Addr)
			assert.Contains(t, conn.names, firewall.TableName, "the firewall tables must not stay")

			// Close writes the queued snapshot and the end of the
			// instance.
			assert.NotZero(t, storeInstance(t, dbPath).EndedAt, "the event store must close")
			assert.Len(t, policySnapshots(t, dbPath), 1)
		})
	}
}

// TestInfraFlushWaitFor checks the time that an infra keeps an Envoy
// running for its last events. The wait is zero only for an infra
// without an access log server, whose Envoy does not send events.
//
// With a server, the infra must wait for every config. A reload keeps
// the access loggers and the socket of the start, even for a config
// that disables stats or names another socket.
func TestInfraFlushWaitFor(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		stats *config.Stats
		// noServer is true for an infra without an access log server.
		noServer     bool
		drainTimeout time.Duration
		want         time.Duration
	}{
		"default flush interval": {
			stats:        &config.Stats{Enabled: true},
			drainTimeout: 5 * time.Second,
			want:         time.Second + accessLogFlushMargin,
		},
		"flush interval of the config": {
			stats:        &config.Stats{Enabled: true, FlushIntervalMs: 100},
			drainTimeout: 5 * time.Second,
			want:         100*time.Millisecond + accessLogFlushMargin,
		},
		"flush interval longer than the drain timeout": {
			stats:        &config.Stats{Enabled: true, FlushIntervalMs: 60_000},
			drainTimeout: 5 * time.Second,
			want:         5 * time.Second,
		},
		"config names the socket of the server": {
			stats:        &config.Stats{Enabled: true, Socket: config.DefaultStatsSocket},
			drainTimeout: 5 * time.Second,
			want:         time.Second + accessLogFlushMargin,
		},
		"no access log server": {
			stats:        &config.Stats{Enabled: true},
			noServer:     true,
			drainTimeout: 5 * time.Second,
		},
		"config without a stats block": {
			drainTimeout: 5 * time.Second,
			want:         time.Second + accessLogFlushMargin,
		},
		"config disables stats": {
			stats:        &config.Stats{FlushIntervalMs: 100},
			drainTimeout: 5 * time.Second,
			want:         100*time.Millisecond + accessLogFlushMargin,
		},
		"config names another socket": {
			stats:        &config.Stats{Enabled: true, Socket: "/run/terrarium/other.sock"},
			drainTimeout: 5 * time.Second,
			want:         time.Second + accessLogFlushMargin,
		},
		"config disables stats without an access log server": {
			stats:        &config.Stats{FlushIntervalMs: 100},
			noServer:     true,
			drainTimeout: 5 * time.Second,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// The process started with stats enabled and with the
			// default socket.
			inf := &infra{
				boundStats: boundStats{enabled: true, socket: config.DefaultStatsSocket},
			}

			if !tt.noServer {
				inf.accessLog = &accesslog.Server{}
			}

			cfg := &config.Config{Stats: tt.stats}

			assert.Equal(t, tt.want, inf.flushWaitFor(cfg, tt.drainTimeout))
		})
	}
}

// TestEnvoyStopsAfterFlushWait checks the stop of Envoy at an init
// exit and at a daemon stop. Each stop must come after the flush wait
// of the infra. Envoy sends its buffered events only at the next flush
// of the access log, so an earlier stop loses them. A stop does not
// wait for an Envoy that has exited.
//
// [TestReplaceInfrastructureFlushWait] checks the wait of a reload.
func TestEnvoyStopsAfterFlushWait(t *testing.T) {
	t.Parallel()

	stops := map[string]func(t *testing.T, inf *infra){
		"init exit": func(t *testing.T, inf *infra) {
			t.Helper()

			shutdown(t.Context(), inf)
		},
		"daemon stop": func(t *testing.T, inf *infra) {
			t.Helper()

			daemonShutdown(t.Context(), inf)
		},
	}

	tests := map[string]struct {
		flushWait time.Duration
		// hasEnvoy is true when the infra names an Envoy.
		hasEnvoy bool
		// exited is true when that Envoy has exited before the stop.
		exited bool
	}{
		"envoy runs": {
			flushWait: 500 * time.Millisecond,
			hasEnvoy:  true,
		},
		"envoy has exited": {
			flushWait: 30 * time.Second,
			hasEnvoy:  true,
			exited:    true,
		},
		"no envoy": {
			flushWait: 30 * time.Second,
		},
	}

	for stopName, stop := range stops {
		for name, tt := range tests {
			t.Run(stopName+"/"+name, func(t *testing.T) {
				t.Parallel()

				inf := &infra{flushWait: tt.flushWait, drainTimeout: 30 * time.Second}

				// The channel receives the time at which Envoy exited.
				exitedAt := make(chan time.Time, 1)

				if tt.hasEnvoy {
					proc := startEnvoyStub(t, false)
					inf.envoyProc = proc

					if tt.exited {
						stopEnvoy(t.Context(), proc, 30*time.Second)
					}

					go func() {
						<-proc.exited

						exitedAt <- time.Now()
					}()
				}

				begin := time.Now()

				stop(t, inf)

				if !tt.hasEnvoy || tt.exited {
					assert.Less(t, time.Since(begin), tt.flushWait/2,
						"the stop must not wait for an envoy that does not run")

					return
				}

				// Envoy exits when the stop signals it, which the stop
				// must do only after the flush wait.
				assert.GreaterOrEqual(t, (<-exitedAt).Sub(begin), tt.flushWait,
					"envoy must run for the flush wait")
			})
		}
	}
}

// TestInitEnvoyArgs checks the Envoy arguments of init and of the
// daemon. The arguments must disable hot restart. Every process in the
// network namespace of an Envoy with hot restart can stop that Envoy.
// See [initEnvoyArgs].
func TestInitEnvoyArgs(t *testing.T) {
	t.Parallel()

	const (
		bootstrapPath = "/etc/terrarium/envoy.yaml"
		overlay       = "static_resources: {}\n"
		logPath       = "/var/log/envoy.log"
	)

	got := initEnvoyArgs(bootstrapPath, overlay, "info", logPath)

	assert.Equal(t, []string{
		"-c", bootstrapPath,
		"--config-yaml", overlay,
		"--log-level", "info",
		"--log-path", logPath,
		"--concurrency", "2",
		"--disable-hot-restart",
	}, got)
}

// TestGenerateStartConfigsGivesLeafKeysToEnvoy checks the leaf key
// that [generateStartConfigs] writes for a policy with an L7 rule on
// port 443. Init and the daemon run Envoy as the user of
// [firewall.UIDs], so that user must own the key, and no other user
// can read it. See [assertLeafKeyOwner] for the case of another user
// than the user of the test.
func TestGenerateStartConfigsGivesLeafKeysToEnvoy(t *testing.T) {
	t.Parallel()

	if certs.FindCABundle() == "" {
		t.Skip("no system CA bundle")
	}

	tests := map[string]struct {
		envoy uint32
	}{
		"user of the test": {envoy: ownUID(t)},
		"another user":     {envoy: ownUID(t) + 1},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := traversableTempDir(t)

			usr := config.NewUser()
			usr.ConfigPath = filepath.Join(dir, "config.yaml")
			usr.EnvoyConfigPath = filepath.Join(dir, "envoy", "envoy.yaml")
			usr.CADir = filepath.Join(dir, "ca")
			usr.CertsDir = filepath.Join(dir, "certs")

			require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(mitmPolicy), 0o600))

			_, err := generateStartConfigs(t.Context(), usr, firewall.UIDs{Envoy: tt.envoy})
			assertLeafKeyOwner(t, usr.CertsDir, tt.envoy, err, require.NoError)
		})
	}
}

// TestGenerateStartConfigsLogsItsOutput checks the line that
// [generateStartConfigs] logs before it calls [Generate]. The line
// must name the files that [Generate] writes. Init and the daemon
// apply the firewall rules in a later step, so the line must not say
// that the step generates them.
//
// The test replaces the default logger, which is incompatible with
// t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestGenerateStartConfigsLogsItsOutput(t *testing.T) {
	logs := captureLogs(t)

	dir := traversableTempDir(t)

	usr := config.NewUser()
	usr.ConfigPath = filepath.Join(dir, "config.yaml")
	usr.EnvoyConfigPath = filepath.Join(dir, "envoy", "envoy.yaml")
	usr.CADir = filepath.Join(dir, "ca")
	usr.CertsDir = filepath.Join(dir, "certs")

	// A policy without L7 rules does not need a system CA bundle.
	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: " + mitmDomain + "\n"
	require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(policy), 0o600))

	_, err := generateStartConfigs(t.Context(), usr, firewall.UIDs{Envoy: ownUID(t)})
	require.NoError(t, err)

	assert.Contains(t, logs.String(), "generating envoy bootstrap, roots file, and MITM certificates")
	assert.NotContains(t, logs.String(), "generating firewall")
}

// TestOpenStartAccessLog checks the bootstrap that a start of init or
// of the daemon leaves for Envoy after [openStartAccessLog]. The
// bootstrap must hold access loggers and the access log cluster only
// when the access log server of the start runs. Otherwise Envoy
// connects to a socket that no server binds.
//
// The server does not run when the event store did not open, and when
// the socket cannot bind. The start continues in both cases, so the
// call must not return an error.
func TestOpenStartAccessLog(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// noStore is true for a start whose event store did not open.
		noStore bool
		// badSocket is true for a socket path below a regular file,
		// which the server cannot bind.
		badSocket   bool
		statsOff    bool
		wantServer  bool
		wantLoggers bool
	}{
		"server starts": {
			wantServer:  true,
			wantLoggers: true,
		},
		"no event store": {
			noStore: true,
		},
		"socket that cannot bind": {
			badSocket: true,
		},
		"stats disabled": {
			statsOff: true,
			noStore:  true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			dir := traversableTempDir(t)

			socket := filepath.Join(shortTempDir(t), "accesslog.sock")
			if tt.badSocket {
				file := filepath.Join(dir, "file")
				require.NoError(t, os.WriteFile(file, nil, 0o600))

				socket = filepath.Join(file, "accesslog.sock")
			}

			dbPath := filepath.Join(dir, "stats.db")

			usr := config.NewUser()
			usr.ConfigPath = filepath.Join(dir, "config.yaml")
			usr.EnvoyConfigPath = filepath.Join(dir, "envoy", "envoy.yaml")
			usr.CADir = filepath.Join(dir, "ca")
			usr.CertsDir = filepath.Join(dir, "certs")

			require.NoError(t, os.WriteFile(usr.ConfigPath, []byte("stats:\n"+
				"  enabled: "+strconv.FormatBool(!tt.statsOff)+"\n"+
				"  path: "+dbPath+"\n"+
				"  socket: "+socket+"\n"+
				portPolicy), 0o600))

			gen, err := generateStartConfigs(ctx, usr, firewall.UIDs{Envoy: ownUID(t)})
			require.NoError(t, err)

			var store *eventstore.Store

			if !tt.noStore {
				store, err = eventstore.Open(ctx, dbPath)
				require.NoError(t, err)

				t.Cleanup(func() {
					assert.NoError(t, store.Close())
				})
			}

			srv, err := openStartAccessLog(ctx, usr, gen, store, ownUID(t))
			require.NoError(t, err)

			t.Cleanup(func() {
				shutdownAccessLog(context.WithoutCancel(ctx), srv)
			})

			assert.Equal(t, tt.wantServer, srv != nil)

			bootstrap, err := os.ReadFile(usr.EnvoyConfigPath)
			require.NoError(t, err)
			assert.Contains(t, string(bootstrap), mitmDomain, "the bootstrap must still hold the policy")

			if !tt.wantLoggers {
				assert.Empty(t, accessLogMarkersIn(t, usr.EnvoyConfigPath))

				return
			}

			assert.Equal(t, accessLogMarkers, accessLogMarkersIn(t, usr.EnvoyConfigPath))
			assert.Contains(t, string(bootstrap), "path: "+socket)
		})
	}
}

// TestOpenNflogWithoutEventStore replaces the default logger, which is
// incompatible with t.Parallel().
//
// A start whose event store did not open must not bind the nflog
// reader. Such a reader discards each entry that the kernel sends to
// its group, and the log rules name the group whenever a reader runs.
// The log rules of the start must therefore write to the kernel log,
// where the firewall log stays readable.
//
//nolint:paralleltest // see comment above.
func TestOpenNflogWithoutEventStore(t *testing.T) {
	const warning = "firewall log written to the kernel log and not recorded"

	tests := map[string]struct {
		cfg    *config.Config
		vmMode bool
		// wantWarn is true when the config asks for firewall events in
		// the store.
		wantWarn bool
	}{
		"init": {
			cfg:      reloadStatsConfig(true, true),
			wantWarn: true,
		},
		// A daemon that binds the group returns a reader, or an error
		// when the bind fails. This case therefore does not depend on
		// the privileges of the test process.
		"daemon": {
			cfg:      reloadStatsConfig(true, true),
			vmMode:   true,
			wantWarn: true,
		},
		"stats disabled": {
			cfg:    reloadStatsConfig(false, true),
			vmMode: true,
		},
		"firewall log disabled": {
			cfg:    reloadStatsConfig(true, false),
			vmMode: true,
		},
	}

	for name, tt := range tests {
		//nolint:paralleltest // the subtests share the default logger.
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)

			cache := dnscache.New()
			t.Cleanup(cache.Close)

			reader, cancel, err := openNflog(t.Context(), tt.cfg, nil, cache, tt.vmMode)

			t.Cleanup(func() {
				if cancel != nil {
					cancel()
				}

				if reader != nil {
					assert.NoError(t, reader.Close())
				}
			})

			require.NoError(t, err)
			assert.Nil(t, reader)
			assert.Nil(t, cancel)

			if tt.wantWarn {
				assert.Contains(t, logs.String(), "level=WARN")
				assert.Contains(t, logs.String(), warning)
			} else {
				assert.NotContains(t, logs.String(), warning)
			}

			rec := &logRecorder{}

			require.NoError(t, firewall.ApplyRules(t.Context(), rec, tt.cfg, firewall.UIDs{VMMode: tt.vmMode},
				firewallLogOptions(reader, tt.cfg.StatsFirewallNFLogGroup())...))

			if !tt.cfg.FirewallLoggingEnabled() {
				assert.Empty(t, rec.logs)

				return
			}

			require.NotEmpty(t, rec.logs)

			for _, l := range rec.logs {
				assert.Zero(t, l.Key&(1<<unix.NFTA_LOG_GROUP), "the log rule must write to the kernel log")
				assert.Zero(t, l.Group)
			}
		})
	}
}

// ownUID returns the ID of the user of the test process.
func ownUID(t *testing.T) uint32 {
	t.Helper()

	uid, err := parseUID(strconv.Itoa(os.Geteuid()))
	require.NoError(t, err)

	return uid
}

// assertLeafKeyOwner checks the leaf key of [mitmDomain] in certsDir
// after a call that generated the leaves for an Envoy with the user ID
// uid. The argument genErr is the error of that call.
//
// Only a process with the capability CAP_CHOWN can give a file to
// another user. When the call failed at the change of the owner, the
// test process lacks the capability, so the check requires that uid
// is another user and that the call did not leave a key file. In
// every other case, checkErr checks genErr, and the check requires
// that the user uid owns the key file and that only the owner can
// read it.
func assertLeafKeyOwner(
	t *testing.T,
	certsDir string,
	uid uint32,
	genErr error,
	checkErr require.ErrorAssertionFunc,
) {
	t.Helper()

	keyPath := filepath.Join(certsDir, mitmDomain, "key.pem")

	// The kernel returns EINVAL in a user namespace that does not map
	// the user.
	if errors.Is(genErr, syscall.EPERM) || errors.Is(genErr, syscall.EINVAL) {
		require.NotEqual(t, ownUID(t), uid, "the call must give the key to its own user: %v", genErr)

		_, err := os.Stat(keyPath)
		require.ErrorIs(t, err, fs.ErrNotExist)

		return
	}

	checkErr(t, genErr)

	info, err := os.Stat(keyPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, uid, stat.Uid)
}

// traversableTempDir returns a new directory for the test, as
// t.TempDir does. [ensurePathTraversable] adds the world-execute bit
// to each directory between the bootstrap and the root directory. A
// test that runs it must not change the modes of directories outside
// the temporary directories of the test. So traversableTempDir adds
// the bit to the directories that the testing package created for
// the test. It skips the test when a directory from [os.TempDir] up
// to the root directory lacks the bit.
func traversableTempDir(t *testing.T) string {
	t.Helper()

	tmp, err := filepath.EvalSymlinks(os.TempDir()) //nolint:usetesting // the parent of t.TempDir.
	require.NoError(t, err)

	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	for d := dir; d != tmp; d = filepath.Dir(d) {
		require.NotEqual(t, "/", d, "%s must be inside %s", dir, tmp)

		info, err := os.Stat(d)
		require.NoError(t, err)
		require.NoError(t, os.Chmod(d, info.Mode().Perm()|0o001))
	}

	for d := tmp; ; d = filepath.Dir(d) {
		info, err := os.Stat(d)
		require.NoError(t, err)

		if info.Mode().Perm()&0o001 == 0 {
			t.Skipf("%s is not world-traversable", d)
		}

		if d == "/" {
			break
		}
	}

	return dir
}

// TestSetupInfrastructureReplacesBootstrap checks that a start of init
// or of the daemon replaces the bootstrap that it finds. The test
// starts from a bootstrap as terrarium v0.7.0 generated it, which
// names the system CA bundle as the roots that verify upstream
// servers. The start installs the CA in that bundle. So the Envoy of
// such a bootstrap accepts an upstream server certificate that the CA
// signed. The bootstrap also comes from another config file than the
// config file of the start. The firewall and the DNS proxy of the
// start take their rules from that config file, so Envoy must not
// load the rules of another one.
//
// The test also checks that the start makes the directory of an
// existing bootstrap traversable for the user of Envoy.
//
// The CA directory of the user holds a directory in place of ca.pem.
// So the start returns an error at the install of the CA, which comes
// after the generation. The start therefore does not reach the steps
// that need root and nftables. The config file of the start has no
// L7 rules, so the generation does not read that CA directory.
func TestSetupInfrastructureReplacesBootstrap(t *testing.T) {
	t.Parallel()

	// setupInfrastructure reads /etc/resolv.conf before it generates
	// the configs. A hermetic build, such as the Nix sandbox, has no
	// such file.
	_, err := os.Stat("/etc/resolv.conf")
	if err != nil {
		t.Skip("no /etc/resolv.conf")
	}

	dir := traversableTempDir(t)

	usr := caInstallFailingUser(t)
	usr.ConfigPath = filepath.Join(dir, "config.yaml")
	usr.CertsDir = filepath.Join(dir, "certs")
	usr.EnvoyConfigPath = filepath.Join(dir, "envoy", "envoy.yaml")

	// The bootstrap names the bundle only, so the bundle can be empty.
	bundle := filepath.Join(dir, "bundle.pem")
	require.NoError(t, os.WriteFile(bundle, nil, 0o600))

	before, err := GenerateEnvoyFromConfig(t.Context(), parseProxyConfig(t, mitmPolicy), usr.CertsDir, bundle, false)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Dir(usr.EnvoyConfigPath), 0o755))
	require.NoError(t, os.WriteFile(usr.EnvoyConfigPath, []byte(before), 0o644))
	require.Equal(t, []string{bundle}, trustedCAFilenames(t, usr.EnvoyConfigPath))
	require.Contains(t, before, mitmDomain)

	// Only the owner can enter the directory of the bootstrap.
	require.NoError(t, os.Chmod(filepath.Dir(usr.EnvoyConfigPath), 0o700))

	require.NoError(t, os.WriteFile(usr.ConfigPath, []byte("egress:\n"+
		"  - toFQDNs:\n"+
		"      - matchName: after.example\n"+
		"    toPorts:\n"+
		"      - ports:\n"+
		"          - port: \"443\"\n"), 0o600))

	_, err = setupInfrastructure(t.Context(), usr, firewall.UIDs{})
	require.ErrorContains(t, err, "installing CA")

	after, err := os.ReadFile(usr.EnvoyConfigPath)
	require.NoError(t, err)
	assert.Contains(t, string(after), "after.example")
	assert.NotContains(t, string(after), mitmDomain)
	assert.NotContains(t, trustedCAFilenames(t, usr.EnvoyConfigPath), bundle)

	info, err := os.Stat(filepath.Dir(usr.EnvoyConfigPath))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o701), info.Mode().Perm())
}
