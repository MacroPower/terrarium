//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/accesslog"
	"go.jacobcolvin.com/terrarium/certs"
	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/dnsproxy"
	"go.jacobcolvin.com/terrarium/dnstest"
	"go.jacobcolvin.com/terrarium/eventstore"
	"go.jacobcolvin.com/terrarium/firewall"
	"go.jacobcolvin.com/terrarium/nflog"
)

func TestWritePIDFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "test.pid")

	err := writePIDFile(path)
	require.NoError(t, err)

	data, err := os.ReadFile(path)
	require.NoError(t, err)

	pid, err := strconv.Atoi(string(data))
	require.NoError(t, err)
	assert.Equal(t, os.Getpid(), pid)
}

func TestDaemonReloadRequiresRoot(t *testing.T) {
	t.Parallel()

	if os.Getuid() == 0 {
		t.Skip("test requires non-root")
	}

	usr := config.NewUser()
	err := DaemonReload(t.Context(), usr, "/nonexistent.pid")
	require.ErrorIs(t, err, ErrNotRoot)
}

func TestDaemonReloadInvalidConfig(t *testing.T) {
	t.Parallel()

	if os.Getuid() != 0 {
		t.Skip("test requires root")
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")

	err := os.WriteFile(configPath, []byte("invalid: [yaml: {{{"), 0o644)
	require.NoError(t, err)

	usr := config.NewUser()
	usr.ConfigPath = configPath

	err = DaemonReload(t.Context(), usr, filepath.Join(dir, "test.pid"))
	assert.ErrorContains(t, err, "parsing config")
}

// TestDaemonReloadWarnsICMPFamilyMismatch replaces the default logger,
// which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestDaemonReloadWarnsICMPFamilyMismatch(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("test requires root")
	}

	logs := captureLogs(t)

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte(icmpFamilyMismatchPolicy), 0o644))

	usr := config.NewUser()
	usr.ConfigPath = configPath

	// The reload stops at the missing PID file, after it parsed the
	// config.
	err := DaemonReload(t.Context(), usr, filepath.Join(dir, "nonexistent.pid"))
	require.ErrorContains(t, err, "reading PID file")

	out := logs.String()
	assert.Contains(t, out, "level=WARN")
	assert.Contains(t, out, icmpFamilyMismatchWarning)
	assert.Contains(t, out, "list=egress rule_index=0 icmp_family=IPv6 cidr_family=IPv4")
}

func TestDaemonReloadMissingPIDFile(t *testing.T) {
	t.Parallel()

	if os.Getuid() != 0 {
		t.Skip("test requires root")
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")

	// Write a valid minimal config (empty egress = unrestricted).
	err := os.WriteFile(configPath, []byte("{}"), 0o644)
	require.NoError(t, err)

	usr := config.NewUser()
	usr.ConfigPath = configPath

	err = DaemonReload(t.Context(), usr, filepath.Join(dir, "nonexistent.pid"))
	assert.ErrorContains(t, err, "reading PID file")
}

func TestValidateStartupOnlyStatsChanges(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		bound boundStats
		cfg   *config.Config
		want  error
	}{
		"stats disabled, group differs, no error": {
			bound: boundStats{enabled: false, nflogGroup: 5000},
			cfg: &config.Config{
				Stats: &config.Stats{
					Enabled:  false,
					Firewall: &config.StatsFirewall{NFLogGroup: 6000},
				},
			},
			want: nil,
		},
		"stats enabled, group matches, no error": {
			bound: boundStats{enabled: true, nflogGroup: 5000},
			cfg: &config.Config{
				Stats: &config.Stats{
					Enabled:  true,
					Firewall: &config.StatsFirewall{NFLogGroup: 5000},
				},
			},
			want: nil,
		},
		"stats enabled, group changed, error": {
			bound: boundStats{enabled: true, nflogGroup: 5000},
			cfg: &config.Config{
				Stats: &config.Stats{
					Enabled:  true,
					Firewall: &config.StatsFirewall{NFLogGroup: 7000},
				},
			},
			want: ErrReloadNFLogGroupChanged,
		},
		"stats enabled, default vs explicit default match": {
			bound: boundStats{enabled: true, nflogGroup: config.DefaultStatsFirewallNFLogGroup},
			cfg: &config.Config{
				Stats: &config.Stats{Enabled: true},
			},
			want: nil,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := validateStartupOnlyStatsChanges(t.Context(), tt.bound, tt.cfg)
			if tt.want != nil {
				require.ErrorIs(t, err, tt.want)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// logRecorder is a [firewall.Conn] that records the log expression of
// each log rule that a caller adds. It does not send a message to the
// kernel.
type logRecorder struct {
	logs []*expr.Log
}

func (c *logRecorder) AddTable(t *nftables.Table) *nftables.Table { return t }

func (c *logRecorder) AddChain(ch *nftables.Chain) *nftables.Chain { return ch }

func (c *logRecorder) AddRule(r *nftables.Rule) *nftables.Rule {
	for _, e := range r.Exprs {
		if l, ok := e.(*expr.Log); ok {
			c.logs = append(c.logs, l)
		}
	}

	return r
}

func (c *logRecorder) AddSet(*nftables.Set, []nftables.SetElement) error { return nil }

func (c *logRecorder) DelTable(*nftables.Table) {}

func (c *logRecorder) Flush() error { return nil }

// reloadStatsConfig returns the config of a reload with the given
// stats.enabled and logging.firewall.enabled values.
func reloadStatsConfig(statsEnabled, firewallLog bool) *config.Config {
	return &config.Config{
		Stats: &config.Stats{Enabled: statsEnabled},
		Logging: &config.LoggingConfig{
			Firewall: &config.FirewallLogging{Enabled: firewallLog},
		},
	}
}

// TestInfraApplyRulesFirewallLog checks the destination of the
// firewall log in the rules of a reload. The daemon starts its nflog
// reader only at its start. The log rules of a reload must therefore
// name the group of that reader when it runs. They must write to the
// kernel log when it does not. The stats.enabled value of the new
// config must not select the destination, because the kernel drops
// the entries of a group that no process reads.
func TestInfraApplyRulesFirewallLog(t *testing.T) {
	t.Parallel()

	const boundGroup = config.DefaultStatsFirewallNFLogGroup + 1

	tests := map[string]struct {
		// reader is true for a daemon whose nflog reader runs.
		reader bool
		// boundEnabled is the stats.enabled value of the start.
		boundEnabled bool
		cfg          *config.Config
		// wantLog is true when the rules must hold log rules.
		wantLog bool
		// wantGroup is true when the log rules must name boundGroup.
		// They must write to the kernel log otherwise.
		wantGroup bool
	}{
		"reader runs and the reload keeps stats": {
			reader:       true,
			boundEnabled: true,
			cfg:          reloadStatsConfig(true, true),
			wantLog:      true,
			wantGroup:    true,
		},
		"reader runs and the reload disables stats": {
			reader:       true,
			boundEnabled: true,
			cfg:          reloadStatsConfig(false, true),
			wantLog:      true,
			wantGroup:    true,
		},
		"reader runs and the reload has no stats block": {
			reader:       true,
			boundEnabled: true,
			cfg: &config.Config{
				Logging: &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}},
			},
			wantLog:   true,
			wantGroup: true,
		},
		"reader runs and the reload disables the firewall log": {
			reader:       true,
			boundEnabled: true,
			cfg:          reloadStatsConfig(true, false),
		},
		"stats was disabled and the reload enables it": {
			cfg:     reloadStatsConfig(true, true),
			wantLog: true,
		},
		"stats was disabled and the reload keeps it disabled": {
			cfg:     reloadStatsConfig(false, true),
			wantLog: true,
		},
		"firewall log was disabled and the reload enables it": {
			boundEnabled: true,
			cfg:          reloadStatsConfig(true, true),
			wantLog:      true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			inf := &infra{
				boundStats: boundStats{enabled: tt.boundEnabled, nflogGroup: boundGroup},
			}

			if tt.reader {
				// The rules depend only on whether a reader runs, so
				// the test does not bind a netlink socket.
				inf.nflogReader = &nflog.Reader{}
			}

			rec := &logRecorder{}

			require.NoError(t, inf.applyRules(t.Context(), rec, tt.cfg, firewall.UIDs{VMMode: true}))

			if !tt.wantLog {
				assert.Empty(t, rec.logs)

				return
			}

			require.NotEmpty(t, rec.logs)

			for _, l := range rec.logs {
				if tt.wantGroup {
					assert.NotZero(t, l.Key&(1<<unix.NFTA_LOG_GROUP), "the log rule must name a group")
					assert.Equal(t, boundGroup, l.Group)
				} else {
					assert.Zero(t, l.Key&(1<<unix.NFTA_LOG_GROUP), "the log rule must write to the kernel log")
					assert.Zero(t, l.Group)
				}
			}
		})
	}
}

// TestWarnFirewallLogNotRecorded replaces the default logger, which is
// incompatible with t.Parallel().
//
// A reload does not start the nflog reader. The daemon must therefore
// log a warning when the new config asks for firewall events in the
// store and the rules of the reload write the firewall log to the
// kernel log.
//
//nolint:paralleltest // see comment above.
func TestWarnFirewallLogNotRecorded(t *testing.T) {
	const warning = "firewall log written to the kernel log and not recorded"

	tests := map[string]struct {
		reader       bool
		boundEnabled bool
		cfg          *config.Config
		want         bool
	}{
		"firewall log was disabled and the reload enables it": {
			boundEnabled: true,
			cfg:          reloadStatsConfig(true, true),
			want:         true,
		},
		"firewall log stays disabled": {
			boundEnabled: true,
			cfg:          reloadStatsConfig(true, false),
		},
		"reload disables stats and enables the firewall log": {
			boundEnabled: true,
			cfg:          reloadStatsConfig(false, true),
		},
		"reader runs": {
			reader:       true,
			boundEnabled: true,
			cfg:          reloadStatsConfig(true, true),
		},
		// The warning about stats.enabled covers this reload.
		"stats was disabled and the reload enables it": {
			cfg: reloadStatsConfig(true, true),
		},
	}

	for name, tt := range tests {
		//nolint:paralleltest // the subtests share the default logger.
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)

			inf := &infra{boundStats: boundStats{enabled: tt.boundEnabled}}
			if tt.reader {
				inf.nflogReader = &nflog.Reader{}
			}

			inf.warnFirewallLogNotRecorded(t.Context(), tt.cfg)

			if !tt.want {
				assert.NotContains(t, logs.String(), warning)

				return
			}

			out := logs.String()
			assert.Contains(t, out, "level=WARN")
			assert.Contains(t, out, warning)
			assert.Contains(t, out, "restart required")
		})
	}
}

func TestDaemonReloadStalePID(t *testing.T) {
	t.Parallel()

	if os.Getuid() != 0 {
		t.Skip("test requires root")
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")

	err := os.WriteFile(configPath, []byte("{}"), 0o644)
	require.NoError(t, err)

	pidPath := filepath.Join(dir, "test.pid")

	// Use PID 2^22-1 which is almost certainly not running.
	err = os.WriteFile(pidPath, []byte("4194303"), 0o644)
	require.NoError(t, err)

	usr := config.NewUser()
	usr.ConfigPath = configPath

	err = DaemonReload(t.Context(), usr, pidPath)
	require.ErrorIs(t, err, ErrDaemonNotRunning)
}

// TestDaemonReloadEndsDaemon checks the reload command against a
// daemon whose reload stops after it started to replace a running
// part. The command must wait for the outcome of the reload and
// return its error.
//
// The test process stands for the daemon. It records its own PID,
// and it handles the SIGHUP of the command as the daemon does.
//
// The SIGHUP reaches every handler of the test process, and [Proxy]
// shuts down on SIGHUP. The test therefore runs before the parallel
// tests, so that no proxy of another test runs at the signal.
//
//nolint:paralleltest // see comment above.
func TestDaemonReloadEndsDaemon(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("test requires root")
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")

	require.NoError(t, os.WriteFile(configPath, []byte("{}"), 0o644))

	usr := config.NewUser()
	usr.ConfigPath = configPath

	pidPath := filepath.Join(dir, "test.pid")

	// No signal goes to termCh. The test closes it to end the signal
	// loop.
	termCh := make(chan os.Signal)

	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)

	recorder, err := newReloadRecorder(reloadStatusPath(pidPath))
	require.NoError(t, err)
	require.NoError(t, writePIDFile(pidPath))

	var finished atomic.Bool

	errIncomplete := errors.New("starting envoy")
	served := make(chan error, 1)
	ctx := context.WithoutCancel(t.Context())

	go func() {
		served <- serveReloads(ctx, termCh, hupCh, func(context.Context, string) {}, recorder,
			func(context.Context) error {
				// The reload takes several polls of the status, so a
				// command that does not wait for the outcome returns
				// before the reload finishes.
				time.Sleep(3 * reloadPollInterval)
				finished.Store(true)

				return errIncomplete
			},
			func(context.Context) {},
		)
	}()

	// The signal loop returns when termCh closes, also when the
	// command sent no signal.
	t.Cleanup(func() {
		signal.Stop(hupCh)
		close(termCh)
		<-served
	})

	err = DaemonReload(t.Context(), usr, pidPath)

	assert.True(t, finished.Load(), "the command returned before the reload finished")
	require.ErrorIs(t, err, ErrReloadEndedDaemon)
	require.ErrorContains(t, err, errIncomplete.Error())
}

// TestReloadInfrastructureRejected checks a reload that cannot read
// or parse its config. The error must wrap [ErrReloadRejected], and
// the infra must stay as it was, so the daemon keeps running the
// previous config.
func TestReloadInfrastructureRejected(t *testing.T) {
	t.Parallel()

	// A nil content means that the config file does not exist.
	tests := map[string]struct {
		content []byte
	}{
		"missing config": {},
		"invalid config": {
			content: []byte("egress: [{{{"),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()

			usr := config.NewUser()
			usr.ConfigPath = filepath.Join(dir, "config.yaml")
			usr.EnvoyConfigPath = filepath.Join(dir, "envoy", "envoy.yaml")
			usr.CADir = filepath.Join(dir, "ca")
			usr.CertsDir = filepath.Join(dir, "certs")

			if tt.content != nil {
				require.NoError(t, os.WriteFile(usr.ConfigPath, tt.content, 0o644))
			}

			// The reload must stop before it reaches these parts. They
			// do not run, so a reload that stops them fails the test.
			envoyProc := &envoyProcess{}
			dnsProxy := &dnsproxy.Proxy{}

			dbPath := filepath.Join(dir, "stats.db")

			store, err := eventstore.Open(t.Context(), dbPath)
			require.NoError(t, err)

			inf := &infra{
				envoyProc:    envoyProc,
				dnsProxy:     dnsProxy,
				eventStore:   store,
				drainTimeout: 30 * time.Second,
			}

			err = reloadInfrastructure(t.Context(), usr, firewall.UIDs{VMMode: true}, inf)
			require.ErrorIs(t, err, ErrReloadRejected)

			assert.Same(t, envoyProc, inf.envoyProc)
			assert.Same(t, dnsProxy, inf.dnsProxy)
			assert.Nil(t, inf.conn)
			assert.Equal(t, 30*time.Second, inf.drainTimeout)
			assert.NoFileExists(t, usr.EnvoyConfigPath)

			// The daemon keeps the previous config, so the store gets
			// no snapshot. Close writes every snapshot that the reload
			// recorded.
			require.NoError(t, store.Close())
			assert.Empty(t, policySnapshots(t, dbPath))
		})
	}
}

// TestReloadInfrastructureRejectedBeforeCAInstall checks a reload that
// changes a startup-only stats field when the CA directory holds a CA
// certificate. The Envoy that keeps running serves certificates of
// the CA that the trust store held before the reload. The reload must
// therefore reject the config before it installs the certificate.
//
// The reload must also reject the config before it makes the path of
// the Envoy bootstrap traversable. The directory above the bootstrap
// must therefore keep its mode.
func TestReloadInfrastructureRejectedBeforeCAInstall(t *testing.T) {
	t.Parallel()

	// Only the owner can enter the directory that holds the files of
	// the reload.
	dir := filepath.Join(t.TempDir(), "private")
	require.NoError(t, os.Mkdir(dir, 0o700))

	usr := config.NewUser()
	usr.ConfigPath = filepath.Join(dir, "config.yaml")
	usr.EnvoyConfigPath = filepath.Join(dir, "envoy", "envoy.yaml")
	usr.CADir = filepath.Join(dir, "ca")
	usr.CertsDir = filepath.Join(dir, "certs")

	content := `egress:
  - toFQDNs:
      - matchName: api.example.com
stats:
  enabled: true
  firewall:
    nflogGroup: 5001
`
	require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(content), 0o644))

	// The directory of the test is part of the certificate, so no
	// other file on the host holds the same bytes.
	caCert := []byte("CA certificate of " + dir + "\n")

	require.NoError(t, os.MkdirAll(usr.CADir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(usr.CADir, "ca.pem"), caCert, 0o644))

	// The reload must stop before it reaches these parts. They do not
	// run, so a reload that stops them fails the test.
	envoyProc := &envoyProcess{}
	dnsProxy := &dnsproxy.Proxy{}

	inf := &infra{
		envoyProc:    envoyProc,
		dnsProxy:     dnsProxy,
		drainTimeout: 30 * time.Second,
		boundStats:   boundStats{enabled: true, nflogGroup: 5000},
	}

	err := reloadInfrastructure(t.Context(), usr, firewall.UIDs{VMMode: true}, inf)
	require.ErrorIs(t, err, ErrReloadRejected)
	require.ErrorIs(t, err, ErrReloadNFLogGroupChanged)

	assert.Same(t, envoyProc, inf.envoyProc)
	assert.Same(t, dnsProxy, inf.dnsProxy)
	assert.Nil(t, inf.conn)
	assert.Equal(t, 30*time.Second, inf.drainTimeout)

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "the reload changed the mode of %s", dir)

	// A user without write access to the trust store gets an install
	// error in place of the rejection. Root can write there, so also
	// check that neither installed copy holds the certificate.
	for _, path := range []string{caTrustStorePath, caContainerTrustPath} {
		installed, err := os.ReadFile(path)
		if err != nil {
			continue
		}

		assert.NotEqual(t, string(caCert), string(installed), "the reload installed the CA certificate at %s", path)
	}
}

// TestReloadInfrastructureKeepsCA checks that a reload with an
// L7-restricted rule keeps the CA that the CA directory holds.
// Container images hold the CA certificate, so their TLS connections
// fail after a reload that creates another CA.
//
// The reload changes a startup-only stats field. The daemon therefore
// rejects it after [Generate] has run and before the steps that need
// root and nftables.
func TestReloadInfrastructureKeepsCA(t *testing.T) {
	t.Parallel()

	if certs.FindCABundle() == "" {
		t.Skip("no system CA bundle")
	}

	dir := t.TempDir()

	usr := config.NewUser()
	usr.ConfigPath = filepath.Join(dir, "config.yaml")
	usr.EnvoyConfigPath = filepath.Join(dir, "envoy", "envoy.yaml")
	usr.CADir = filepath.Join(dir, "ca")
	usr.CertsDir = filepath.Join(dir, "certs")

	content := mitmPolicy +
		"stats:\n" +
		"  enabled: true\n" +
		"  firewall:\n" +
		"    nflogGroup: 5001\n"
	require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(content), 0o644))

	// The start of the daemon created this CA, and the images hold
	// its certificate.
	caCertPath, caKeyPath, err := certs.GenerateCA(usr.CADir)
	require.NoError(t, err)

	caCert, err := os.ReadFile(caCertPath) //nolint:gosec // test path.
	require.NoError(t, err)

	caKey, err := os.ReadFile(caKeyPath) //nolint:gosec // test path.
	require.NoError(t, err)

	// The reload must stop before it reaches these parts. They do not
	// run, so a reload that stops them fails the test.
	inf := &infra{
		envoyProc:    &envoyProcess{},
		dnsProxy:     &dnsproxy.Proxy{},
		drainTimeout: 30 * time.Second,
		boundStats:   boundStats{enabled: true, nflogGroup: 5000},
	}

	// The reload gives the leaf key to the user of Envoy. The user of
	// the test can be the owner without a capability.
	err = reloadInfrastructure(t.Context(), usr, firewall.UIDs{VMMode: true, Envoy: ownUID(t)}, inf)
	require.ErrorIs(t, err, ErrReloadRejected)
	require.ErrorIs(t, err, ErrReloadNFLogGroupChanged)

	got, err := os.ReadFile(caCertPath) //nolint:gosec // test path.
	require.NoError(t, err)
	assert.Equal(t, string(caCert), string(got), "the reload must keep the CA certificate")

	got, err = os.ReadFile(caKeyPath) //nolint:gosec // test path.
	require.NoError(t, err)
	assert.Equal(t, string(caKey), string(got), "the reload must keep the CA key")

	// The reload generated the leaf, and the CA of the images must
	// have signed it.
	requireLeafOfCA(t, caCert, usr.CertsDir)
}

// TestReloadInfrastructureGivesLeafKeysToEnvoy checks the leaf key
// that a reload writes for a policy with an L7 rule on port 443. The
// daemon runs Envoy as the user of [firewall.UIDs], so that user must
// own the key, and no other user can read it. See [assertLeafKeyOwner]
// for the case of another user than the user of the test.
//
// The reload changes a startup-only stats field, as the reload of
// [TestReloadInfrastructureKeepsCA] does.
func TestReloadInfrastructureGivesLeafKeysToEnvoy(t *testing.T) {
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

			dir := t.TempDir()

			usr := config.NewUser()
			usr.ConfigPath = filepath.Join(dir, "config.yaml")
			usr.EnvoyConfigPath = filepath.Join(dir, "envoy", "envoy.yaml")
			usr.CADir = filepath.Join(dir, "ca")
			usr.CertsDir = filepath.Join(dir, "certs")

			content := mitmPolicy +
				"stats:\n" +
				"  enabled: true\n" +
				"  firewall:\n" +
				"    nflogGroup: 5001\n"
			require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(content), 0o644))

			// The reload must stop before it reaches these parts. They
			// do not run, so a reload that stops them fails the test.
			inf := &infra{
				envoyProc:    &envoyProcess{},
				dnsProxy:     &dnsproxy.Proxy{},
				drainTimeout: 30 * time.Second,
				boundStats:   boundStats{enabled: true, nflogGroup: 5000},
			}

			err := reloadInfrastructure(t.Context(), usr, firewall.UIDs{VMMode: true, Envoy: tt.envoy}, inf)
			require.ErrorIs(t, err, ErrReloadRejected)

			assertLeafKeyOwner(t, usr.CertsDir, tt.envoy, err,
				func(t require.TestingT, err error, msgAndArgs ...any) {
					require.ErrorIs(t, err, ErrReloadNFLogGroupChanged, msgAndArgs...)
				})
		})
	}
}

// TestReloadInfrastructureAccessLoggers checks the access loggers of
// the bootstrap that a reload writes. A reload does not start the
// access log server, and it does not bind the socket of that server
// again.
//
// With the server, the bootstrap must hold access loggers that name
// the socket of the start, whatever the stats block of the new config
// holds. Otherwise the new Envoy sends its events to a socket that no
// server binds, or it sends none. The access loggers take only the
// buffer size and the flush interval from the new config.
//
// Without the server, the bootstrap must hold neither an access
// logger nor the access log cluster.
//
// Each case compares the bootstrap of the reload with the bootstrap
// of a config that holds the same policy and the wanted stats block.
// The nflog group of the start differs from the group of each config,
// so each reload stops after it wrote the bootstrap.
func TestReloadInfrastructureAccessLoggers(t *testing.T) {
	t.Parallel()

	const (
		boundSocket = "/run/terrarium-test/bound.sock"
		otherSocket = "/run/terrarium-test/other.sock"
	)

	longSocket := "/" + strings.Repeat("a", accesslog.MaxSocketPathLen)
	wantBound := "stats:\n  enabled: true\n  socket: " + boundSocket + "\n"

	tests := map[string]struct {
		// stats is the stats block of the config of the reload.
		stats string
		// wantStats is the stats block of a config whose bootstrap
		// the reload must write.
		wantStats string
		// noServer is true for a daemon without an access log server.
		noServer bool
	}{
		"config names the socket of the start": {
			stats:     "stats:\n  enabled: true\n  socket: " + boundSocket + "\n",
			wantStats: wantBound,
		},
		"config names another socket": {
			stats:     "stats:\n  enabled: true\n  socket: " + otherSocket + "\n",
			wantStats: wantBound,
		},
		"config names the default socket": {
			stats:     "stats:\n  enabled: true\n",
			wantStats: wantBound,
		},
		"config names a socket past the platform limit": {
			stats:     "stats:\n  enabled: true\n  socket: " + longSocket + "\n",
			wantStats: wantBound,
		},
		"config disables stats": {
			stats:     "stats:\n  enabled: false\n  socket: " + boundSocket + "\n",
			wantStats: wantBound,
		},
		"config without a stats block": {
			wantStats: wantBound,
		},
		"config sets the buffer and the flush interval": {
			stats: "stats:\n" +
				"  enabled: true\n" +
				"  socket: " + otherSocket + "\n" +
				"  bufferBytes: 4096\n" +
				"  flushIntervalMs: 250\n",
			wantStats: wantBound +
				"  bufferBytes: 4096\n" +
				"  flushIntervalMs: 250\n",
		},
		"no access log server": {
			stats:    "stats:\n  enabled: true\n  socket: " + boundSocket + "\n",
			noServer: true,
		},
		"no access log server and another socket": {
			stats:    "stats:\n  enabled: true\n  socket: " + otherSocket + "\n",
			noServer: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()

			usr := config.NewUser()
			usr.ConfigPath = filepath.Join(dir, "config.yaml")
			usr.EnvoyConfigPath = filepath.Join(dir, "envoy", "envoy.yaml")
			usr.CADir = filepath.Join(dir, "ca")
			usr.CertsDir = filepath.Join(dir, "certs")

			require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(portPolicy+tt.stats), 0o644))

			// The reload must stop before it reaches these parts. They
			// do not run, so a reload that stops them fails the test.
			inf := &infra{
				envoyProc:    &envoyProcess{},
				dnsProxy:     &dnsproxy.Proxy{},
				drainTimeout: 30 * time.Second,
				boundStats: boundStats{
					enabled:    true,
					socket:     boundSocket,
					nflogGroup: config.DefaultStatsFirewallNFLogGroup + 1,
				},
			}

			if !tt.noServer {
				inf.accessLog = &accesslog.Server{}
			}

			uids := firewall.UIDs{VMMode: true}

			err := reloadInfrastructure(t.Context(), usr, uids, inf)
			require.ErrorIs(t, err, ErrReloadNFLogGroupChanged)

			bootstrap, err := os.ReadFile(usr.EnvoyConfigPath)
			require.NoError(t, err)
			assert.Contains(t, string(bootstrap), mitmDomain, "the bootstrap must still hold the policy")

			if tt.noServer {
				assert.Empty(t, accessLogMarkersIn(t, usr.EnvoyConfigPath))
			} else {
				assert.Equal(t, accessLogMarkers, accessLogMarkersIn(t, usr.EnvoyConfigPath))
			}

			// The policy does not need a leaf or a roots file, so the
			// bootstrap of the reload names neither.
			wantCfg, err := config.ParseConfig(t.Context(), []byte(portPolicy+tt.wantStats))
			require.NoError(t, err)

			want, err := GenerateEnvoyFromConfig(t.Context(), wantCfg, "", "", uids.VMMode)
			require.NoError(t, err)
			assert.Equal(t, want, string(bootstrap))
		})
	}
}

// TestReloadPolicySnapshots runs reloads against a store that holds
// the snapshot of the start of the daemon. The reloads record their
// config with [recordReloadPolicy], the callback of
// [reloadInfrastructure]. Only a reload that completes both phases
// adds a snapshot, and that snapshot holds the config and the config
// path of the reload.
func TestReloadPolicySnapshots(t *testing.T) {
	t.Parallel()

	const (
		startPolicy  = "egress:\n  - toFQDNs:\n      - matchName: start.example\n"
		reloadPolicy = "egress:\n  - toFQDNs:\n      - matchName: reload.example\n"
		lostPolicy   = "egress:\n  - toFQDNs:\n      - matchName: lost.example\n"
	)

	errPhase := errors.New("phase")

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "stats.db")
	configPath := filepath.Join(dir, "config.yaml")

	store, err := eventstore.Open(t.Context(), dbPath)
	require.NoError(t, err)

	recordPolicySnapshot(t.Context(), store, parseProxyConfig(t, startPolicy), configPath)

	inf := &infra{eventStore: store}

	usr := config.NewUser()
	usr.ConfigPath = configPath

	reload := func(policy string, prepareErr, replaceErr error) error {
		return runReloadPhases(
			func() (*reloadInputs, error) {
				if prepareErr != nil {
					return nil, prepareErr
				}

				return &reloadInputs{cfg: parseProxyConfig(t, policy)}, nil
			},
			func(*reloadInputs) error { return replaceErr },
			recordReloadPolicy(t.Context(), inf, usr),
		)
	}

	require.ErrorIs(t, reload(lostPolicy, errPhase, nil), ErrReloadRejected)
	require.NoError(t, reload(reloadPolicy, nil, nil))
	require.ErrorIs(t, reload(lostPolicy, nil, errPhase), errPhase)
	require.ErrorIs(t, reload(lostPolicy, errPhase, nil), ErrReloadRejected)

	require.NoError(t, store.Close())

	r, err := eventstore.OpenReader(t.Context(), dbPath)
	require.NoError(t, err)

	t.Cleanup(func() { assert.NoError(t, r.Close()) })

	infos, err := r.Policies(t.Context(), store.InstanceID())
	require.NoError(t, err)
	require.Len(t, infos, 2)

	latest, ok, err := r.LatestPolicy(t.Context(), store.InstanceID())
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, infos[0], latest.PolicyInfo)
	assert.Contains(t, latest.YAML, "reload.example")
	assert.NotContains(t, latest.YAML, "start.example")
	assert.Equal(t, configPath, latest.ConfigPath)

	// The snapshot of the start still answers for the time before
	// the reload.
	first, ok, err := r.PolicyAt(t.Context(), store.InstanceID(), infos[1].AppliedAt)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Contains(t, first.YAML, "start.example")
	assert.NotEqual(t, first.SHA256, latest.SHA256)
}

// TestRunReloadPhases checks which errors of a reload wrap
// [ErrReloadRejected]. The daemon keeps running after an error that
// wraps it, so an error from the replace phase must never wrap it.
func TestRunReloadPhases(t *testing.T) {
	t.Parallel()

	errPrepare := errors.New("prepare")
	errReplace := errors.New("replace")

	tests := map[string]struct {
		prepareErr   error
		replaceErr   error
		err          error
		wantRejected bool
		wantReplace  bool
		wantApplied  bool
	}{
		"both phases succeed": {
			wantReplace: true,
			wantApplied: true,
		},
		"prepare stops the reload": {
			prepareErr:   errPrepare,
			err:          errPrepare,
			wantRejected: true,
		},
		"replace stops the reload": {
			replaceErr:  errReplace,
			err:         errReplace,
			wantReplace: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			inputs := &reloadInputs{}

			var (
				got      *reloadInputs
				applied  *reloadInputs
				replaced bool
			)

			err := runReloadPhases(
				func() (*reloadInputs, error) {
					if tt.prepareErr != nil {
						return nil, tt.prepareErr
					}

					return inputs, nil
				},
				func(in *reloadInputs) error {
					replaced = true
					got = in

					return tt.replaceErr
				},
				func(in *reloadInputs) {
					assert.True(t, replaced, "the reload recorded its config before the replace phase")

					applied = in
				},
			)

			if tt.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.err)
			}

			if tt.wantRejected {
				require.ErrorIs(t, err, ErrReloadRejected)
			} else {
				require.NotErrorIs(t, err, ErrReloadRejected)
			}

			assert.Equal(t, tt.wantReplace, replaced)

			if tt.wantReplace {
				assert.Same(t, inputs, got)
			}

			// A reload that stops in either phase must not report
			// its config as the policy in force.
			if tt.wantApplied {
				assert.Same(t, inputs, applied)
			} else {
				assert.Nil(t, applied)
			}
		})
	}
}

// TestReplaceDNSProxy checks that the infra names the DNS proxy that
// runs after replaceDNSProxy returns. The previous DNS proxy must
// have released its port before the replacement starts.
func TestReplaceDNSProxy(t *testing.T) {
	t.Parallel()

	errStart := errors.New("start")

	tests := map[string]struct {
		err       error
		hasBefore bool
	}{
		"replacement starts": {
			hasBefore: true,
		},
		"replacement does not start": {
			hasBefore: true,
			err:       errStart,
		},
		"no proxy before": {},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			upstream := dnstest.StartServer(t, "1.2.3.4")
			cfg := &config.Config{}

			inf := &infra{}

			var before *dnsproxy.Proxy

			if tt.hasBefore {
				before = dnstest.StartProxy(t, cfg, upstream)
				inf.dnsProxy = before

				requireDNSAnswer(t, before.Addr)
			}

			var after *dnsproxy.Proxy

			start := func() (*dnsproxy.Proxy, error) {
				if before != nil {
					requireUDPPortReleased(t, before.Addr)
				}

				if tt.err != nil {
					return nil, tt.err
				}

				after = dnstest.StartProxy(t, cfg, upstream)

				return after, nil
			}

			err := replaceDNSProxy(t.Context(), inf, start)

			t.Cleanup(func() {
				stopDNSProxy(t.Context(), after)
			})

			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				require.ErrorContains(t, err, "starting DNS proxy")

				// A nil proxy shows that no DNS proxy runs, so a
				// shutdown does not stop a proxy a second time.
				assert.Nil(t, inf.dnsProxy)

				return
			}

			require.NoError(t, err)
			require.Same(t, after, inf.dnsProxy)

			requireDNSAnswer(t, inf.dnsProxy.Addr)
		})
	}
}

// requireDNSAnswer fails the test unless the DNS server at addr
// answers an A query over UDP.
func requireDNSAnswer(t *testing.T, addr string) {
	t.Helper()

	client := &dns.Client{Net: "udp"}
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)

	resp, _, err := client.Exchange(msg, addr)
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
}

// TestReplaceEnvoy checks that the infra names the Envoy that runs
// after replaceEnvoy returns, and that the previous Envoy has exited
// before the replacement starts. The infra then also holds the drain
// timeout of the replacement and the flush wait of the new config.
// The infra has an access log server, and the replacement sends its
// events to that server. The infra therefore waits even for a new
// config that disables stats or names another socket.
//
// replaceEnvoy must not wait for the last events of the previous
// Envoy, because replaceInfrastructure waits for them at the start of
// the reload.
func TestReplaceEnvoy(t *testing.T) {
	t.Parallel()

	errStart := errors.New("start")

	statsEnabled := &config.Stats{Enabled: true, FlushIntervalMs: 100}
	statsWait := 100*time.Millisecond + accessLogFlushMargin

	tests := map[string]struct {
		err   error
		stats *config.Stats
		// wantFlushWait is the flush wait of the infra after the call.
		wantFlushWait time.Duration
		hasBefore     bool
		needsEnvoy    bool
	}{
		"replacement starts": {
			stats:         statsEnabled,
			wantFlushWait: statsWait,
			hasBefore:     true,
			needsEnvoy:    true,
		},
		"replacement does not start": {
			stats:         statsEnabled,
			wantFlushWait: statsWait,
			hasBefore:     true,
			needsEnvoy:    true,
			err:           errStart,
		},
		"new config needs no envoy": {
			stats:         statsEnabled,
			wantFlushWait: statsWait,
			hasBefore:     true,
		},
		"no envoy before": {
			stats:         statsEnabled,
			wantFlushWait: statsWait,
			needsEnvoy:    true,
		},
		"new config disables stats": {
			stats:         &config.Stats{FlushIntervalMs: 100},
			wantFlushWait: statsWait,
			hasBefore:     true,
			needsEnvoy:    true,
		},
		"new config names another socket": {
			stats: &config.Stats{
				Enabled:         true,
				Socket:          "/run/terrarium/other.sock",
				FlushIntervalMs: 100,
			},
			wantFlushWait: statsWait,
			hasBefore:     true,
			needsEnvoy:    true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// The process started with stats enabled, so the infra
			// has an access log server on the default socket.
			inf := &infra{
				accessLog:    &accesslog.Server{},
				boundStats:   boundStats{enabled: true, socket: config.DefaultStatsSocket},
				flushWait:    30 * time.Second,
				drainTimeout: 30 * time.Second,
			}

			var before *envoyProcess

			if tt.hasBefore {
				before = startEnvoyStub(t, false)
				inf.envoyProc = before
			}

			var (
				after *envoyProcess
				start func() (*envoyProcess, error)
			)

			if tt.needsEnvoy {
				start = func() (*envoyProcess, error) {
					if before != nil {
						assert.True(t, envoyExited(before),
							"the previous envoy must have exited before the replacement starts")
					}

					if tt.err != nil {
						return nil, tt.err
					}

					after = startEnvoyStub(t, false)

					return after, nil
				}
			}

			begin := time.Now()

			err := replaceEnvoy(t.Context(), inf, &config.Config{Stats: tt.stats}, 20*time.Second, start)

			t.Cleanup(func() {
				stopEnvoy(t.Context(), after, 30*time.Second)
			})

			assert.Less(t, time.Since(begin), 15*time.Second,
				"replaceEnvoy must not wait for the last events of the previous envoy")

			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			} else {
				require.NoError(t, err)
			}

			if before != nil {
				require.True(t, envoyExited(before), "the previous envoy must have exited")
			}

			// A nil process shows that no Envoy runs, so a shutdown
			// does not signal a process that has exited.
			assert.Same(t, after, inf.envoyProc)
			assert.Equal(t, tt.wantFlushWait, inf.flushWait)
			assert.Equal(t, 20*time.Second, inf.drainTimeout)

			if after != nil {
				assert.False(t, envoyExited(after), "the replacement must still run")
			}
		})
	}
}

// caInstallFailingUser returns a user whose CA directory holds a
// directory in place of ca.pem. [replaceInfrastructure] cannot read
// that CA certificate, so it returns an error at the install of the
// certificate, which is its first change to the daemon. The install
// writes nothing before the error. The reload therefore does not reach
// the steps that need root and nftables.
func caInstallFailingUser(t *testing.T) *config.User {
	t.Helper()

	usr := config.NewUser()
	usr.CADir = filepath.Join(t.TempDir(), "ca")
	require.NoError(t, os.MkdirAll(filepath.Join(usr.CADir, "ca.pem"), 0o755))

	return usr
}

// TestReplaceInfrastructureFlushWait checks that a reload waits for
// the last events of the running Envoy before its first change to the
// daemon. The daemon runs the previous config during the wait, so the
// running Envoy must still run after the wait. The reload does not
// wait for an Envoy that has exited.
//
// The install of the CA certificate is the first change of a reload,
// and it fails in this test. A reload that waits after the install
// therefore returns before the wait.
func TestReplaceInfrastructureFlushWait(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		flushWait time.Duration
		// hasEnvoy is true when the infra names an Envoy.
		hasEnvoy bool
		// exited is true when that Envoy has exited before the reload.
		exited bool
	}{
		"envoy runs": {
			flushWait: 400 * time.Millisecond,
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

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			usr := caInstallFailingUser(t)
			inf := &infra{flushWait: tt.flushWait, drainTimeout: 30 * time.Second}

			var proc *envoyProcess

			if tt.hasEnvoy {
				proc = startEnvoyStub(t, false)
				inf.envoyProc = proc

				t.Cleanup(func() {
					stopEnvoy(t.Context(), proc, 30*time.Second)
				})

				if tt.exited {
					stopEnvoy(t.Context(), proc, 30*time.Second)
				}
			}

			begin := time.Now()

			err := replaceInfrastructure(t.Context(), usr, firewall.UIDs{}, inf,
				&reloadInputs{cfg: &config.Config{}})

			elapsed := time.Since(begin)

			require.ErrorContains(t, err, "installing CA")

			// The reload ended before it replaced Envoy.
			assert.Same(t, proc, inf.envoyProc)

			if !tt.hasEnvoy || tt.exited {
				assert.Less(t, elapsed, tt.flushWait/2,
					"the reload must not wait for an envoy that does not run")

				return
			}

			assert.GreaterOrEqual(t, elapsed, tt.flushWait,
				"the reload must wait before it installs the CA certificate")
			assert.False(t, envoyExited(proc), "envoy must run until the reload stops it")
		})
	}
}
