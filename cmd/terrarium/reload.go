//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"

	"go.jacobcolvin.com/terrarium/certs"
	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/dnsproxy"
	"go.jacobcolvin.com/terrarium/eventstore"
	"go.jacobcolvin.com/terrarium/firewall"
	"go.jacobcolvin.com/terrarium/sysctl"
)

var (
	// ErrNotRoot indicates a root-only operation was attempted by a
	// non-root user.
	ErrNotRoot = fmt.Errorf("must be run as root")

	// ErrDaemonNotRunning indicates the PID file references a process
	// that is no longer alive. [DaemonReload] also returns it when the
	// daemon exits during the wait for a reload without an outcome of
	// that reload.
	ErrDaemonNotRunning = fmt.Errorf("daemon not running")

	// ErrReloadRejected means that a reload of the daemon stopped
	// before it installed a CA certificate or replaced a running part.
	// The daemon still runs the rules, the DNS proxy, and the Envoy of
	// the previous config. The trust store still holds the CA
	// certificate of that Envoy.
	ErrReloadRejected = errors.New("reload rejected")

	// ErrDaemonKeptConfig means that the daemon rejected the new
	// config of a reload. The daemon runs the previous config
	// unchanged. [DaemonReload] returns it for a reload that stopped
	// in the daemon with [ErrReloadRejected].
	ErrDaemonKeptConfig = errors.New("daemon keeps the previous config")

	// ErrReloadEndedDaemon means that a reload stopped after the
	// daemon started to replace a running part, so the daemon shuts
	// down.
	ErrReloadEndedDaemon = errors.New("reload ended the daemon")

	// ErrReloadStatus means that [DaemonReload] cannot use the reload
	// status file. The running daemon did not write the file, another
	// daemon wrote it, the file cannot be read or parsed, or it names
	// an outcome that this build does not know.
	ErrReloadStatus = errors.New("unusable reload status")

	// ErrReloadNFLogGroupChanged is returned by
	// [validateStartupOnlyStatsChanges] when the new config requests a
	// different nflog group than the running reader is bound to.
	ErrReloadNFLogGroupChanged = errors.New("stats.firewall.nflogGroup change requires restart")
)

// reloadPollInterval is the time between two reads of the reload
// status by [DaemonReload]. A short interval makes it likely that
// [DaemonReload] reads the status of a reload that ends the daemon
// before a supervisor removes the directory of the status file.
const reloadPollInterval = 20 * time.Millisecond

// DaemonReload reloads the configuration of the running terrarium
// daemon and waits for the result. It pre-validates the config at
// usr.ConfigPath so obviously broken YAML never reaches the daemon,
// and then sends SIGHUP to the PID recorded in pidFile. The daemon
// re-reads the config independently on receipt of SIGHUP.
//
// The daemon records each reload in the reload status file, whose
// path [reloadStatusPath] derives from pidFile. DaemonReload returns
// when the status names the outcome of a reload that started after
// the call, or when the daemon exits. It does not limit the time of
// the wait, so cancel ctx to end the wait early.
//
// DaemonReload returns nil only when the daemon runs the new config.
// The error tells the caller what the daemon runs:
//
//   - [ErrDaemonKeptConfig] means that the daemon rejected the new
//     config and runs the previous config unchanged.
//   - [ErrReloadEndedDaemon] means that the reload stopped after it
//     started to replace the installed CA certificate, the running
//     rules, the DNS proxy, or Envoy. The daemon shuts down.
//   - [ErrDaemonNotRunning] means that no daemon runs. The daemon
//     exited before the call, or it exited during the wait and
//     DaemonReload read no outcome of a reload. A termination signal
//     ends the daemon without an outcome. After a reload that ends
//     the daemon, a supervisor can remove the status file before
//     DaemonReload reads the outcome. systemd removes the runtime
//     directory of a unit when the daemon exits.
//
// Before DaemonReload sends the signal, it also returns an error when
// the config does not parse and when it cannot use the reload status.
// The daemon then runs unchanged.
func DaemonReload(ctx context.Context, usr *config.User, pidFile string) error {
	if os.Getuid() != 0 {
		return ErrNotRoot
	}

	// Pre-validate config before signaling the daemon.
	data, err := os.ReadFile(usr.ConfigPath)
	if err != nil {
		return fmt.Errorf("reading config: %w", err)
	}

	_, err = parseConfig(ctx, data)
	if err != nil {
		return fmt.Errorf("parsing config: %w", err)
	}

	pidData, err := os.ReadFile(pidFile)
	if err != nil {
		return fmt.Errorf("reading PID file: %w", err)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
	if err != nil {
		return fmt.Errorf("parsing PID file: %w", err)
	}

	proc, err := os.FindProcess(pid)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDaemonNotRunning, err)
	}

	return requestReload(ctx, reloadStatusPath(pidFile), pid, proc.Signal)
}

// requestReload sends SIGHUP to the daemon with the given PID and
// waits for the outcome of a reload that the daemon starts after the
// call. See [DaemonReload] for the errors. The daemon writes the
// reload status file at statusPath, and signal sends a signal to the
// daemon.
//
// Before requestReload sends the signal, it reads the number of
// reloads that the daemon started. Every reload with a greater number
// starts after that read, so it reads the config file as it is during
// the call or later. The daemon starts such a reload for the signal,
// also when a reload runs at the time of the signal. The wait
// therefore ends when the daemon finishes a reload with a greater
// number.
func requestReload(ctx context.Context, statusPath string, pid int, signal func(os.Signal) error) error {
	// Signal 0 checks whether the process exists and sends no signal.
	err := signal(syscall.Signal(0))
	if err != nil {
		return fmt.Errorf("%w (pid %d): %w", ErrDaemonNotRunning, pid, err)
	}

	before, err := readReloadStatus(statusPath)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: the daemon did not write %s, so restart the daemon: %w",
			ErrReloadStatus, statusPath, err)
	}

	if err != nil {
		return fmt.Errorf("%w: %w", ErrReloadStatus, err)
	}

	if before.PID != pid {
		return fmt.Errorf("%w: pid %d wrote %s, and the daemon has pid %d",
			ErrReloadStatus, before.PID, statusPath, pid)
	}

	slog.InfoContext(ctx, "sending SIGHUP to terrarium daemon", slog.Int("pid", pid))

	err = signal(syscall.SIGHUP)
	if err != nil {
		return fmt.Errorf("sending SIGHUP: %w", err)
	}

	err = awaitReload(ctx, statusPath, pid, before.Started+1, signal)
	if err != nil {
		return err
	}

	slog.InfoContext(ctx, "terrarium daemon reloaded its configuration")

	return nil
}

// awaitReload polls the reload status file at statusPath until the
// daemon with the given PID finishes a reload whose number is target
// or greater. It then returns the error of [reloadStatus.err] for the
// reload that finished last.
//
// The wait ends earlier in these cases:
//
//   - The status names a reload that ends the daemon. The error wraps
//     [ErrReloadEndedDaemon], whatever the number of that reload.
//   - The daemon exits without such a status. The error wraps
//     [ErrDaemonNotRunning].
//   - ctx ends. The error wraps the error of ctx.
func awaitReload(
	ctx context.Context, statusPath string, pid int, target uint64, signal func(os.Signal) error,
) error {
	ticker := time.NewTicker(reloadPollInterval)
	defer ticker.Stop()

	for {
		// Check the daemon before the status. A daemon that writes the
		// outcome and then exits therefore never reads as a daemon
		// that exited without an outcome.
		aliveErr := signal(syscall.Signal(0))

		status, err := readReloadStatus(statusPath)

		switch {
		// The daemon removes the status when it shuts down for a
		// termination signal.
		case errors.Is(err, fs.ErrNotExist):

		case err != nil:
			return fmt.Errorf("%w: %w", ErrReloadStatus, err)

		// A daemon that restarted during the wait wrote a status with
		// its own PID, which names none of the awaited reloads.
		case status.PID != pid:

		case status.Finished >= target, status.Outcome == reloadFailed:
			return status.err()
		}

		if aliveErr != nil {
			return fmt.Errorf("daemon exited during reload: %w (pid %d): %w", ErrDaemonNotRunning, pid, aliveErr)
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for the reload: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// reloadInputs holds what [prepareReload] reads and creates for one
// reload before [replaceInfrastructure] replaces a running part.
type reloadInputs struct {
	cfg *config.Config

	// The connection that applies the firewall rules.
	conn *nftables.Conn

	// The connection that the DNS proxy updates the FQDN sets through.
	// It is separate from conn to avoid batching conflicts with the
	// rule setup.
	dnsConn *nftables.Conn

	// The upstream DNS server from /etc/resolv.conf.
	upstream string
}

// reloadInfrastructure re-reads the config and replaces the installed
// CA certificate, the nftables rules, the DNS proxy, and Envoy of inf.
// The SIGHUP handler of the daemon calls it.
//
// The reload has two phases, which [runReloadPhases] runs in order.
// The error tells the caller which phase stopped the reload:
//
//   - [prepareReload] reads and validates the new config. An error
//     from that phase wraps [ErrReloadRejected]. The daemon still
//     runs the rules, the DNS proxy, and the Envoy that it ran before
//     the reload, and the trust store still holds the CA certificate
//     of that Envoy, so the caller keeps running.
//   - [replaceInfrastructure] waits for the last events of the
//     running Envoy, installs the CA certificate, and replaces the
//     running parts. Every other error comes from that phase. The
//     daemon is then between the two configs, so the caller must
//     shut down. The nftables rules or the guard table keep the VM
//     fail-closed.
//
// After both phases succeed, reloadInfrastructure records the new
// config in the event store of inf with [recordPolicySnapshot]. A
// reload that stops in either phase records no snapshot.
//
// After each return, every part that inf names runs.
func reloadInfrastructure(ctx context.Context, usr *config.User, uids firewall.UIDs, inf *infra) error {
	slog.InfoContext(ctx, "reloading terrarium configuration")

	err := runReloadPhases(
		func() (*reloadInputs, error) {
			return prepareReload(ctx, usr, uids, inf.boundStats, inf.accessLog != nil)
		},
		func(in *reloadInputs) error {
			return replaceInfrastructure(ctx, usr, uids, inf, in)
		},
		recordReloadPolicy(ctx, inf, usr),
	)
	if err != nil {
		return err
	}

	slog.InfoContext(ctx, "terrarium configuration reloaded successfully")

	return nil
}

// recordReloadPolicy returns the callback that [reloadInfrastructure]
// passes to [runReloadPhases] as applied. The callback records the
// config of the reload in the event store of inf with
// [recordPolicySnapshot], under the config path of usr.
func recordReloadPolicy(ctx context.Context, inf *infra, usr *config.User) func(*reloadInputs) {
	return func(in *reloadInputs) {
		recordPolicySnapshot(ctx, inf.eventStore, in.cfg, usr.ConfigPath)
	}
}

// runReloadPhases runs the two phases of a reload. It calls prepare
// and passes the inputs that prepare returns to replace.
//
// The error names the phase that stopped the reload:
//
//   - An error from prepare wraps [ErrReloadRejected], and
//     runReloadPhases does not call replace.
//   - runReloadPhases returns an error from replace as it is. That
//     error never wraps [ErrReloadRejected], so the caller does not
//     keep a daemon that runs between two configs.
//
// After replace returns nil, and only then, runReloadPhases calls
// applied with the inputs that replace ran. The daemon then runs the
// config of those inputs, so applied records that config as the
// policy in force.
func runReloadPhases(
	prepare func() (*reloadInputs, error),
	replace func(*reloadInputs) error,
	applied func(*reloadInputs),
) error {
	in, err := prepare()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReloadRejected, err)
	}

	err = replace(in)
	if err != nil {
		return err
	}

	applied(in)

	return nil
}

// prepareReload generates the configs from the config file, validates
// the new config against bound, and reads the upstream DNS server. It
// does not install the CA certificate and it replaces no running
// part. When prepareReload returns an error, the daemon runs
// unchanged and the trust store still holds the CA certificate that
// signed the certificates of the running Envoy.
//
// The steps that depend only on the config file run first. A reload
// that those steps reject reads nothing else from the host, and it
// does not change the mode of a directory.
//
// It does write files. [Generate] replaces the Envoy bootstrap, the
// roots file of the bootstrap, and the leaf certificates in
// usr.CertsDir. The running Envoy keeps the bootstrap, the roots, and
// the certificates that it loaded at its start. The user uids.Envoy
// owns each new leaf key, as [generateStartConfigs] describes.
//
// [Generate] keeps the CA in usr.CADir, so the new leaves have the
// issuer of the leaves that the running Envoy serves. Clients that
// stored the CA certificate before the reload trust the new leaves.
// [Generate] creates a new CA only when [certs.LoadOrGenerateCA]
// cannot reuse the stored CA.
//
// The accessLog argument says whether the access log server of the
// daemon runs. A reload does not start that server, and it does not
// bind the socket of that server again. The access loggers of the
// bootstrap therefore depend on the server and not on the stats block
// of the new config:
//
//   - With the server, the bootstrap holds the access loggers of
//     [boundStats.alsConfig] for bound. They name the socket of bound,
//     which the server binds. The new config can name another socket
//     or disable stats, and the new Envoy still sends its events to
//     the server.
//   - Without the server, prepareReload writes the bootstrap again
//     with [generated.omitAccessLoggers], so the new Envoy does not
//     connect to a socket that no server binds. The server does not
//     run when stats was disabled at the start of the daemon, and
//     when the event store or the socket did not open then.
func prepareReload(
	ctx context.Context, usr *config.User, uids firewall.UIDs, bound boundStats, accessLog bool,
) (*reloadInputs, error) {
	als := alsSelector(containerALSConfig)
	if accessLog {
		als = bound.alsConfig
	}

	gen, err := generate(ctx, usr, uids.VMMode, als, certs.WithKeyOwner(int(uids.Envoy)))
	if err != nil {
		return nil, fmt.Errorf("generating configs: %w", err)
	}

	cfg := gen.cfg

	if !accessLog {
		err = gen.omitAccessLoggers(ctx, usr)
		if err != nil {
			return nil, fmt.Errorf("removing the access loggers of the bootstrap: %w", err)
		}
	}

	// Reject startup-only changes the running process cannot adopt,
	// before the reload changes a running part.
	err = validateStartupOnlyStatsChanges(ctx, bound, cfg)
	if err != nil {
		return nil, err
	}

	// Re-read upstream DNS from resolv.conf.
	resolvData, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("reading /etc/resolv.conf: %w", err)
	}

	err = ensurePathTraversable(usr.EnvoyConfigPath)
	if err != nil {
		return nil, fmt.Errorf("making envoy config path traversable: %w", err)
	}

	conn, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("creating nftables connection: %w", err)
	}

	dnsConn, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("creating DNS proxy nftables connection: %w", err)
	}

	return &reloadInputs{
		cfg:      cfg,
		conn:     conn,
		dnsConn:  dnsConn,
		upstream: ParseUpstreamDNS(string(resolvData)),
	}, nil
}

// replaceInfrastructure installs the CA certificate in usr.CADir,
// which [prepareReload] kept or created, and applies the nftables
// rules of in. It then replaces the DNS proxy and Envoy of inf with
// ones that run the config of in.
//
// Before the first of these steps, replaceInfrastructure waits for
// the last events of the running Envoy with
// [infra.waitForEnvoyFlush]. The daemon runs the previous config
// unchanged during that wait. The running Envoy therefore serves
// certificates that the installed CA certificate signed, and it
// listens on each port that the rules send to Envoy. [replaceEnvoy]
// stops that Envoy without another wait.
//
// It stops at the first step that does not succeed and returns the
// error of that step. The daemon is then between the two configs.
// After a reload that created a new CA, the trust store can hold a CA
// certificate that did not sign the certificates of the running
// Envoy. The rules can be missing, and the DNS proxy or Envoy can
// have stopped without a replacement.
//
// Every part that inf names still runs. [replaceDNSProxy] and
// [replaceEnvoy] each clear a part from inf when they stop the part,
// and they store the replacement in inf when the replacement runs.
func replaceInfrastructure(
	ctx context.Context, usr *config.User, uids firewall.UIDs, inf *infra, in *reloadInputs,
) error {
	cfg := in.cfg

	// Envoy drops the events that it still holds when it stops, so
	// the reload waits for them first. The running Envoy matches only
	// the rules of the previous config and the CA certificate that
	// the trust store holds. When the reload created a new CA, the
	// install replaces that certificate. During a wait after the
	// install, clients that trust only the new CA certificate reject
	// the certificates of that Envoy.
	inf.waitForEnvoyFlush(ctx)

	// Install the CA cert if MITM certs were generated. The reload
	// keeps the stored CA, so the install usually writes the
	// certificate that the trust store holds. When the reload created
	// a new CA, the running Envoy serves certificates of the previous
	// CA until this function replaces Envoy. The install therefore
	// belongs to the phase whose errors shut the daemon down.
	caCertPath := usr.CADir + "/ca.pem"

	_, err := os.Stat(caCertPath)
	if err == nil {
		err = installCA(ctx, caCertPath)
		if err != nil {
			return fmt.Errorf("installing CA: %w", err)
		}

		if uids.VMMode {
			err = copyFile(caCertPath, caContainerTrustPath)
			if err != nil {
				return fmt.Errorf("copying CA for container trust: %w", err)
			}
		}
	}

	// Check IPv6 state.
	sys := sysctl.New()
	ipv6Disabled := verifyIPv6State(ctx, sys)

	if ipv6Disabled {
		disableIPv6(ctx, sys)
	}

	needsEnvoy := !cfg.IsEgressBlocked()
	envoySettings := cfg.EnvoyDefaults()

	// ApplyRules deletes the terrarium tables before it applies the new
	// rules atomically, so the previous rules are gone when it returns
	// an error.
	err = inf.applyRules(ctx, in.conn, cfg, uids)
	if err != nil {
		return err
	}

	inf.conn = in.conn

	// Re-run policy routing (idempotent: delete-then-add / RouteReplace).
	if needsEnvoy {
		err = firewall.SetupPolicyRouting(ctx, sys, ipv6Disabled)
		if err != nil {
			return fmt.Errorf("setting up policy routing: %w", err)
		}
	}

	// Forward routing is always needed in VM mode (idempotent sysctl
	// writes). This call must follow SetupPolicyRouting, because both
	// write net.ipv4.conf.all.rp_filter.
	err = firewall.SetupForwardRouting(ctx, sys)
	if err != nil {
		return fmt.Errorf("setting up forward routing: %w", err)
	}

	dnsOpts := []dnsproxy.Option{
		dnsproxy.WithFQDNSetFunc(func(ctx context.Context, setName string, ips []net.IP, ttl time.Duration) error {
			return firewall.UpdateFQDNSet(in.dnsConn, setName, ips, ttl)
		}),
		dnsproxy.WithVMMode(),
		// Reuse the existing eventstore handle; stats.path,
		// stats.socket, stats.enabled are startup-only.
		dnsproxy.WithEventStore(inf.eventStore),
		// Reuse the existing reverse cache so attribution state
		// survives reload. The cache is never recreated here.
		dnsproxy.WithReverseCache(inf.dnsCache),
	}

	warnStartupOnlyStatsChanges(ctx, inf.boundStats, cfg)
	inf.warnFirewallLogNotRecorded(ctx, cfg)

	// Apply any retention changes from the new config to the
	// existing store (lock-free swap on the writer goroutine).
	if inf.eventStore != nil {
		perSource := cfg.StatsRetentionPerSource()
		inf.eventStore.SetRetention(eventstore.Retention{
			MaxAge:  cfg.StatsRetentionMaxAge(),
			MaxRows: cfg.StatsRetentionMaxRows(),
			PerSource: eventstore.PerSourceCaps{
				Firewall: perSource.Firewall,
				DNS:      perSource.DNS,
				Envoy:    perSource.Envoy,
			},
		})
	}

	// Stop the old DNS proxy and start a new one.
	err = replaceDNSProxy(ctx, inf, func() (*dnsproxy.Proxy, error) {
		return dnsproxy.Start(ctx, cfg, net.JoinHostPort(in.upstream, "53"), "127.0.0.1:53", ipv6Disabled,
			dnsOpts...,
		)
	})
	if err != nil {
		return err
	}

	// Stop the old Envoy, and start a new one when the new config
	// needs Envoy.
	var start func() (*envoyProcess, error)

	if needsEnvoy {
		start = func() (*envoyProcess, error) {
			return startEnvoy(ctx, usr, envoySettings, cfg)
		}
	}

	err = replaceEnvoy(ctx, inf, cfg, envoySettings.DrainTimeout.Duration, start)
	if err != nil {
		return err
	}

	// Best-effort conntrack flush to clear stale DNAT entries.
	err = netlink.ConntrackTableFlush(netlink.ConntrackTable)
	if err != nil {
		slog.DebugContext(ctx, "flushing conntrack after reload", slog.Any("err", err))
	}

	return nil
}

// replaceDNSProxy stops the DNS proxy of inf and then calls start to
// start its replacement. The replacement listens on the address of
// the proxy that it replaces, so the stop comes first.
//
// When replaceDNSProxy returns, inf names the DNS proxy that runs.
// When start returns an error, replaceDNSProxy returns an error that
// wraps it. No DNS proxy runs then, so inf names none.
func replaceDNSProxy(ctx context.Context, inf *infra, start func() (*dnsproxy.Proxy, error)) error {
	stopDNSProxy(ctx, inf.dnsProxy)

	inf.dnsProxy = nil

	proxy, err := start()
	if err != nil {
		return fmt.Errorf("starting DNS proxy: %w", err)
	}

	inf.dnsProxy = proxy

	return nil
}

// replaceEnvoy stops the Envoy of inf and then calls start to start
// its replacement. A nil start means that the new config does not
// need Envoy, so replaceEnvoy only stops the Envoy of inf.
//
// The stop does not wait for the last events of the Envoy of inf.
// [replaceInfrastructure] waits for them at the start of the reload.
//
// The replacement runs the policy cfg, and replaceEnvoy records it
// with [infra.setEnvoy]. Before the daemon stops the replacement, it
// waits for the flush wait of cfg. It then gives the replacement
// drainTimeout to exit.
//
// When replaceEnvoy returns, inf names the Envoy that runs. When
// start returns an error, replaceEnvoy returns that error and no
// Envoy runs, so inf names none.
func replaceEnvoy(
	ctx context.Context,
	inf *infra,
	cfg *config.Config,
	drainTimeout time.Duration,
	start func() (*envoyProcess, error),
) error {
	stopEnvoy(ctx, inf.envoyProc, inf.drainTimeout)

	inf.setEnvoy(nil, cfg, drainTimeout)

	if start == nil {
		return nil
	}

	proc, err := start()
	if err != nil {
		return err
	}

	inf.setEnvoy(proc, cfg, drainTimeout)

	return nil
}

// validateStartupOnlyStatsChanges returns an error when the new
// config requests a value for a startup-only stats field that the
// running process cannot rebind without dropping events. Only
// `stats.firewall.nflogGroup` is fatal here; path, socket, and
// enabled keep the warn-and-continue semantics in
// [warnStartupOnlyStatsChanges] because they bind to the eventstore
// handle and gRPC ALS UDS, which the running process cannot rebind.
//
// Called before [firewall.ApplyRules] so a rejected reload never
// updates the running rules. The reader continues consuming on the
// originally-bound group; restart to adopt a new value.
func validateStartupOnlyStatsChanges(_ context.Context, bound boundStats, cfg *config.Config) error {
	if bound.enabled && bound.nflogGroup != cfg.StatsFirewallNFLogGroup() {
		return fmt.Errorf("%w: bound=%d requested=%d",
			ErrReloadNFLogGroupChanged,
			bound.nflogGroup, cfg.StatsFirewallNFLogGroup())
	}

	return nil
}

// warnStartupOnlyStatsChanges logs a warning when the new YAML
// changes a stats field the running process cannot adopt without a
// restart: the SQLite path, the gRPC ALS UDS, or whether stats is
// enabled at all. Retention values are runtime-mutable and are not
// flagged here. The nflog group is enforced fatally by
// [validateStartupOnlyStatsChanges] before this runs.
//
// The Envoy and the firewall rules of the reload do not adopt the
// socket or the enabled state of cfg either. See [prepareReload] for
// the access loggers of Envoy, and [infra.applyRules] for the
// destination of the firewall log.
func warnStartupOnlyStatsChanges(ctx context.Context, bound boundStats, cfg *config.Config) {
	newEnabled := cfg.StatsEnabled()
	if bound.enabled != newEnabled {
		slog.WarnContext(ctx,
			"reload: stats.enabled change ignored (restart required)",
			slog.Bool("bound", bound.enabled),
			slog.Bool("requested", newEnabled))
	}

	newPath := cfg.StatsPath(config.StatsDBDefault())
	if bound.enabled && bound.path != newPath {
		slog.WarnContext(ctx,
			"reload: stats.path change ignored (restart required)",
			slog.String("bound", bound.path),
			slog.String("requested", newPath))
	}

	newSocket := cfg.StatsSocket(config.DefaultStatsSocket)
	if bound.enabled && bound.socket != newSocket {
		slog.WarnContext(ctx,
			"reload: stats.socket change ignored (restart required)",
			slog.String("bound", bound.socket),
			slog.String("requested", newSocket))
	}
}

// warnFirewallLogNotRecorded logs a warning when cfg enables stats and
// the firewall log, the config of the daemon's start enabled stats,
// and no nflog reader runs. The daemon starts the reader only when the
// config of its start enables both and its event store opens. A reload
// does not start one. The rules of the reload then write the firewall
// log to the kernel log, as [infra.applyRules] describes. The store
// does not receive firewall events until a restart.
//
// When stats was disabled at the start, [warnStartupOnlyStatsChanges]
// logs the warning for a cfg that enables it.
func (inf *infra) warnFirewallLogNotRecorded(ctx context.Context, cfg *config.Config) {
	if inf.nflogReader != nil || !inf.boundStats.enabled {
		return
	}

	if cfg.StatsEnabled() && cfg.FirewallLoggingEnabled() {
		slog.WarnContext(ctx,
			"reload: firewall log written to the kernel log and not recorded, "+
				"because the daemon started without an nflog reader (restart required)")
	}
}

// writePIDFile writes the current process ID to the given path.
func writePIDFile(path string) error {
	data := strconv.Itoa(os.Getpid())

	err := os.WriteFile(path, []byte(data), 0o644) //nolint:gosec // G306: PID files are world-readable.
	if err != nil {
		return fmt.Errorf("writing PID file: %w", err)
	}

	return nil
}
