//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/nftables"

	"go.jacobcolvin.com/terrarium/accesslog"
	"go.jacobcolvin.com/terrarium/certs"
	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/dnscache"
	"go.jacobcolvin.com/terrarium/dnsproxy"
	"go.jacobcolvin.com/terrarium/eventstore"
	"go.jacobcolvin.com/terrarium/firewall"
	"go.jacobcolvin.com/terrarium/nflog"
	"go.jacobcolvin.com/terrarium/sysctl"
)

var (
	// ErrNoCommand is returned when Init is called without a command to exec.
	ErrNoCommand = errors.New("no command specified")

	// ErrIPv6Unsecured is returned when IPv6 rules failed to load but IPv6
	// is still enabled on the host.
	ErrIPv6Unsecured = errors.New("IPv6 rules not loaded and IPv6 still enabled")

	// ErrLoopbackIPv6Disabled is returned when the sysctl
	// net.ipv6.conf.lo.disable_ipv6 disables IPv6 on the loopback
	// interface of a host that has IPv6 enabled, and init cannot set
	// the sysctl to 0.
	ErrLoopbackIPv6Disabled = errors.New("IPv6 is disabled on the loopback interface")
)

const (
	// The copy of the terrarium CA certificate in the directory of the
	// system trust store.
	caTrustStorePath = "/usr/local/share/ca-certificates/terrarium-ca.crt"

	// The copy of the terrarium CA certificate that containerd and
	// containers trust in VM mode.
	caContainerTrustPath = "/etc/terrarium/ca.pem"
)

// ParseUpstreamDNS extracts the first usable nameserver IP from
// resolv.conf content. It skips 127.0.0.1 and ::1 because those are
// the DNS proxy's own listen addresses -- using them as upstream would
// create a forwarding loop. Other loopback addresses like 127.0.0.53
// (dnsmasq) are valid upstreams and are not skipped. It returns the
// empty string when no usable nameserver is found.
func ParseUpstreamDNS(resolvConf string) string {
	for line := range strings.SplitSeq(resolvConf, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "nameserver") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				addr := fields[1]
				if addr == loopbackIPv4 || addr == loopbackIPv6 {
					continue
				}

				return addr
			}
		}
	}

	return ""
}

// infra holds the running infrastructure components started by
// [setupInfrastructure]. The caller owns cleanup via [shutdown].
type infra struct {
	// The Envoy that runs, or nil when none runs. [infra.setEnvoy]
	// sets it together with flushWait and drainTimeout.
	envoyProc     *envoyProcess
	dnsProxy      *dnsproxy.Proxy
	eventStore    *eventstore.Store
	accessLog     *accesslog.Server
	conn          firewall.Conn
	dnsCache      *dnscache.Cache
	nflogReader   *nflog.Reader
	nflogCancel   context.CancelFunc
	heartbeatStop context.CancelFunc

	// The stats config the [eventstore.Store] and [accesslog.Server]
	// were bound to at process start. Reload
	// diffs against it and warns on path/socket/enabled changes,
	// which require a process restart. The bootstrap of a reload
	// takes its access loggers from it, see [boundStats.alsConfig].
	boundStats boundStats

	// The time that [infra.waitForEnvoyFlush] keeps the Envoy of
	// envoyProc running before a stop of that Envoy. See
	// [infra.flushWaitFor].
	flushWait time.Duration

	// The time that [stopEnvoy] gives the Envoy of envoyProc to exit
	// after SIGTERM.
	drainTimeout time.Duration
}

// flushWaitFor returns the time that inf keeps an Envoy that runs cfg
// running before inf stops that Envoy. Within that time, the Envoy
// sends the events of the requests that it completed before the wait
// began. See [accessLogFlushWait] for the length of the wait.
//
// The wait is zero when inf does not have an access log server. Stats
// was disabled when the process started, or the event store or the
// socket did not open. The start and each reload then write a
// bootstrap without an access logger, as [openStartAccessLog] and
// [prepareReload] describe, so that Envoy does not send events.
//
// With an access log server, each Envoy of inf sends its events to
// that server, so inf waits. The stats.enabled and stats.socket values
// of cfg do not change the wait. The start binds the socket of its
// config, and each reload writes a bootstrap with the access loggers
// of [boundStats.alsConfig], which name the bound socket.
func (inf *infra) flushWaitFor(cfg *config.Config, drainTimeout time.Duration) time.Duration {
	if inf.accessLog == nil {
		return 0
	}

	return accessLogFlushWait(cfg, drainTimeout)
}

// setEnvoy makes proc the Envoy of inf. A nil proc means that no
// Envoy runs. The Envoy of proc runs the policy cfg, and a stop of
// that Envoy gives it drainTimeout to exit after SIGTERM. Before that
// stop, inf keeps the Envoy running for the wait that
// [infra.flushWaitFor] returns for cfg.
//
// The wait depends on the access log server of inf, so the caller
// sets that server before it calls setEnvoy.
func (inf *infra) setEnvoy(proc *envoyProcess, cfg *config.Config, drainTimeout time.Duration) {
	inf.envoyProc = proc
	inf.drainTimeout = drainTimeout
	inf.flushWait = inf.flushWaitFor(cfg, drainTimeout)
}

// waitForEnvoyFlush keeps the Envoy of inf running for the flush wait
// of inf. Within that time, Envoy sends the events of the requests
// that it completed before the call. Envoy keeps serving during the
// wait, and it still runs when waitForEnvoyFlush returns.
//
// When Envoy exits, the wait ends early. When inf has no Envoy, the
// call returns immediately.
func (inf *infra) waitForEnvoyFlush(ctx context.Context) {
	if inf.envoyProc == nil {
		return
	}

	waitForAccessLogFlush(ctx, inf.flushWait, inf.envoyProc.exited)
}

// flushAndStopEnvoy stops the Envoy of inf after the wait of
// [infra.waitForEnvoyFlush]. See [stopEnvoy] for the stop.
//
// It returns immediately when inf has no Envoy.
func (inf *infra) flushAndStopEnvoy(ctx context.Context) {
	// Envoy drops the events that it still holds when it stops, so it
	// keeps running until it has sent them.
	inf.waitForEnvoyFlush(ctx)
	stopEnvoy(ctx, inf.envoyProc, inf.drainTimeout)
}

// boundStats holds the startup-only fields of the stats config. The
// path and socket fields name the on-disk database and gRPC ALS UDS,
// which a running process cannot rebind; enabled gates both. Buffer
// sizing is omitted because reload always restarts Envoy.
//
// The nflogGroup field is captured from
// [config.Config.StatsFirewallNFLogGroup] at bind time. A running
// reader cannot rebind the netlink socket
// without dropping events, so reload rejects the new config when this
// changes. The log rules of each reload name this group when the
// reader runs, see [infra.applyRules].
type boundStats struct {
	path       string
	socket     string
	nflogGroup uint16
	enabled    bool
}

// alsConfig returns the access loggers of the bootstrap that a reload
// writes for cfg when the access log server of the daemon runs. It
// implements [alsSelector].
//
// A reload does not bind the socket again. The access loggers
// therefore name the socket of b, which the server binds, and the
// bootstrap holds them even when cfg disables stats. The Envoy of the
// reload adopts neither the stats.socket nor the stats.enabled value
// of cfg, and [warnStartupOnlyStatsChanges] logs a warning for each of
// those changes.
//
// The buffer size and the flush interval come from cfg, because each
// reload starts a new Envoy.
func (b boundStats) alsConfig(_ context.Context, cfg *config.Config) alsConfig {
	return alsConfig{
		enabled:  true,
		socket:   b.socket,
		bufBytes: cfg.StatsBufferBytes(),
		flushMs:  cfg.StatsFlushIntervalMs(),
	}
}

// firewallLogOptions returns the options of [firewall.ApplyRules] that
// select the destination of the firewall log. The reader argument is
// the nflog reader of the process, and nil means that no reader runs.
//
// With a reader, the log rules send their entries to group, which
// must be the group that the reader binds. Without a reader, the
// function does not return an option, so the log rules write to the
// kernel log. The kernel drops the entries of a group that no process
// reads, so the stats block of a config alone never selects the group.
func firewallLogOptions(reader *nflog.Reader, group uint16) []firewall.Option {
	if reader == nil {
		return nil
	}

	return []firewall.Option{firewall.WithNFLogGroup(group)}
}

// applyRules applies the nftables rules of cfg through conn with
// [firewall.ApplyRules]. Each reload of inf applies its rules with it.
//
// The firewall log keeps the destination that the start of inf gave
// it, see [firewallLogOptions]. A reload does not start or stop the
// nflog reader, so the stats.enabled value of cfg does not select the
// destination. The log rules exist only when cfg enables the firewall
// log.
func (inf *infra) applyRules(ctx context.Context, conn firewall.Conn, cfg *config.Config, uids firewall.UIDs) error {
	err := firewall.ApplyRules(ctx, conn, cfg, uids,
		firewallLogOptions(inf.nflogReader, inf.boundStats.nflogGroup)...)
	if err != nil {
		return fmt.Errorf("applying firewall rules: %w", err)
	}

	return nil
}

// setupInfrastructure performs the shared initialization sequence:
// generate configs, apply nftables rules, start DNS proxy, start
// Envoy, and create the ready file of usr. On success the caller owns
// cleanup via [shutdown]. On error, all resources are cleaned up
// before returning. See [signalReady] for a ready file that the call
// cannot create.
//
// Every call generates the configs with [generateStartConfigs], so
// the Envoy of the call never loads a bootstrap that the call found.
//
// With stats enabled, that bootstrap holds access loggers. When the
// access log server of the call does not start, the call writes the
// bootstrap again without them before it starts Envoy. See
// [openStartAccessLog].
func setupInfrastructure(ctx context.Context, usr *config.User, uids firewall.UIDs) (*infra, error) {
	// Capture upstream DNS from resolv.conf.
	resolvData, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("reading /etc/resolv.conf: %w", err)
	}

	upstream := ParseUpstreamDNS(string(resolvData))

	gen, err := generateStartConfigs(ctx, usr, uids)
	if err != nil {
		return nil, err
	}

	cfg := gen.cfg

	// Install CA cert into trust store if MITM certs were generated.
	caCertPath := usr.CADir + "/ca.pem"

	_, err = os.Stat(caCertPath)
	if err == nil {
		slog.InfoContext(ctx, "installing terrarium CA into trust store")

		err := installCA(ctx, caCertPath)
		if err != nil {
			return nil, err
		}

		// VM mode: copy CA to a well-known path so containerd and
		// containers can be configured to trust it. Containerd
		// registry access requires hosts.toml to reference this path;
		// application containers need it volume-mounted or built in.
		if uids.VMMode {
			err = copyFile(caCertPath, caContainerTrustPath)
			if err != nil {
				return nil, fmt.Errorf("copying CA for container trust: %w", err)
			}
		}
	}

	envoySettings := cfg.EnvoyDefaults()

	needsEnvoy := !cfg.IsEgressBlocked()

	// Apply nftables firewall rules atomically via netlink.
	conn, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("creating nftables connection: %w", err)
	}

	// VM mode: verify boot-time tables exist before any rule swap.
	// Run before ApplyRules deletes and recreates the terrarium table.
	if uids.VMMode {
		firewall.CheckBootTables(ctx, conn)
	}

	// Open the event store before binding nflog or applying rules.
	// A failure here logs and disables ingestion. The data plane
	// never blocks on stats.
	store := openEventStore(ctx, cfg, usr, uids)

	var storeCleanedUp bool

	defer func() {
		if storeCleanedUp {
			return
		}

		closeErr := store.Close() //nolint:contextcheck // shutdown flush must not inherit a cancelable ctx.
		if closeErr != nil {
			slog.DebugContext(ctx, "closing event store on init failure", slog.Any("err", closeErr))
		}
	}()

	// Reverse-attribution cache for nflog ingestion. Lives on
	// [*infra] so it survives reload (the recreated DNS proxy gets
	// the same cache reference).
	dnsCache := dnscache.New()

	var dnsCacheCleanedUp bool

	defer func() {
		if dnsCacheCleanedUp {
			return
		}

		dnsCache.Close()
	}()

	// Bind the nflog reader before ApplyRules so the kernel has a
	// netlink listener as soon as the new `log group N prefix`
	// rules go live. Without it, early packets are silently
	// dropped. Bind failure is fatal in daemon mode (vmMode=true)
	// and tolerated in init mode. Without a reader, the log rules
	// write to the kernel log. A start whose event store did not
	// open does not bind a reader.
	nflogReader, nflogCancel, err := openNflog(ctx, cfg, store, dnsCache, uids.VMMode)
	if err != nil {
		return nil, fmt.Errorf("opening nflog reader: %w", err)
	}

	var nflogCleanedUp bool

	defer func() {
		if nflogCleanedUp {
			return
		}

		if nflogCancel != nil {
			nflogCancel()
		}

		if nflogReader != nil {
			closeErr := nflogReader.Close()
			if closeErr != nil {
				slog.DebugContext(ctx, "closing nflog reader on init failure", slog.Any("err", closeErr))
			}
		}
	}()

	slog.InfoContext(ctx, "applying nftables firewall rules")

	err = firewall.ApplyRules(ctx, conn, cfg, uids,
		firewallLogOptions(nflogReader, cfg.StatsFirewallNFLogGroup())...)
	if err != nil {
		return nil, fmt.Errorf("applying firewall rules: %w", err)
	}

	// Clean up firewall on error return so a restart in the same
	// network namespace starts with clean state.
	var firewallCleanedUp bool

	defer func() {
		if firewallCleanedUp {
			return
		}

		if needsEnvoy {
			firewall.CleanupPolicyRouting(ctx)
		}

		cleanupErr := firewall.Cleanup(ctx, conn)
		if cleanupErr != nil {
			slog.DebugContext(ctx, "cleaning up firewall on init failure", slog.Any("err", cleanupErr))
		}
	}()

	// Check IPv6 state. With nftables inet tables, IPv6 rules are
	// applied regardless of IPv6 stack availability (they simply
	// never match if IPv6 is disabled).
	sys := sysctl.New()

	ipv6Disabled, err := prepareIPv6(ctx, sys)
	if err != nil {
		return nil, err
	}

	// Set up policy routing for TPROXY when Envoy is needed.
	if needsEnvoy {
		err := firewall.SetupPolicyRouting(ctx, sys, ipv6Disabled)
		if err != nil {
			return nil, fmt.Errorf("setting up policy routing: %w", err)
		}
	}

	// VM mode: set the sysctl parameters that forwarded container
	// traffic needs. This call must follow SetupPolicyRouting, because
	// both write net.ipv4.conf.all.rp_filter.
	if uids.VMMode {
		err := firewall.SetupForwardRouting(ctx, sys)
		if err != nil {
			return nil, fmt.Errorf("setting up forward routing: %w", err)
		}
	}

	// Create a separate nftables connection for the DNS proxy to
	// avoid batching conflicts with rule setup.
	dnsConn, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("creating DNS proxy nftables connection: %w", err)
	}

	// Bind the gRPC ALS UDS before Envoy boots so its first stream
	// connect succeeds. A server that does not start logs a warning
	// and disables ingestion. The call then writes the bootstrap
	// again without the access loggers.
	accessLogSrv, err := openStartAccessLog(ctx, usr, gen, store, uids.Envoy)
	if err != nil {
		return nil, err
	}

	var accessLogCleanedUp bool

	defer func() {
		if accessLogCleanedUp || accessLogSrv == nil {
			return
		}

		alsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()

		accessLogSrv.Shutdown(alsCtx)
	}()

	// Start DNS proxy with nftables set update function.
	dnsOpts := []dnsproxy.Option{
		dnsproxy.WithFQDNSetFunc(func(ctx context.Context, setName string, ips []net.IP, ttl time.Duration) error {
			return firewall.UpdateFQDNSet(dnsConn, setName, ips, ttl)
		}),
		dnsproxy.WithEventStore(store),
		dnsproxy.WithReverseCache(dnsCache),
	}

	if uids.VMMode {
		dnsOpts = append(dnsOpts, dnsproxy.WithVMMode())
	}

	dnsProxy, err := dnsproxy.Start(ctx, cfg, net.JoinHostPort(upstream, "53"), "127.0.0.1:53", ipv6Disabled,
		dnsOpts...,
	)
	if err != nil {
		return nil, fmt.Errorf("starting DNS proxy: %w", err)
	}

	// Shut down DNS proxy on error return so goroutines and listeners
	// do not leak.
	var dnsProxyCleanedUp bool

	defer func() {
		if dnsProxyCleanedUp {
			return
		}

		shutdownErr := dnsProxy.Shutdown()
		if shutdownErr != nil {
			slog.DebugContext(ctx, "shutting down DNS proxy on init failure", slog.Any("err", shutdownErr))
		}
	}()

	// Start Envoy only when listeners are needed.
	var envoyProc *envoyProcess

	if needsEnvoy {
		envoyProc, err = startEnvoy(ctx, usr, envoySettings, cfg)
		if err != nil {
			return nil, err
		}
	}

	inf := &infra{
		dnsProxy:    dnsProxy,
		eventStore:  store,
		accessLog:   accessLogSrv,
		conn:        conn,
		dnsCache:    dnsCache,
		nflogReader: nflogReader,
		nflogCancel: nflogCancel,
		boundStats: boundStats{
			enabled:    cfg.StatsEnabled(),
			path:       cfg.StatsPath(config.StatsDBDefault()),
			socket:     cfg.StatsSocket(config.DefaultStatsSocket),
			nflogGroup: cfg.StatsFirewallNFLogGroup(),
		},
	}

	inf.setEnvoy(envoyProc, cfg, envoySettings.DrainTimeout.Duration)

	// Every part runs, and inf holds each of them. Disable the
	// error-path cleanup defers, because the owner of inf cleans up
	// from this point. The call of signalReady cleans up inf when it
	// returns an error. Otherwise the caller receives inf and cleans
	// it up.
	firewallCleanedUp = true
	dnsProxyCleanedUp = true
	accessLogCleanedUp = true
	storeCleanedUp = true
	dnsCacheCleanedUp = true
	nflogCleanedUp = true

	// Every part runs the config, so record it as the policy in
	// force. The snapshot comes before the ready file, so a process
	// that waits for the file finds the snapshot queued.
	recordPolicySnapshot(ctx, store, cfg, usr.ConfigPath)

	err = signalReady(ctx, usr.ReadyFile, inf)
	if err != nil {
		return nil, err
	}

	// Heartbeat is peer-lifetime to the event store and dns cache:
	// reload does not restart it. The goroutine reads through the
	// same [*infra] reference, so reload-time component swaps are
	// picked up automatically on the next tick.
	inf.heartbeatStop = startHeartbeat(ctx, inf.eventStore, inf.heartbeatCounters)

	return inf, nil
}

// signalReady creates the ready file at path. The file tells each
// process that waits for it that every part of inf runs. An empty
// path means that the start has no ready file, and signalReady then
// returns nil.
//
// When signalReady cannot create the file, it cleans up inf with
// [shutdown] and returns the error. [setupInfrastructure] does not
// return inf after that error, so later code cannot stop the Envoy of
// inf or remove its firewall rules.
func signalReady(ctx context.Context, path string, inf *infra) error {
	if path == "" {
		return nil
	}

	err := createReadyFile(path)
	if err != nil {
		shutdown(ctx, inf)

		return err
	}

	return nil
}

// heartbeatCounters adds the counters of the nflog reader and of the
// DNS cache of inf to h. It is the [heartbeatCounters] of the init and
// daemon modes. The counters of a nil nflog reader stay zero, which
// is the case in unrestricted mode and with firewall logging
// disabled. The counters of a nil DNS cache stay zero as well.
func (inf *infra) heartbeatCounters(h *eventstore.Heartbeat) {
	if inf.nflogReader != nil {
		h.NFLogKernelDrops = inf.nflogReader.KernelDrops()
		h.NFLogParseErrors = inf.nflogReader.ParseErrors()
		h.NFLogLastEvent = inf.nflogReader.LastEventTime()
	}

	if inf.dnsCache != nil {
		h.DNSCacheSize = int64(inf.dnsCache.Size())
		h.DNSCacheEvictions = inf.dnsCache.Evictions()
	}
}

// openNflog binds the nfnetlink_log reader when stats and firewall
// logging are both enabled. Returns (nil, nil, nil) when either is
// disabled. On bind failure, returns an error in daemon mode
// (`vmMode=true`) so the system-wide host fails fast. In init mode it
// logs and returns (nil, nil, nil) so the per-container workload
// still starts when CAP_NET_ADMIN is flaky.
//
// A nil store means that [openEventStore] did not open the event
// store. A reader with a nil store discards each entry that the kernel
// sends to its group. So openNflog does not bind a reader then. It
// logs a warning and returns (nil, nil, nil) in both modes.
//
// The firewall rules of the caller follow the reader, see
// [firewallLogOptions]. The function returns a nil reader without the
// store and after a bind failure in init mode. The log rules then
// write to the kernel log, and the store does not receive firewall
// events.
//
// The returned [context.CancelFunc] stops the goroutine running
// [Reader.Run].
func openNflog(
	ctx context.Context, cfg *config.Config, store *eventstore.Store,
	resolver nflog.Resolver, vmMode bool,
) (*nflog.Reader, context.CancelFunc, error) {
	if !cfg.StatsEnabled() || !cfg.FirewallLoggingEnabled() {
		return nil, nil, nil
	}

	if store == nil {
		slog.WarnContext(ctx,
			"stats: event store not open, firewall log written to the kernel log and not recorded")

		return nil, nil, nil
	}

	group := cfg.StatsFirewallNFLogGroup()

	reader, err := nflog.New(group, store, resolver)
	if err != nil {
		if vmMode {
			return nil, nil, fmt.Errorf("binding nflog group %d: %w", group, err)
		}

		slog.WarnContext(ctx, "stats: opening nflog reader, firewall ingestion disabled",
			slog.Uint64("group", uint64(group)),
			slog.Any("err", err),
		)

		return nil, nil, nil
	}

	runCtx, cancel := context.WithCancel(ctx)

	go func() {
		runErr := reader.Run(runCtx)
		if runErr != nil {
			slog.WarnContext(runCtx, "nflog reader exited",
				slog.Uint64("group", uint64(group)),
				slog.Any("err", runErr),
			)
		}
	}()

	slog.InfoContext(ctx, "stats: nflog reader bound",
		slog.Uint64("group", uint64(group)),
	)

	return reader, cancel, nil
}

// openAccessLog binds the gRPC AccessLog UDS when stats is enabled.
// The socket is chowned to envoyUID so a non-root Envoy can connect.
// On failure it logs and returns nil so the rest of init proceeds;
// the data plane is never blocked by stats ingestion.
func openAccessLog(
	ctx context.Context, cfg *config.Config, store *eventstore.Store, envoyUID uint32,
) *accesslog.Server {
	if !cfg.StatsEnabled() || store == nil {
		return nil
	}

	socket := cfg.StatsSocket(config.DefaultStatsSocket)

	srv, err := accesslog.Start(ctx, socket, store,
		accesslog.WithSocketOwner(int(envoyUID)))
	if err != nil {
		slog.WarnContext(ctx, "stats: opening accesslog socket, ingestion disabled",
			slog.String("socket", socket),
			slog.Any("err", err))

		return nil
	}

	slog.InfoContext(ctx, "stats: accesslog socket open",
		slog.String("socket", socket))

	return srv
}

// openStartAccessLog opens the access log server of a start of init
// or of the daemon with [openAccessLog]. The bootstrap of gen at the
// path of usr then holds access loggers only when that server runs.
//
// When [openAccessLog] returns nil, openStartAccessLog writes the
// bootstrap again with [generated.omitAccessLoggers]. The Envoy of
// the start then loads a bootstrap without access loggers and without
// the access log cluster, so it does not connect to a socket that no
// server binds. The start still continues without the server. It
// returns an error only when it cannot write the bootstrap.
func openStartAccessLog(
	ctx context.Context, usr *config.User, gen *generated, store *eventstore.Store, envoyUID uint32,
) (*accesslog.Server, error) {
	srv := openAccessLog(ctx, gen.cfg, store, envoyUID)
	if srv == nil {
		err := gen.omitAccessLoggers(ctx, usr)
		if err != nil {
			return nil, fmt.Errorf("removing the access loggers of the bootstrap: %w", err)
		}
	}

	return srv, nil
}

// openEventStore opens the SQLite event store when stats is enabled.
// On failure it logs and returns nil so [Store] receivers behave as
// no-ops; the data plane is never blocked by stats ingestion. The
// caller owns the returned store via the infra struct.
func openEventStore(
	ctx context.Context, cfg *config.Config, usr *config.User, uids firewall.UIDs,
) *eventstore.Store {
	if !cfg.StatsEnabled() {
		return nil
	}

	path := cfg.StatsPath(config.StatsDBDefault())

	mode := eventstore.ModeInit
	if uids.VMMode {
		mode = eventstore.ModeDaemon
	}

	terrariumUID, err := parseUID(usr.UID)
	if err != nil {
		slog.WarnContext(ctx, "stats: parsing UID", slog.Any("err", err))
	}

	perSource := cfg.StatsRetentionPerSource()
	opts := []eventstore.Option{
		eventstore.WithMode(mode),
		eventstore.WithConfigPath(absConfigPath(usr.ConfigPath)),
		eventstore.WithRetention(eventstore.Retention{
			MaxAge:  cfg.StatsRetentionMaxAge(),
			MaxRows: cfg.StatsRetentionMaxRows(),
			PerSource: eventstore.PerSourceCaps{
				Firewall: perSource.Firewall,
				DNS:      perSource.DNS,
				Envoy:    perSource.Envoy,
			},
		}),
	}

	if terrariumUID > 0 {
		opts = append(opts, eventstore.WithUID(int(terrariumUID)))
	}

	store, err := eventstore.Open(ctx, path, opts...)
	if err != nil {
		slog.WarnContext(ctx, "stats: opening event store, ingestion disabled",
			slog.String("path", path),
			slog.Any("err", err))

		return nil
	}

	slog.InfoContext(ctx, "stats: event store opened",
		slog.String("path", path),
		slog.String("instance", store.InstanceID()))

	return store
}

// Init performs the full terrarium initialization sequence for
// container mode: generates configs if needed, applies nftables
// firewall rules, starts the DNS proxy and Envoy, then drops
// privileges and execs the given command as a supervised child
// process. It returns nil when the child exits with status 0, and
// an [*ExitError] carrying the child's exit code when the child
// exits with another status. When a signal ends the child, it logs
// the signal and returns an [*ExitError] with the code 128 plus the
// signal number. Use [Daemon] for VM-wide filtering without a
// supervised child process.
func Init(ctx context.Context, usr *config.User, args []string) error {
	if len(args) == 0 {
		return ErrNoCommand
	}

	terrariumUID, err := parseUID(usr.UID)
	if err != nil {
		return err
	}

	envoyUID, err := parseUID(usr.EnvoyUID)
	if err != nil {
		return err
	}

	uids := firewall.UIDs{
		Terrarium:   terrariumUID,
		Envoy:       envoyUID,
		Root:        0,
		ExcludeUIDs: toUint32s(usr.ExcludeDNSUIDs),
	}

	inf, err := setupInfrastructure(ctx, usr, uids)
	if err != nil {
		return err
	}

	// Prepare privilege drop.
	sys := sysctl.New()

	writeErr := sys.Write("0 "+usr.UID, "net", "ipv4", "ping_group_range")
	if writeErr != nil {
		slog.DebugContext(ctx, "setting ping group range", slog.Any("err", writeErr))
	}

	// Start user command as a supervised child process with dropped
	// privileges. It inherits PID 1's process group so terminal
	// signals (SIGINT, SIGWINCH) reach it naturally.
	userArgs := append([]string{
		"exec",
		"--reuid=" + usr.UID, "--regid=" + usr.GID, "--init-groups",
		"--no-new-privs", "--inh-caps=-all", "--bounding-set=-all", "--",
	}, args...)
	//nolint:gosec // G204: args from CLI flags and user input.
	userCmd := exec.CommandContext(ctx, "/proc/self/exe", userArgs...)
	userCmd.Stdin = os.Stdin
	userCmd.Stdout = os.Stdout
	userCmd.Stderr = os.Stderr

	// Register signal handler before starting the user command so
	// that a SIGTERM arriving between Start() and Notify() is
	// caught instead of triggering Go's default termination.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	err = userCmd.Start()
	if err != nil {
		signal.Stop(sigCh)

		return fmt.Errorf("starting user command: %w", err)
	}

	// Wait for user command exit or signal, whichever comes first.
	waitCh := make(chan error, 1)
	go func() { waitCh <- userCmd.Wait() }()

	var waitErr error

	select {
	case waitErr = <-waitCh:
		// User command exited on its own.
	case sig := <-sigCh:
		// Forward signal to the user command (not the process group --
		// the runtime sends SIGTERM to PID 1 specifically).
		slog.InfoContext(ctx, "received signal, forwarding to user command",
			slog.Any("signal", sig),
		)

		err := userCmd.Process.Signal(sig)
		if err != nil {
			slog.WarnContext(ctx, "forwarding signal to user command",
				slog.Any("signal", sig),
				slog.Any("err", err),
			)
		}

		waitErr = <-waitCh
	}

	shutdown(ctx, inf)

	// Reap any remaining zombie children (PID 1 responsibility).
	for {
		_, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil)
		if err != nil {
			break
		}
	}

	return userCommandResult(ctx, waitErr)
}

// signalExitBase is the number that [userCommandResult] adds to the
// number of a signal to form the exit code for a user command that
// the signal ended. A shell reports the same code for a command that
// a signal ended, such as 143 for SIGTERM. Supervisors and scripts
// read a code in that range as a signal.
const signalExitBase = 128

// userCommandResult converts the error from the wait on the user
// command into the result of [Init]. It returns nil when the command
// exited with status 0. For a command that exited with another
// status, it returns an [*ExitError] with the exit code of the
// command. For a command that a signal ended, it logs a warning that
// names the signal and returns an [*ExitError] with the code
// [signalExitBase] plus the signal number. It wraps every other error.
func userCommandResult(ctx context.Context, waitErr error) error {
	if waitErr == nil {
		return nil
	}

	var exitErr *exec.ExitError

	if !errors.As(waitErr, &exitErr) {
		return fmt.Errorf("waiting for user command: %w", waitErr)
	}

	// The user command cannot report a signal that ends it, and no
	// shell stands between it and terrarium to report the signal.
	sig, ok := endingSignal(exitErr)
	if ok {
		slog.WarnContext(ctx, "user command ended on a signal",
			slog.String("signal", sig.String()),
		)

		return &ExitError{Code: signalExitBase + int(sig)}
	}

	return &ExitError{Code: exitErr.ExitCode()}
}

// endingSignal returns the signal that ended the process of exitErr.
// The second result is false when the process exited on its own.
func endingSignal(exitErr *exec.ExitError) (syscall.Signal, bool) {
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() {
		return 0, false
	}

	return status.Signal(), true
}

// shutdown performs cleanup in order: Envoy first (with drain wait),
// then the gRPC access-log server so no late stream pushes events
// into a stale store, then DNS proxy, then nftables, then the nflog
// reader so it sees no further kernel events, then the heartbeat
// goroutine (one final snapshot before exit), and finally the event
// store so any pending batched writes flush. Stopping Envoy before
// DNS lets in-flight requests resolve during Envoy's drain period.
// A nil [*infra] is a no-op.
//
// With stats enabled, Envoy keeps running for the wait of
// [infra.flushAndStopEnvoy] before shutdown stops it. The store then
// holds the events of the requests that Envoy completed before the
// call.
func shutdown(ctx context.Context, inf *infra) {
	if inf == nil {
		return
	}

	inf.flushAndStopEnvoy(ctx)
	shutdownAccessLog(ctx, inf.accessLog)
	stopDNSProxy(ctx, inf.dnsProxy)

	// Remove policy routes before the nftables table so that
	// TPROXY rules are inactive when routes are removed.
	firewall.CleanupPolicyRouting(ctx)

	if inf.conn != nil {
		err := firewall.Cleanup(ctx, inf.conn)
		if err != nil {
			slog.DebugContext(ctx, "cleaning up firewall on shutdown", slog.Any("err", err))
		}
	}

	// Stop the nflog reader after the firewall is torn down so the
	// kernel emits no further events into a closing socket.
	if inf.nflogCancel != nil {
		inf.nflogCancel()
	}

	if inf.nflogReader != nil {
		err := inf.nflogReader.Close()
		if err != nil {
			slog.DebugContext(ctx, "closing nflog reader on shutdown", slog.Any("err", err))
		}
	}

	// Stop the heartbeat goroutine before closing the event store so
	// the final shutdown snapshot can still send through the writer
	// channel.
	if inf.heartbeatStop != nil {
		inf.heartbeatStop()
	}

	// Close the event store last so its writer goroutine has time to
	// drain queued events from in-flight DNS/Envoy emit calls.
	err := inf.eventStore.Close() //nolint:contextcheck // shutdown flush must not inherit a cancelable ctx.
	if err != nil {
		slog.DebugContext(ctx, "closing event store on shutdown", slog.Any("err", err))
	}

	if inf.dnsCache != nil {
		inf.dnsCache.Close()
	}
}

// shutdownAccessLog gracefully stops the access-log server with a
// short deadline. The server should already be quiet because Envoy
// has exited by the time this runs.
func shutdownAccessLog(ctx context.Context, srv *accesslog.Server) {
	if srv == nil {
		return
	}

	alsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	srv.Shutdown(alsCtx)
}

// stopDNSProxy shuts down the DNS proxy. If the proxy is nil,
// it returns immediately.
func stopDNSProxy(ctx context.Context, proxy *dnsproxy.Proxy) {
	if proxy == nil {
		return
	}

	err := proxy.Shutdown()
	if err != nil {
		slog.DebugContext(ctx, "stopping DNS proxy", slog.Any("err", err))
	}
}

// installCA copies terrarium CA certificate into the system trust
// store at [caTrustStorePath] and installs it in the system CA bundle
// with [certs.InstallToBundle]. Every start and every reload that has
// a CA calls it. The bundle holds the certificate one time after each
// call, without the CA certificate of an earlier call.
//
// Envoy does not verify upstream servers against that bundle. It
// reads the roots file that [Generate] writes, which does not hold the
// CA certificate.
func installCA(ctx context.Context, caCertPath string) error {
	err := copyFile(caCertPath, caTrustStorePath)
	if err != nil {
		return fmt.Errorf("installing CA cert: %w", err)
	}

	err = certs.InstallToBundle(caCertPath)
	if err != nil {
		slog.WarnContext(ctx, "installing CA to bundle",
			slog.Any("err", err),
		)
	}

	return nil
}

// prepareIPv6 checks whether IPv6 is available, and it reports true
// when IPv6 is disabled. See [verifyIPv6State] for the check.
//
// When IPv6 is disabled, prepareIPv6 also disables it by sysctl on
// every interface, as defense in depth. When IPv6 is enabled,
// prepareIPv6 enables it on the loopback interface too, and it returns
// the error of [enableLoopbackIPv6].
func prepareIPv6(ctx context.Context, sys *sysctl.Sysctl) (bool, error) {
	if verifyIPv6State(ctx, sys) {
		slog.WarnContext(ctx, "IPv6 not available, disabling")
		disableIPv6(ctx, sys)

		return true, nil
	}

	err := enableLoopbackIPv6(ctx, sys)
	if err != nil {
		return false, err
	}

	return false, nil
}

// enableLoopbackIPv6 sets the sysctl net.ipv6.conf.lo.disable_ipv6 to
// 0 when the sysctl holds another value.
//
// A host can disable IPv6 on the loopback interface and keep it on
// the other interfaces. The loopback interface of such a host does
// not hold [::1]. The DNS proxy binds that address, and the firewall
// redirects the IPv6 connections of the workload to it. The kernel
// also rejects the IPv6 route of [firewall.SetupPolicyRouting], which
// goes through the loopback interface. So the policy applies to the
// IPv6 traffic of the other interfaces only when IPv6 is enabled on
// the loopback interface.
//
// It returns [ErrLoopbackIPv6Disabled] when it cannot write the
// sysctl.
func enableLoopbackIPv6(ctx context.Context, sys *sysctl.Sysctl) error {
	param := []string{"net", "ipv6", "conf", "lo", "disable_ipv6"}

	val, err := sys.Read(param...)
	if err != nil {
		return fmt.Errorf("checking IPv6 on the loopback interface: %w", err)
	}

	if val == "0" {
		return nil
	}

	slog.WarnContext(ctx, "IPv6 is disabled on the loopback interface only, enabling it there",
		slog.String("sysctl", strings.Join(param, ".")),
	)

	err = sys.Disable(param...)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLoopbackIPv6Disabled, err)
	}

	return nil
}

// disableIPv6 attempts to disable IPv6 on all interfaces via procfs.
// Failures are logged but not returned because some kernels do not
// support the sysctl knobs.
func disableIPv6(ctx context.Context, sys *sysctl.Sysctl) {
	err := sys.Enable("net", "ipv6", "conf", "all", "disable_ipv6")
	if err != nil {
		slog.DebugContext(ctx, "disabling IPv6 on all interfaces", slog.Any("err", err))
	}

	err = sys.Enable("net", "ipv6", "conf", "default", "disable_ipv6")
	if err != nil {
		slog.DebugContext(ctx, "disabling IPv6 on default interface", slog.Any("err", err))
	}
}

// verifyIPv6State checks whether IPv6 is available. Returns true when
// IPv6 appears disabled (sysctl flag set to 1 or unreadable).
func verifyIPv6State(ctx context.Context, sys *sysctl.Sysctl) bool {
	val, err := sys.Read("net", "ipv6", "conf", "all", "disable_ipv6")
	if err != nil {
		slog.DebugContext(ctx, "reading IPv6 disable flag", slog.Any("err", err))

		return true
	}

	return val == "1"
}

// startEnvoy prepares the log file, starts the Envoy process, and
// waits until that Envoy answers on its ready socket. See
// [waitForEnvoy] for the wait.
//
// It returns [ErrEnvoyNotRunning] when Envoy does not answer before the
// startup timeout expires. In that case it stops the Envoy process
// before it returns. It also returns [ErrEnvoyNotRunning] when Envoy
// exits before it answers, for example because another process holds
// one of its listener ports. It then returns without a wait for the
// startup timeout, and the error wraps [ErrEnvoyExited] and gives the
// exit status.
func startEnvoy(
	ctx context.Context, usr *config.User,
	settings config.EnvoySettings, cfg *config.Config,
) (*envoyProcess, error) {
	envoyUID, err := parseUID(usr.EnvoyUID)
	if err != nil {
		return nil, err
	}

	envoyLogPath := cfg.EnvoyLogPath(usr.EnvoyLogPath)

	err = prepareEnvoyLogFile(envoyLogPath, int(envoyUID))
	if err != nil {
		return nil, err
	}

	// The runtime directory of terrarium holds the ready socket. The
	// path of that directory is short and does not depend on the
	// environment, so the socket path always fits the limit of the
	// platform. Envoy runs with the group ID usr.EnvoyUID.
	runtimeDir := filepath.Dir(config.DefaultStatsSocket)

	readySocket, err := newReadySocket(ctx, runtimeDir, int(envoyUID))
	if err != nil {
		return nil, err
	}

	defer removeReadySocket(ctx, readySocket)

	// The walk starts at the parent of the path that it receives,
	// which is runtimeDir, so the directory of the socket keeps its
	// mode.
	err = ensurePathTraversable(filepath.Dir(readySocket))
	if err != nil {
		return nil, fmt.Errorf("making ready socket path traversable: %w", err)
	}

	readyOverlay, err := readyOverlayYAML(readySocket)
	if err != nil {
		return nil, err
	}

	//nolint:gosec // G204: args from config.User populated via CLI flags.
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "exec",
		"--reuid="+usr.EnvoyUID, "--regid="+usr.EnvoyUID, "--clear-groups",
		"--inh-caps=+cap_net_admin", "--ambient-caps=+cap_net_admin",
		"--", "envoy")
	cmd.Args = append(cmd.Args,
		initEnvoyArgs(usr.EnvoyConfigPath, readyOverlay, cfg.EnvoyLogLevel(), envoyLogPath)...)
	cmd.Stderr = os.Stderr

	return startEnvoyAndWait(ctx, cmd, readySocket, settings)
}

// initEnvoyArgs returns the arguments of the Envoy that [startEnvoy]
// runs for init and for the daemon. Envoy loads the bootstrap at
// bootstrapPath together with readyOverlay, which is the YAML that
// [readyOverlayYAML] returns. It logs at logLevel and writes its
// process log to logPath.
//
// The arguments disable hot restart. An Envoy with hot restart binds
// abstract Unix domain sockets, and it exits when it reads a terminate
// request from one of them. Abstract sockets have no file permissions,
// so every process in the network namespace of that Envoy can send the
// request. In container mode, the workload runs in that namespace.
//
// A reload stops Envoy and then starts another Envoy process, so
// terrarium does not use hot restart. See [replaceEnvoy].
func initEnvoyArgs(bootstrapPath, readyOverlay, logLevel, logPath string) []string {
	return []string{
		"-c", bootstrapPath,
		"--config-yaml", readyOverlay,
		envoyFlagLogLevel, logLevel,
		envoyFlagLogPath, logPath,
		// Envoy v1.37 added cgroup-aware CPU detection that uses
		// conservative floor rounding. In constrained containers
		// this can reduce worker threads to 1. Pin to 2 for
		// stable listener handling.
		envoyFlagConcurrency, "2",
		envoyFlagDisableHotRestart,
	}
}

// prepareEnvoyLogFile creates the log file's parent directory, ensures
// the path is traversable by unprivileged users, and pre-creates the
// file owned by the Envoy UID with world-readable permissions so the
// terrarium user can read it.
func prepareEnvoyLogFile(path string, ownerUID int) error {
	err := os.MkdirAll(filepath.Dir(path), 0o755) //nolint:gosec // G703: log path from config.
	if err != nil {
		return fmt.Errorf("creating log directory: %w", err)
	}

	//nolint:gosec // G302: world-readable so the terrarium user can read envoy logs.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("creating log file: %w", err)
	}

	closeErr := f.Close()
	if closeErr != nil {
		return fmt.Errorf("closing log file: %w", closeErr)
	}

	err = os.Chown(path, ownerUID, ownerUID) //nolint:gosec // G703: log path from config.
	if err != nil {
		return fmt.Errorf("chown log file: %w", err)
	}

	err = ensurePathTraversable(path)
	if err != nil {
		return fmt.Errorf("making log path traversable: %w", err)
	}

	return nil
}

// parseUID parses a numeric string as a user or group ID and returns
// it as a uint32. It rejects empty strings, non-numeric input, and
// values outside the 32-bit unsigned range.
func parseUID(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("parsing UID %q: %w", s, err)
	}

	return uint32(n), nil
}

func toUint32s(us []uint) []uint32 {
	out := make([]uint32, len(us))
	for i, u := range us {
		if u > math.MaxUint32 {
			panic(fmt.Sprintf("value %d at index %d overflows uint32", u, i))
		}

		out[i] = uint32(u)
	}

	return out
}

// generateStartConfigs generates the configs of a start of init or
// of the daemon as [Generate] does. It returns the [generated] of
// that call, which holds the parsed config. Before it returns, it
// makes the path of the Envoy bootstrap traversable for the user of
// Envoy with [ensurePathTraversable].
//
// The user uids.Envoy owns each MITM leaf key that the call writes.
// Envoy runs as that user, and no other user can read the keys.
//
// It replaces the bootstrap and the roots file that exist at the
// paths of usr. Envoy therefore loads only files that this build
// generated from the config file and from the system CA bundle as
// they are at the start. Files of another origin can be wrong in
// these ways:
//
//   - The firewall and the DNS proxy of the start take their rules
//     from the config file. The bootstrap of another config file
//     enforces other HTTP rules.
//   - The bootstraps of terrarium v0.7.0 and earlier name the system
//     CA bundle as the roots that verify upstream servers. The start
//     installs the CA in usr.CADir in that bundle. So the Envoy of
//     such a bootstrap accepts an upstream server certificate that
//     the CA signed.
//   - The roots file of an earlier [Generate] holds the system CA
//     bundle as it was at that call.
func generateStartConfigs(ctx context.Context, usr *config.User, uids firewall.UIDs) (*generated, error) {
	slog.InfoContext(ctx, "generating envoy bootstrap, roots file, and MITM certificates")

	gen, err := generate(ctx, usr, uids.VMMode, containerALSConfig, certs.WithKeyOwner(int(uids.Envoy)))
	if err != nil {
		return nil, fmt.Errorf("generating configs: %w", err)
	}

	// The user of Envoy has another UID than the user of terrarium,
	// and a home directory such as /root usually has the mode 0700.
	err = ensurePathTraversable(usr.EnvoyConfigPath)
	if err != nil {
		return nil, fmt.Errorf("making envoy config path traversable: %w", err)
	}

	return gen, nil
}

// ensurePathTraversable walks up from the given file path and sets the
// world-execute bit on each parent directory that lacks it. This allows
// unprivileged users (like the envoy process) to traverse into
// directories that may be restricted (e.g., /root with mode 0700).
// Only the execute bit is added; read and write permissions are not
// modified. Symlinks in the path are resolved before walking to
// ensure permission changes apply to the real directory tree.
func ensurePathTraversable(path string) error {
	resolved, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("resolving symlinks in %s: %w", path, err)
	}

	dir := resolved

	// Collect directories from the file's parent up to /.
	var dirs []string

	for dir != "/" && dir != "." {
		dirs = append(dirs, dir)
		dir = filepath.Dir(dir)
	}

	for _, d := range dirs {
		info, err := os.Stat(d) //nolint:gosec // G703: dir path derived from config.
		if err != nil {
			return fmt.Errorf("stat %s: %w", d, err)
		}

		perm := info.Mode().Perm()
		if perm&0o001 == 0 {
			slog.Warn("adding world-execute bit for path traversal",
				slog.String("dir", d),
				slog.String("old_mode", fmt.Sprintf("%04o", perm)),
			)

			//nolint:gosec // G302: intentionally adding world-execute for path traversal.
			err := os.Chmod(d, perm|0o001)
			if err != nil {
				return fmt.Errorf("chmod %s: %w", d, err)
			}
		}
	}

	return nil
}

// copyFile copies a file from src to dst, creating parent directories.
func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("reading %s: %w", src, err)
	}

	err = os.MkdirAll(filepath.Dir(dst), 0o755)
	if err != nil {
		return fmt.Errorf("creating dir for %s: %w", dst, err)
	}

	err = os.WriteFile(dst, data, 0o644) //nolint:gosec // G703: path from caller.
	if err != nil {
		return fmt.Errorf("writing %s: %w", dst, err)
	}

	return nil
}
