package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.jacobcolvin.com/niceyaml"

	"go.jacobcolvin.com/terrarium/accesslog"
	"go.jacobcolvin.com/terrarium/certs"
	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/envoy"
)

// parseConfig parses and validates a YAML terrarium config with
// [config.ParseConfig]. It then logs a warning for each rule that
// validation accepts but that has no effect. See
// [warnICMPFamilyMismatches].
func parseConfig(ctx context.Context, data []byte) (*config.Config, error) {
	cfg, err := config.ParseConfig(ctx, data)
	if err != nil {
		return nil, err //nolint:wrapcheck // callers add the context.
	}

	warnICMPFamilyMismatches(ctx, cfg)

	return cfg, nil
}

// icmpFamilyMismatchMsg is the start of each warning of
// [warnICMPFamilyMismatches].
const icmpFamilyMismatchMsg = "policy: every icmps field of the rule has another address family " +
	"than the destinations of the rule, "

// warnICMPFamilyMismatches logs a warning for each rule that
// [config.Config.ICMPFamilyMismatches] returns. Every ICMP field of
// such a rule has an address family that no CIDR of the rule has, so
// the firewall creates no rule for it. Cilium accepts the same policy
// and matches nothing with the rule, so terrarium warns about the rule
// and does not reject the policy.
func warnICMPFamilyMismatches(ctx context.Context, cfg *config.Config) {
	for _, m := range cfg.ICMPFamilyMismatches() {
		attrs := []slog.Attr{
			slog.String("list", "egress"),
			slog.Int("rule_index", m.RuleIndex),
			slog.String("icmp_family", m.Family),
			slog.String("cidr_family", m.CIDRFamily),
		}

		if m.Deny {
			attrs[0] = slog.String("list", "egressDeny")

			slog.LogAttrs(ctx, slog.LevelWarn, icmpFamilyMismatchMsg+"so the rule denies nothing", attrs...)

			continue
		}

		slog.LogAttrs(ctx, slog.LevelWarn, icmpFamilyMismatchMsg+"so the rule allows nothing", attrs...)
	}
}

// Generate reads terrarium YAML config from usr.ConfigPath, resolves
// domains and ports, generates MITM certs for path-restricted rules,
// and writes the Envoy config file to usr.EnvoyConfigPath. Firewall
// rules are applied directly via nftables netlink in [Init], not
// written to files. The parsed [*Config] is returned so callers can
// reuse it without re-parsing.
//
// The MITM leaves are new on every call. Generate reuses the CA in
// usr.CADir, as [certs.LoadOrGenerateCA] describes. Clients that
// trust the CA therefore keep working after a restart and after a
// reload of the daemon. Such clients include the container images
// that hold the CA certificate.
//
// For a policy with L7 rules, Generate also writes the roots file of
// the bootstrap. The bootstrap names that file as the roots that
// verify upstream servers. See [writeUpstreamRoots] for its content.
// The file does not hold the CA in usr.CADir, so Envoy rejects an
// upstream server certificate that the CA signed. Container mode and
// VM mode install the CA certificate in the system CA bundle, and
// Envoy does not read that bundle.
//
// Generate passes leafOpts to [certs.GenerateLeaves]. Only the owner
// of a leaf key file can read it. Without an option, the owner is the
// user of the calling process. [Init] and [Daemon] run Envoy as the
// user usr.EnvoyUID, so they pass [certs.WithKeyOwner] with that user.
func Generate(
	ctx context.Context, usr *config.User, vmMode bool, leafOpts ...certs.LeafOption,
) (*config.Config, error) {
	gen, err := generate(ctx, usr, vmMode, containerALSConfig, leafOpts...)
	if err != nil {
		return nil, err
	}

	return gen.cfg, nil
}

// generated holds what one call of [generate] derived from the config
// file of a user. [generated.omitAccessLoggers] writes the bootstrap
// of that call again from it.
//
// Create instances with [generate].
type generated struct {
	// The parsed config.
	cfg *config.Config

	// The directory of the MITM leaves that the bootstrap names. It
	// is empty for a policy without a rule that needs a leaf.
	certsDir string

	// The roots file that the bootstrap names. It is empty when the
	// call did not write that file.
	rootsPath string

	// The access loggers of the bootstrap that the path of the user
	// holds. [generated.omitAccessLoggers] disables them.
	als alsConfig

	// The vmMode argument of the call.
	vmMode bool
}

// generate does what [Generate] describes and returns a [generated]
// in place of the parsed config alone. The bootstrap holds the access
// loggers that als returns for the parsed config, and generate calls
// als one time.
func generate(
	ctx context.Context, usr *config.User, vmMode bool, als alsSelector, leafOpts ...certs.LeafOption,
) (*generated, error) {
	data, err := os.ReadFile(usr.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}

	cfg, err := parseConfig(ctx, data)
	if err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	// Collect domains that need MITM certs (restricted on any TLS port).
	mitmRules := collectMITMRules(ctx, cfg)

	certsDir := ""
	if len(mitmRules) > 0 {
		_, _, err := certs.LoadOrGenerateCA(usr.CADir)
		if err != nil {
			return nil, fmt.Errorf("loading CA: %w", err)
		}

		err = certs.GenerateLeaves(mitmRules, usr.CADir, usr.CertsDir, leafOpts...)
		if err != nil {
			return nil, fmt.Errorf("generating certs: %w", err)
		}

		certsDir = usr.CertsDir
	}

	err = os.MkdirAll(filepath.Dir(usr.EnvoyConfigPath), 0o755)
	if err != nil {
		return nil, fmt.Errorf("creating envoy config directory: %w", err)
	}

	// The bootstrap names the roots only in the MITM cluster.
	rootsPath := ""
	if envoy.HasMITMRules(cfg.ResolveRules(ctx)) {
		rootsPath, err = writeUpstreamRoots(usr)
		if err != nil {
			return nil, fmt.Errorf("writing upstream roots: %w", err)
		}
	}

	gen := &generated{
		cfg:       cfg,
		certsDir:  certsDir,
		rootsPath: rootsPath,
		als:       als(ctx, cfg),
		vmMode:    vmMode,
	}

	err = gen.writeBootstrap(ctx, usr)
	if err != nil {
		return nil, err
	}

	return gen, nil
}

// writeBootstrap writes the bootstrap of g, with the access loggers of
// g, to usr.EnvoyConfigPath.
func (g *generated) writeBootstrap(ctx context.Context, usr *config.User) error {
	envoyConf, err := generateEnvoyBootstrap(ctx, g.cfg, g.certsDir, g.rootsPath, g.vmMode, g.als)
	if err != nil {
		return fmt.Errorf("generating envoy config: %w", err)
	}

	err = os.WriteFile(usr.EnvoyConfigPath, []byte(envoyConf), 0o644) //nolint:gosec // G703: path from config.User.
	if err != nil {
		return fmt.Errorf("writing envoy config: %w", err)
	}

	return nil
}

// omitAccessLoggers writes the bootstrap of g to usr.EnvoyConfigPath
// again, without the access loggers and without the access log
// cluster. It logs a warning that names the socket of the cluster.
// Every other part of the bootstrap stays as [generate] wrote it.
//
// [Init] and [Daemon] call it when their access log server does not
// run. The Envoy of such a bootstrap does not connect to a socket
// that no server binds.
//
// When the bootstrap of g already lacks the access loggers,
// omitAccessLoggers changes nothing and logs nothing. Such a
// bootstrap comes from a config that disables stats, and from a
// socket path that [newALSConfig] rejects.
func (g *generated) omitAccessLoggers(ctx context.Context, usr *config.User) error {
	if !g.als.enabled {
		return nil
	}

	slog.WarnContext(ctx, "stats: no access log server, envoy access loggers omitted",
		slog.String("socket", g.als.socket))

	g.als = alsConfig{}

	return g.writeBootstrap(ctx, usr)
}

// upstreamRootsPath returns the path of the roots file that [Generate]
// writes for the bootstrap at bootstrapPath. The file sits next to the
// bootstrap and takes its name without the extension, followed by
// "-roots.pem". The roots file of envoy.yaml is envoy-roots.pem.
func upstreamRootsPath(bootstrapPath string) string {
	return strings.TrimSuffix(bootstrapPath, filepath.Ext(bootstrapPath)) + "-roots.pem"
}

// writeUpstreamRoots writes the roots file of the bootstrap of usr and
// returns its absolute path. See [upstreamRootsPath] for the path. The
// file holds the system CA bundle that [certs.FindCABundle] finds,
// without the CA in usr.CADir, as [certs.ExportRoots] describes.
// Without a system CA bundle, writeUpstreamRoots returns an empty path.
// It returns an error that wraps [certs.ErrNoRoots] when the bundle
// does not hold another certificate.
func writeUpstreamRoots(usr *config.User) (string, error) {
	bundle := certs.FindCABundle()
	if bundle == "" {
		return "", nil
	}

	// Envoy resolves a relative path against its own working
	// directory, which can differ from the one of this call.
	path, err := filepath.Abs(upstreamRootsPath(usr.EnvoyConfigPath))
	if err != nil {
		return "", fmt.Errorf("resolving roots path: %w", err)
	}

	err = certs.ExportRoots(bundle, filepath.Join(usr.CADir, "ca.pem"), path)
	if err != nil {
		return "", fmt.Errorf("copying %s: %w", bundle, err)
	}

	return path, nil
}

// collectMITMRules returns the deduplicated restricted rules (those
// with HTTP path/method/header constraints) across every TLS port,
// i.e. the domains that need a generated MITM leaf certificate. Both
// container mode ([Generate]) and proxy mode ([GenerateProxy]) drive
// cert generation from this set.
func collectMITMRules(ctx context.Context, cfg *config.Config) []config.ResolvedRule {
	tlsPorts := []int{443}
	tlsPorts = append(tlsPorts, cfg.ExtraPorts(ctx)...)
	seen := make(map[string]bool)

	var rules []config.ResolvedRule

	for _, port := range tlsPorts {
		for _, r := range cfg.ResolveRulesForPort(ctx, port) {
			if r.IsRestricted() && !seen[r.Domain] {
				seen[r.Domain] = true
				rules = append(rules, r)
			}
		}
	}

	return rules
}

// alsConfig captures the shared gRPC ALS config used by every
// listener. Empty values mean stats is disabled and no access loggers
// are emitted.
//
// Create instances with [newALSConfig] or [boundStats.alsConfig].
type alsConfig struct {
	socket   string
	bufBytes uint32
	flushMs  uint32
	enabled  bool
}

// newALSConfig creates a new [alsConfig] from the stats block of cfg.
// The socket argument is the path that the access log server binds.
//
// Envoy rejects a whole bootstrap that names a socket path longer than
// [accesslog.MaxSocketPathLen]. For such a path, newALSConfig logs a
// warning that names the limit and disables the access loggers, so
// Envoy still starts.
func newALSConfig(ctx context.Context, cfg *config.Config, socket string) alsConfig {
	enabled := cfg.StatsEnabled()
	if enabled {
		err := accesslog.CheckSocketPath(socket)
		if err != nil {
			slog.WarnContext(ctx, "stats: socket path too long, envoy access loggers omitted",
				slog.String("socket", socket),
				slog.Any("err", err))

			enabled = false
		}
	}

	return alsConfig{
		enabled:  enabled,
		socket:   socket,
		bufBytes: cfg.StatsBufferBytes(),
		flushMs:  cfg.StatsFlushIntervalMs(),
	}
}

// alsSelector returns the access loggers of the bootstrap that
// [generate] writes for cfg.
//
// See [containerALSConfig] and [boundStats.alsConfig] for
// implementations.
type alsSelector func(ctx context.Context, cfg *config.Config) alsConfig

// containerALSConfig returns the access loggers that the stats block
// of cfg selects for a bootstrap of init, of the daemon, or of the
// generate command. Their socket is the socket of cfg, which defaults
// to [config.DefaultStatsSocket]. See [newALSConfig] for a socket path
// that is too long.
func containerALSConfig(ctx context.Context, cfg *config.Config) alsConfig {
	return newALSConfig(ctx, cfg, cfg.StatsSocket(config.DefaultStatsSocket))
}

// httpListenerLog returns the per-listener HttpGrpcAccessLog slice.
// The logName distinguishes listeners on the receiving side. When
// stats is disabled, an empty slice is returned and Envoy emits no
// access events.
func (a alsConfig) httpListenerLog(logName string) []envoy.AccessLog {
	if !a.enabled {
		return nil
	}

	return envoy.BuildHTTPGrpcAccessLog(logName, a.bufBytes, a.flushMs)
}

// tcpListenerLog returns the per-listener TcpGrpcAccessLog slice.
// The logName distinguishes listeners on the receiving side. When
// stats is disabled, an empty slice is returned and Envoy emits no
// access events.
func (a alsConfig) tcpListenerLog(logName string) []envoy.AccessLog {
	if !a.enabled {
		return nil
	}

	return envoy.BuildTCPGrpcAccessLog(logName, a.bufBytes, a.flushMs)
}

// GenerateEnvoyFromConfig builds an Envoy bootstrap YAML configuration
// using per-port rule resolution. Port 443 traffic is matched by TLS
// SNI, port 80 by HTTP Host header. Domains with path restrictions
// are MITM'd via TLS termination using certs from certsDir. Each
// [config.TCPForward] entry creates a plain TCP proxy listener with a
// STRICT_DNS cluster. The listener of a TCP forward on port 443 or on
// port 80 replaces the listener of that port. The firewall redirects
// the TCP of each of those ports to one listener port. Envoy rejects
// a bootstrap that holds two listeners on one address.
//
// A rule with toPorts and no L3 selector opens each TCP port that it
// lists as a single port. Each port of
// [config.Config.ResolveOpenPortListeners] gets a listener that
// forwards every connection to its original destination, whether or
// not the connection is TLS. The firewall sends to that listener only
// the TCP to an address that the host does not own. Port 80 is not a
// port of that result. When a rule opens port 80, the HTTP forward
// listener allows every HTTP request, and it forwards each request to
// the server that its Host header names.
//
// An unrestricted policy allows every TCP connection, so its bootstrap
// does not hold a listener that reads TLS or HTTP to select the
// server or to apply a rule. The listeners of ports 443 and 80 are
// listeners of an open port, which forward the bytes of every
// connection to its original destination. So an HTTP request on port
// 80 reaches the server as the client sent it, and the access log
// holds one TCP entry for its connection. The firewall sends the TCP
// of both ports to those listeners for every destination address. It
// rejects the TCP of Envoy to their ports on each address of the host.
//
// When a rule with toCIDR or toCIDRSet applies HTTP rules on port 80,
// the bootstrap holds the listener of [envoy.BuildCIDRHTTPListener] on
// [config.CIDRHTTPPort]. See [config.Config.ResolveCIDRHTTPRegions].
// The firewall sends the TCP of port 80 to that listener when the
// destination is an address that the host does not own. The HTTP
// forward listener then serves only the TCP of port 80 to an address
// of the host, and only the toFQDNs rules apply there.
//
// When a rule with toCIDR or toCIDRSet applies serverNames on a port,
// the bootstrap holds the listener of [envoy.BuildCIDRTLSListener] on
// [config.CIDRTLSPort]. See [config.Config.ResolveCIDRServerNamePorts].
// The firewall sends the TCP of such a port to that listener when the
// destination is an address that the host does not own. The listener
// of the port then serves only the TCP to an address of the host, and
// only the toFQDNs rules apply there.
//
// When a rule with toFQDNs applies serverNames on every port, the
// bootstrap holds the listener of [envoy.BuildFQDNTLSListener] on
// [config.FQDNTLSPort]. See
// [config.Config.ResolveCatchAllFQDNServerNames]. The firewall sends
// to that listener the TCP to the addresses of the domains of such a
// rule, on each port without a listener of its own.
//
// With stats enabled, the bootstrap holds access loggers and the
// access log cluster. The cluster names the socket of the config,
// which defaults to [config.DefaultStatsSocket]. See [newALSConfig]
// for a socket path that is too long.
func GenerateEnvoyFromConfig(
	ctx context.Context,
	cfg *config.Config,
	certsDir, caBundlePath string,
	vmMode bool,
) (string, error) {
	return generateEnvoyBootstrap(ctx, cfg, certsDir, caBundlePath, vmMode, containerALSConfig(ctx, cfg))
}

// generateEnvoyBootstrap builds the bootstrap that
// [GenerateEnvoyFromConfig] describes, with the access loggers of als
// in place of the access loggers that the stats block of cfg selects.
// With an als that is not enabled, the bootstrap holds neither an
// access logger nor the access log cluster.
func generateEnvoyBootstrap(
	ctx context.Context,
	cfg *config.Config,
	certsDir, caBundlePath string,
	vmMode bool,
	als alsConfig,
) (string, error) {
	resolvedPorts := cfg.ResolvePorts(ctx)

	resolvedPortSet := make(map[int]bool, len(resolvedPorts))
	for _, p := range resolvedPorts {
		resolvedPortSet[p] = true
	}

	// A rule that lists a port only for UDP does not open the TCP
	// listener of the port.
	openPorts := cfg.ResolveOpenTCPPorts(ctx)

	openPortSet := make(map[int]bool, len(openPorts))
	for _, p := range openPorts {
		openPortSet[p] = true
	}

	openPortListeners := cfg.ResolveOpenPortListeners(ctx)

	openPortListenerSet := make(map[int]bool, len(openPortListeners))
	for _, p := range openPortListeners {
		openPortListenerSet[p] = true
	}

	// Config validation accepts the HTTP rules of a rule with toCIDR
	// or toCIDRSet on a port that a rule opens in any mode. This check
	// rejects them on a port that container mode does not open.
	if !cfg.IsEgressBlocked() {
		err := cfg.CheckCIDRL7Ports(ctx, openPortSet)
		if err != nil {
			return "", fmt.Errorf("checking CIDR HTTP rules: %w", err)
		}
	}

	forwardPortSet := make(map[int]bool, len(cfg.TCPForwards))
	for _, fwd := range cfg.TCPForwards {
		forwardPortSet[fwd.Port] = true
	}

	var listeners []envoy.Listener

	// In non-blocked modes, build the listeners of ports 443 and 80
	// and the catch-all TCP listener for centralized access logging.
	// The listener of port 443 forwards every connection when a rule
	// opens the port, and when the policy is unrestricted. The
	// listener of port 80 forwards every connection when the policy
	// is unrestricted.
	//
	// A TCP forward on port 443 or on port 80 takes the place of the
	// listener of that port. Its listener has the same port, which is
	// [config.ProxyPortBase] plus the port of the forward. The config
	// validation rejects a TCP forward on a port of
	// [config.Config.ResolvePorts]. So the listener that the forward
	// replaces does not hold a rule.
	blocked := cfg.IsEgressBlocked()
	unrestricted := cfg.IsEgressUnrestricted()

	if !blocked && !forwardPortSet[443] {
		if openPortListenerSet[443] || unrestricted {
			listeners = append(listeners, buildOpenPortListener(443, als, vmMode))
		} else {
			listeners = append(listeners,
				buildTLSPassthroughListener(ctx, cfg, resolvedPortSet, openPortSet, als, certsDir, vmMode))
		}
	}

	if unrestricted && !forwardPortSet[80] {
		listeners = append(listeners, buildOpenPortListener(config.PlainHTTPPort, als, vmMode))
	}

	if !blocked && !unrestricted && !forwardPortSet[80] {
		listeners = append(listeners,
			buildHTTPForwardListener(ctx, cfg, resolvedPortSet, als, vmMode))

		// The listener for the plain HTTP of port 80 to the addresses
		// of the rules with toCIDR or toCIDRSet and HTTP rules. The
		// firewall sends to it the TCP of port 80 to each address that
		// the host does not own.
		if regions := cfg.ResolveCIDRHTTPRegions(ctx); len(regions) > 0 {
			listeners = append(listeners, envoy.BuildCIDRHTTPListener(
				config.CIDRHTTPPort, cfg.ResolveRulesForPort(ctx, 80), regions,
				als.httpListenerLog("cidr_http"), vmMode))
		}
	}

	for _, fwd := range cfg.TCPForwards {
		name := fmt.Sprintf("tcp_forward_%d", fwd.Port)
		listeners = append(
			listeners,
			envoy.BuildTCPForwardListener(name, config.ProxyPortBase+fwd.Port, name,
				als.tcpListenerLog(name), vmMode),
		)
	}

	// Extra port listeners support both passthrough and MITM (when L7
	// rules with path/method restrictions are present and certsDir is set).
	// The listener of a port that a rule opens forwards every
	// connection, so it does not hold a chain for the rules of the
	// port.
	for _, p := range cfg.ExtraPorts(ctx) {
		if openPortListenerSet[p] {
			listeners = append(listeners, buildOpenPortListener(p, als, vmMode))

			continue
		}

		rulesP, _ := tlsPortRules(ctx, cfg, p, resolvedPortSet, openPortSet)

		name := fmt.Sprintf("tls_passthrough_%d", p)
		mitmName := fmt.Sprintf("tls_mitm_%d", p)
		// TLS listeners surface both TCP (passthrough chains) and
		// HTTP (MITM chains via HCM) access events. Distinct
		// log_names let the receiver tell them apart.
		listeners = append(listeners, envoy.BuildTLSListener(
			name,
			config.ProxyPortBase+p, p,
			name,
			rulesP, openPortSet[p],
			als.tcpListenerLog(name),
			als.httpListenerLog(mitmName),
			certsDir, vmMode,
		))
	}

	// The listener for the TCP of the ports on which a rule with
	// toCIDR or toCIDRSet applies serverNames. The firewall sends to
	// it the TCP of those ports to each address that the host does
	// not own.
	if ports := cfg.ResolveCIDRServerNamePorts(ctx); len(ports) > 0 {
		tlsPorts := make([]envoy.CIDRTLSPort, 0, len(ports))

		for _, p := range ports {
			rulesP, open := tlsPortRules(ctx, cfg, p, resolvedPortSet, openPortSet)

			tlsPorts = append(tlsPorts, envoy.CIDRTLSPort{
				Port:    p,
				Rules:   rulesP,
				Open:    open,
				Regions: cfg.ResolveCIDRServerNameRegions(ctx, p),
			})
		}

		listeners = append(listeners, envoy.BuildCIDRTLSListener(
			config.CIDRTLSPort, tlsPorts,
			als.tcpListenerLog("cidr_tls"),
			als.httpListenerLog("cidr_tls_mitm"),
			certsDir, vmMode))
	}

	// The listener for the TCP to the domains of the rules with
	// toFQDNs that apply serverNames on every port. The firewall
	// sends to it the TCP to the addresses of those domains, on each
	// port without a listener of its own.
	if names := cfg.ResolveCatchAllFQDNServerNames(); len(names) > 0 {
		listeners = append(listeners, envoy.BuildFQDNTLSListener(
			config.FQDNTLSPort, names,
			als.tcpListenerLog("fqdn_tls"), vmMode))
	}

	// CIDR catch-all listener for forwarding TCP traffic via
	// original_dst. The NAT chain redirects to this listener the TCP
	// of CIDR allow rules and the TCP of FQDN rules without ports.
	if needsCIDRCatchAllListener(cfg) {
		listeners = append(listeners,
			envoy.BuildCIDRCatchAllListener(config.CIDRCatchAllPort,
				als.tcpListenerLog("cidr_catch_all"), vmMode))
	}

	envoySettings := cfg.EnvoyDefaults()

	// Catch-all TCP and UDP listeners for non-blocked modes.
	if !blocked {
		listeners = append(listeners,
			envoy.BuildCatchAllTCPListener(config.CatchAllProxyPort, unrestricted,
				als.tcpListenerLog("catch_all_tcp"), vmMode),
			// UDP access events are not captured in v1 — pass nil.
			envoy.BuildCatchAllUDPListener(
				config.CatchAllUDPProxyPort, envoySettings.UDPIdleTimeout.Duration, nil, vmMode),
		)
	}

	// Use global rules for cluster determination.
	allRules := cfg.ResolveRules(ctx)

	clusters, err := envoy.BuildClusters(allRules, cfg.TCPForwards, len(listeners) > 0, caBundlePath)
	if err != nil {
		return "", fmt.Errorf("building clusters: %w", err)
	}

	if als.enabled {
		clusters = append(clusters, envoy.BuildAccessLogCluster(als.socket))
	}

	bs := envoy.Bootstrap{
		LayeredRuntime: envoy.BuildLayeredRuntime(),
		OverloadManager: envoy.OverloadManager{
			ResourceMonitors: []envoy.NamedTyped{{
				Name: "envoy.resource_monitors.global_downstream_max_connections",
				TypedConfig: envoy.DownstreamConnectionsConfig{
					AtType:                         "type.googleapis.com/envoy.extensions.resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig",
					MaxActiveDownstreamConnections: envoySettings.MaxDownstreamConnections,
				},
			}},
		},
		StaticResources: envoy.StaticResources{
			Listeners: listeners,
			Clusters:  clusters,
		},
	}

	var buf bytes.Buffer

	err = niceyaml.NewEncoder(&buf).Encode(bs)
	if err != nil {
		return "", fmt.Errorf("marshaling envoy config: %w", err)
	}

	return buf.String(), nil
}

// needsCIDRCatchAllListener reports whether the bootstrap needs the
// CIDR catch-all listener. The firewall redirects TCP to that
// listener when [config.Config.HasCIDRRules] reports a CIDR allow
// rule. The firewall also redirects the TCP of each rule of
// [config.Config.ResolveCatchAllFQDNRules] with the TCP field set.
func needsCIDRCatchAllListener(cfg *config.Config) bool {
	return cfg.HasCIDRRules() ||
		slices.ContainsFunc(cfg.ResolveCatchAllFQDNRules(), func(r config.CatchAllFQDNRule) bool {
			return r.TCP
		})
}

// buildOpenPortListener creates the listener of a TCP port of
// [config.Config.ResolveOpenPortListeners], and the listeners of ports
// 443 and 80 of an unrestricted policy. The listener forwards every
// connection to its original destination. It listens on
// [config.ProxyPortBase] plus the port, where the firewall redirects
// the TCP of the port.
func buildOpenPortListener(port int, als alsConfig, transparent bool) envoy.Listener {
	name := fmt.Sprintf("open_port_%d", port)

	return envoy.BuildOpenPortListener(name, config.ProxyPortBase+port,
		als.tcpListenerLog(name), transparent)
}

// buildTLSPassthroughListener creates the port 443 TLS listener of a
// filtered policy. When FQDN rules resolve port 443, their rules drive
// the listener. Otherwise, the listener forwards every TLS connection.
// The listener does not apply the serverNames of a rule with toCIDR or
// toCIDRSet. See [envoy.BuildCIDRTLSListener] for those serverNames.
func buildTLSPassthroughListener(
	ctx context.Context,
	cfg *config.Config,
	resolvedPortSet, openPortSet map[int]bool,
	als alsConfig,
	certsDir string,
	transparent bool,
) envoy.Listener {
	rules, open := tlsPortRules(ctx, cfg, 443, resolvedPortSet, openPortSet)

	return envoy.BuildTLSListener(
		"tls_passthrough", 15443, 443, "tls_passthrough",
		rules, open,
		als.tcpListenerLog("tls_passthrough"),
		als.httpListenerLog("tls_mitm"),
		certsDir, transparent,
	)
}

// tlsPortRules returns the resolved rules of the toFQDNs rules that a
// TLS listener applies to the TCP of port, and whether the listener
// forwards every TLS connection.
//
// The listener forwards every TLS connection when a rule opens the
// port, and when the port is not a port of resolvedPortSet. No rule
// names such a port, and only port 443 has a TLS listener then. The
// rules lose their L7 restrictions on a port that a rule opens.
func tlsPortRules(
	ctx context.Context,
	cfg *config.Config,
	port int,
	resolvedPortSet, openPortSet map[int]bool,
) ([]config.ResolvedRule, bool) {
	if !resolvedPortSet[port] {
		return nil, true
	}

	rules := cfg.ResolveRulesForPort(ctx, port)
	open := openPortSet[port]

	if open {
		rules = envoy.StripL7Restrictions(rules)
	}

	return rules, open
}

// buildHTTPForwardListener creates the port 80 HTTP listener of a
// filtered policy. When FQDN rules resolve port 80, their rules drive
// the listener. Otherwise, the listener allows every HTTP request.
// The listener does not apply the HTTP rules of a rule with toCIDR or
// toCIDRSet. See [envoy.BuildCIDRHTTPListener] for those rules.
//
// The listener reads plain HTTP, and the serverNames of a rule allow
// only TLS connections. So the listener does not allow a request for
// a server name of a rule with toFQDNs, see
// [config.Config.ResolveRulesForPort].
//
// The listener allows every request when a rule opens the TCP of port
// 80, see [config.Config.OpensTCPPort]. A rule that opens port 80 only
// for UDP does not open the listener.
func buildHTTPForwardListener(
	ctx context.Context,
	cfg *config.Config,
	resolvedPortSet map[int]bool,
	als alsConfig,
	transparent bool,
) envoy.Listener {
	rules := cfg.ResolveRulesForPort(ctx, 80)
	open := cfg.OpensTCPPort(ctx, 80)

	if !resolvedPortSet[80] {
		rules = nil
		open = true
	} else if open {
		rules = envoy.StripL7Restrictions(rules)
	}

	return envoy.BuildHTTPForwardListener(rules, open,
		als.httpListenerLog("http_forward"), transparent)
}
