package envoy

// Proxy-mode builders. Proxy mode runs Envoy as an explicit HTTP
// forward proxy on the host (Claude Code's sandbox httpProxyPort)
// instead of a transparent TPROXY/DNAT gateway inside a container.
//
// The front listener terminates CONNECT requests and tunnels their
// raw payload into internal listeners that reuse the container-mode
// enforcement chains: SNI passthrough for FQDN-only rules, TLS
// termination (MITM) plus L7 route matching for restricted rules, and
// Host-header virtual hosts for plain HTTP. Authorities outside the
// policy receive a 403 at the front listener; the internal chains
// remain the authoritative enforcement point (the upstream connection
// is derived from the SNI, not the CONNECT target, so a lying
// authority gains nothing).

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"go.jacobcolvin.com/terrarium/config"
)

// internalHTTPName is the shared name of the proxy-mode internal HTTP
// listener and the static cluster that targets it.
const internalHTTPName = "http_internal"

// internalTLSName returns the shared name of the proxy-mode internal
// TLS listener for port and the static cluster that targets it.
func internalTLSName(port int) string {
	return fmt.Sprintf("tls_internal_%d", port)
}

const (
	// ProxyProbeHost is the host name of the probe request that the
	// proxy-mode front listener answers. See the ProbeToken field of
	// [ProxyListenerParams].
	//
	// The name ends in the reserved top-level domain "invalid", so it
	// never names a real upstream.
	ProxyProbeHost = "probe.terrarium.invalid"

	// ProxyProbeTokenEnv is the environment variable whose value Envoy
	// sends as the body of its probe answer. See the ProbeToken field
	// of [ProxyListenerParams].
	//
	//nolint:gosec // G101: the name of a variable, not a credential.
	ProxyProbeTokenEnv = "TERRARIUM_PROBE_TOKEN"
)

// ProxyMode selects the front listener's policy posture, mirroring
// the three config security modes.
type ProxyMode int

// Proxy modes.
const (
	// ProxyModeFiltered routes CONNECT and plain HTTP through the
	// policy's internal listeners and denies everything else.
	ProxyModeFiltered ProxyMode = iota

	// ProxyModeOpen tunnels CONNECT and forwards plain HTTP for any
	// authority directly through the dynamic forward proxy.
	ProxyModeOpen

	// ProxyModeBlocked returns 403 for every request.
	ProxyModeBlocked
)

// ProxyListenerParams configures [BuildProxyListener].
type ProxyListenerParams struct {
	// ConnectTLS maps each TLS policy port to the rule domains whose
	// CONNECT requests are tunneled into that port's internal TLS
	// listener. Domains may be exact names or wildcard patterns
	// ("*.example.com", "**.example.com"). The filter chain matcher
	// of the internal listener enforces the label depth of a
	// pattern.
	ConnectTLS map[int][]string

	// BindAddress is the IP address the listener binds.
	BindAddress string

	// ProbeToken identifies the bootstrap that holds the listener.
	// When it is set, the listener answers a plain HTTP request for
	// [ProxyProbeHost] and the path "/" plus the token with status
	// 200, in every mode. The body of that answer is the value that
	// the environment variable [ProxyProbeTokenEnv] holds when Envoy
	// loads the bootstrap, so the body identifies the Envoy process.
	// Envoy rejects the bootstrap when the variable is not set. The
	// listener answers every other request for [ProxyProbeHost] with
	// status 404. The access loggers skip the requests for
	// [ProxyProbeHost].
	//
	// A caller that starts Envoy with the token in the variable and
	// then requests the path at the listen address learns who serves
	// the address. Only the Envoy that the caller started with this
	// bootstrap answers with status 200 and the token. An Envoy that
	// another caller started with this bootstrap answers with another
	// body. An Envoy that loaded another bootstrap answers with
	// status 404.
	ProbeToken string

	// HTTPDomains are the rule domains whose CONNECT-to-port-80
	// requests are decapsulated into the internal HTTP listener.
	HTTPDomains []string

	// AccessLog is the HCM access log configuration. The listener
	// adds a filter to each access logger, see [BuildProxyListener].
	AccessLog []AccessLog

	// Resolvers are explicit DNS resolver addresses for the dynamic
	// forward proxy cache. Empty means the host's system resolver.
	Resolvers []netip.AddrPort

	// Port is the TCP port the listener binds.
	Port int

	// Mode selects the policy posture.
	Mode ProxyMode
}

// BuildProxyListener creates the forward-proxy front listener: an
// HTTP connection manager that terminates CONNECT requests and routes
// them by authority, forwards plain absolute-form HTTP requests, and
// returns 403 for authorities outside the policy.
//
// CONNECT vhost domains carry an explicit port ("example.com:443")
// because Envoy matches CONNECT targets against the full
// authority. The HCM intentionally does not strip authority ports:
// the port picks the internal listener.
//
// The listener removes the trailing dot of the host from the authority
// of each request before it routes the request. The authority
// "example.com.:443" then matches the vhost of "example.com:443". DNS
// names are always fully qualified, so both forms name one host. The
// access loggers record the authority without the dot.
//
// In [ProxyModeFiltered], the listener sends each plain HTTP request
// and each tunnel that it does not deny to an internal listener. The
// access loggers skip each of these requests that the listener passes
// to the internal listener over a connection. The internal listener
// applies the policy to the request and logs the decision, so each
// decision gives one log entry. The access loggers log the requests
// that the listener answers itself, such as a request that it denies
// with status 403, or a request that it cannot pass to the internal
// listener. In the other modes, the listener sends no request to an
// internal listener, and the access loggers log every request except
// the probe request.
//
// The listener serves HTTP/1.0 requests, because some clients send
// their CONNECT request in HTTP/1.0, such as `openssl s_client -proxy`.
// The routes apply the same policy to the requests of every HTTP
// version.
//
// The listener turns SO_REUSEPORT off, so only one Envoy listens on
// p.BindAddress and p.Port. By default, Envoy sets the option on
// Linux. With the option, the kernel shares the incoming connections
// between two Envoys on one listen address, and each Envoy applies its
// own policy.
//
// A second Envoy that binds the address while the first Envoy listens
// there exits with a bind error. A second Envoy that binds the address
// before the first Envoy listens there keeps running without the
// listener. The ProbeToken field of p lets a caller find that Envoy.
func BuildProxyListener(p ProxyListenerParams) Listener {
	var (
		vhosts     []virtualHost
		logFilters []accessLogFilter
	)

	if p.ProbeToken != "" {
		vhosts = append(vhosts, buildProbeProxyVhost(p.ProbeToken))
		logFilters = append(logFilters, skipProbeFilter())
	}

	switch p.Mode {
	case ProxyModeOpen:
		vhosts = append(vhosts, buildOpenProxyVhost())

	case ProxyModeFiltered:
		vhosts = append(vhosts, buildFilteredProxyVhosts(p)...)
		vhosts = append(vhosts, buildDenyProxyVhost(len(p.HTTPDomains) > 0))

		if internal := internalListenerClusters(p); len(internal) > 0 {
			logFilters = append(logFilters, skipClustersFilter(internal))
		}

	case ProxyModeBlocked:
		vhosts = append(vhosts, buildDenyProxyVhost(false))
	}

	accessLog := filterAccessLog(p.AccessLog, logFilters)

	httpFilters := []filter{{
		Name: httpRouterFilterName,
		TypedConfig: typeOnly{
			AtType: httpRouterTypeURL,
		},
	}}

	// Only open mode routes to the dynamic forward proxy from the
	// front listener; filtered mode resolves upstreams inside the
	// internal listeners.
	if p.Mode == ProxyModeOpen {
		httpFilters = append([]filter{{
			Name: httpDFPFilterName,
			TypedConfig: httpDFPFilterConfig{
				AtType:         httpDFPFilterTypeURL,
				DNSCacheConfig: systemDNSCacheConfig(p.Resolvers),
			},
		}}, httpFilters...)
	}

	return Listener{
		Name: "proxy",
		Address: &address{SocketAddress: socketAddress{
			Address:   p.BindAddress,
			PortValue: p.Port,
		}},
		EnableReusePort: boolPtr(false),
		FilterChains: []filterChain{{
			Filters: []filter{{
				Name: hcmFilterName,
				TypedConfig: httpConnManagerConfig{
					AtType:            hcmTypeURL,
					StatPrefix:        "proxy",
					StreamIdleTimeout: streamIdleTimeout5m,
					NormalizePath:     boolPtr(true),
					UseRemoteAddress:  boolPtr(true),
					SkipXffAppend:     boolPtr(true),
					HTTPProtocolOptions: &http1ProtocolOptions{
						AcceptHTTP10: true,
					},
					MergeSlashes:         true,
					StripTrailingHostDot: true,
					RouteConfig: routeConfig{
						VirtualHosts: vhosts,
					},
					AccessLog: accessLog,
					UpgradeConfigs: []upgradeConfig{
						{UpgradeType: upgradeTypeConnect},
						{UpgradeType: upgradeTypeWebsocket},
					},
					HTTPFilters: httpFilters,
				},
			}},
		}},
	}
}

// buildProbeProxyVhost returns the vhost that answers the probe
// request. See the ProbeToken field of [ProxyListenerParams] for the
// request and the answer.
//
// An exact domain takes precedence over the wildcard domains of the
// policy vhosts, so the answer does not depend on the policy. The
// vhost has no route for another path, so Envoy answers such a request
// with status 404.
func buildProbeProxyVhost(token string) virtualHost {
	return virtualHost{
		Name:    "probe",
		Domains: []string{ProxyProbeHost},
		Routes: []route{{
			Match: routeMatch{Path: "/" + token},
			DirectResponse: &directResponseAction{
				Status: 200,
				Body:   &dataSource{EnvironmentVariable: ProxyProbeTokenEnv},
			},
		}},
	}
}

// skipProbeFilter returns the access log filter that matches every
// request except the requests for [ProxyProbeHost]. The probe is not
// traffic of a client, so it stays out of the recorded events.
//
// The filter matches a request that has no authority, such as an
// HTTP/1.0 request without a Host header or a request that Envoy
// cannot parse. The matcher handles the missing header like an empty
// one, which is not the probe host.
func skipProbeFilter() accessLogFilter {
	return accessLogFilter{
		HeaderFilter: &accessLogHeaderFilter{
			Header: headerMatcher{
				Name:                      authorityHeader,
				StringMatch:               &stringMatch{Exact: ProxyProbeHost},
				InvertMatch:               true,
				TreatMissingHeaderAsEmpty: true,
			},
		},
	}
}

// internalListenerClusters returns the names of the clusters through
// which the routes of [buildFilteredProxyVhosts] and
// [buildDenyProxyVhost] reach the internal listeners of p, in sorted
// order.
func internalListenerClusters(p ProxyListenerParams) []string {
	var names []string

	if len(p.HTTPDomains) > 0 {
		names = append(names, internalHTTPName)
	}

	for port, domains := range p.ConnectTLS {
		if len(domains) > 0 {
			names = append(names, internalTLSName(port))
		}
	}

	slices.Sort(names)

	return names
}

// skipClustersFilter returns the access log filter that matches every
// request except the requests that the listener passed to one of
// clusters over an upstream connection. The cluster names must not
// hold a single quote or a backslash.
//
// The filter matches a request that the listener answered without an
// upstream, such as a request that a direct response denied or a
// request that matched no route. Such a request has no cluster name.
// The filter also matches a request that the listener routed to one
// of clusters and then answered without an upstream connection, such
// as a 503 when the listener cannot connect to the cluster or when a
// circuit breaker of the cluster overflows. That request never reached
// the listener behind the cluster, so only this listener logs it.
// Envoy records the local address of the upstream connection only for
// a request that got a connection. The response code details do not
// tell the two cases apart, because Envoy replaces the details of a
// tunnel when the tunnel closes.
//
// The expression tests for each attribute before it reads the
// attribute. A read of a missing attribute is an error, and Envoy does
// not log a request for which the expression gives an error.
func skipClustersFilter(clusters []string) accessLogFilter {
	return celFilter("!(has(xds.cluster_name) && xds.cluster_name in " +
		celStringList(clusters) + " && has(upstream.local_address))")
}

// celFilter returns the access log filter that matches each request
// for which the CEL expression is true.
func celFilter(expression string) accessLogFilter {
	return accessLogFilter{
		ExtensionFilter: &typedExtensionConfig{
			Name: celAccessLogFilterName,
			TypedConfig: celAccessLogFilterConfig{
				AtType:     celAccessLogFilterTypeURL,
				Expression: expression,
			},
		},
	}
}

// celStringList returns a CEL list literal of the strings of values.
// The values must not hold a single quote or a backslash.
func celStringList(values []string) string {
	quoted := make([]string, 0, len(values))
	for _, v := range values {
		quoted = append(quoted, "'"+v+"'")
	}

	return "[" + strings.Join(quoted, ", ") + "]"
}

// filterAccessLog returns a copy of logs in which every access logger
// writes only the requests that each filter of filters matches. It
// returns logs unchanged when filters is empty.
func filterAccessLog(logs []AccessLog, filters []accessLogFilter) []AccessLog {
	var filter *accessLogFilter

	switch len(filters) {
	case 0:
		return logs
	case 1:
		filter = &filters[0]
	default:
		filter = &accessLogFilter{AndFilter: &accessLogAndFilter{Filters: filters}}
	}

	out := make([]AccessLog, 0, len(logs))

	for _, l := range logs {
		l.Filter = filter
		out = append(out, l)
	}

	return out
}

// connectTerminationRoute returns a route that terminates CONNECT
// requests and streams their payload to cluster as raw TCP. No route
// timeout is set: Envoy exempts upgraded streams from the route
// timeout, and the HCM stream idle timeout reaps abandoned tunnels.
func connectTerminationRoute(cluster string) route {
	return route{
		Match: routeMatch{ConnectMatcher: &connectMatcher{}},
		Route: &routeAction{
			Cluster: cluster,
			UpgradeConfigs: []routeUpgradeConfig{{
				UpgradeType:   upgradeTypeConnect,
				ConnectConfig: &connectConfig{},
			}},
		},
	}
}

// denyRoutes returns the explicit 403 routes for plain requests and
// CONNECT requests. Both kinds are needed: prefix matches never match
// CONNECT (it has no path), and connect_matcher never matches plain
// requests.
func denyRoutes() []route {
	deny := directResponseAction{
		Status: 403,
		Body:   &dataSource{InlineString: accessDeniedBody},
	}

	return []route{
		{
			Match:          routeMatch{Prefix: "/"},
			DirectResponse: &deny,
		},
		{
			Match:          routeMatch{ConnectMatcher: &connectMatcher{}},
			DirectResponse: &deny,
		},
	}
}

// buildOpenProxyVhost returns the unrestricted catch-all vhost:
// CONNECT tunnels and plain HTTP both go straight through the dynamic
// forward proxy, which resolves the authority itself. The upstream of
// a plain HTTP request receives the authority of the request, with the
// port only when the client sent one.
func buildOpenProxyVhost() virtualHost {
	openRoute := route{
		Match: routeMatch{Prefix: "/"},
		Route: &routeAction{
			Cluster: dynamicForwardProxyCluster,
			Timeout: routeTimeout1h,
		},
	}

	return virtualHost{
		Name:    "open",
		Domains: []string{"*"},
		Routes: []route{
			connectTerminationRoute(dynamicForwardProxyCluster),
			grpcRouteVariant(openRoute),
			openRoute,
		},
	}
}

// buildFilteredProxyVhosts returns the per-port CONNECT vhosts for
// filtered mode. Each TLS policy port gets one vhost matching the
// allowed authorities on that port, tunneling into the port's
// internal TLS listener. Port-80 domains tunnel into the internal
// HTTP listener and also accept plain HTTP with an explicit :80
// authority.
func buildFilteredProxyVhosts(p ProxyListenerParams) []virtualHost {
	var vhosts []virtualHost

	for _, port := range slices.Sorted(maps.Keys(p.ConnectTLS)) {
		domains := connectAuthorities(p.ConnectTLS[port], port)
		if len(domains) == 0 {
			continue
		}

		vhosts = append(vhosts, virtualHost{
			Name:    fmt.Sprintf("connect_tls_%d", port),
			Domains: domains,
			Routes: append(
				[]route{connectTerminationRoute(internalTLSName(port))},
				denyRoutes()...,
			),
		})
	}

	if len(p.HTTPDomains) > 0 {
		// This vhost matches the "host:80" authority form. The CONNECT
		// route handles HTTPS-to-port-80 tunnels; the forward route
		// handles a plain HTTP request that carries an explicit ":80"
		// authority. Bare-authority plain HTTP (the common case) is
		// caught by the deny vhost's forward route instead.
		forward := internalHTTPForwardRoute()
		vhosts = append(vhosts, virtualHost{
			Name:    "connect_http",
			Domains: connectAuthorities(p.HTTPDomains, 80),
			Routes: append(
				[]route{connectTerminationRoute(internalHTTPName), forward},
				denyRoutes()...,
			),
		})
	}

	return vhosts
}

// buildDenyProxyVhost returns the catch-all vhost that 403s
// everything not matched by a more specific vhost. When httpForward
// is true, plain HTTP requests whose authority has no port (or an
// explicit :80) are forwarded to the internal HTTP listener first;
// its Host-header vhosts enforce the policy.
func buildDenyProxyVhost(httpForward bool) virtualHost {
	var routes []route

	if httpForward {
		fwd := internalHTTPForwardRoute()
		// Constrain forwarding to default-port authorities. Plain
		// proxy requests to other ports would lose their port during
		// authority stripping in the internal listener and silently
		// target the wrong upstream, so they are denied instead
		// (mirroring container mode, which only handles port 80).
		fwd.Match.Headers = []headerMatcher{{
			Name: authorityHeader,
			StringMatch: &stringMatch{
				SafeRegex: &safeRegex{Regex: `^[^:]+(:80)?$`},
			},
		}}
		routes = append(routes, fwd)
	}

	return virtualHost{
		Name:    "deny",
		Domains: []string{"*"},
		Routes:  append(routes, denyRoutes()...),
	}
}

// internalHTTPForwardRoute returns a route that proxies a plain HTTP
// request to the internal HTTP listener, preserving the Host header
// for its virtual-host policy matching.
func internalHTTPForwardRoute() route {
	return route{
		Match: routeMatch{Prefix: "/"},
		Route: &routeAction{
			Cluster: internalHTTPName,
			Timeout: routeTimeout1h,
		},
	}
}

// connectAuthorities converts rule domains to CONNECT authority vhost
// entries for port: "example.com" becomes "example.com:443",
// "**.example.com" becomes the Envoy suffix pattern
// "*.example.com:443", and a bare "*" becomes "*:443" (any authority
// on that port). Duplicates collapse after wildcard normalization.
func connectAuthorities(domains []string, port int) []string {
	out := make([]string, 0, len(domains))

	for _, d := range domains {
		var entry string

		if d == "*" {
			entry = fmt.Sprintf("*:%d", port)
		} else {
			entry = fmt.Sprintf("%s:%d", WildcardServerName(d), port)
		}

		out = append(out, entry)
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// BuildInternalTLSListener creates the proxy-mode internal listener
// that enforces TLS policy for one port. It receives decapsulated
// CONNECT payloads from the front listener. It has the same filter
// chain matcher and the same passthrough and MITM filter chains as the
// container-mode [BuildTLSListener]. Upstream resolution uses the SNI,
// so the CONNECT authority cannot redirect allowed traffic.
//
// The front listener tunnels a CONNECT request for each authority
// that ends with the suffix of a wildcard domain, at any label depth.
// The matcher of this listener then applies the label depth of the
// pattern to the SNI. A tunnel whose SNI no domain of rules matches
// uses the default chain, unless open is true. The default chain
// closes the tunnel before Envoy resolves the SNI or connects to an
// upstream.
//
// The passthrough chains and the MITM chains connect to port of their
// upstream host, which is the port of the CONNECT authority that the
// front listener matched. A MITM chain takes the host from the Host
// header of each decrypted request.
//
// The listener logs each connection of a MITM chain to tcpAL when the
// connection closes, see [mitmTunnelAccessLog].
func BuildInternalTLSListener(
	port int,
	rules []config.ResolvedRule,
	open bool,
	tcpAL, httpAL []AccessLog,
	certsDir string,
	resolvers []netip.AddrPort,
) Listener {
	name := internalTLSName(port)

	chains, defaultChain, chainMatcher := buildTLSFilterChains(
		port, name, rules, open, tcpAL, httpAL, certsDir, systemDNSCacheConfig(resolvers),
	)

	return Listener{
		Name:               name,
		InternalListener:   &internalListenerOpts{},
		DefaultFilterChain: &defaultChain,
		FilterChainMatcher: chainMatcher,
		ListenerFilters:    []NamedTyped{tlsInspectorListenerFilter()},
		FilterChains:       chains,
		AccessLog:          mitmTunnelAccessLog(tcpAL, chains),
	}
}

// mitmTunnelAccessLog returns the listener access loggers of an
// internal TLS listener with chains. They are tcpAL, with a filter
// that matches each connection of a MITM chain.
//
// A tunnel ends in a MITM chain when the front listener tunnels a
// CONNECT request for a host with L7 rules. The connection manager of
// the chain logs each request inside the tunnel, but a tunnel can
// carry no request. For example, the TLS handshake fails when the
// client does not trust the MITM CA. The front listener skips the
// CONNECT request, see [BuildProxyListener], so the listener access
// loggers record the tunnel itself. The filter skips the connections
// of the other chains, because their TCP proxies log them.
//
// It returns nil when tcpAL is empty or when chains holds no MITM
// chain.
func mitmTunnelAccessLog(tcpAL []AccessLog, chains []filterChain) []AccessLog {
	var names []string

	for _, c := range chains {
		if strings.HasPrefix(c.Name, mitmFilterChainPrefix) {
			names = append(names, c.Name)
		}
	}

	if len(tcpAL) == 0 || len(names) == 0 {
		return nil
	}

	return filterAccessLog(tcpAL, []accessLogFilter{celFilter(
		"has(xds.filter_chain_name) && xds.filter_chain_name in " + celStringList(names),
	)})
}

// BuildInternalHTTPListener creates the proxy-mode internal listener
// that enforces plain-HTTP policy via Host-header virtual hosts, the
// same chains as the container-mode [BuildHTTPForwardListener]. It
// receives decapsulated CONNECT-to-port-80 payloads and proxied
// absolute-form requests from the front listener. Unmatched hosts
// receive an explicit 403.
func BuildInternalHTTPListener(
	rules []config.ResolvedRule,
	open bool,
	accessLog []AccessLog,
	resolvers []netip.AddrPort,
) Listener {
	hcm := buildHTTPForwardHCM(
		internalHTTPName, rules, nil, hostOpenCluster(open), true, accessLog, systemDNSCacheConfig(resolvers),
	)

	return Listener{
		Name:             internalHTTPName,
		InternalListener: &internalListenerOpts{},
		FilterChains:     []filterChain{{Filters: []filter{hcm}}},
	}
}

// BuildProxyClusters creates the cluster set for a proxy-mode
// bootstrap: the blackhole and internal-listener clusters the
// enforcement listeners need, plus dynamic forward proxy clusters
// using the system resolver (or explicit resolvers). The caBundlePath
// supplies upstream trust for the MITM cluster's re-encrypted
// connections; when rules contain L7 restrictions it must be
// non-empty, otherwise [ErrMITMCABundleMissing] is returned.
func BuildProxyClusters(
	rules []config.ResolvedRule,
	tlsPorts []int,
	httpInternal, open bool,
	caBundlePath string,
	resolvers []netip.AddrPort,
) ([]cluster, error) {
	dnsCache := systemDNSCacheConfig(resolvers)

	var clusters []cluster

	if len(tlsPorts) > 0 {
		// Static cluster with no endpoints backing the TLS default
		// reject chains; see [MissingSNIBlackholeCluster].
		clusters = append(clusters, cluster{
			Name:           MissingSNIBlackholeCluster,
			ConnectTimeout: "1s",
			Type:           clusterTypeStatic,
			LBPolicy:       lbPolicyRoundRobin,
		})
	}

	if len(rules) > 0 || open || httpInternal {
		clusters = append(clusters, buildDFPCluster(dnsCache))
	}

	if HasMITMRules(rules) {
		mitm, err := buildMITMCluster(caBundlePath, dnsCache)
		if err != nil {
			return nil, fmt.Errorf("building MITM cluster: %w", err)
		}

		clusters = append(clusters, mitm)
	}

	for _, p := range tlsPorts {
		clusters = append(clusters, buildInternalListenerCluster(internalTLSName(p)))
	}

	if httpInternal {
		clusters = append(clusters, buildInternalListenerCluster(internalHTTPName))
	}

	return clusters, nil
}

// buildInternalListenerCluster creates a static cluster whose single
// endpoint is the internal listener of the same name.
func buildInternalListenerCluster(name string) cluster {
	return cluster{
		Name:           name,
		ConnectTimeout: "1s",
		Type:           clusterTypeStatic,
		LBPolicy:       lbPolicyRoundRobin,
		LoadAssignment: &loadAssignment{
			ClusterName: name,
			Endpoints: []endpoint{{
				LBEndpoints: []lbEndpoint{{
					Endpoint: endpointAddress{
						Address: address{
							EnvoyInternalAddress: &envoyInternalAddress{
								ServerListenerName: name,
							},
						},
					},
				}},
			}},
		},
	}
}
