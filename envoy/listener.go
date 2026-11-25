package envoy

import (
	"fmt"
	"slices"
	"strconv"
	"time"

	"go.jacobcolvin.com/terrarium/config"
)

const (
	// The IPv4 loopback address, which is the primary bind address of
	// container mode (non-transparent) listeners. A REDIRECT verdict
	// rewrites the destination of an IPv4 connection to this address.
	loopbackAddr = "127.0.0.1"

	// The IPv6 loopback address, which is the additional bind address
	// of container mode (non-transparent) listeners. A REDIRECT
	// verdict rewrites the destination of an IPv6 connection to this
	// address.
	loopbackIPv6Addr = "::1"

	// The wildcard IPv4 address for VM mode transparent
	// listeners. TPROXY requires AF_INET sockets
	// because the kernel's nf_tproxy_get_sock_v4 only searches
	// the IPv4 socket hash; dual-stack AF_INET6 sockets are
	// invisible to it.
	ipv4AnyAddr = "0.0.0.0"

	// The wildcard IPv6 address, used as an additional bind address
	// alongside [ipv4AnyAddr] for transparent listeners so IPv6
	// TPROXY can find the socket.
	ipv6AnyAddr = "::"
)

// listenSocketAddr returns the primary socket address for a listener.
// When transparent is true, the address is 0.0.0.0 (IPv4 wildcard)
// so the kernel's TPROXY IPv4 socket lookup can find the socket.
// When transparent is false, the address is 127.0.0.1. Callers also
// add the IPv6 address of [listenAdditionalAddrs], so that the
// listener accepts the connections of both address families.
func listenSocketAddr(transparent bool, port int) socketAddress {
	if transparent {
		return socketAddress{
			Address:   ipv4AnyAddr,
			PortValue: port,
		}
	}

	return socketAddress{
		Address:   loopbackAddr,
		PortValue: port,
	}
}

// listenAdditionalAddrs returns the IPv6 address that a listener binds
// beside the IPv4 address of [listenSocketAddr]. When transparent is
// true, the address is the IPv6 wildcard, so IPv6 TPROXY dispatch
// rules can find the listener. When transparent is false, the address
// is [::1], which is the destination of each IPv6 connection that a
// REDIRECT verdict sends to the listener port.
func listenAdditionalAddrs(transparent bool, port int) []additionalAddr {
	addr := loopbackIPv6Addr
	if transparent {
		addr = ipv6AnyAddr
	}

	return []additionalAddr{{
		Address: address{SocketAddress: socketAddress{
			Address:   addr,
			PortValue: port,
		}},
	}}
}

// listenFreebind reports whether a listener sets IP_FREEBIND on its
// sockets. A non-transparent listener sets the option, so Envoy binds
// [::1] on a host whose loopback interface does not hold that address.
// The interface does not hold it when the sysctl
// net.ipv6.conf.all.disable_ipv6 is 1, and Envoy exits when it cannot
// bind an address of a listener. A transparent listener binds wildcard
// addresses, which do not need the option.
func listenFreebind(transparent bool) bool {
	return !transparent
}

// BuildTLSListener creates a TLS listener that matches connections by
// SNI, with passthrough and MITM filter chains. When transparent is
// true, the listener binds to [::] (dual-stack) with IP_TRANSPARENT
// for TPROXY-delivered traffic in VM mode. When transparent is false,
// the listener binds to 127.0.0.1 and to [::1] for the traffic that
// nftables redirects in container mode.
//
// The filter chain matcher of the listener selects the chain of each
// connection by its SNI. An exact domain of rules matches only its own
// name. A wildcard domain matches the label depth of its pattern, so
// "*.example.com" matches "a.example.com" but not "a.b.example.com".
// A connection whose SNI no domain matches uses the default chain,
// unless open is true. The default chain rejects the connection before
// Envoy resolves the SNI or connects to an upstream.
//
// The passthrough chains and the MITM chains connect to upstreamPort
// of their upstream host. A passthrough chain takes the host from the
// SNI, and a MITM chain takes the host from the Host header of each
// decrypted request.
//
// The tcpAL is the access log slice for the TCP-level chains. These
// are the passthrough chains and the default chain.
// The httpAL is the access log slice for the HCM-based MITM chain.
// Pass distinct slices when stats is enabled so receivers can tell
// passthrough events from MITM events.
func BuildTLSListener(
	name string,
	listenPort, upstreamPort int,
	statPrefix string,
	rules []config.ResolvedRule,
	open bool,
	tcpAL, httpAL []AccessLog,
	certsDir string,
	transparent bool,
) Listener {
	chains, defaultChain, chainMatcher := buildTLSFilterChains(
		upstreamPort, statPrefix, rules, open, tcpAL, httpAL, certsDir, sharedDNSCacheConfig,
	)

	return Listener{
		Name:                name,
		Address:             &address{SocketAddress: listenSocketAddr(transparent, listenPort)},
		AdditionalAddresses: listenAdditionalAddrs(transparent, listenPort),
		Transparent:         transparent,
		Freebind:            listenFreebind(transparent),
		DefaultFilterChain:  &defaultChain,
		FilterChainMatcher:  chainMatcher,
		ListenerFilters:     []NamedTyped{tlsInspectorListenerFilter()},
		FilterChains:        chains,
	}
}

const (
	// The name of the filter chain that forwards each TLS connection
	// whose SNI a rule without L7 restrictions allows.
	passthroughChainName = "passthrough"

	// The name of the filter chain that forwards each TLS connection
	// of an open port that no other chain handles.
	openPassthroughChainName = "passthrough_open"
)

// buildTLSFilterChains builds the filter chains shared by the
// container-mode TLS listener ([BuildTLSListener]) and the proxy-mode
// internal TLS listener ([BuildInternalTLSListener]). It returns the
// named chains of [buildTLSChainSet], the default chain, and the
// filter chain matcher. The matcher selects a named chain for each
// connection by its SNI, see [buildTLSFilterChainMatcher].
//
// The default chain is the chain of [buildDefaultRejectFilterChain].
// It handles each connection that the matcher gives no named chain.
// Such a connection is not TLS, has no SNI, or has an SNI that the
// policy does not allow. The matcher is nil when there is no named
// chain.
func buildTLSFilterChains(
	upstreamPort int,
	statPrefix string,
	rules []config.ResolvedRule,
	open bool,
	tcpAL, httpAL []AccessLog,
	certsDir string,
	dnsCache dnsCacheConfig,
) ([]filterChain, filterChain, *matcher) {
	set := buildTLSChainSet("", upstreamPort, statPrefix, rules, open, tcpAL, httpAL, certsDir, dnsCache)

	// Without the default filter chain, Envoy drops each connection
	// that the matcher gives no chain and writes no log entry, so the
	// cause is hard to find (ISSUE-34). The stderr access log of the
	// default chain always writes a line, whatever the logging flag,
	// because these connections show a fault in the policy or in the
	// client. The tcpAL loggers record the connection as a TCP deny.
	return set.chains, buildDefaultRejectFilterChain(statPrefix, tcpAL),
		buildTLSFilterChainMatcher(set.routes, set.openChain)
}

// tlsChainSet holds the filter chains that apply the toFQDNs rules of
// one port to TLS connections, and the routes that select them.
// [buildTLSChainSet] builds it.
type tlsChainSet struct {
	// The openChain field is the name of the chain for each TLS
	// connection that no route matches. It is empty when the policy
	// does not allow such a connection.
	openChain string

	// The chains field holds the named filter chains.
	chains []filterChain

	// The routes field holds one route for each domain of the rules,
	// to the chain that handles the connections with that SNI.
	routes []serverNameRoute
}

// buildTLSChainSet builds the filter chains that apply rules to the
// TLS connections of one port, and the route of each domain of rules.
// The name of each chain starts with namePrefix, so the chains of
// several ports can share one listener.
//
// The chains are these, each with namePrefix before its name:
//
//   - One passthrough chain with the name [passthroughChainName] for
//     the domains of the rules without L7 restrictions. The rules
//     with L7 restrictions also use it when certsDir is empty.
//   - One MITM chain for each rule with L7 restrictions, with the name
//     that [mitmFilterChainName] returns.
//   - One passthrough chain with the name [openPassthroughChainName]
//     when open is true, or when a rule without L7 restrictions has
//     the domain "*". The openChain field of the result names it.
//
// The passthrough chains and the MITM chains connect to upstreamPort
// of their upstream host.
func buildTLSChainSet(
	namePrefix string,
	upstreamPort int,
	statPrefix string,
	rules []config.ResolvedRule,
	open bool,
	tcpAL, httpAL []AccessLog,
	certsDir string,
	dnsCache dnsCacheConfig,
) tlsChainSet {
	var (
		set         tlsChainSet
		mitmRules   []config.ResolvedRule
		passthrough bool
	)

	for _, r := range rules {
		switch {
		case r.IsRestricted() && certsDir != "":
			mitmRules = append(mitmRules, r)
			set.routes = append(set.routes, serverNameRoute{
				domain: r.Domain,
				chain:  namePrefix + mitmFilterChainName(WildcardServerName(r.Domain)),
				mitm:   true,
			})

		case r.Domain == "*":
			// The bare wildcard "*" matches every server name, so
			// the port is open.
			open = true

		default:
			passthrough = true

			set.routes = append(set.routes, serverNameRoute{
				domain: r.Domain,
				chain:  namePrefix + passthroughChainName,
			})
		}
	}

	if passthrough {
		set.chains = append(set.chains, buildPassthroughFilterChain(
			namePrefix+passthroughChainName, upstreamPort, statPrefix, tcpAL, dnsCache))
	}

	for _, r := range mitmRules {
		var httpRBAC *filter

		if IsWildcardDomain(r.Domain) {
			f := buildWildcardHTTPRBACFilter([]string{r.Domain}, nil)
			httpRBAC = &f
		}

		chain := buildMITMFilterChain(r, upstreamPort, httpAL, certsDir, httpRBAC, dnsCache)
		chain.Name = namePrefix + chain.Name

		set.chains = append(set.chains, chain)
	}

	if open {
		set.openChain = namePrefix + openPassthroughChainName
		set.chains = append(set.chains, buildPassthroughFilterChain(
			set.openChain, upstreamPort, statPrefix+"_open", tcpAL, dnsCache))
	}

	return set
}

// tlsInspectorListenerFilter returns the tls_inspector listener
// filter, which reads the SNI of each TLS connection. The filter
// chain matcher of a listener and its access log use the SNI.
func tlsInspectorListenerFilter() NamedTyped {
	return NamedTyped{
		Name: "envoy.filters.listener.tls_inspector",
		TypedConfig: typeOnly{
			AtType: "type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector",
		},
	}
}

// originalDstListenerFilter returns the original_dst listener filter.
// The filter restores the destination address of each connection that
// a NAT rule sent to the listener. That address is the address that
// the client connected to. The filter chain match of a listener, the
// original_dst cluster, and the access log use it.
func originalDstListenerFilter() NamedTyped {
	return NamedTyped{
		Name: "envoy.filters.listener.original_dst",
		TypedConfig: typeOnly{
			AtType: "type.googleapis.com/envoy.extensions.filters.listener.original_dst.v3.OriginalDst",
		},
	}
}

// BuildHTTPForwardListener creates an HTTP listener that forwards
// requests based on Host header virtual host matching. When
// transparent is true, the listener binds to [::] (dual-stack) with
// IP_TRANSPARENT for TPROXY-delivered traffic in VM mode. When
// transparent is false, the listener binds to 127.0.0.1 and to [::1]
// for the traffic that nftables redirects in container mode.
func BuildHTTPForwardListener(
	rules []config.ResolvedRule, open bool, accessLog []AccessLog, transparent bool,
) Listener {
	hcm := buildHTTPForwardHCM(
		httpForwardName, rules, nil, hostOpenCluster(open), false, accessLog, sharedDNSCacheConfig,
	)

	return Listener{
		Name:                httpForwardName,
		Address:             &address{SocketAddress: listenSocketAddr(transparent, httpForwardPort)},
		AdditionalAddresses: listenAdditionalAddrs(transparent, httpForwardPort),
		Transparent:         transparent,
		Freebind:            listenFreebind(transparent),
		FilterChains:        []filterChain{{Filters: []filter{hcm}}},
	}
}

// hostOpenCluster returns the openCluster argument of
// [buildHTTPForwardHCM] for a listener that forwards each request to
// the server that its Host header names. The result is empty when open
// is false, so the connection manager then allows only the requests
// that its rules allow.
func hostOpenCluster(open bool) string {
	if open {
		return dynamicForwardProxyCluster
	}

	return ""
}

// connectionManagerProtocols returns the application protocols of the
// connections that the HTTP connection manager of the listener of
// [BuildUnrestrictedHTTPListener] serves. They name HTTP/1.1 and
// HTTP/2 without TLS.
//
// The result leaves out "http/1.0". An HTTP connection manager answers
// an HTTP/1.0 request without a Host header with status 400, and an
// unrestricted policy allows that request.
func connectionManagerProtocols() []string {
	return []string{"http/1.1", "h2c"}
}

// httpInspectorListenerFilter returns the http_inspector listener
// filter, which reads the first bytes that the client of a connection
// sends. When those bytes start an HTTP request, the filter sets the
// application protocol of the connection. The protocol is "http/1.0"
// for HTTP/1.0, "http/1.1" for HTTP/1.1, and "h2c" for HTTP/2 without
// TLS. A filter chain match of a listener selects a chain by that
// protocol.
func httpInspectorListenerFilter() NamedTyped {
	return NamedTyped{
		Name: "envoy.filters.listener.http_inspector",
		TypedConfig: typeOnly{
			AtType: "type.googleapis.com/envoy.extensions.filters.listener.http_inspector.v3.HttpInspector",
		},
	}
}

const (
	// The name of the listener of [BuildUnrestrictedHTTPListener],
	// and the stat prefix of its HTTP connection manager. It is also
	// the name of the listener of [BuildHTTPForwardListener], which
	// listens on the same port.
	httpForwardName = "http_forward"

	// The port of the listeners with the name [httpForwardName].
	httpForwardPort = 15080

	// The name of the filter chain of the listener of
	// [BuildUnrestrictedHTTPListener] that serves HTTP.
	httpChainName = "http"
)

// BuildUnrestrictedHTTPListener creates the listener for the TCP of
// port 80 under an unrestricted policy. Such a policy allows every
// TCP connection, whatever its protocol. So the listener forwards
// each connection to its original destination, which is the address
// that the client connected to. The name of the listener is
// "http_forward", and it listens on the port of the listener of
// [BuildHTTPForwardListener].
//
// The http_inspector listener filter reads the first bytes that the
// client sends, and the listener selects one of two filter chains:
//
//   - A connection that starts with an HTTP/1.1 request or with the
//     preface of HTTP/2 without TLS uses the chain with the name
//     "http". Its HTTP connection manager forwards each request via
//     the original_dst cluster, so each request has an HTTP access log
//     entry. The connection manager does not read the Host header to
//     find the upstream. So a request passes when no DNS server
//     resolves the host of that header.
//   - Every other connection uses the default filter chain, which
//     forwards the bytes of the connection via the original_dst
//     cluster. The stat prefix of its TCP proxy is "http_forward_tcp".
//
// A connection that starts with an HTTP/1.0 request uses the default
// filter chain, see [connectionManagerProtocols]. So an HTTP/1.0
// request without a Host header reaches the server. On a connection
// that starts with an HTTP/1.1 request, the connection manager answers
// each request without a Host header with status 400.
//
// The http_inspector waits for the first bytes from the client. In a
// protocol where the server sends first, such as SMTP, the client
// sends nothing until the server greets it. So the listener stops the
// wait after [originalDstListenerFiltersTimeout] and forwards the
// connection with the default filter chain.
//
// Both chains forward to every destination, and that includes the
// listener itself. A connection that Envoy opens to the listener makes
// Envoy forward that connection to the listener again. The firewall
// must therefore reject the TCP of Envoy to the port of the listener
// on each address of the host.
//
// The httpAL is the access log slice of the HTTP connection manager,
// and tcpAL is the access log slice of the TCP proxy. When
// transparent is true, the listener binds to [::] (dual-stack) with
// IP_TRANSPARENT for VM mode. When transparent is false, the listener
// binds to 127.0.0.1 and to [::1] for the traffic that nftables
// redirects in container mode.
func BuildUnrestrictedHTTPListener(httpAL, tcpAL []AccessLog, transparent bool) Listener {
	hcm := buildHTTPForwardHCM(
		httpForwardName, nil, nil, originalDstCluster, false, httpAL, sharedDNSCacheConfig,
	)

	return Listener{
		Name:                             httpForwardName,
		Address:                          &address{SocketAddress: listenSocketAddr(transparent, httpForwardPort)},
		AdditionalAddresses:              listenAdditionalAddrs(transparent, httpForwardPort),
		Transparent:                      transparent,
		Freebind:                         listenFreebind(transparent),
		ListenerFiltersTimeout:           originalDstListenerFiltersTimeout,
		ContinueOnListenerFiltersTimeout: true,
		ListenerFilters: []NamedTyped{
			originalDstListenerFilter(),
			httpInspectorListenerFilter(),
		},
		FilterChains: []filterChain{{
			Name:             httpChainName,
			FilterChainMatch: &filterChainMatch{ApplicationProtocols: connectionManagerProtocols()},
			Filters:          []filter{hcm},
		}},
		DefaultFilterChain: &filterChain{
			Name: originalDstChainName,
			Filters: []filter{{
				Name: tcpProxyFilterName,
				TypedConfig: tcpProxyConfig{
					AtType:     tcpProxyTypeURL,
					StatPrefix: httpForwardName + "_tcp",
					Cluster:    originalDstCluster,
					AccessLog:  tcpAL,
				},
			}},
		},
	}
}

// BuildCIDRHTTPListener creates the HTTP listener that applies the
// HTTP rules of the rules with toCIDR or toCIDRSet to the plain HTTP
// of port 80. The regions must be the result of
// [config.Config.ResolveCIDRHTTPRegions], and rules must be the
// resolved rules of the toFQDNs rules for port 80. The name of the
// listener and the stat prefix of its connection managers is
// "cidr_http".
//
// The listener has one filter chain for each region. It selects the
// chain of a connection by the original destination address of the
// connection, which the original_dst listener filter restores. The
// chain that holds the longest prefix that covers the address takes
// the connection. The regions cover every address, so each connection
// has a chain.
//
// Each chain serves the virtual hosts of rules as the listener of
// [BuildHTTPForwardListener] does. So a request whose Host header
// names a domain of a toFQDNs rule passes or fails by that rule. The
// chain of a region with HTTP rules or with the AllowAll field has one
// more virtual host for every other Host header. That virtual host
// forwards each request that matches an HTTP rule of the region to the
// original destination of the connection, via the original_dst
// cluster. It answers every other request with status 403. In the
// chain of a region with the AllowAll field, the virtual host forwards
// every request. The virtual host does not read the Host header to
// find the upstream, so the request reaches only an address of the
// region.
//
// The listener forwards to the original destination of a connection
// without a check of that address against the addresses of the host.
// The firewall must therefore send TCP to the listener only when its
// destination is an address that the host does not own.
//
// When transparent is true, the listener binds to [::] (dual-stack)
// with IP_TRANSPARENT for VM mode. When transparent is false, the
// listener binds to 127.0.0.1 and to [::1] for the traffic that
// nftables redirects in container mode.
func BuildCIDRHTTPListener(
	listenPort int,
	rules []config.ResolvedRule,
	regions []config.CIDRHTTPRegion,
	accessLog []AccessLog,
	transparent bool,
) Listener {
	const name = "cidr_http"

	chains := make([]filterChain, 0, len(regions))

	for i, region := range regions {
		ranges := make([]cidrRange, 0, len(region.CIDRs))
		for _, prefix := range region.CIDRs {
			ranges = append(ranges, cidrRange{
				AddressPrefix: prefix.Addr().String(),
				PrefixLen:     prefix.Bits(),
			})
		}

		chains = append(chains, filterChain{
			FilterChainMatch: &filterChainMatch{PrefixRanges: ranges},
			Filters: []filter{buildHTTPForwardHCM(
				name, rules, &regions[i], "", false, accessLog, sharedDNSCacheConfig,
			)},
		})
	}

	return Listener{
		Name:                name,
		Address:             &address{SocketAddress: listenSocketAddr(transparent, listenPort)},
		AdditionalAddresses: listenAdditionalAddrs(transparent, listenPort),
		Transparent:         transparent,
		Freebind:            listenFreebind(transparent),
		ListenerFilters:     []NamedTyped{originalDstListenerFilter()},
		FilterChains:        chains,
	}
}

// CIDRTLSPort holds the policy that the listener of
// [BuildCIDRTLSListener] applies to the connections of one
// destination port.
type CIDRTLSPort struct {
	// Rules are the resolved rules of the toFQDNs rules for the
	// port, as [BuildTLSListener] takes them.
	Rules []config.ResolvedRule

	// Regions are the result of
	// [config.Config.ResolveCIDRServerNameRegions] for the port.
	Regions []config.CIDRServerNameRegion

	// Port is the destination port.
	Port int

	// Open reports whether the policy allows every TLS connection to
	// the port, as the open argument of [BuildTLSListener] does.
	Open bool
}

const (
	// The name of the listener of [BuildCIDRTLSListener], and the
	// start of the stat prefix of its filters.
	cidrTLSName = "cidr_tls"

	// The name of the filter chain that forwards each connection of
	// one port of the listener of [BuildCIDRTLSListener] to its
	// original destination. The name of the port comes before it.
	// The default filter chain of the listener of
	// [BuildUnrestrictedHTTPListener] has the name without a port.
	originalDstChainName = "original_dst"

	// The name of the filter chain of the listener of
	// [BuildCIDRTLSListener] that closes each connection.
	rejectChainName = "reject"
)

// BuildCIDRTLSListener creates the listener that applies the
// serverNames of the rules with toCIDR or toCIDRSet. The firewall
// sends to it the TCP of each port of ports, so one listener serves
// the connections of several destination ports. The name of the
// listener is "cidr_tls".
//
// The filter chain matcher of the listener selects the chain of a
// connection by its original destination port and address, which the
// original_dst listener filter restores, and by its SNI. See
// [buildCIDRTLSFilterChainMatcher]. Each entry of ports gives the
// connections of its port these results:
//
//   - A TLS connection to an address of a region of the entry passes
//     when its SNI matches a server name of the region. The listener
//     forwards it to the original destination of the connection, via
//     the original_dst cluster. It does not resolve the SNI, so the
//     connection reaches only an address of the region.
//   - Every connection to an address of a region with the AllowAll
//     field passes the same way, whether or not it is TLS.
//   - Every other TLS connection passes or fails by the Rules of the
//     entry, as on the listener of [BuildTLSListener] for the port.
//     The chains of [buildTLSChainSet] handle it, and they connect to
//     the port of the entry on the host of the SNI.
//   - Every other connection uses the default filter chain, which
//     closes it. See [buildDefaultRejectFilterChain].
//
// The name of each chain of an entry starts with the port of the
// entry. The stat prefix of the TCP proxies of an entry is "cidr_tls"
// with the port.
//
// The listener forwards to the original destination of a connection
// without a check of that address against the addresses of the host.
// The firewall must therefore send TCP to the listener only when its
// destination is an address that the host does not own.
//
// The TLS inspector waits for the first bytes from the client. So a
// connection in a protocol where the server sends first does not
// pass, even to an address of a region with the AllowAll field.
//
// The tcpAL is the access log slice for the TCP-level chains, and the
// httpAL is the access log slice for the MITM chains, as for
// [BuildTLSListener]. When transparent is true, the listener binds to
// [::] (dual-stack) with IP_TRANSPARENT for VM mode. When transparent
// is false, the listener binds to 127.0.0.1 and to [::1] for the
// traffic that nftables redirects in container mode.
func BuildCIDRTLSListener(
	listenPort int,
	ports []CIDRTLSPort,
	tcpAL, httpAL []AccessLog,
	certsDir string,
	transparent bool,
) Listener {
	var (
		chains  []filterChain
		matches = make([]cidrTLSPortMatch, 0, len(ports))
		reject  bool
	)

	for _, p := range ports {
		prefix := strconv.Itoa(p.Port) + "_"
		statPrefix := cidrTLSName + "_" + strconv.Itoa(p.Port)

		set := buildTLSChainSet(prefix, p.Port, statPrefix, p.Rules, p.Open,
			tcpAL, httpAL, certsDir, sharedDNSCacheConfig)

		match := cidrTLSPortMatch{
			port:             p.Port,
			regions:          p.Regions,
			routes:           set.routes,
			openChain:        set.openChain,
			originalDstChain: prefix + originalDstChainName,
		}

		chains = append(chains, filterChain{
			Name: match.originalDstChain,
			Filters: []filter{{
				Name: tcpProxyFilterName,
				TypedConfig: tcpProxyConfig{
					AtType:     tcpProxyTypeURL,
					StatPrefix: statPrefix,
					Cluster:    originalDstCluster,
					AccessLog:  tcpAL,
				},
			}},
		})
		chains = append(chains, set.chains...)
		matches = append(matches, match)

		// A region without server names needs the reject chain when
		// the entry has no route and no open chain.
		if len(set.routes) == 0 && set.openChain == "" {
			reject = reject || slices.ContainsFunc(p.Regions, func(r config.CIDRServerNameRegion) bool {
				return !r.AllowAll && len(r.ServerNames) == 0
			})
		}
	}

	defaultChain := buildDefaultRejectFilterChain(cidrTLSName, tcpAL)

	if reject {
		rejectChain := buildDefaultRejectFilterChain(cidrTLSName, tcpAL)
		rejectChain.Name = rejectChainName

		chains = append(chains, rejectChain)
	}

	return Listener{
		Name:                cidrTLSName,
		Address:             &address{SocketAddress: listenSocketAddr(transparent, listenPort)},
		AdditionalAddresses: listenAdditionalAddrs(transparent, listenPort),
		Transparent:         transparent,
		Freebind:            listenFreebind(transparent),
		DefaultFilterChain:  &defaultChain,
		FilterChainMatcher:  buildCIDRTLSFilterChainMatcher(matches, rejectChainName),
		ListenerFilters: []NamedTyped{
			originalDstListenerFilter(),
			tlsInspectorListenerFilter(),
		},
		FilterChains: chains,
	}
}

// The name of the listener of [BuildFQDNTLSListener], and the stat
// prefix of its TCP proxies.
const fqdnTLSName = "fqdn_tls"

// BuildFQDNTLSListener creates the listener that applies the
// serverNames that the rules with toFQDNs apply on every port. The
// firewall sends to it the TCP to the addresses of the domains of
// those rules, on each port without a listener of its own. The name
// of the listener is "fqdn_tls".
//
// The serverNames are the result of
// [config.Config.ResolveCatchAllFQDNServerNames]. The filter chain
// matcher of the listener selects the chain of a connection by its
// SNI, see [buildTLSFilterChainMatcher]. A connection gets one of
// these results:
//
//   - A TLS connection whose SNI matches a name of serverNames
//     passes. The listener forwards it to the original destination
//     of the connection, via the original_dst cluster. It does not
//     resolve the SNI, so the connection reaches only the address
//     that the firewall matched.
//   - Every other connection uses the default filter chain, which
//     closes it. See [buildDefaultRejectFilterChain]. That includes
//     a TLS connection without an SNI and a connection that is not
//     TLS.
//
// The listener forwards to the original destination of a connection
// without a check of that address against the addresses of the host.
// The firewall must therefore send TCP to the listener only when its
// destination is an address that the host does not own.
//
// The TLS inspector waits for the first bytes from the client. So a
// connection in a protocol where the server sends first does not
// pass.
//
// The accessLog is the access log slice of the TCP proxies. When
// transparent is true, the listener binds to [::] (dual-stack) with
// IP_TRANSPARENT for VM mode. When transparent is false, the listener
// binds to 127.0.0.1 and to [::1] for the traffic that nftables
// redirects in container mode.
func BuildFQDNTLSListener(
	listenPort int,
	serverNames []string,
	accessLog []AccessLog,
	transparent bool,
) Listener {
	routes := make([]serverNameRoute, 0, len(serverNames))
	for _, name := range serverNames {
		routes = append(routes, serverNameRoute{domain: name, chain: originalDstChainName, originalDst: true})
	}

	defaultChain := buildDefaultRejectFilterChain(fqdnTLSName, accessLog)

	return Listener{
		Name:                fqdnTLSName,
		Address:             &address{SocketAddress: listenSocketAddr(transparent, listenPort)},
		AdditionalAddresses: listenAdditionalAddrs(transparent, listenPort),
		Transparent:         transparent,
		Freebind:            listenFreebind(transparent),
		DefaultFilterChain:  &defaultChain,
		FilterChainMatcher:  buildTLSFilterChainMatcher(routes, ""),
		ListenerFilters: []NamedTyped{
			originalDstListenerFilter(),
			tlsInspectorListenerFilter(),
		},
		FilterChains: []filterChain{{
			Name: originalDstChainName,
			Filters: []filter{{
				Name: tcpProxyFilterName,
				TypedConfig: tcpProxyConfig{
					AtType:     tcpProxyTypeURL,
					StatPrefix: fqdnTLSName,
					Cluster:    originalDstCluster,
					AccessLog:  accessLog,
				},
			}},
		}},
	}
}

// buildHTTPForwardHCM builds the host-header-routed HTTP connection
// manager shared by the container-mode HTTP listeners
// ([BuildHTTPForwardListener], [BuildUnrestrictedHTTPListener], and
// [BuildCIDRHTTPListener]) and the proxy-mode internal HTTP listener
// ([BuildInternalHTTPListener]).
// When denyUnmatched is true, hosts outside the allowlist receive an
// explicit 403 instead of Envoy's default 404; proxy mode uses this so
// denied plain-HTTP requests are distinguishable from missing routes.
//
// When openCluster is not empty, the connection manager allows every
// request. Its virtual host with the name "open" takes each request
// whose Host header does not match a domain of rules. It forwards the
// request to the cluster with the name openCluster. With
// [dynamicForwardProxyCluster], the request goes to the server that its
// Host header names. With [originalDstCluster], the request goes to
// the original destination of its connection, whatever its Host header
// names. The connection manager leaves the virtual host out when a
// rule of rules has the domain "*". The virtual host of that rule then
// takes each of those requests.
//
// When cidr is not nil and has HTTP rules or the AllowAll field, the
// connection manager has one more virtual host, see
// [buildCIDRVirtualHost]. That virtual host takes each request whose
// Host header does not match a domain of rules. The connection manager
// leaves it out when openCluster is not empty, and when a rule of rules
// has the domain "*", because every request then passes.
//
// The connection manager removes the port and the trailing dot of the
// host from the Host header of each request before it matches the
// header against the virtual hosts. A request for "example.com." then
// matches the rule for "example.com". The routes do not change the
// Host header, so the upstream receives the host without the port and
// without the dot. Envoy does not add the port of the upstream to the
// header. Some upstreams compare the header as text, such as an
// upstream that checks a request signature that covers the header.
//
// The connection manager serves HTTP/1.0 requests, and the virtual
// hosts apply the same policy to the requests of every HTTP version.
// An HTTP/1.0 request without a Host header names no host to match,
// so Envoy answers it with status 400.
//
// When a HeaderMatches entry of rules has a value, the first HTTP
// filter of the connection manager is the filter of
// [headerValueFilter]. That filter stores the header values that the
// routes compare.
//
// The access loggers of the connection manager are accessLog and, when
// a HeaderMatches entry of rules has the LOG mismatch action, the
// logger of [withMismatchAccessLog].
func buildHTTPForwardHCM(
	statPrefix string,
	rules []config.ResolvedRule,
	cidr *config.CIDRHTTPRegion,
	openCluster string,
	denyUnmatched bool,
	accessLog []AccessLog,
	dnsCache dnsCacheConfig,
) filter {
	vhosts, wildcardDomains, exactDomains := buildHTTPVirtualHosts(rules, dynamicForwardProxyCluster)

	// Envoy allows only one virtual host with Domains: ["*"] per route
	// config. When a bare wildcard rule already produced a "*" vhost,
	// adding the open catch-all would create a duplicate and cause Envoy
	// to reject the config.
	hasCatchAll := slices.ContainsFunc(vhosts, func(vh virtualHost) bool {
		return slices.Contains(vh.Domains, "*")
	})

	open := openCluster != ""

	// The connection manager needs the RBAC filter that enforces the
	// label depth of the wildcard domains of rules. It does not need
	// the filter when the listener is fully open, or when a rule of
	// rules has the domain "*".
	wildcardDepth := len(wildcardDomains) > 0 && !open && !hasCatchAll

	// The rules whose header values the routes compare.
	valueRules := rules

	if cidr != nil && (cidr.AllowAll || len(cidr.HTTPRules) > 0) && !open && !hasCatchAll {
		vhosts = append(vhosts, buildCIDRVirtualHost(cidr, wildcardDepth))
		valueRules = append(slices.Clone(rules), cidr.VirtualHostRule())
		hasCatchAll = true
	}

	if open && !hasCatchAll {
		openRoute := route{
			Match: routeMatch{Prefix: "/"},
			Route: &routeAction{
				Cluster: openCluster,
				Timeout: routeTimeout1h,
			},
		}
		vhosts = append(vhosts, virtualHost{
			Name:    "open",
			Domains: []string{"*"},
			Routes:  []route{grpcRouteVariant(openRoute), openRoute},
		})
	}

	if denyUnmatched && !open && !hasCatchAll {
		vhosts = append(vhosts, virtualHost{
			Name:    "deny",
			Domains: []string{"*"},
			Routes: []route{{
				Match: routeMatch{Prefix: "/"},
				DirectResponse: &directResponseAction{
					Status: 403,
					Body:   &dataSource{InlineString: accessDeniedBody},
				},
			}},
		})
	}

	// Build the HTTP filter chain. An RBAC filter that enforces
	// single-label depth on the :authority header comes first when
	// wildcardDepth is true.
	httpFilters := []filter{
		{
			Name: httpDFPFilterName,
			TypedConfig: httpDFPFilterConfig{
				AtType:         httpDFPFilterTypeURL,
				DNSCacheConfig: dnsCache,
			},
		},
		{
			Name: httpRouterFilterName,
			TypedConfig: typeOnly{
				AtType: httpRouterTypeURL,
			},
		},
	}

	if wildcardDepth {
		rbacFilter := buildWildcardHTTPRBACFilter(wildcardDomains, exactDomains)
		httpFilters = append([]filter{rbacFilter}, httpFilters...)
	}

	// The filter clears the route of the request, so it comes before
	// every HTTP filter that reads the route.
	valueFilter, stored := headerValueFilter(valueRules)
	if stored {
		httpFilters = append([]filter{valueFilter}, httpFilters...)
	}

	return filter{
		Name: hcmFilterName,
		TypedConfig: httpConnManagerConfig{
			AtType:                       hcmTypeURL,
			StatPrefix:                   statPrefix,
			StreamIdleTimeout:            streamIdleTimeout5m,
			NormalizePath:                boolPtr(true),
			UseRemoteAddress:             boolPtr(true),
			SkipXffAppend:                boolPtr(true),
			HTTPProtocolOptions:          &http1ProtocolOptions{AcceptHTTP10: true},
			MergeSlashes:                 true,
			StripAnyHostPort:             true,
			StripTrailingHostDot:         true,
			PathWithEscapedSlashesAction: "UNESCAPE_AND_REDIRECT",
			RouteConfig: routeConfig{
				VirtualHosts: vhosts,
			},
			AccessLog:      withMismatchAccessLog(accessLog, vhosts, stored),
			UpgradeConfigs: []upgradeConfig{{UpgradeType: upgradeTypeWebsocket}},
			HTTPFilters:    httpFilters,
		},
	}
}

// BuildTCPForwardListener creates a plain TCP proxy listener that
// forwards all connections to the named cluster. When transparent is
// true, the listener binds to [::] (dual-stack) with IP_TRANSPARENT
// for TPROXY-delivered traffic in VM mode. When transparent is false,
// the listener binds to 127.0.0.1 and to [::1] for the traffic that
// nftables redirects in container mode.
func BuildTCPForwardListener(
	name string,
	listenPort int,
	clusterName string,
	accessLog []AccessLog,
	transparent bool,
) Listener {
	return Listener{
		Name:                name,
		Address:             &address{SocketAddress: listenSocketAddr(transparent, listenPort)},
		AdditionalAddresses: listenAdditionalAddrs(transparent, listenPort),
		Transparent:         transparent,
		Freebind:            listenFreebind(transparent),
		FilterChains: []filterChain{{
			Filters: []filter{{
				Name: tcpProxyFilterName,
				TypedConfig: tcpProxyConfig{
					AtType:     tcpProxyTypeURL,
					StatPrefix: name,
					Cluster:    clusterName,
					AccessLog:  accessLog,
				},
			}},
		}},
	}
}

// BuildCatchAllTCPListener creates a TCP proxy [Listener] that handles
// traffic not matched by specialized per-port listeners. The
// original_dst listener filter recovers the real destination from
// conntrack for accurate access log output.
//
// When open is true (unrestricted mode), the listener forwards traffic
// to the original destination via the original_dst cluster. When false
// (filtered mode), it routes to missing_sni_blackhole which has no
// endpoints, immediately resetting the connection after logging. This
// prevents the catch-all from bypassing policy: NAT fires before the
// filter chain, so without Envoy-level rejection, Envoy forwards
// non-policy-port traffic.
//
// When open is true, the listener forwards to every destination, and
// that includes the listener itself. A connection that Envoy opens to
// the listener makes Envoy forward that connection to the listener
// again. The firewall must therefore reject the TCP of Envoy to
// listenPort of each address of the host.
//
// When transparent is true, the listener binds to [::] (dual-stack)
// with IP_TRANSPARENT for TPROXY-delivered traffic in VM mode. When
// transparent is false, the listener binds to 127.0.0.1 and to [::1]
// for the traffic that nftables redirects in container mode.
func BuildCatchAllTCPListener(listenPort int, open bool, accessLog []AccessLog, transparent bool) Listener {
	cluster := MissingSNIBlackholeCluster
	if open {
		cluster = originalDstCluster
	}

	return Listener{
		Name:                "catch_all_tcp",
		Address:             &address{SocketAddress: listenSocketAddr(transparent, listenPort)},
		AdditionalAddresses: listenAdditionalAddrs(transparent, listenPort),
		Transparent:         transparent,
		Freebind:            listenFreebind(transparent),
		ListenerFilters:     []NamedTyped{originalDstListenerFilter()},
		FilterChains: []filterChain{{
			Filters: []filter{{
				Name: tcpProxyFilterName,
				TypedConfig: tcpProxyConfig{
					AtType:     tcpProxyTypeURL,
					StatPrefix: "catch_all_tcp",
					Cluster:    cluster,
					AccessLog:  accessLog,
				},
			}},
		}},
	}
}

// originalDstListenerFiltersTimeout is how long the listener filters
// of the listeners of [BuildCIDRCatchAllListener],
// [BuildOpenPortListener], and [BuildUnrestrictedHTTPListener] wait
// for the client to send data. A connection in a protocol where the
// server sends first waits this long before Envoy connects to the
// server.
const originalDstListenerFiltersTimeout = "1s"

// BuildCIDRCatchAllListener creates a TCP proxy [Listener] that
// handles the TCP that nftables redirects for CIDR rules and for FQDN
// rules without ports. Unlike [BuildCatchAllTCPListener] (which
// rejects non-policy traffic via a blackhole cluster), this listener
// always forwards to the original destination via the original_dst
// cluster. The original_dst listener filter recovers the real
// destination from conntrack, and the tls_inspector extracts SNI for
// access log visibility on TLS connections. When transparent is true,
// the listener binds to [::] (dual-stack) with IP_TRANSPARENT for
// TPROXY-delivered traffic in VM mode. When transparent is false, the
// listener binds to 127.0.0.1 and to [::1] for the traffic that
// nftables redirects in container mode.
//
// The tls_inspector waits for the first bytes from the client. In a
// protocol where the server sends first, such as SMTP or MySQL, the
// client sends nothing until the server greets it. So the listener
// stops the wait after [originalDstListenerFiltersTimeout] and
// forwards the connection without the SNI. In a protocol where the
// client sends first, such as TLS or HTTP, the first bytes of the
// client end the wait.
func BuildCIDRCatchAllListener(listenPort int, accessLog []AccessLog, transparent bool) Listener {
	return buildOriginalDstListener("cidr_catch_all", listenPort, accessLog, transparent)
}

// BuildOpenPortListener creates a TCP proxy [Listener] for a TCP port
// that a rule with toPorts and no L3 selector opens. Such a rule
// allows every TCP connection to the port, whatever its protocol. So
// the listener forwards each connection to its original destination
// via the original_dst cluster, whether or not the connection is TLS.
// It does not match the SNI or resolve a name. The name is the name
// of the listener and the stat prefix of its TCP proxy.
//
// The listener forwards to every destination, and that includes each
// address of the host and each listener of Envoy. Under a filtered
// policy, the firewall must therefore send TCP to the listener only
// when its destination is an address that the host does not own.
//
// The listener also serves port 443 of an unrestricted policy, which
// allows every TCP connection. The firewall then sends the TCP of the
// port to the listener for every destination address. A connection
// that Envoy opens to the listener makes Envoy forward that
// connection to the listener again. So the firewall must reject the
// TCP of Envoy to listenPort of each address of the host.
//
// The listener has the listener filters and the timeout of the
// listener of [BuildCIDRCatchAllListener]. So it also forwards a
// connection in a protocol where the server sends first, after
// [originalDstListenerFiltersTimeout]. When transparent is true, the
// listener binds to [::] (dual-stack) with IP_TRANSPARENT for VM
// mode. When transparent is false, the listener binds to 127.0.0.1
// and to [::1] for the traffic that nftables redirects in container
// mode.
func BuildOpenPortListener(name string, listenPort int, accessLog []AccessLog, transparent bool) Listener {
	return buildOriginalDstListener(name, listenPort, accessLog, transparent)
}

// buildOriginalDstListener builds a [Listener] that forwards every
// TCP connection to its original destination via the original_dst
// cluster. The name is the name of the listener and the stat prefix
// of its TCP proxy. See [BuildCIDRCatchAllListener] for the listener
// filters and their timeout.
func buildOriginalDstListener(name string, listenPort int, accessLog []AccessLog, transparent bool) Listener {
	return Listener{
		Name:                             name,
		Address:                          &address{SocketAddress: listenSocketAddr(transparent, listenPort)},
		AdditionalAddresses:              listenAdditionalAddrs(transparent, listenPort),
		Transparent:                      transparent,
		Freebind:                         listenFreebind(transparent),
		ListenerFiltersTimeout:           originalDstListenerFiltersTimeout,
		ContinueOnListenerFiltersTimeout: true,
		ListenerFilters: []NamedTyped{
			originalDstListenerFilter(),
			tlsInspectorListenerFilter(),
		},
		FilterChains: []filterChain{{
			Filters: []filter{{
				Name: tcpProxyFilterName,
				TypedConfig: tcpProxyConfig{
					AtType:     tcpProxyTypeURL,
					StatPrefix: name,
					Cluster:    originalDstCluster,
					AccessLog:  accessLog,
				},
			}},
		}},
	}
}

// BuildCatchAllUDPListener creates a transparent UDP proxy [Listener]
// that handles UDP traffic intercepted via TPROXY. The listener binds
// to 0.0.0.0 (not 127.0.0.1) because TPROXY preserves the original
// destination IP; the transparent socket receives packets addressed to
// non-local IPs. The original_dst listener filter is NOT used (it is
// TCP-only); the ORIGINAL_DST cluster recovers the destination from
// the transparent socket address instead.
func BuildCatchAllUDPListener(port int, idleTimeout time.Duration, accessLog []AccessLog, transparent bool) Listener {
	// UDP listener is always transparent. Bind to 0.0.0.0 so the
	// kernel's IPv4 TPROXY socket lookup finds this socket. In VM
	// mode, an additional IPv6 address handles IPv6 TPROXY.
	udpSockAddr := socketAddress{
		Address:   "0.0.0.0",
		Protocol:  "UDP",
		PortValue: port,
	}

	var additionalAddrs []additionalAddr

	if transparent {
		additionalAddrs = []additionalAddr{{
			Address: address{SocketAddress: socketAddress{
				Address:   ipv6AnyAddr,
				Protocol:  "UDP",
				PortValue: port,
			}},
		}}
	}

	return Listener{
		Name:                "catch_all_udp",
		Address:             &address{SocketAddress: udpSockAddr},
		AdditionalAddresses: additionalAddrs,
		Transparent:         true,
		UDPListenerConfig: &udpListenerConfig{
			DownstreamSocketConfig: downstreamSocketConfig{
				PreferGRO: true,
			},
		},
		ListenerFilters: []NamedTyped{{
			Name: "envoy.filters.udp_listener.udp_proxy",
			TypedConfig: udpProxyConfig{
				AtType:     "type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig",
				StatPrefix: "catch_all_udp",
				Matcher: udpRouteMatcher{
					OnNoMatch: udpRouteAction{
						Action: NamedTyped{
							Name: "route",
							TypedConfig: udpRoute{
								AtType:  "type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.Route",
								Cluster: originalDstCluster,
							},
						},
					},
				},
				IdleTimeout:               fmt.Sprintf("%.0fs", idleTimeout.Seconds()),
				AccessLog:                 accessLog,
				UsePerPacketLoadBalancing: true,
			},
		}},
	}
}
