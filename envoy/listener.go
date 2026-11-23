package envoy

import (
	"fmt"
	"slices"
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
// named chains, the default chain, and the filter chain matcher. The
// matcher selects a named chain for each connection by its SNI, see
// [buildTLSFilterChainMatcher].
//
// The named chains are these:
//
//   - One passthrough chain with the name [passthroughChainName] for
//     the domains of the rules without L7 restrictions. The rules
//     with L7 restrictions also use it when certsDir is empty.
//   - One MITM chain for each rule with L7 restrictions, with the name
//     that [mitmFilterChainName] returns.
//   - One passthrough chain with the name [openPassthroughChainName]
//     when open is true, or when a rule without L7 restrictions has
//     the domain "*". The matcher selects it for each TLS connection
//     that no domain matches.
//
// The passthrough chains and the MITM chains connect to upstreamPort
// of their upstream host. The default chain is the chain of
// [buildDefaultRejectFilterChain]. It handles each connection that the
// matcher gives no named chain. Such a connection is not TLS, has no
// SNI, or has an SNI that the policy does not allow. The matcher is
// nil when there is no named chain.
func buildTLSFilterChains(
	upstreamPort int,
	statPrefix string,
	rules []config.ResolvedRule,
	open bool,
	tcpAL, httpAL []AccessLog,
	certsDir string,
	dnsCache dnsCacheConfig,
) ([]filterChain, filterChain, *matcher) {
	var (
		routes      []serverNameRoute
		mitmRules   []config.ResolvedRule
		passthrough bool
	)

	for _, r := range rules {
		switch {
		case r.IsRestricted() && certsDir != "":
			mitmRules = append(mitmRules, r)
			routes = append(routes, serverNameRoute{
				domain: r.Domain,
				chain:  mitmFilterChainName(WildcardServerName(r.Domain)),
				mitm:   true,
			})

		case r.Domain == "*":
			// The bare wildcard "*" matches every server name, so
			// the port is open.
			open = true

		default:
			passthrough = true

			routes = append(routes, serverNameRoute{domain: r.Domain, chain: passthroughChainName})
		}
	}

	var chains []filterChain

	if passthrough {
		chains = append(chains, buildPassthroughFilterChain(
			passthroughChainName, upstreamPort, statPrefix, tcpAL, dnsCache))
	}

	for _, r := range mitmRules {
		var httpRBAC *filter

		if IsWildcardDomain(r.Domain) {
			f := buildWildcardHTTPRBACFilter([]string{r.Domain}, nil)
			httpRBAC = &f
		}

		chains = append(chains, buildMITMFilterChain(r, upstreamPort, httpAL, certsDir, httpRBAC, dnsCache))
	}

	openChain := ""

	if open {
		openChain = openPassthroughChainName
		chains = append(chains, buildPassthroughFilterChain(
			openPassthroughChainName, upstreamPort, statPrefix+"_open", tcpAL, dnsCache))
	}

	// Without the default filter chain, Envoy drops each connection
	// that the matcher gives no chain and writes no log entry, so the
	// cause is hard to find (ISSUE-34). The stderr access log of the
	// default chain always writes a line, whatever the logging flag,
	// because these connections show a fault in the policy or in the
	// client. The tcpAL loggers record the connection as a TCP deny.
	return chains, buildDefaultRejectFilterChain(statPrefix, tcpAL), buildTLSFilterChainMatcher(routes, openChain)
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
		"http_forward", rules, open, false, accessLog, sharedDNSCacheConfig,
	)

	return Listener{
		Name:                "http_forward",
		Address:             &address{SocketAddress: listenSocketAddr(transparent, 15080)},
		AdditionalAddresses: listenAdditionalAddrs(transparent, 15080),
		Transparent:         transparent,
		Freebind:            listenFreebind(transparent),
		FilterChains:        []filterChain{{Filters: []filter{hcm}}},
	}
}

// buildHTTPForwardHCM builds the host-header-routed HTTP connection
// manager shared by the container-mode HTTP listener
// ([BuildHTTPForwardListener]) and the proxy-mode internal HTTP
// listener ([BuildInternalHTTPListener]). When denyUnmatched is true,
// hosts outside the allowlist receive an explicit 403 instead of
// Envoy's default 404; proxy mode uses this so denied plain-HTTP
// requests are distinguishable from missing routes.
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
	open, denyUnmatched bool,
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

	if open && !hasCatchAll {
		openRoute := route{
			Match: routeMatch{Prefix: "/"},
			Route: &routeAction{
				Cluster: dynamicForwardProxyCluster,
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

	// Build the HTTP filter chain. When wildcard domains are present
	// and the listener is not fully open and there is no catch-all
	// vhost, prepend an RBAC filter that enforces single-label depth
	// on the :authority header.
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

	if len(wildcardDomains) > 0 && !open && !hasCatchAll {
		rbacFilter := buildWildcardHTTPRBACFilter(wildcardDomains, exactDomains)
		httpFilters = append([]filter{rbacFilter}, httpFilters...)
	}

	// The filter clears the route of the request, so it comes before
	// every HTTP filter that reads the route.
	valueFilter, stored := headerValueFilter(rules)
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
// filter chain, so without Envoy-level rejection, non-policy-port
// traffic would be silently forwarded. When transparent is true, the
// listener binds to [::] (dual-stack) with IP_TRANSPARENT for
// TPROXY-delivered traffic in VM mode. When transparent is false, the
// listener binds to 127.0.0.1 and to [::1] for the traffic that
// nftables redirects in container mode.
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
		ListenerFilters: []NamedTyped{{
			Name: "envoy.filters.listener.original_dst",
			TypedConfig: typeOnly{
				AtType: "type.googleapis.com/envoy.extensions.filters.listener.original_dst.v3.OriginalDst",
			},
		}},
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
// of the listeners of [BuildCIDRCatchAllListener] and
// [BuildOpenPortListener] wait for the client to send data. A
// connection in a protocol where the server sends first waits this
// long before Envoy connects to the server.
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
// address of the host and each listener of Envoy. The firewall must
// therefore send TCP to the listener only when its destination is an
// address that the host does not own.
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
			{
				Name: "envoy.filters.listener.original_dst",
				TypedConfig: typeOnly{
					AtType: "type.googleapis.com/envoy.extensions.filters.listener.original_dst.v3.OriginalDst",
				},
			},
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
