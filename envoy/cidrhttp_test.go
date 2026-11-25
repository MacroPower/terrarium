package envoy_test

import (
	"net/netip"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/envoy"
)

// cidrHTTPRoute holds the fields of one route of a virtual host that
// the tests of [envoy.BuildCIDRHTTPListener] check.
type cidrHTTPRoute struct {
	Route *struct {
		Cluster string `yaml:"cluster"`
	} `yaml:"route"`
	DirectResponse *struct {
		Status int `yaml:"status"`
	} `yaml:"direct_response"`
}

// cidrHTTPVirtualHost holds the fields of one virtual host that the
// tests of [envoy.BuildCIDRHTTPListener] check.
type cidrHTTPVirtualHost struct {
	TypedPerFilterConfig map[string]struct {
		AtType string `yaml:"@type"`
	} `yaml:"typed_per_filter_config"`
	Name    string          `yaml:"name"`
	Domains []string        `yaml:"domains"`
	Routes  []cidrHTTPRoute `yaml:"routes"`
}

// cidrHTTPChain holds the fields of one filter chain that the tests of
// [envoy.BuildCIDRHTTPListener] check.
type cidrHTTPChain struct {
	// Prefixes holds the prefixes of the filter chain match, each as
	// CIDR notation.
	Prefixes []string
	// StatPrefix is the stat prefix of the connection manager.
	StatPrefix string
	// VirtualHosts holds the virtual hosts of the connection manager.
	VirtualHosts []cidrHTTPVirtualHost
	// HTTPFilters holds the names of the HTTP filters of the
	// connection manager, in their order.
	HTTPFilters []string
}

// cidrHTTPChains marshals l as Envoy reads it and returns its filter
// chains. It fails the test when a chain does not hold exactly one
// network filter, which must be an HTTP connection manager.
func cidrHTTPChains(t *testing.T, l envoy.Listener) []cidrHTTPChain {
	t.Helper()

	out, err := yaml.Marshal(l)
	require.NoError(t, err)

	var got struct {
		FilterChains []struct {
			FilterChainMatch struct {
				PrefixRanges []struct {
					AddressPrefix string `yaml:"address_prefix"`
					PrefixLen     int    `yaml:"prefix_len"`
				} `yaml:"prefix_ranges"`
			} `yaml:"filter_chain_match"`
			Filters []struct {
				Name        string `yaml:"name"`
				TypedConfig struct {
					StatPrefix  string `yaml:"stat_prefix"`
					RouteConfig struct {
						VirtualHosts []cidrHTTPVirtualHost `yaml:"virtual_hosts"`
					} `yaml:"route_config"`
					HTTPFilters []struct {
						Name string `yaml:"name"`
					} `yaml:"http_filters"`
				} `yaml:"typed_config"`
			} `yaml:"filters"`
		} `yaml:"filter_chains"`
	}

	require.NoError(t, yaml.Unmarshal(out, &got))

	chains := make([]cidrHTTPChain, 0, len(got.FilterChains))

	for _, fc := range got.FilterChains {
		require.Len(t, fc.Filters, 1)
		require.Equal(t, "envoy.filters.network.http_connection_manager", fc.Filters[0].Name)

		hcm := fc.Filters[0].TypedConfig
		chain := cidrHTTPChain{
			StatPrefix:   hcm.StatPrefix,
			VirtualHosts: hcm.RouteConfig.VirtualHosts,
		}

		for _, r := range fc.FilterChainMatch.PrefixRanges {
			addr, err := netip.ParseAddr(r.AddressPrefix)
			require.NoError(t, err)

			chain.Prefixes = append(chain.Prefixes, netip.PrefixFrom(addr, r.PrefixLen).String())
		}

		for _, f := range hcm.HTTPFilters {
			chain.HTTPFilters = append(chain.HTTPFilters, f.Name)
		}

		chains = append(chains, chain)
	}

	return chains
}

// routeClusters returns the cluster of each forwarding route of vhost
// and the status of each direct response, in the order of the routes.
func routeClusters(vhost cidrHTTPVirtualHost) ([]string, []int) {
	var (
		clusters []string
		statuses []int
	)

	for _, r := range vhost.Routes {
		if r.Route != nil {
			clusters = append(clusters, r.Route.Cluster)
		}

		if r.DirectResponse != nil {
			statuses = append(statuses, r.DirectResponse.Status)
		}
	}

	return clusters, statuses
}

// TestBuildCIDRHTTPListener checks the listener that applies the HTTP
// rules of the rules with toCIDR or toCIDRSet. The listener selects a
// filter chain by the original destination address of a connection.
// Only the chain of a region with HTTP rules forwards to that address,
// and only the requests that match an HTTP rule of the region.
func TestBuildCIDRHTTPListener(t *testing.T) {
	t.Parallel()

	regions := []config.CIDRHTTPRegion{
		{CIDRs: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("10.1.0.3/32"),
			netip.MustParsePrefix("::/0"),
		}},
		{
			CIDRs:     []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")},
			HTTPRules: []config.ResolvedHTTPRule{{Method: "GET"}},
		},
		{
			CIDRs: []netip.Prefix{
				netip.MustParsePrefix("10.2.0.0/16"),
				netip.MustParsePrefix("fd00:1::/64"),
			},
			HTTPRules: []config.ResolvedHTTPRule{{Method: "GET"}, {Method: "POST", Path: "/upload"}},
		},
	}

	rules := []config.ResolvedRule{
		{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v1/.*"}}},
		{Domain: "www.example.com"},
	}

	accessLog := envoy.BuildHTTPGrpcAccessLog("cidr_http", 16384, 1000)
	l := envoy.BuildCIDRHTTPListener(15004, rules, regions, accessLog, false)

	assert.Equal(t, "cidr_http", l.Name)
	assert.Equal(t, 15004, l.Address.SocketAddress.PortValue)

	// The original_dst filter restores the address that the filter
	// chain match and the original_dst cluster read. No listener
	// filter waits for data of the client.
	require.Len(t, l.ListenerFilters, 1)
	assert.Equal(t, "envoy.filters.listener.original_dst", l.ListenerFilters[0].Name)
	assert.Empty(t, l.ListenerFiltersTimeout)

	// The prefixes of the chains select the chain of a connection.
	assert.Nil(t, l.FilterChainMatcher)
	assert.Nil(t, l.DefaultFilterChain)

	chains := cidrHTTPChains(t, l)
	require.Len(t, chains, len(regions))

	assert.Equal(t, []string{"0.0.0.0/0", "10.1.0.3/32", "::/0"}, chains[0].Prefixes)
	assert.Equal(t, []string{"10.1.0.0/24"}, chains[1].Prefixes)
	assert.Equal(t, []string{"10.2.0.0/16", "fd00:1::/64"}, chains[2].Prefixes)

	// wantCIDRRoutes holds, for each chain, the number of routes
	// that forward to the original destination. Each HTTP rule
	// gives one route for gRPC and one for the other requests.
	wantCIDRRoutes := []int{0, 2, 4}

	for i, chain := range chains {
		assert.Equal(t, "cidr_http", chain.StatPrefix)

		// Each chain serves the domains of the toFQDNs rules
		// through the dynamic forward proxy.
		var names []string

		for _, vhost := range chain.VirtualHosts {
			names = append(names, vhost.Name)

			if vhost.Name == "cidr" {
				continue
			}

			assert.NotContains(t, vhost.Domains, "*")

			clusters, _ := routeClusters(vhost)
			for _, cluster := range clusters {
				assert.Equal(t, "dynamic_forward_proxy_cluster", cluster,
					"chain %d: virtual host %s", i, vhost.Name)
			}
		}

		if wantCIDRRoutes[i] == 0 {
			assert.Equal(t, []string{"restricted_api.example.com", "allowed"}, names)

			continue
		}

		assert.Equal(t, []string{"restricted_api.example.com", "allowed", "cidr"}, names)

		// The virtual host of the region takes every other Host
		// header. It forwards the requests that match a rule to the
		// original destination and denies the rest.
		vhost := chain.VirtualHosts[len(chain.VirtualHosts)-1]
		assert.Equal(t, []string{"*"}, vhost.Domains)
		assert.Empty(t, vhost.TypedPerFilterConfig)

		clusters, statuses := routeClusters(vhost)
		require.Len(t, clusters, wantCIDRRoutes[i])

		for _, cluster := range clusters {
			assert.Equal(t, "original_dst", cluster, "chain %d", i)
		}

		assert.Equal(t, []int{403}, statuses)
		assert.NotNil(t, vhost.Routes[len(vhost.Routes)-1].DirectResponse,
			"chain %d: the last route must deny the request", i)
	}

	out, err := yaml.Marshal(l)
	require.NoError(t, err)
	assert.Contains(t, string(out), "log_name: cidr_http")
}

// TestBuildCIDRHTTPListener_WildcardDepth checks the filter that
// limits a wildcard domain of a toFQDNs rule to the label depth of
// its pattern. Each chain of the listener holds the filter, so a
// request for a deeper name does not pass as a request of the
// wildcard domain. The virtual host of a region turns the filter off
// for its own requests, because the filter passes only the Host
// headers of the toFQDNs rules.
func TestBuildCIDRHTTPListener_WildcardDepth(t *testing.T) {
	t.Parallel()

	regions := []config.CIDRHTTPRegion{
		{CIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}},
		{
			CIDRs:     []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")},
			HTTPRules: []config.ResolvedHTTPRule{{Method: "GET"}},
		},
	}

	tests := map[string]struct {
		rules []config.ResolvedRule
		want  bool
	}{
		"wildcard domain": {
			rules: []config.ResolvedRule{{Domain: "*.example.com"}},
			want:  true,
		},
		"exact domain": {
			rules: []config.ResolvedRule{{Domain: "www.example.com"}},
		},
		"no domain": {},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			chains := cidrHTTPChains(t, envoy.BuildCIDRHTTPListener(15004, tt.rules, regions, nil, false))
			require.Len(t, chains, 2)

			for i, chain := range chains {
				if tt.want {
					assert.Equal(t, "envoy.filters.http.rbac", chain.HTTPFilters[0], "chain %d", i)
				} else {
					assert.NotContains(t, chain.HTTPFilters, "envoy.filters.http.rbac", "chain %d", i)
				}
			}

			vhost := chains[1].VirtualHosts[len(chains[1].VirtualHosts)-1]
			require.Equal(t, "cidr", vhost.Name)

			if !tt.want {
				assert.Empty(t, vhost.TypedPerFilterConfig)

				return
			}

			require.Contains(t, vhost.TypedPerFilterConfig, "envoy.filters.http.rbac")
			assert.Equal(t, "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute",
				vhost.TypedPerFilterConfig["envoy.filters.http.rbac"].AtType)

			// The other virtual hosts keep the filter.
			for _, other := range chains[1].VirtualHosts[:len(chains[1].VirtualHosts)-1] {
				assert.Empty(t, other.TypedPerFilterConfig, "virtual host %s", other.Name)
			}
		})
	}
}

// TestBuildCIDRHTTPListener_AllowAll checks the chain of a region
// that a rule without HTTP rules selects. Its virtual host forwards
// every request to the original destination and denies none. It turns
// off the filter that limits a wildcard domain to its label depth, as
// the virtual host of a region with HTTP rules does.
func TestBuildCIDRHTTPListener_AllowAll(t *testing.T) {
	t.Parallel()

	regions := []config.CIDRHTTPRegion{
		{CIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}},
		{
			CIDRs:     []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")},
			HTTPRules: []config.ResolvedHTTPRule{{Method: "GET"}},
		},
		{CIDRs: []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}, AllowAll: true},
	}

	rules := []config.ResolvedRule{{Domain: "*.example.com"}}

	chains := cidrHTTPChains(t, envoy.BuildCIDRHTTPListener(15004, rules, regions, nil, false))
	require.Len(t, chains, 3)

	assert.Equal(t, []string{"10.2.0.0/24"}, chains[2].Prefixes)

	vhost := chains[2].VirtualHosts[len(chains[2].VirtualHosts)-1]
	require.Equal(t, "cidr", vhost.Name)
	assert.Equal(t, []string{"*"}, vhost.Domains)
	assert.Contains(t, vhost.TypedPerFilterConfig, "envoy.filters.http.rbac")

	clusters, statuses := routeClusters(vhost)
	assert.Equal(t, []string{"original_dst", "original_dst"}, clusters)
	assert.Empty(t, statuses)

	out, err := yaml.Marshal(vhost)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "headers")
	assert.NotContains(t, string(out), "safe_regex")
}

// TestBuildCIDRHTTPListener_HeaderValues checks that the chain of a
// region stores the header values that the routes of the region
// compare. The routes read the values from the filter state, so the
// filter that stores them comes before every other HTTP filter. A
// chain does not hold the filter when its routes do not compare a
// header value.
func TestBuildCIDRHTTPListener_HeaderValues(t *testing.T) {
	t.Parallel()

	regions := []config.CIDRHTTPRegion{
		{CIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}},
		{
			CIDRs: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")},
			HTTPRules: []config.ResolvedHTTPRule{{
				HeaderMatches: []config.HeaderMatch{{Name: "X-Token", Value: "secret"}},
			}},
		},
	}

	chains := cidrHTTPChains(t, envoy.BuildCIDRHTTPListener(15004, nil, regions, nil, false))
	require.Len(t, chains, 2)

	assert.NotContains(t, chains[0].HTTPFilters, "envoy.filters.http.set_filter_state")
	assert.Equal(t, "envoy.filters.http.set_filter_state", chains[1].HTTPFilters[0])
}

// TestBuildHTTPForwardListener_NoOriginalDst checks that the HTTP
// forward listener never forwards to the original destination of a
// connection. The firewall sends TCP to an address of the host to that
// listener.
func TestBuildHTTPForwardListener_NoOriginalDst(t *testing.T) {
	t.Parallel()

	rules := []config.ResolvedRule{
		{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Method: "GET"}}},
		{Domain: "*.example.com"},
	}

	for _, open := range []bool{false, true} {
		l := envoy.BuildHTTPForwardListener(rules, open, nil, false)
		assert.Empty(t, l.ListenerFilters)

		out, err := yaml.Marshal(l)
		require.NoError(t, err)
		assert.NotContains(t, string(out), "original_dst")
	}
}

// TestBuildCIDRHTTPListener_HostPort checks that the virtual host of a
// region combines the mismatch actions of two HTTP rules whose hosts
// share only a host with a port. The virtual host has the domain "*",
// so Envoy passes the Host header "a.example.com:8443:80" to its
// routes as "a.example.com:8443", which matches both rules.
func TestBuildCIDRHTTPListener_HostPort(t *testing.T) {
	t.Parallel()

	regions := []config.CIDRHTTPRegion{
		{CIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}},
		{
			CIDRs: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")},
			HTTPRules: []config.ResolvedHTTPRule{
				{
					Host:          `a\.example\.com`,
					HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: "one", Mismatch: config.MismatchADD}},
				},
				{
					Host:          `a\.example\.com:8443`,
					HeaderMatches: []config.HeaderMatch{{Name: "X-B", Value: "two", Mismatch: config.MismatchADD}},
				},
			},
		},
	}

	chains := cidrHTTPChains(t, envoy.BuildCIDRHTTPListener(15004, nil, regions, nil, false))
	require.Len(t, chains, 2)

	vhost := chains[1].VirtualHosts[len(chains[1].VirtualHosts)-1]
	require.Equal(t, "cidr", vhost.Name)

	// The four combinations of the actions of both rules come before
	// the two routes of each rule. Each route has a gRPC variant. The
	// virtual host of a domain name holds only the routes of each rule,
	// which are eight forwarding routes.
	clusters, statuses := routeClusters(vhost)
	assert.Len(t, clusters, 16)
	assert.Equal(t, []int{403}, statuses)
}
