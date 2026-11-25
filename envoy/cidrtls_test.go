package envoy_test

import (
	"net/netip"
	"strconv"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/envoy"
)

// cidrTLSListenerDoc holds the fields of the YAML of the listener of
// [envoy.BuildCIDRTLSListener] that the tests check.
type cidrTLSListenerDoc struct {
	FilterChainMatcher struct {
		MatcherTree struct {
			Input struct {
				TypedConfig struct {
					AtType string `yaml:"@type"`
				} `yaml:"typed_config"`
			} `yaml:"input"`
			ExactMatchMap struct {
				Map map[string]struct {
					Action  *chainAction `yaml:"action"`
					Matcher *struct {
						MatcherTree struct {
							Input struct {
								TypedConfig struct {
									AtType string `yaml:"@type"`
								} `yaml:"typed_config"`
							} `yaml:"input"`
							ExactMatchMap *struct{} `yaml:"exact_match_map"`
							CustomMatch   struct {
								Name        string `yaml:"name"`
								TypedConfig struct {
									AtType        string `yaml:"@type"`
									RangeMatchers []struct {
										OnMatch struct {
											Action  *chainAction `yaml:"action"`
											Matcher *struct {
												MatcherTree struct {
													Input struct {
														TypedConfig struct {
															AtType string `yaml:"@type"`
														} `yaml:"typed_config"`
													} `yaml:"input"`
													ExactMatchMap struct {
														Map map[string]chainOnMatch `yaml:"map"`
													} `yaml:"exact_match_map"`
												} `yaml:"matcher_tree"`
												OnNoMatch *chainOnMatch `yaml:"on_no_match"`
											} `yaml:"matcher"`
										} `yaml:"on_match"`
										Ranges []struct {
											AddressPrefix string `yaml:"address_prefix"`
											PrefixLen     int    `yaml:"prefix_len"`
										} `yaml:"ranges"`
										Exclusive bool `yaml:"exclusive"`
									} `yaml:"range_matchers"`
								} `yaml:"typed_config"`
							} `yaml:"custom_match"`
						} `yaml:"matcher_tree"`
						OnNoMatch *chainOnMatch `yaml:"on_no_match"`
					} `yaml:"matcher"`
				} `yaml:"map"`
			} `yaml:"exact_match_map"`
		} `yaml:"matcher_tree"`
		OnNoMatch *chainOnMatch `yaml:"on_no_match"`
	} `yaml:"filter_chain_matcher"`
	DefaultFilterChain *struct {
		Name    string `yaml:"name"`
		Filters []struct {
			TypedConfig struct {
				Cluster string `yaml:"cluster"`
			} `yaml:"typed_config"`
		} `yaml:"filters"`
	} `yaml:"default_filter_chain"`
	ListenerFilters []struct {
		Name string `yaml:"name"`
	} `yaml:"listener_filters"`
	FilterChains []struct {
		FilterChainMatch map[string]any `yaml:"filter_chain_match"`
		Name             string         `yaml:"name"`
		Filters          []struct {
			Name        string `yaml:"name"`
			TypedConfig struct {
				StatPrefix string `yaml:"stat_prefix"`
				Cluster    string `yaml:"cluster"`
				PortValue  int    `yaml:"port_value"`
			} `yaml:"typed_config"`
		} `yaml:"filters"`
	} `yaml:"filter_chains"`
	ListenerFiltersTimeout           string `yaml:"listener_filters_timeout"`
	ContinueOnListenerFiltersTimeout bool   `yaml:"continue_on_listener_filters_timeout"`
}

// cidrTLSRegionSelection describes how the listener of
// [envoy.BuildCIDRTLSListener] selects the filter chain of a
// connection to an address of one region.
type cidrTLSRegionSelection struct {
	// Chain is the name of the chain of every connection to the
	// region. It is empty when the SNI selects the chain.
	Chain string
	// Fallback is the name of the chain of a TLS connection that no
	// entry of Routes matches. It is empty when such a connection uses
	// the default filter chain.
	Fallback string
	// Prefixes holds the prefixes of the region, each as CIDR
	// notation.
	Prefixes []string
	// Routes lists the server name entries of the region in the order
	// in which Envoy checks them. An entry is "exact <name> > <chain>"
	// or "regex <regex> > <chain>".
	Routes []string
}

// readCIDRTLSSelection marshals l as Envoy reads it and returns the
// regions of each destination port, by the port. It also checks the
// parts of the listener that Envoy requires of a listener with a
// filter chain matcher. It checks as well the parts that keep a
// region apart from the regions with a shorter prefix.
func readCIDRTLSSelection(t *testing.T, l envoy.Listener) (cidrTLSListenerDoc, map[string][]cidrTLSRegionSelection) {
	t.Helper()

	const (
		portInput       = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationPortInput"
		ipInput         = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationIPInput"
		transportInput  = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.TransportProtocolInput"
		serverNameInput = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.ServerNameInput"
		ipMatcher       = "type.googleapis.com/xds.type.matcher.v3.IPMatcher"
		stringValue     = "type.googleapis.com/google.protobuf.StringValue"
	)

	var doc cidrTLSListenerDoc

	require.NoError(t, yaml.Unmarshal([]byte(marshalYAML(t, l)), &doc))

	chains := make(map[string]bool)

	for _, c := range doc.FilterChains {
		// Envoy selects a chain of a listener with a matcher only by
		// its name, so each chain has its own name and no match.
		require.NotEmpty(t, c.Name)
		require.False(t, chains[c.Name], "duplicate chain name %q", c.Name)
		assert.Nil(t, c.FilterChainMatch, "chain %q", c.Name)

		chains[c.Name] = true
	}

	action := func(a *chainAction) string {
		require.NotNil(t, a)
		assert.Equal(t, stringValue, a.TypedConfig.AtType)
		assert.True(t, chains[a.TypedConfig.Value], "action names no chain: %q", a.TypedConfig.Value)

		return a.TypedConfig.Value
	}

	// A connection to another port does not get a chain.
	tree := doc.FilterChainMatcher.MatcherTree
	assert.Equal(t, portInput, tree.Input.TypedConfig.AtType)
	assert.Nil(t, doc.FilterChainMatcher.OnNoMatch)

	selection := make(map[string][]cidrTLSRegionSelection)

	for port, onPort := range tree.ExactMatchMap.Map {
		require.Nil(t, onPort.Action, "port %s", port)
		require.NotNil(t, onPort.Matcher, "port %s", port)
		assert.Nil(t, onPort.Matcher.OnNoMatch, "port %s", port)

		ipTree := onPort.Matcher.MatcherTree
		assert.Equal(t, ipInput, ipTree.Input.TypedConfig.AtType, "port %s", port)
		assert.Nil(t, ipTree.ExactMatchMap, "port %s", port)
		assert.Equal(t, "envoy.matching.custom_matchers.ip_range_matcher", ipTree.CustomMatch.Name, "port %s", port)
		assert.Equal(t, ipMatcher, ipTree.CustomMatch.TypedConfig.AtType, "port %s", port)

		for _, rm := range ipTree.CustomMatch.TypedConfig.RangeMatchers {
			// Without the field, a connection that the matcher of
			// its region leaves without a chain gets the result of
			// the region with the next shorter prefix.
			assert.True(t, rm.Exclusive, "port %s", port)

			var region cidrTLSRegionSelection

			for _, r := range rm.Ranges {
				addr, err := netip.ParseAddr(r.AddressPrefix)
				require.NoError(t, err)

				region.Prefixes = append(region.Prefixes, netip.PrefixFrom(addr, r.PrefixLen).String())
			}

			if rm.OnMatch.Matcher == nil {
				region.Chain = action(rm.OnMatch.Action)
				selection[port] = append(selection[port], region)

				continue
			}

			// A connection that is not TLS does not get a chain.
			require.Nil(t, rm.OnMatch.Action)
			assert.Nil(t, rm.OnMatch.Matcher.OnNoMatch)

			tlsTree := rm.OnMatch.Matcher.MatcherTree
			assert.Equal(t, transportInput, tlsTree.Input.TypedConfig.AtType)
			require.Len(t, tlsTree.ExactMatchMap.Map, 1)
			require.Contains(t, tlsTree.ExactMatchMap.Map, "tls")

			onTLS := tlsTree.ExactMatchMap.Map["tls"]
			if onTLS.Matcher == nil {
				region.Fallback = action(onTLS.Action)
				selection[port] = append(selection[port], region)

				continue
			}

			require.Nil(t, onTLS.Action)

			for _, m := range onTLS.Matcher.MatcherList.Matchers {
				p := m.Predicate.SinglePredicate
				assert.Equal(t, serverNameInput, p.Input.TypedConfig.AtType)

				chain := action(m.OnMatch.Action)

				if p.ValueMatch.SafeRegex != nil {
					region.Routes = append(region.Routes, "regex "+p.ValueMatch.SafeRegex.Regex+" > "+chain)

					continue
				}

				require.NotEmpty(t, p.ValueMatch.Exact)

				region.Routes = append(region.Routes, "exact "+p.ValueMatch.Exact+" > "+chain)
			}

			if onTLS.Matcher.OnNoMatch != nil {
				region.Fallback = action(onTLS.Matcher.OnNoMatch.Action)
			}

			selection[port] = append(selection[port], region)
		}
	}

	return doc, selection
}

// TestBuildCIDRTLSListener checks the listener that applies the
// serverNames of the rules with toCIDR or toCIDRSet. The listener
// selects the filter chain of a connection by its original
// destination port and address and by its SNI. Only a server name of
// the region of the address selects the chain that forwards to that
// address.
func TestBuildCIDRTLSListener(t *testing.T) {
	t.Parallel()

	ports := []envoy.CIDRTLSPort{
		{
			Port: 443,
			Rules: []config.ResolvedRule{
				{Domain: "a.db.example.com", HTTPRules: []config.ResolvedHTTPRule{{Method: "GET"}}},
				{Domain: "www.example.com"},
			},
			Regions: []config.CIDRServerNameRegion{
				{CIDRs: []netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("10.1.0.0/16"),
					netip.MustParsePrefix("::/0"),
				}},
				{
					CIDRs:       []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
					ServerNames: []string{"*.db.example.com", "db.example.com"},
				},
				{
					CIDRs: []netip.Prefix{
						netip.MustParsePrefix("10.2.0.0/16"),
						netip.MustParsePrefix("fd00:1::/64"),
					},
					AllowAll: true,
				},
			},
		},
		{
			Port: 8443,
			Regions: []config.CIDRServerNameRegion{
				{CIDRs: []netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("::/0"),
				}},
				{
					CIDRs:       []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
					ServerNames: []string{"db.example.com"},
				},
			},
		},
	}

	l := envoy.BuildCIDRTLSListener(15005, ports, nil, nil, "/certs", false)

	assert.Equal(t, "cidr_tls", l.Name)
	assert.Equal(t, 15005, l.Address.SocketAddress.PortValue)

	doc, selection := readCIDRTLSSelection(t, l)

	// The original_dst filter restores the port and the address that
	// the matcher and the original_dst cluster read, and the TLS
	// inspector reads the SNI. The listener does not select a chain
	// when the listener filters time out, so a client that sends
	// nothing does not get a chain.
	names := make([]string, 0, len(doc.ListenerFilters))
	for _, f := range doc.ListenerFilters {
		names = append(names, f.Name)
	}

	assert.Equal(t, []string{
		"envoy.filters.listener.original_dst",
		"envoy.filters.listener.tls_inspector",
	}, names)
	assert.Empty(t, doc.ListenerFiltersTimeout)
	assert.False(t, doc.ContinueOnListenerFiltersTimeout)

	// The default filter chain closes each connection that the
	// matcher leaves without a chain.
	require.NotNil(t, doc.DefaultFilterChain)
	require.Len(t, doc.DefaultFilterChain.Filters, 1)
	assert.Equal(t, envoy.MissingSNIBlackholeCluster, doc.DefaultFilterChain.Filters[0].TypedConfig.Cluster)

	dbRegex := envoy.WildcardToSNIRegex("*.db.example.com")

	assert.Equal(t, map[string][]cidrTLSRegionSelection{
		"443": {
			// An address outside the CIDRs, or inside an except
			// entry, passes only by the toFQDNs rules.
			{
				Prefixes: []string{"0.0.0.0/0", "10.1.0.0/16", "::/0"},
				Routes: []string{
					"exact www.example.com > 443_passthrough",
					"exact a.db.example.com > 443_mitm_a.db.example.com",
				},
			},
			// The server names of the region come before the
			// domains of the toFQDNs rules, so the connection for
			// "a.db.example.com" goes to its original destination.
			{
				Prefixes: []string{"10.0.0.0/8"},
				Routes: []string{
					"exact db.example.com > 443_original_dst",
					"regex " + dbRegex + " > 443_original_dst",
					"exact www.example.com > 443_passthrough",
					"exact a.db.example.com > 443_mitm_a.db.example.com",
				},
			},
			{
				Prefixes: []string{"10.2.0.0/16", "fd00:1::/64"},
				Chain:    "443_original_dst",
			},
		},
		"8443": {
			// The port has no toFQDNs rule, so the region needs a
			// chain of its own that closes each connection.
			{Prefixes: []string{"0.0.0.0/0", "::/0"}, Chain: "reject"},
			{
				Prefixes: []string{"10.0.0.0/8"},
				Routes:   []string{"exact db.example.com > 8443_original_dst"},
			},
		},
	}, selection)

	// Each chain connects to the port of its entry. Only the
	// original_dst chains forward to the address that the client
	// connected to. Each description holds the filters of a chain.
	// The TCP proxy has its cluster and its stat prefix, and the SNI
	// proxy has the port that it connects to.
	got := make(map[string][]string)

	for _, c := range doc.FilterChains {
		for _, f := range c.Filters {
			desc := f.Name

			switch f.Name {
			case "envoy.filters.network.tcp_proxy":
				desc += " " + f.TypedConfig.Cluster + " " + f.TypedConfig.StatPrefix

			case "envoy.filters.network.sni_dynamic_forward_proxy":
				desc += " " + strconv.Itoa(f.TypedConfig.PortValue)
			}

			got[c.Name] = append(got[c.Name], desc)
		}
	}

	const (
		tcpProxy = "envoy.filters.network.tcp_proxy"
		sniProxy = "envoy.filters.network.sni_dynamic_forward_proxy"
		hcm      = "envoy.filters.network.http_connection_manager"
	)

	assert.Equal(t, map[string][]string{
		"443_original_dst": {tcpProxy + " original_dst cidr_tls_443"},
		"443_passthrough": {
			sniProxy + " 443",
			tcpProxy + " dynamic_forward_proxy_cluster cidr_tls_443",
		},
		"443_mitm_a.db.example.com": {hcm},
		"8443_original_dst":         {tcpProxy + " original_dst cidr_tls_8443"},
		"reject":                    {tcpProxy + " " + envoy.MissingSNIBlackholeCluster + " cidr_tls_no_sni"},
	}, got)
}

// TestBuildCIDRTLSListenerOpenPort checks the listener for a port on
// which the policy allows every TLS connection. A server name of a
// region still selects the chain that forwards to the original
// destination. Every other TLS connection uses the open chain of the
// port, so no region needs the chain that closes each connection.
func TestBuildCIDRTLSListenerOpenPort(t *testing.T) {
	t.Parallel()

	ports := []envoy.CIDRTLSPort{{
		Port:  8443,
		Open:  true,
		Rules: []config.ResolvedRule{{Domain: "www.example.com"}},
		Regions: []config.CIDRServerNameRegion{
			{CIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}},
			{
				CIDRs:       []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
				ServerNames: []string{"db.example.com"},
			},
		},
	}}

	doc, selection := readCIDRTLSSelection(t, envoy.BuildCIDRTLSListener(15005, ports, nil, nil, "", true))

	assert.Equal(t, map[string][]cidrTLSRegionSelection{
		"8443": {
			{
				Prefixes: []string{"0.0.0.0/0", "::/0"},
				Routes:   []string{"exact www.example.com > 8443_passthrough"},
				Fallback: "8443_passthrough_open",
			},
			{
				Prefixes: []string{"10.0.0.0/8"},
				Routes: []string{
					"exact db.example.com > 8443_original_dst",
					"exact www.example.com > 8443_passthrough",
				},
				Fallback: "8443_passthrough_open",
			},
		},
	}, selection)

	names := make([]string, 0, len(doc.FilterChains))
	for _, c := range doc.FilterChains {
		names = append(names, c.Name)
	}

	assert.Equal(t, []string{"8443_original_dst", "8443_passthrough", "8443_passthrough_open"}, names)
}
