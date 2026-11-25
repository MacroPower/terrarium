package envoy_test

import (
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/envoy"
)

// TestBuildFQDNTLSListener checks the listener that applies the
// serverNames that the rules with toFQDNs apply on every port. Only
// a TLS connection whose SNI matches a server name gets the chain
// that forwards to the original destination. Every other connection
// gets the default filter chain, which closes it.
func TestBuildFQDNTLSListener(t *testing.T) {
	t.Parallel()

	l := envoy.BuildFQDNTLSListener(15006,
		[]string{"**.example.com", "*.api.example.com", "db.example.com"}, nil, false)

	assert.Equal(t, "fqdn_tls", l.Name)

	// The matcher gives a chain only to a TLS connection, and only
	// by its SNI. Each pattern keeps the label depth of its
	// wildcard.
	assert.Equal(t, tlsChainSelection{
		Routes: []string{
			"exact db.example.com > original_dst",
			"regex " + envoy.WildcardToSNIRegex("*.api.example.com") + " > original_dst",
			"regex " + envoy.WildcardToSNIRegex("**.example.com") + " > original_dst",
		},
		Chains: []string{"original_dst"},
	}, readTLSChainSelection(t, l))

	var doc struct {
		DefaultFilterChain struct {
			Filters []struct {
				Name        string `yaml:"name"`
				TypedConfig struct {
					StatPrefix string `yaml:"stat_prefix"`
					Cluster    string `yaml:"cluster"`
				} `yaml:"typed_config"`
			} `yaml:"filters"`
		} `yaml:"default_filter_chain"`
		ListenerFilters []struct {
			Name string `yaml:"name"`
		} `yaml:"listener_filters"`
		FilterChains []struct {
			Filters []struct {
				Name        string `yaml:"name"`
				TypedConfig struct {
					StatPrefix string `yaml:"stat_prefix"`
					Cluster    string `yaml:"cluster"`
				} `yaml:"typed_config"`
			} `yaml:"filters"`
		} `yaml:"filter_chains"`
		ListenerFiltersTimeout           string `yaml:"listener_filters_timeout"`
		ContinueOnListenerFiltersTimeout bool   `yaml:"continue_on_listener_filters_timeout"`
	}

	require.NoError(t, yaml.Unmarshal([]byte(marshalYAML(t, l)), &doc))

	// The original_dst filter restores the address that the client
	// connected to, and the TLS inspector reads the SNI.
	require.Len(t, doc.ListenerFilters, 2)
	assert.Equal(t, "envoy.filters.listener.original_dst", doc.ListenerFilters[0].Name)
	assert.Equal(t, "envoy.filters.listener.tls_inspector", doc.ListenerFilters[1].Name)

	// The listener does not continue after a timeout of its
	// listener filters. So a connection without a ClientHello does
	// not pass.
	assert.Empty(t, doc.ListenerFiltersTimeout)
	assert.False(t, doc.ContinueOnListenerFiltersTimeout)

	// The chain of the server names forwards to the address that the
	// client connected to. Envoy does not resolve the SNI.
	require.Len(t, doc.FilterChains, 1)
	require.Len(t, doc.FilterChains[0].Filters, 1)

	forward := doc.FilterChains[0].Filters[0]
	assert.Equal(t, "envoy.filters.network.tcp_proxy", forward.Name)
	assert.Equal(t, "original_dst", forward.TypedConfig.Cluster)
	assert.Equal(t, "fqdn_tls", forward.TypedConfig.StatPrefix)

	// The default filter chain does not connect to an upstream.
	require.Len(t, doc.DefaultFilterChain.Filters, 1)

	reject := doc.DefaultFilterChain.Filters[0]
	assert.Equal(t, "envoy.filters.network.tcp_proxy", reject.Name)
	assert.Equal(t, envoy.MissingSNIBlackholeCluster, reject.TypedConfig.Cluster)
	assert.Equal(t, "fqdn_tls_no_sni", reject.TypedConfig.StatPrefix)
}
