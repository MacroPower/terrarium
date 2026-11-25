package envoy_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/envoy"
)

// TestBuildLayeredRuntime checks that the runtime configuration of a
// bootstrap sets the RE2 program size limit of Envoy to
// [config.MaxRegexProgramSize]. Envoy reads the limit from a runtime
// key that holds dots, so the key must not become nested maps.
func TestBuildLayeredRuntime(t *testing.T) {
	t.Parallel()

	out, err := yaml.Marshal(envoy.Bootstrap{LayeredRuntime: envoy.BuildLayeredRuntime()})
	require.NoError(t, err)

	var got struct {
		LayeredRuntime struct {
			Layers []struct {
				StaticLayer map[string]int `yaml:"static_layer"`
				Name        string         `yaml:"name"`
			} `yaml:"layers"`
		} `yaml:"layered_runtime"`
	}

	require.NoError(t, yaml.Unmarshal(out, &got))
	require.Len(t, got.LayeredRuntime.Layers, 1)

	layer := got.LayeredRuntime.Layers[0]
	assert.Equal(t, "static", layer.Name)
	assert.Equal(t, map[string]int{
		"re2.max_program_size.error_level": config.MaxRegexProgramSize,
	}, layer.StaticLayer)
}

func TestBuildGrpcAccessLog_HTTP(t *testing.T) {
	t.Parallel()

	logs := envoy.BuildHTTPGrpcAccessLog("http_forward", 16384, 1000)
	require.Len(t, logs, 1)
	assert.Equal(t, "envoy.access_loggers.http_grpc", logs[0].Name)

	out, err := yaml.Marshal(logs)
	require.NoError(t, err)

	y := string(out)
	assert.Contains(t, y, "HttpGrpcAccessLogConfig")
	assert.Contains(t, y, "log_name: http_forward")
	assert.Contains(t, y, "cluster_name: terrarium_accesslog")
	assert.Contains(t, y, "buffer_size_bytes: 16384")
	// buffer_flush_interval must be a proto Duration string (not
	// a raw integer) — Envoy rejects the integer form.
	assert.Contains(t, y, "buffer_flush_interval: 1.000s")
	assert.NotContains(t, y, "transport_api_version",
		"transport_api_version is deprecated; should not appear in output")
}

func TestBuildGrpcAccessLog_TCP(t *testing.T) {
	t.Parallel()

	logs := envoy.BuildTCPGrpcAccessLog("tls_passthrough", 16384, 1000)
	require.Len(t, logs, 1)
	assert.Equal(t, "envoy.access_loggers.tcp_grpc", logs[0].Name)

	out, err := yaml.Marshal(logs)
	require.NoError(t, err)

	y := string(out)
	assert.Contains(t, y, "TcpGrpcAccessLogConfig")
	assert.Contains(t, y, "log_name: tls_passthrough")
	assert.Contains(t, y, "cluster_name: terrarium_accesslog")
}

func TestBuildAccessLogCluster(t *testing.T) {
	t.Parallel()

	c := envoy.BuildAccessLogCluster("/run/terrarium/als.sock")

	out, err := yaml.Marshal(c)
	require.NoError(t, err)

	y := string(out)
	assert.Contains(t, y, "name: terrarium_accesslog")
	assert.Contains(t, y, "type: STATIC")
	assert.Contains(t, y, "pipe:")
	assert.Contains(t, y, "path: /run/terrarium/als.sock")
	assert.Contains(t, y, "explicit_http_config:")
	assert.Contains(t, y, "http2_protocol_options:")
}

func TestBuildCatchAllUDPListener(t *testing.T) {
	t.Parallel()

	l := envoy.BuildCatchAllUDPListener(15002, 60*time.Second, nil, false)

	assert.Equal(t, "catch_all_udp", l.Name)
	assert.True(t, l.Transparent, "UDP listener must be transparent for TPROXY")
	assert.NotNil(t, l.UDPListenerConfig, "should have UDP listener config")
	assert.Empty(t, l.FilterChains, "UDP listeners should not have filter chains")
	require.Len(t, l.ListenerFilters, 1, "should have UDP proxy listener filter")
	assert.Equal(t, "envoy.filters.udp_listener.udp_proxy", l.ListenerFilters[0].Name)

	// Verify the full YAML output contains the expected Envoy config
	// fields: @type, matcher/route, idle_timeout format, and
	// use_per_packet_load_balancing.
	out, err := yaml.Marshal(l)
	require.NoError(t, err)

	y := string(out)
	assert.Contains(t, y, "protocol: UDP")
	assert.Contains(t, y, "address: 0.0.0.0")
	assert.Contains(t, y, "transparent: true")
	assert.Contains(t, y, "prefer_gro: true")
	assert.Contains(t, y, `"@type": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig`)
	assert.Contains(t, y, "cluster: original_dst")
	assert.Contains(t, y, `"@type": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.Route`)
	assert.Contains(t, y, "on_no_match:")
	assert.Contains(t, y, "idle_timeout: 60s")
	assert.Contains(t, y, "use_per_packet_load_balancing: true")
	assert.Contains(t, y, "stat_prefix: catch_all_udp")
	assert.NotContains(t, y, "filter_chains")
}

func TestBuildCatchAllUDPListener_NoAccessLog(t *testing.T) {
	t.Parallel()

	l := envoy.BuildCatchAllUDPListener(15002, 120*time.Second, nil, false)

	out, err := yaml.Marshal(l)
	require.NoError(t, err)

	y := string(out)
	assert.Contains(t, y, "idle_timeout: 120s")
	assert.NotContains(t, y, "envoy.access_loggers.file",
		"UDP listener should not emit access events in v1")
	assert.NotContains(t, y, "envoy.access_loggers.http_grpc")
	assert.NotContains(t, y, "envoy.access_loggers.tcp_grpc")
}

// TestTCPListenerAddresses checks the addresses that each TCP listener
// binds.
//
// In container mode, a REDIRECT verdict rewrites the destination of
// each workload connection to the loopback address of its address
// family. So each listener binds 127.0.0.1 and [::1], and the kernel
// refuses the IPv6 connections to a listener without the second
// address. The listener also sets IP_FREEBIND, because Envoy exits
// when it cannot bind [::1] on a host that does not hold the address.
//
// In VM mode, TPROXY delivers each connection with its original
// destination, so each listener binds the wildcard address of each
// address family and sets IP_TRANSPARENT.
func TestTCPListenerAddresses(t *testing.T) {
	t.Parallel()

	builders := map[string]struct {
		build func(transparent bool) envoy.Listener
		port  int
	}{
		"tls": {
			port: 15443,
			build: func(transparent bool) envoy.Listener {
				return envoy.BuildTLSListener(
					"tls_test", 15443, 443, "tls_test",
					nil, true, nil, nil, "", transparent,
				)
			},
		},
		"http forward": {
			port: 15080,
			build: func(transparent bool) envoy.Listener {
				return envoy.BuildHTTPForwardListener(nil, true, nil, transparent)
			},
		},
		"unrestricted http": {
			port: 15080,
			build: func(transparent bool) envoy.Listener {
				return envoy.BuildUnrestrictedHTTPListener(nil, nil, transparent)
			},
		},
		"tcp forward": {
			port: 23080,
			build: func(transparent bool) envoy.Listener {
				return envoy.BuildTCPForwardListener("tcp_fwd_8080", 23080, "tcp_fwd_8080", nil, transparent)
			},
		},
		"catch-all": {
			port: 15001,
			build: func(transparent bool) envoy.Listener {
				return envoy.BuildCatchAllTCPListener(15001, true, nil, transparent)
			},
		},
		"cidr catch-all": {
			port: 15003,
			build: func(transparent bool) envoy.Listener {
				return envoy.BuildCIDRCatchAllListener(15003, nil, transparent)
			},
		},
		"open port": {
			port: 24090,
			build: func(transparent bool) envoy.Listener {
				return envoy.BuildOpenPortListener("open_port_9090", 24090, nil, transparent)
			},
		},
		"cidr tls": {
			port: 15005,
			build: func(transparent bool) envoy.Listener {
				return envoy.BuildCIDRTLSListener(15005, []envoy.CIDRTLSPort{{
					Port: 443,
					Regions: []config.CIDRServerNameRegion{{
						CIDRs:       []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
						ServerNames: []string{"db.example.com"},
					}},
				}}, nil, nil, "", transparent)
			},
		},
		"fqdn tls": {
			port: 15006,
			build: func(transparent bool) envoy.Listener {
				return envoy.BuildFQDNTLSListener(15006, []string{"db.example.com"}, nil, transparent)
			},
		},
		"cidr http": {
			port: 15004,
			build: func(transparent bool) envoy.Listener {
				return envoy.BuildCIDRHTTPListener(15004, nil, []config.CIDRHTTPRegion{{
					CIDRs:     []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
					HTTPRules: []config.ResolvedHTTPRule{{Method: "GET"}},
				}}, nil, transparent)
			},
		},
	}

	modes := map[string]struct {
		wantAddress    string
		wantAdditional string
		transparent    bool
	}{
		"not transparent": {
			wantAddress:    "127.0.0.1",
			wantAdditional: "::1",
		},
		"transparent": {
			transparent:    true,
			wantAddress:    "0.0.0.0",
			wantAdditional: "::",
		},
	}

	type socketAddress struct {
		Address   string `yaml:"address"`
		PortValue int    `yaml:"port_value"`
	}

	type address struct {
		SocketAddress socketAddress `yaml:"socket_address"`
	}

	for builderName, builder := range builders {
		for modeName, mode := range modes {
			t.Run(builderName+" "+modeName, func(t *testing.T) {
				t.Parallel()

				// Envoy reads the YAML of the listener, so the test
				// reads the addresses and the socket options from it.
				out, err := yaml.Marshal(builder.build(mode.transparent))
				require.NoError(t, err)

				var got struct {
					Address             address `yaml:"address"`
					AdditionalAddresses []struct {
						Address address `yaml:"address"`
					} `yaml:"additional_addresses"`
					Transparent bool `yaml:"transparent"`
					Freebind    bool `yaml:"freebind"`
				}

				require.NoError(t, yaml.Unmarshal(out, &got))

				assert.Equal(t, socketAddress{Address: mode.wantAddress, PortValue: builder.port},
					got.Address.SocketAddress)

				require.Len(t, got.AdditionalAddresses, 1)
				assert.Equal(t, socketAddress{Address: mode.wantAdditional, PortValue: builder.port},
					got.AdditionalAddresses[0].Address.SocketAddress)

				assert.Equal(t, mode.transparent, got.Transparent)
				assert.Equal(t, !mode.transparent, got.Freebind,
					"only a listener on loopback sets IP_FREEBIND")
			})
		}
	}
}

func TestBuildTLSListener_Transparent(t *testing.T) {
	t.Parallel()

	l := envoy.BuildTLSListener(
		"tls_test", 15443, 443, "tls_test",
		nil, true, nil, nil, "", true,
	)

	assert.Equal(t, "0.0.0.0", l.Address.SocketAddress.Address,
		"transparent listener should bind to 0.0.0.0 for IPv4 TPROXY")
	assert.True(t, l.Transparent,
		"transparent listener should have Transparent=true")
	require.Len(t, l.AdditionalAddresses, 1,
		"transparent listener should have IPv6 additional address")
	assert.Equal(t, "::", l.AdditionalAddresses[0].Address.SocketAddress.Address,
		"additional address should be :: for IPv6 TPROXY")
}

func TestBuildTLSListener_NonTransparent(t *testing.T) {
	t.Parallel()

	l := envoy.BuildTLSListener(
		"tls_test", 15443, 443, "tls_test",
		nil, true, nil, nil, "", false,
	)

	assert.Equal(t, "127.0.0.1", l.Address.SocketAddress.Address,
		"non-transparent listener should bind to 127.0.0.1")
	assert.False(t, l.Transparent,
		"non-transparent listener should have Transparent=false")
}

func TestBuildHTTPForwardListener_Transparent(t *testing.T) {
	t.Parallel()

	l := envoy.BuildHTTPForwardListener(nil, true, nil, true)

	assert.Equal(t, "0.0.0.0", l.Address.SocketAddress.Address)
	assert.True(t, l.Transparent)
	require.Len(t, l.AdditionalAddresses, 1)
	assert.Equal(t, "::", l.AdditionalAddresses[0].Address.SocketAddress.Address)
}

func TestBuildCatchAllTCPListener_Transparent(t *testing.T) {
	t.Parallel()

	l := envoy.BuildCatchAllTCPListener(15001, true, nil, true)

	assert.Equal(t, "0.0.0.0", l.Address.SocketAddress.Address)
	assert.True(t, l.Transparent)
	require.Len(t, l.AdditionalAddresses, 1)
	assert.Equal(t, "::", l.AdditionalAddresses[0].Address.SocketAddress.Address)
}

func TestBuildCatchAllTCPListener_NonTransparent(t *testing.T) {
	t.Parallel()

	l := envoy.BuildCatchAllTCPListener(15001, true, nil, false)

	assert.Equal(t, "127.0.0.1", l.Address.SocketAddress.Address)
	assert.False(t, l.Transparent)
}

func TestBuildCIDRCatchAllListener_Transparent(t *testing.T) {
	t.Parallel()

	l := envoy.BuildCIDRCatchAllListener(15003, nil, true)

	assert.Equal(t, "0.0.0.0", l.Address.SocketAddress.Address)
	assert.True(t, l.Transparent)
	require.Len(t, l.AdditionalAddresses, 1)
	assert.Equal(t, "::", l.AdditionalAddresses[0].Address.SocketAddress.Address)
}

// In a protocol where the server sends first, such as SMTP, the
// client sends nothing until the server greets it. The tls_inspector
// of the listener waits for the first bytes of the client. So the
// listener stops the wait after a short time and forwards the
// connection. With the defaults of Envoy, the wait lasts 15 seconds,
// and then Envoy closes the connection.
func TestBuildCIDRCatchAllListener_ListenerFiltersTimeout(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		transparent bool
	}{
		"transparent":     {transparent: true},
		"not transparent": {transparent: false},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			l := envoy.BuildCIDRCatchAllListener(15003, nil, tt.transparent)

			names := make([]string, 0, len(l.ListenerFilters))
			for _, f := range l.ListenerFilters {
				names = append(names, f.Name)
			}

			require.Contains(t, names, "envoy.filters.listener.tls_inspector")
			assert.Equal(t, "1s", l.ListenerFiltersTimeout)
			assert.True(t, l.ContinueOnListenerFiltersTimeout)
		})
	}
}

func TestBuildOpenPortListener(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		wantAddress    string
		wantAdditional []string
		transparent    bool
	}{
		"not transparent": {
			wantAddress:    "127.0.0.1",
			wantAdditional: []string{"::1"},
		},
		"transparent": {
			transparent:    true,
			wantAddress:    "0.0.0.0",
			wantAdditional: []string{"::"},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			accessLog := envoy.BuildTCPGrpcAccessLog("open_port_8080", 16384, 1000)
			l := envoy.BuildOpenPortListener("open_port_8080", 23080, accessLog, tt.transparent)

			assert.Equal(t, "open_port_8080", l.Name)
			assert.Equal(t, tt.wantAddress, l.Address.SocketAddress.Address)
			assert.Equal(t, 23080, l.Address.SocketAddress.PortValue)
			assert.Equal(t, tt.transparent, l.Transparent)

			additional := make([]string, 0, len(l.AdditionalAddresses))
			for _, a := range l.AdditionalAddresses {
				assert.Equal(t, 23080, a.Address.SocketAddress.PortValue)

				additional = append(additional, a.Address.SocketAddress.Address)
			}

			assert.ElementsMatch(t, tt.wantAdditional, additional)

			// The original_dst filter gives the TCP proxy the
			// destination that the client chose. The listener stops
			// the wait of the tls_inspector, so that a server can
			// send first.
			filters := make([]string, 0, len(l.ListenerFilters))
			for _, f := range l.ListenerFilters {
				filters = append(filters, f.Name)
			}

			assert.Equal(t, []string{
				"envoy.filters.listener.original_dst",
				"envoy.filters.listener.tls_inspector",
			}, filters)
			assert.Equal(t, "1s", l.ListenerFiltersTimeout)
			assert.True(t, l.ContinueOnListenerFiltersTimeout)

			// One chain takes every connection, whether or not the
			// connection is TLS.
			assert.Nil(t, l.FilterChainMatcher)
			assert.Nil(t, l.DefaultFilterChain)
			require.Len(t, l.FilterChains, 1)

			out, err := yaml.Marshal(l)
			require.NoError(t, err)

			y := string(out)
			assert.Contains(t, y, "stat_prefix: open_port_8080")
			assert.Contains(t, y, "cluster: original_dst")
			assert.Contains(t, y, "log_name: open_port_8080")
			assert.NotContains(t, y, "missing_sni_blackhole")
			assert.NotContains(t, y, "dynamic_forward_proxy")
		})
	}
}

// TestBuildUnrestrictedHTTPListener checks the listener for the TCP
// of port 80 under an unrestricted policy. Such a policy allows every
// TCP connection. So both chains of the listener forward to the
// original destination of a connection. The connection manager serves
// HTTP/1.1 and HTTP/2 without TLS, and the TCP proxy forwards every
// other connection.
func TestBuildUnrestrictedHTTPListener(t *testing.T) {
	t.Parallel()

	httpAL := envoy.BuildHTTPGrpcAccessLog("http_forward", 16384, 1000)
	tcpAL := envoy.BuildTCPGrpcAccessLog("http_forward_tcp", 16384, 1000)

	l := envoy.BuildUnrestrictedHTTPListener(httpAL, tcpAL, false)

	assert.Equal(t, "http_forward", l.Name)
	assert.Equal(t, 15080, l.Address.SocketAddress.PortValue)

	// The original_dst filter gives the TCP proxy the destination
	// that the client chose. The http_inspector detects HTTP for the
	// filter chain match. The listener stops the wait of the
	// http_inspector, so that a server can send first.
	filters := make([]string, 0, len(l.ListenerFilters))
	for _, f := range l.ListenerFilters {
		filters = append(filters, f.Name)
	}

	assert.Equal(t, []string{
		"envoy.filters.listener.original_dst",
		"envoy.filters.listener.http_inspector",
	}, filters)
	assert.Equal(t, "1s", l.ListenerFiltersTimeout)
	assert.True(t, l.ContinueOnListenerFiltersTimeout)

	// The chain of the connection manager takes only the connections
	// that start with an HTTP/1.1 request or with the preface of
	// HTTP/2. The connection manager answers an HTTP/1.0 request
	// without a Host header with status 400. So a connection that
	// starts with an HTTP/1.0 request uses the default chain.
	assert.Nil(t, l.FilterChainMatcher)
	require.Len(t, l.FilterChains, 1)

	httpChain := l.FilterChains[0]

	require.NotNil(t, httpChain.FilterChainMatch)
	assert.Equal(t, []string{"http/1.1", "h2c"}, httpChain.FilterChainMatch.ApplicationProtocols)
	assert.Empty(t, httpChain.FilterChainMatch.PrefixRanges)

	httpYAML := marshalYAML(t, httpChain)

	assert.Contains(t, httpYAML, "envoy.filters.network.http_connection_manager\n")
	assert.Contains(t, httpYAML, "stat_prefix: http_forward\n")
	assert.Contains(t, httpYAML, "log_name: http_forward\n")
	assert.NotContains(t, httpYAML, "prefix_ranges")
	assert.NotContains(t, httpYAML, "status: 403")

	// The virtual host forwards each request to the original
	// destination of its connection. A route to the dynamic forward
	// proxy cluster sends the request to the server that the Host
	// header names.
	assert.Contains(t, httpYAML, "name: open\n")
	assert.Equal(t, 2, strings.Count(httpYAML, "cluster: original_dst\n"),
		"the gRPC route and the route of every other request")
	assert.NotContains(t, httpYAML, "dynamic_forward_proxy_cluster")

	// The default chain takes every other connection, and its TCP
	// proxy forwards through the original_dst cluster.
	require.NotNil(t, l.DefaultFilterChain)

	defaultYAML := marshalYAML(t, *l.DefaultFilterChain)

	assert.Contains(t, defaultYAML, "envoy.filters.network.tcp_proxy\n")
	assert.Contains(t, defaultYAML, "stat_prefix: http_forward_tcp\n")
	assert.Contains(t, defaultYAML, "cluster: original_dst\n")
	assert.Contains(t, defaultYAML, "log_name: http_forward_tcp\n")
	assert.NotContains(t, defaultYAML, "http_connection_manager")
	assert.NotContains(t, defaultYAML, "missing_sni_blackhole")
}

func TestBuildCatchAllUDPListener_Transparent(t *testing.T) {
	t.Parallel()

	l := envoy.BuildCatchAllUDPListener(15002, 60*time.Second, nil, true)

	assert.Equal(t, "0.0.0.0", l.Address.SocketAddress.Address,
		"transparent UDP listener should bind to 0.0.0.0 for IPv4 TPROXY")
	assert.True(t, l.Transparent)
	require.Len(t, l.AdditionalAddresses, 1,
		"transparent UDP listener should have IPv6 additional address")
	assert.Equal(t, "::", l.AdditionalAddresses[0].Address.SocketAddress.Address)
}

func TestBuildCatchAllUDPListener_NonTransparent(t *testing.T) {
	t.Parallel()

	l := envoy.BuildCatchAllUDPListener(15002, 60*time.Second, nil, false)

	assert.Equal(t, "0.0.0.0", l.Address.SocketAddress.Address,
		"non-transparent UDP listener should bind to 0.0.0.0")
	assert.True(t, l.Transparent)
}

func TestBuildTCPForwardListener_Transparent(t *testing.T) {
	t.Parallel()

	l := envoy.BuildTCPForwardListener("tcp_fwd_8080", 23080, "tcp_fwd_8080", nil, true)

	assert.Equal(t, "0.0.0.0", l.Address.SocketAddress.Address)
	assert.True(t, l.Transparent)
	require.Len(t, l.AdditionalAddresses, 1)
	assert.Equal(t, "::", l.AdditionalAddresses[0].Address.SocketAddress.Address)
}

func TestBuildTCPForwardListener_NonTransparent(t *testing.T) {
	t.Parallel()

	l := envoy.BuildTCPForwardListener("tcp_fwd_8080", 23080, "tcp_fwd_8080", nil, false)

	assert.Equal(t, "127.0.0.1", l.Address.SocketAddress.Address)
	assert.False(t, l.Transparent)
}
