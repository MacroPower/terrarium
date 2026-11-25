package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/accesslog"
	"go.jacobcolvin.com/terrarium/certs"
	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/envoy"
	"go.jacobcolvin.com/terrarium/envoybin"
)

// parseProxyConfig parses a policy YAML for proxy bootstrap tests.
func parseProxyConfig(t *testing.T, yamlCfg string) *config.Config {
	t.Helper()

	cfg, err := config.ParseConfig(t.Context(), []byte(yamlCfg))
	require.NoError(t, err)

	return cfg
}

func TestGenerateProxyEnvoyFromConfig(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml         string
		certsDir     string
		caBundlePath string
		want         []string
		wantAbsent   []string
		err          error
		useResolvers bool
	}{
		"fqdn only": {
			caBundlePath: "/etc/ssl/bundle.pem",
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n",
			want: []string{
				"example.com:443",
				"connect_matcher:",
				"connect_config:",
				"name: tls_internal_443",
				"internal_listener:",
				"server_listener_name: tls_internal_443",
				"envoy.bootstrap.internal_listener",
				"sni_dynamic_forward_proxy",
				"status: 403",
			},
			wantAbsent: []string{
				"http_internal",
				"port_value: 53",
			},
		},
		"l7 restricted": {
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: api.example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - path: /v1/.*\n" +
				"              method: GET\n",
			certsDir:     "/state/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"/state/certs/api.example.com/cert.pem",
				`regex: "/v1/.*"`,
				"name: mitm_forward_proxy_cluster",
				"trusted_ca:",
				"filename: /etc/ssl/bundle.pem",
			},
			// With auto_host_rewrite, Envoy sends the upstream the
			// Host header with the port of the upstream.
			wantAbsent: []string{
				"auto_host_rewrite",
			},
		},
		"l7 restricted without CA bundle": {
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: api.example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - path: /v1/.*\n" +
				"              method: GET\n",
			certsDir: "/state/certs",
			err:      envoy.ErrMITMCABundleMissing,
		},
		"port 80 rules": {
			caBundlePath: "/etc/ssl/bundle.pem",
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: plain.example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n",
			want: []string{
				"plain.example.com:80",
				"name: http_internal",
				"server_listener_name: http_internal",
				`regex: "^[^:]+(:80)?$"`,
			},
			wantAbsent: []string{
				"tls_internal_443",
				"auto_host_rewrite",
			},
		},
		// Envoy reads plain HTTP on port 80, and the serverNames of a
		// toFQDNs rule allow only TLS. So the proxy does not forward
		// a plain HTTP request for a listed server name.
		"fqdn serverNames on port 80": {
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: backend.example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n" +
				"            protocol: TCP\n" +
				"        serverNames:\n" +
				"          - sni.example.com\n",
			want: []string{
				"name: deny",
			},
			wantAbsent: []string{
				"sni.example.com",
				"backend.example.com",
				"name: http_internal",
			},
		},
		"fqdn serverNames without ports beside port 80 rules": {
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: backend.example.com\n" +
				"    toPorts:\n" +
				"      - serverNames:\n" +
				"          - sni.example.com\n" +
				"  - toFQDNs:\n" +
				"      - matchName: plain.example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n",
			want: []string{
				"plain.example.com:80",
				"name: http_internal",
			},
			wantAbsent: []string{
				"sni.example.com",
				"backend.example.com",
			},
		},
		"open port": {
			caBundlePath: "/etc/ssl/bundle.pem",
			yaml: "egress:\n" +
				"  - toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"8443\"\n",
			want: []string{
				`"*:8443"`,
				"name: tls_internal_8443",
			},
		},
		"blocked": {
			yaml: "egress: []\n",
			want: []string{
				"name: deny",
				"status: 403",
			},
			wantAbsent: []string{
				"internal_listener:",
				"envoy.bootstrap.internal_listener",
				"dynamic_forward_proxy",
			},
		},
		"unrestricted": {
			yaml: "{}\n",
			want: []string{
				"name: open",
				"connect_config:",
				"cluster: dynamic_forward_proxy_cluster",
			},
			wantAbsent: []string{
				"internal_listener:",
				"status: 403",
				"auto_host_rewrite",
			},
		},
		"unrestricted open ports override l7": {
			yaml: "egress:\n" +
				"  - toPorts:\n" +
				"      - {}\n",
			want: []string{
				"name: open",
			},
			wantAbsent: []string{
				"internal_listener:",
			},
		},
		"deny rules rejected": {
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: example.com\n" +
				"egressDeny:\n" +
				"  - toCIDR:\n" +
				"      - 10.0.0.0/8\n",
			err: ErrDenyRulesUnsupported,
		},
		"explicit resolvers": {
			caBundlePath: "/etc/ssl/bundle.pem",
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n",
			useResolvers: true,
			want: []string{
				"address: 10.9.8.7",
				"port_value: 5353",
			},
		},
		"stats with explicit socket": {
			yaml: "stats:\n" +
				"  enabled: true\n" +
				"  socket: /tmp/als.sock\n" +
				"egress: []\n",
			want: []string{
				"terrarium_accesslog",
				"envoy.access_loggers.http_grpc",
				"path: /tmp/als.sock",
			},
		},
		"stats socket past the platform limit drops grpc accesslog": {
			yaml: "stats:\n" +
				"  enabled: true\n" +
				"  socket: /" + strings.Repeat("a", accesslog.MaxSocketPathLen) + "\n" +
				"egress: []\n",
			want: []string{
				"name: deny",
			},
			wantAbsent: []string{
				"terrarium_accesslog",
				"envoy.access_loggers.http_grpc",
			},
		},
		// A forward proxy cannot check the destination address of a
		// request against a CIDR, so it skips the rule and its HTTP
		// rules. No virtual host serves the Host headers that no
		// toFQDNs rule names.
		"cidr http rules on port 80": {
			yaml: "egress:\n" +
				"  - toCIDR:\n" +
				"      - 10.0.0.0/8\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - method: GET\n",
			wantAbsent: []string{
				"name: http_internal",
				"name: restricted_*",
				"name: cidr",
				"original_dst",
			},
		},
		"cidr http rules on port 80 beside an fqdn rule": {
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n" +
				"  - toEntities:\n" +
				"      - world\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - method: GET\n",
			want: []string{
				"name: http_internal",
				"name: allowed",
				"name: deny",
			},
			wantAbsent: []string{
				"name: restricted_*",
				"name: cidr",
				"original_dst",
			},
		},
		// A forward proxy connects to the server that a request
		// names, so it cannot limit a connection to the CIDRs of a
		// rule. It skips the serverNames of the rule with the rule.
		"cidr serverNames": {
			yaml: "egress:\n" +
				"  - toCIDR:\n" +
				"      - 10.0.0.0/8\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"            protocol: TCP\n" +
				"        serverNames:\n" +
				"          - db.example.com\n",
			want: []string{
				"name: deny",
			},
			wantAbsent: []string{
				"db.example.com",
				"name: connect_tls_443",
				"name: passthrough",
				"original_dst",
			},
		},
		"cidr serverNames beside an fqdn rule": {
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"  - toEntities:\n" +
				"      - world\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"            protocol: TCP\n" +
				"        serverNames:\n" +
				"          - db.example.com\n",
			want: []string{
				"name: connect_tls_443",
				"- example.com:443",
				"exact: example.com",
			},
			wantAbsent: []string{
				"db.example.com",
				"original_dst",
			},
		},
		"cidr http rules on port opened by tcp rule": {
			yaml: "egress:\n" +
				"  - toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"            protocol: TCP\n" +
				"  - toCIDR:\n" +
				"      - 10.0.0.0/8\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - method: GET\n",
			want: []string{
				"name: tls_internal_443",
			},
			wantAbsent: []string{
				"mitm_*",
			},
		},
		"cidr http rules on port opened by port range": {
			yaml: "egress:\n" +
				"  - toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"            endPort: 450\n" +
				"  - toCIDR:\n" +
				"      - 10.0.0.0/8\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - method: GET\n",
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"cidr http rules beside toPorts entry without ports": {
			yaml: "egress:\n" +
				"  - toPorts:\n" +
				"      - {}\n" +
				"  - toCIDR:\n" +
				"      - 10.0.0.0/8\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - method: GET\n",
			wantAbsent: []string{
				"tls_internal_443",
				"mitm_*",
			},
		},
		"cidr http rules beside toPorts entry with port 0": {
			yaml: "egress:\n" +
				"  - toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"0\"\n" +
				"            protocol: TCP\n" +
				"  - toCIDR:\n" +
				"      - 10.0.0.0/8\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - method: GET\n",
			want: []string{
				"name: open",
			},
			wantAbsent: []string{
				"tls_internal_443",
				"mitm_*",
			},
		},
		"fqdn rule beside toPorts entry with port 0": {
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"  - toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"0\"\n",
			want: []string{
				"name: open",
			},
			wantAbsent: []string{
				"internal_listener:",
			},
		},
		// The proxy forwards only TCP, and port 0 for UDP does not
		// open a TCP port. So the proxy keeps the rule of the domain.
		"fqdn rule beside toPorts entry with port 0 for UDP": {
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n" +
				"  - toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"0\"\n" +
				"            protocol: UDP\n",
			want: []string{
				"example.com:443",
				"name: tls_internal_443",
			},
			wantAbsent: []string{
				"name: open",
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := parseProxyConfig(t, tt.yaml)

			var resolvers []netip.AddrPort

			if tt.useResolvers {
				resolvers = []netip.AddrPort{netip.MustParseAddrPort("10.9.8.7:5353")}
			}

			out, err := GenerateProxyEnvoyFromConfig(
				t.Context(), cfg, tt.certsDir, tt.caBundlePath,
				"127.0.0.1", 8080, resolvers, "",
			)

			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				return
			}

			require.NoError(t, err)

			for _, want := range tt.want {
				assert.Contains(t, out, want)
			}

			for _, absent := range tt.wantAbsent {
				assert.NotContains(t, out, absent)
			}
		})
	}
}

// TestGenerateProxyEnvoyFromConfigStatsSocketDefault uses t.Setenv,
// which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestGenerateProxyEnvoyFromConfigStatsSocketDefault(t *testing.T) {
	tests := map[string]struct {
		env         map[string]string
		bindAddress string
		want        string
		httpPort    int
	}{
		"runtime dir set": {
			env: map[string]string{
				"HOME":            "/Users/user",
				"XDG_STATE_HOME":  "",
				"XDG_RUNTIME_DIR": "/run/user/4242",
			},
			bindAddress: "127.0.0.1",
			httpPort:    8080,
			want:        "path: /run/user/4242/terrarium/accesslog-127.0.0.1-8080.sock\n",
		},
		"another port": {
			env: map[string]string{
				"HOME":            "/Users/user",
				"XDG_STATE_HOME":  "",
				"XDG_RUNTIME_DIR": "/run/user/4242",
			},
			bindAddress: "127.0.0.1",
			httpPort:    3128,
			want:        "path: /run/user/4242/terrarium/accesslog-127.0.0.1-3128.sock\n",
		},
		"IPv6 bind address": {
			env: map[string]string{
				"HOME":            "/Users/user",
				"XDG_STATE_HOME":  "",
				"XDG_RUNTIME_DIR": "/run/user/4242",
			},
			bindAddress: "::1",
			httpPort:    8080,
			want:        "path: /run/user/4242/terrarium/accesslog-::1-8080.sock\n",
		},
		"no runtime dir": {
			env: map[string]string{
				"HOME":            "/Users/user",
				"XDG_STATE_HOME":  "",
				"XDG_RUNTIME_DIR": "",
			},
			bindAddress: "127.0.0.1",
			httpPort:    8080,
			want:        "path: /Users/user/.local/state/terrarium/accesslog-127.0.0.1-8080.sock\n",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}

			cfg := parseProxyConfig(t, "stats:\n  enabled: true\negress: []\n")

			out, err := GenerateProxyEnvoyFromConfig(
				t.Context(), cfg, "", "", tt.bindAddress, tt.httpPort, nil, "")
			require.NoError(t, err)

			assert.Contains(t, out, "terrarium_accesslog")
			assert.Contains(t, out, tt.want)
			assert.NotContains(t, out, config.DefaultStatsSocket)
		})
	}
}

// TestProxyAccessLogSocketPerListenAddress checks that proxies on
// different listen addresses each open their own access log socket.
// The proxies share one policy, which sets no stats.socket. The
// bootstrap of each proxy names the socket of that proxy.
//
// On one shared path, a proxy removes the socket of the proxy that
// started before it. Its shutdown then leaves no socket for the Envoy
// of the other proxy.
//
//nolint:paralleltest // sets XDG_RUNTIME_DIR for the whole process.
func TestProxyAccessLogSocketPerListenAddress(t *testing.T) {
	runtimeDir := shortTempDir(t)
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)

	cfg := parseProxyConfig(t, "stats:\n"+
		"  enabled: true\n"+
		"  path: "+filepath.Join(t.TempDir(), "stats.db")+"\n"+
		"egress: []\n")

	store := openProxyEventStore(t.Context(), cfg, config.NewUser(), proxyOptions{})
	require.NotNil(t, store)

	t.Cleanup(func() {
		assert.NoError(t, store.Close())
	})

	listens := []proxyOptions{
		{bindAddress: "127.0.0.1", httpPort: 18080},
		{bindAddress: "127.0.0.1", httpPort: 18081},
		{bindAddress: "::1", httpPort: 18080},
	}

	sockets := make([]string, 0, len(listens))
	servers := make([]*accesslog.Server, 0, len(listens))

	for _, opts := range listens {
		socket := proxyStatsSocket(cfg, opts)

		assert.Equal(t, filepath.Join(runtimeDir, "terrarium"), filepath.Dir(socket))
		assert.NotContains(t, sockets, socket)

		srv := openProxyAccessLog(t.Context(), cfg, store, opts)
		require.NotNil(t, srv, "the proxy must open its access log socket")

		// The Envoy of the proxy sends its events to the socket that
		// the proxy opened.
		bootstrap, err := GenerateProxyEnvoyFromConfig(
			t.Context(), cfg, "", "", opts.bindAddress, opts.httpPort, nil, "")
		require.NoError(t, err)
		assert.Contains(t, bootstrap, "path: "+socket+"\n")

		sockets = append(sockets, socket)
		servers = append(servers, srv)
	}

	requireSockets := func(paths []string) {
		t.Helper()

		for _, path := range paths {
			fi, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, os.ModeSocket, fi.Mode().Type())
		}
	}

	// A proxy that starts later leaves the sockets of the running
	// proxies in place.
	requireSockets(sockets)

	// A proxy that exits removes only its own socket.
	for i, v := range slices.Backward(servers) {
		v.Shutdown(t.Context())

		assert.NoFileExists(t, sockets[i])
		requireSockets(sockets[:i])
	}
}

func TestGenerateProxyEnvoyFromConfigDeterministic(t *testing.T) {
	t.Parallel()

	yamlCfg := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: a.example.com\n" +
		"      - matchName: b.example.com\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"443\"\n" +
		"          - port: \"8443\"\n" +
		"          - port: \"9443\"\n" +
		"          - port: \"80\"\n"

	cfg := parseProxyConfig(t, yamlCfg)

	first, err := GenerateProxyEnvoyFromConfig(
		t.Context(), cfg, "", "", "127.0.0.1", 8080, nil, "")
	require.NoError(t, err)

	for range 10 {
		out, err := GenerateProxyEnvoyFromConfig(
			t.Context(), cfg, "", "", "127.0.0.1", 8080, nil, "")
		require.NoError(t, err)
		assert.Equal(t, first, out)
	}
}

// TestGenerateProxyEnvoyFromConfigProbe checks that the bootstrap
// answers the probe request for the probe token in every mode, and
// that the access loggers skip the probe request.
func TestGenerateProxyEnvoyFromConfigProbe(t *testing.T) {
	t.Parallel()

	const token = "0123456789abcdef0123456789abcdef"

	tests := map[string]struct {
		yaml string
	}{
		"blocked": {yaml: "egress: []\n"},
		"open":    {yaml: ""},
		"filtered": {
			yaml: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"443\"\n",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := parseProxyConfig(t, "stats:\n  enabled: true\n"+tt.yaml)

			out, err := GenerateProxyEnvoyFromConfig(
				t.Context(), cfg, "", "/etc/ssl/bundle.pem", "127.0.0.1", 8080, nil, token)
			require.NoError(t, err)

			assert.Contains(t, out, "- "+envoy.ProxyProbeHost)
			assert.Contains(t, out, "path: /"+token)
			assert.Contains(t, out, "environment_variable: "+envoy.ProxyProbeTokenEnv)
			assert.Contains(t, out, `exact: "`+envoy.ProxyProbeHost+`"`)
			assert.Contains(t, out, "invert_match: true")
			assert.Contains(t, out, "treat_missing_header_as_empty: true")

			out, err = GenerateProxyEnvoyFromConfig(
				t.Context(), cfg, "", "/etc/ssl/bundle.pem", "127.0.0.1", 8080, nil, "")
			require.NoError(t, err)

			assert.NotContains(t, out, envoy.ProxyProbeHost)
			assert.NotContains(t, out, envoy.ProxyProbeTokenEnv)
			assert.NotContains(t, out, "invert_match")
		})
	}
}

func TestParseResolvers(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		resolvers []string
		want      int
		wantErr   bool
	}{
		"empty":     {resolvers: nil, want: 0},
		"valid":     {resolvers: []string{"1.1.1.1:53", "[::1]:5353"}, want: 2},
		"no port":   {resolvers: []string{"1.1.1.1"}, wantErr: true},
		"not an ip": {resolvers: []string{"dns.example.com:53"}, wantErr: true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := parseResolvers(tt.resolvers)

			if tt.wantErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Len(t, got, tt.want)
		})
	}
}

func TestExportCA(t *testing.T) {
	t.Parallel()

	const caPEM = "-----BEGIN CERTIFICATE-----\nMITM\n-----END CERTIFICATE-----\n"

	tests := map[string]struct {
		roots       string
		existing    string
		wantCAOut   string
		wantBundle  string
		err         error
		noCA        bool
		noRoots     bool
		noCAOut     bool
		noBundleOut bool
	}{
		"MITM CA": {
			roots:      "ROOTS\n",
			wantCAOut:  caPEM,
			wantBundle: "ROOTS\n" + caPEM,
		},
		"roots without a trailing newline": {
			roots:      "ROOTS",
			wantCAOut:  caPEM,
			wantBundle: "ROOTS\n" + caPEM,
		},
		"no MITM CA": {
			roots:      "ROOTS\n",
			noCA:       true,
			wantBundle: "ROOTS\n",
		},
		"replaces an existing bundle": {
			roots:      "ROOTS\n",
			existing:   "STALE\n",
			wantCAOut:  caPEM,
			wantBundle: "ROOTS\n" + caPEM,
		},
		"no system bundle": {
			noRoots: true,
			err:     ErrSystemCABundleMissing,
		},
		"no system bundle without a bundle output": {
			noRoots:     true,
			noBundleOut: true,
			wantCAOut:   caPEM,
		},
		"no outputs": {
			roots:       "ROOTS\n",
			noCAOut:     true,
			noBundleOut: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()

			caPath := ""
			if !tt.noCA {
				caPath = filepath.Join(dir, "ca.pem")
				require.NoError(t, os.WriteFile(caPath, []byte(caPEM), 0o600))
			}

			systemBundle := ""
			if !tt.noRoots {
				systemBundle = filepath.Join(dir, "roots.pem")
				require.NoError(t, os.WriteFile(systemBundle, []byte(tt.roots), 0o600))
			}

			opts := proxyOptions{}
			if !tt.noCAOut {
				opts.caOut = filepath.Join(dir, "out", "ca.pem")
			}

			if !tt.noBundleOut {
				opts.caBundleOut = filepath.Join(dir, "out", "bundle.pem")
			}

			if tt.existing != "" {
				require.NoError(t, os.MkdirAll(filepath.Dir(opts.caBundleOut), 0o755))
				require.NoError(t, os.WriteFile(opts.caBundleOut, []byte(tt.existing), 0o600))
			}

			err := exportCA(t.Context(), caPath, systemBundle, opts)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				return
			}

			require.NoError(t, err)

			assertExported(t, opts.caOut, tt.wantCAOut)
			assertExported(t, opts.caBundleOut, tt.wantBundle)

			entries, err := os.ReadDir(filepath.Join(dir, "out"))
			if err == nil {
				for _, e := range entries {
					assert.NotContains(t, e.Name(), ".tmp-", "temp file left behind")
				}
			}
		})
	}
}

// assertExported checks that path holds want with mode 0o644, or that
// path does not exist when want is empty.
func assertExported(t *testing.T, path, want string) {
	t.Helper()

	if path == "" {
		return
	}

	if want == "" {
		_, err := os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist)

		return
	}

	got, err := os.ReadFile(path) //nolint:gosec // test fixture path.
	require.NoError(t, err)
	assert.Equal(t, want, string(got))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

func TestGenerateProxyReusesCA(t *testing.T) {
	t.Parallel()

	if certs.FindCABundle() == "" {
		t.Skip("no system CA bundle")
	}

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	require.NoError(t, os.WriteFile(policyPath, []byte("egress:\n"+
		"  - toFQDNs:\n"+
		"      - matchName: example.com\n"+
		"    toPorts:\n"+
		"      - ports:\n"+
		"          - port: \"443\"\n"+
		"        rules:\n"+
		"          http:\n"+
		"            - method: GET\n"), 0o600))

	usr := &config.User{
		ConfigPath:      policyPath,
		CADir:           filepath.Join(dir, "ca"),
		CertsDir:        filepath.Join(dir, "certs"),
		EnvoyConfigPath: filepath.Join(dir, "envoy.yaml"),
	}
	opts := proxyOptions{
		bindAddress: "127.0.0.1",
		httpPort:    8080,
		caOut:       filepath.Join(dir, "out", "ca.pem"),
		caBundleOut: filepath.Join(dir, "out", "bundle.pem"),
	}

	_, err := GenerateProxy(t.Context(), usr, opts, "")
	require.NoError(t, err)

	first, err := os.ReadFile(opts.caOut)
	require.NoError(t, err)

	_, err = GenerateProxy(t.Context(), usr, opts, "")
	require.NoError(t, err)

	second, err := os.ReadFile(opts.caOut)
	require.NoError(t, err)
	assert.Equal(t, first, second, "a restart must keep the CA")

	bundle, err := os.ReadFile(opts.caBundleOut)
	require.NoError(t, err)
	assert.True(t, bytes.HasSuffix(bundle, first), "bundle must end with the MITM CA")
}

// TestGeneratedProxyOmitAccessLoggers checks the bootstrap that
// [generatedProxy.omitAccessLoggers] writes for a policy that enables
// stats. That bootstrap must equal the bootstrap that [GenerateProxy]
// writes for the same policy with stats disabled. So it holds neither
// an access logger nor the access log cluster. It names the same probe
// token, the same leaves, and the same roots file.
//
// The call must not log the warnings of [checkProxyPolicy] a second
// time.
//
// The test replaces the default logger, which is incompatible with
// t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestGeneratedProxyOmitAccessLoggers(t *testing.T) {
	const (
		stats = "stats:\n  enabled: true\n  socket: /run/terrarium-test/accesslog.sock\n"
		token = "0123456789abcdef0123456789abcdef"

		cidrWarning = "toCIDR/toCIDRSet rules are not enforced by the forward proxy"
	)

	tests := map[string]struct {
		policy string
		// needsBundle is true for a policy whose bootstrap names a
		// roots file, which [GenerateProxy] finds on the system.
		needsBundle bool
		// wantWarnings is the number of times that both calls
		// together must log [cidrWarning].
		wantWarnings int
	}{
		"port rule": {
			policy: portPolicy,
		},
		"L7 rule": {
			policy:      mitmPolicy,
			needsBundle: true,
		},
		"rule that the proxy does not enforce": {
			policy:       portPolicy + "  - toCIDR:\n      - 192.0.2.0/24\n",
			wantWarnings: 1,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if tt.needsBundle && certs.FindCABundle() == "" {
				t.Skip("no system CA bundle")
			}

			logs := captureLogs(t)

			usr := stubProxyUser(t, t.TempDir(), tt.policy+stats)
			opts := proxyOptions{bindAddress: loopbackIPv4, httpPort: 8080}

			gen, err := GenerateProxy(t.Context(), usr, opts, token)
			require.NoError(t, err)
			require.Equal(t, accessLogMarkers, accessLogMarkersIn(t, gen.bootstrapPath))

			require.NoError(t, gen.omitAccessLoggers(t.Context()))

			after, err := os.ReadFile(gen.bootstrapPath)
			require.NoError(t, err)

			assert.Equal(t, tt.wantWarnings, strings.Count(logs.String(), cidrWarning))

			// The same directories hold the leaves of both policies,
			// so the two bootstraps name the same paths.
			require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(tt.policy), 0o600))

			without, err := GenerateProxy(t.Context(), usr, opts, token)
			require.NoError(t, err)
			require.Equal(t, gen.bootstrapPath, without.bootstrapPath)

			want, err := os.ReadFile(without.bootstrapPath)
			require.NoError(t, err)
			assert.Contains(t, string(want), token)
			assert.Equal(t, string(want), string(after))
		})
	}
}

// TestGenerateProxyWarnsICMPFamilyMismatch replaces the default
// logger, which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestGenerateProxyWarnsICMPFamilyMismatch(t *testing.T) {
	logs := captureLogs(t)

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	require.NoError(t, os.WriteFile(policyPath, []byte(icmpFamilyMismatchPolicy), 0o600))

	usr := &config.User{
		ConfigPath:      policyPath,
		CADir:           filepath.Join(dir, "ca"),
		CertsDir:        filepath.Join(dir, "certs"),
		EnvoyConfigPath: filepath.Join(dir, "envoy.yaml"),
	}
	opts := proxyOptions{bindAddress: "127.0.0.1", httpPort: 8080}

	_, err := GenerateProxy(t.Context(), usr, opts, "")
	require.NoError(t, err)

	out := logs.String()
	assert.Contains(t, out, "level=WARN")
	assert.Contains(t, out, icmpFamilyMismatchWarning)
	assert.Contains(t, out, "list=egress rule_index=0 icmp_family=IPv6 cidr_family=IPv4")
}

// envoyCommand is the Envoy override of the tests that run the envoy on
// PATH. That envoy is the stub of [stubEnvoy] or, in the end-to-end
// tests, the Envoy of the host.
const envoyCommand = "envoy"

// stubEnvoy puts a stub envoy first on PATH, where a proxy with the
// override [envoyCommand] finds it. It returns the started file and the
// args file of the stub. See [stubEnvoyScript] for the stub.
func stubEnvoy(t *testing.T) (string, string) {
	t.Helper()

	binDir := t.TempDir()
	stub, started, args := stubEnvoyScript(binDir)

	require.NoError(t, os.WriteFile(filepath.Join(binDir, envoyCommand), []byte(stub), 0o755))

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	return started, args
}

// stubEnvoyScript returns a shell script that stands for Envoy, and the
// paths of its started file and its args file in dir.
//
// The stub writes its arguments to the args file, one per line, and its
// probe token to the file that [stubProbeToken] reads. It then writes
// its process ID to the started file and sleeps. It never listens, so
// the proxy stays in startup until the test answers the probe request
// or cancels the context. See [serveProxyProbe] for the helper that
// answers it.
//
// The stub sets PATH to the value that the test process has during the
// call, so it finds its commands when the proxy runs with another PATH.
func stubEnvoyScript(dir string) (string, string, string) {
	started := filepath.Join(dir, "started")
	args := filepath.Join(dir, "args")

	stub := "#!/bin/sh\n" +
		"PATH='" + os.Getenv("PATH") + "'\n" +
		"printf '%s\\n' \"$@\" > '" + args + "'\n" +
		"printf '%s' \"$" + envoy.ProxyProbeTokenEnv + "\" > '" + started + ".token'\n" +
		// The rename makes the file appear with the process ID in it.
		"echo $$ > '" + started + ".tmp'\n" +
		"mv '" + started + ".tmp' '" + started + "'\n" +
		"exec sleep 60\n"

	return stub, started, args
}

// noManagedEnvoy returns an installer whose manifest holds no build. A
// proxy that runs without an Envoy override then returns an error, and
// it never downloads a build.
func noManagedEnvoy() *envoybin.Installer {
	return envoybin.NewInstaller("", envoybin.WithManifest(envoybin.Manifest{}))
}

// stubProxyUser writes policy to dir and returns a user whose paths
// all sit in dir.
func stubProxyUser(t *testing.T, dir, policy string) *config.User {
	t.Helper()

	policyPath := filepath.Join(dir, "policy.yaml")
	require.NoError(t, os.WriteFile(policyPath, []byte(policy), 0o644))

	return &config.User{
		ConfigPath:      policyPath,
		CADir:           filepath.Join(dir, "ca"),
		CertsDir:        filepath.Join(dir, "certs"),
		EnvoyConfigPath: filepath.Join(dir, "envoy.yaml"),
	}
}

// requireStubStarted waits until the stub envoy creates its started
// file, which is the moment the proxy begins to wait for the listener.
func requireStubStarted(t *testing.T, started string) {
	t.Helper()

	require.Eventually(t, func() bool {
		_, err := os.Stat(started)

		return err == nil
	}, 15*time.Second, 10*time.Millisecond, "stub envoy did not start")
}

// requireStubStopped checks that the stub envoy process does not
// exist. The started file holds the process ID of the stub.
func requireStubStopped(t *testing.T, started string) {
	t.Helper()

	pid := stubPID(t, started)

	// Signal 0 finds a process that runs, and one that exited but
	// that the proxy did not reap.
	require.ErrorIs(t, syscall.Kill(pid, 0), syscall.ESRCH, "stub envoy must not outlive the proxy")
}

// stubPID returns the process ID of the stub envoy, which the started
// file holds.
func stubPID(t *testing.T, started string) int {
	t.Helper()

	data, err := os.ReadFile(started) //nolint:gosec // test fixture path.
	require.NoError(t, err)

	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	require.NoError(t, err)

	return pid
}

// listenProxyPort opens the proxy listener, which the stub envoy
// never opens, and closes it when the test ends.
func listenProxyPort(t *testing.T, opts proxyOptions) {
	t.Helper()

	lc := net.ListenConfig{}

	ln, err := lc.Listen(t.Context(), "tcp", net.JoinHostPort(opts.bindAddress, strconv.Itoa(opts.httpPort)))
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, ln.Close())
	})
}

// probeTokenPattern matches the probe token in a proxy bootstrap.
var probeTokenPattern = regexp.MustCompile(`path: /([0-9a-f]{32})\n`)

// stubProbeToken returns the probe token that the proxy passed to the
// stub envoy in its environment. The started file belongs to that
// stub, see [stubEnvoy].
func stubProbeToken(t *testing.T, started string) string {
	t.Helper()

	token, err := os.ReadFile(started + ".token")
	require.NoError(t, err)

	return string(token)
}

// bootstrapProbeToken returns the probe token in the bootstrap that
// the proxy with opts wrote for usr.
func bootstrapProbeToken(t *testing.T, usr *config.User, opts proxyOptions) string {
	t.Helper()

	bootstrap, err := os.ReadFile(proxyBootstrapPath(usr, opts))
	require.NoError(t, err)

	m := probeTokenPattern.FindSubmatch(bootstrap)
	require.NotNil(t, m, "bootstrap holds no probe token")

	return string(m[1])
}

// serveProxyPort serves handler on the proxy listen address, which the
// stub envoy never opens, and stops when the test ends.
func serveProxyPort(t *testing.T, opts proxyOptions, handler http.HandlerFunc) {
	t.Helper()

	lc := net.ListenConfig{}

	ln, err := lc.Listen(t.Context(), "tcp", net.JoinHostPort(opts.bindAddress, strconv.Itoa(opts.httpPort)))
	require.NoError(t, err)

	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}

	go func() {
		serveErr := srv.Serve(ln)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			t.Logf("proxy port serve: %v", serveErr)
		}
	}()

	t.Cleanup(func() {
		assert.NoError(t, srv.Close())
	})
}

// serveProxyProbe answers the probe request on the proxy listen
// address as the Envoy of usr does. The stub envoy that wrote the
// started file stands for that Envoy. The answer has status 200 only
// for the path that the bootstrap of usr names, and its body is the
// probe token from the environment of the stub.
func serveProxyProbe(t *testing.T, started string, usr *config.User, opts proxyOptions) {
	t.Helper()

	path := "/" + bootstrapProbeToken(t, usr, opts)
	body := stubProbeToken(t, started)

	serveProxyPort(t, opts, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host != envoy.ProxyProbeHost:
			w.WriteHeader(http.StatusForbidden)

		case r.URL.Path != path:
			w.WriteHeader(http.StatusNotFound)

		default:
			_, err := w.Write([]byte(body))
			assert.NoError(t, err)
		}
	})
}

// requireLoopback skips the test when the host cannot listen on the
// loopback address ip, for example ::1 on a host without IPv6.
func requireLoopback(t *testing.T, ip string) {
	t.Helper()

	err := loopbackError(t, ip)
	if err != nil {
		t.Skip(err)
	}
}

// loopbackError returns an error when the host cannot listen on the
// loopback address ip, and nil otherwise.
func loopbackError(t *testing.T, ip string) error {
	t.Helper()

	lc := net.ListenConfig{}

	ln, err := lc.Listen(t.Context(), "tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		return fmt.Errorf("loopback address %s unavailable: %w", ip, err)
	}

	require.NoError(t, ln.Close())

	return nil
}

// loopbackInterface returns the name of a loopback interface that is
// up, for use as the zone of an IPv6 address. It skips the test when
// the host has no such interface.
func loopbackInterface(t *testing.T) string {
	t.Helper()

	ifaces, err := net.Interfaces()
	require.NoError(t, err)

	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 && iface.Flags&net.FlagUp != 0 {
			return iface.Name
		}
	}

	t.Skip("no loopback interface is up")

	return ""
}

// requireReadyFile waits until the proxy creates the ready file.
func requireReadyFile(t *testing.T, path string) {
	t.Helper()

	require.Eventually(t, func() bool {
		_, err := os.Stat(path)

		return err == nil
	}, 15*time.Second, 10*time.Millisecond, "proxy did not create the ready file")
}

// requireProxyShutDown waits for [Proxy] to return nil on errCh.
func requireProxyShutDown(t *testing.T, errCh <-chan error) {
	t.Helper()

	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(15 * time.Second):
		t.Fatal("proxy did not shut down")
	}
}

// TestProxyCancelDuringStartup checks that [Proxy] returns nil when
// its context ends before the listener accepts connections. A stub
// envoy that never listens holds the proxy in startup.
//
//nolint:paralleltest,tparallel // sets PATH for the whole process.
func TestProxyCancelDuringStartup(t *testing.T) {
	tests := map[string]struct {
		// beforeStart cancels the context before the call to Proxy,
		// so the cancellation arrives before Envoy starts.
		beforeStart bool
	}{
		"before envoy starts": {beforeStart: true},
		"after envoy starts":  {},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			started, _ := stubEnvoy(t)

			dir := t.TempDir()
			usr := stubProxyUser(t, dir, "egress: []\n")
			usr.ReadyFile = filepath.Join(dir, "ready")

			opts := proxyOptions{
				envoyPath:   envoyCommand,
				bindAddress: loopbackIPv4,
				httpPort:    freePort(t),
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			if tt.beforeStart {
				cancel()
			}

			errCh := make(chan error, 1)

			go func() {
				errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
			}()

			if !tt.beforeStart {
				requireStubStarted(t, started)
				cancel()
			}

			requireProxyShutDown(t, errCh)

			if tt.beforeStart {
				assert.NoFileExists(t, started, "envoy must not start after the cancellation")
			}

			assert.NoFileExists(t, usr.ReadyFile, "a proxy that never became ready must not signal readiness")
		})
	}
}

// TestProxyReadyFile checks that [Proxy] creates the ready file only
// after the listener answers the probe request, and removes it on
// shutdown. The stub envoy never listens, so the test answers the
// probe itself.
//
//nolint:paralleltest,tparallel // sets PATH for the whole process.
func TestProxyReadyFile(t *testing.T) {
	tests := map[string]struct {
		bindAddress string
		// zone appends the name of the loopback interface to the
		// bind address as its zone.
		zone bool
	}{
		"IPv4 bind address":             {bindAddress: loopbackIPv4},
		"IPv6 bind address":             {bindAddress: loopbackIPv6},
		"IPv6 bind address with a zone": {bindAddress: loopbackIPv6, zone: true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if tt.zone {
				tt.bindAddress += "%" + loopbackInterface(t)
			}

			requireLoopback(t, tt.bindAddress)

			started, _ := stubEnvoy(t)

			dir := t.TempDir()
			usr := stubProxyUser(t, dir, "egress: []\n")
			usr.ReadyFile = filepath.Join(dir, "ready")

			// An earlier run that did not shut down cleanly leaves its file.
			require.NoError(t, os.WriteFile(usr.ReadyFile, nil, 0o600))

			opts := proxyOptions{
				envoyPath:   envoyCommand,
				bindAddress: tt.bindAddress,
				httpPort:    freePort(t),
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			errCh := make(chan error, 1)

			go func() {
				errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
			}()

			requireStubStarted(t, started)
			assert.NoFileExists(t, usr.ReadyFile, "the ready file must not exist before the listener is up")

			serveProxyProbe(t, started, usr, opts)
			requireReadyFile(t, usr.ReadyFile)

			cancel()
			requireProxyShutDown(t, errCh)

			assert.NoFileExists(t, usr.ReadyFile, "shutdown must remove the ready file")
		})
	}
}

// TestProxyShutdownFlushWait checks how long [Proxy] keeps Envoy
// running after its context ends. A proxy that records stats waits for
// the last flush of the access log, and at most for the drain timeout.
// A proxy without stats stops Envoy immediately. The stub envoy never
// listens, so the test answers the probe itself.
//
// The test replaces the default logger and sets PATH for the whole
// process, which is incompatible with t.Parallel().
//
//nolint:paralleltest,tparallel // see comment above.
func TestProxyShutdownFlushWait(t *testing.T) {
	tests := map[string]struct {
		// stats is true when the policy enables stats.
		stats bool
		// policy holds the lines of the policy after the paths of
		// the stats section.
		policy string
		// want is the wait that the proxy must log and keep. Zero
		// means that the proxy must not wait.
		want time.Duration
	}{
		"stats disabled": {
			policy: "egress: []\n",
		},
		"flush interval": {
			stats:  true,
			policy: "  flushIntervalMs: 200\negress: []\n",
			want:   200*time.Millisecond + accessLogFlushMargin,
		},
		"flush interval longer than the drain timeout": {
			stats: true,
			policy: "  flushIntervalMs: 600000\n" +
				"envoy:\n" +
				"  drainTimeout: 300ms\n" +
				"egress: []\n",
			want: 300 * time.Millisecond,
		},
	}

	const waitLog = "waiting for the last stats events"

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			started, _ := stubEnvoy(t)

			dir := t.TempDir()

			policy := tt.policy
			if tt.stats {
				policy = "stats:\n" +
					"  enabled: true\n" +
					"  path: " + filepath.Join(dir, "stats.db") + "\n" +
					"  socket: " + filepath.Join(shortTempDir(t), "accesslog.sock") + "\n" +
					policy
			}

			usr := stubProxyUser(t, dir, policy)
			usr.ReadyFile = filepath.Join(dir, "ready")

			opts := proxyOptions{
				envoyPath:   envoyCommand,
				bindAddress: loopbackIPv4,
				httpPort:    freePort(t),
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			errCh := make(chan error, 1)

			go func() {
				errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
			}()

			requireStubStarted(t, started)
			serveProxyProbe(t, started, usr, opts)
			requireReadyFile(t, usr.ReadyFile)

			start := time.Now()

			cancel()
			requireProxyShutDown(t, errCh)

			elapsed := time.Since(start)

			requireStubStopped(t, started)

			if tt.want == 0 {
				assert.NotContains(t, logs.String(), waitLog)

				return
			}

			assert.GreaterOrEqual(t, elapsed, tt.want,
				"envoy must keep running until its last flush")
			assert.Contains(t, logs.String(), waitLog)
			assert.Contains(t, logs.String(), "wait="+tt.want.String())
		})
	}
}

// noAccessLogServerWarning is the warning that [Proxy] logs before it
// starts Envoy again without access loggers.
const noAccessLogServerWarning = "stats: no access log server, starting envoy again without access loggers"

// proxyStatsPolicy returns a policy that enables stats. The policy has
// the rule of [portPolicy], so its bootstrap holds each string of
// [accessLogMarkers] when it holds access loggers.
//
// With badPath, the event store of the policy does not open, because
// its path sits below a regular file. With badSocket, the access log
// socket of the policy does not bind for the same reason. Without
// them, a proxy opens both. Each socket path is short enough for a
// Unix socket.
func proxyStatsPolicy(t *testing.T, badPath, badSocket bool) string {
	t.Helper()

	dir := shortTempDir(t)

	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))

	dbPath := filepath.Join(dir, "stats.db")
	if badPath {
		dbPath = filepath.Join(file, "stats.db")
	}

	socket := filepath.Join(dir, "accesslog.sock")
	if badSocket {
		socket = filepath.Join(file, "accesslog.sock")
	}

	return "stats:\n" +
		"  enabled: true\n" +
		"  path: " + dbPath + "\n" +
		"  socket: " + socket + "\n" +
		portPolicy
}

// TestProxyStartsEnvoyAgainWithoutAccessLoggers checks the Envoy that
// [Proxy] runs when it reports that it is ready. The bootstrap of that
// Envoy must hold access loggers and the access log cluster only when
// the access log server of the proxy runs. Otherwise Envoy connects to
// a socket that no server binds.
//
// The server does not run when the event store does not open, and when
// the socket does not bind. The proxy learns both only after its Envoy
// answers the probe. It must then write the bootstrap again and replace
// that Envoy with a second one. The first Envoy must have exited by
// then, because both bind the listen address. A proxy whose socket path
// is too long for a Unix socket starts its first Envoy without access
// loggers, so it must keep that Envoy.
//
// The stub envoy never listens, so the test answers the probe of both
// stubs. The test replaces the default logger and sets PATH for the
// whole process, which is incompatible with t.Parallel().
//
//nolint:paralleltest,tparallel // see comment above.
func TestProxyStartsEnvoyAgainWithoutAccessLoggers(t *testing.T) {
	tests := map[string]struct {
		// statsOff is true for a policy that does not enable stats.
		// Every other policy comes from [proxyStatsPolicy].
		statsOff bool
		// badPath and badSocket are the arguments of
		// [proxyStatsPolicy].
		badPath   bool
		badSocket bool
		// longSocket is true for a stats.socket that is too long for
		// a Unix socket. The bootstrap of the first Envoy then does
		// not hold access loggers.
		longSocket bool
		// wantRestart is true when the proxy must start a second
		// Envoy, whose bootstrap does not hold access loggers.
		wantRestart bool
	}{
		"server starts": {},
		"no event store": {
			badPath:     true,
			wantRestart: true,
		},
		"socket that cannot bind": {
			badSocket:   true,
			wantRestart: true,
		},
		"stats disabled": {
			statsOff: true,
		},
		"socket too long": {
			longSocket: true,
		},
		"socket too long and no event store": {
			badPath:    true,
			longSocket: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			started, args := stubEnvoy(t)

			policy := portPolicy
			if !tt.statsOff {
				policy = proxyStatsPolicy(t, tt.badPath, tt.badSocket)
			}

			if tt.longSocket {
				policy = regexp.MustCompile(`(?m)^ {2}socket: .*$`).ReplaceAllLiteralString(policy,
					"  socket: /"+strings.Repeat("a", accesslog.MaxSocketPathLen))
			}

			dir := t.TempDir()
			usr := stubProxyUser(t, dir, policy)
			usr.ReadyFile = filepath.Join(dir, "ready")

			opts := proxyOptions{
				envoyPath:   envoyCommand,
				bindAddress: loopbackIPv4,
				httpPort:    freePort(t),
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			errCh := make(chan error, 1)

			go func() {
				errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
			}()

			requireStubStarted(t, started)

			first := stubPID(t, started)
			bootstrapPath := proxyBootstrapPath(usr, opts)

			// The proxy opens the event store and the socket only
			// after the probe answer. So the first Envoy loads the
			// access loggers of every policy that enables stats with
			// a socket path that fits a Unix socket.
			var wantFirst []string

			if !tt.statsOff && !tt.longSocket {
				wantFirst = accessLogMarkers
			}

			require.Equal(t, wantFirst, accessLogMarkersIn(t, bootstrapPath))

			serveProxyProbe(t, started, usr, opts)
			requireReadyFile(t, usr.ReadyFile)

			if tt.wantRestart {
				// The second stub can write its started file after
				// the test has answered its probe.
				require.Eventually(t, func() bool {
					data, err := os.ReadFile(started) //nolint:gosec // test fixture path.
					if err != nil {
						return false
					}

					pid, err := strconv.Atoi(strings.TrimSpace(string(data)))

					return err == nil && pid != first
				}, 15*time.Second, 10*time.Millisecond, "the proxy did not start a second envoy")

				require.ErrorIs(t, syscall.Kill(first, 0), syscall.ESRCH,
					"the first envoy must not run beside the second one")

				assert.Empty(t, accessLogMarkersIn(t, bootstrapPath))
				assert.Contains(t, logs.String(), "level=WARN msg=\""+noAccessLogServerWarning+"\"")

				secondArgs, err := os.ReadFile(args) //nolint:gosec // test fixture path.
				require.NoError(t, err)
				assert.Contains(t, string(secondArgs), bootstrapPath+"\n",
					"the second envoy must load the bootstrap without access loggers")
			} else {
				assert.Equal(t, first, stubPID(t, started), "the proxy must keep its first envoy")
				assert.Equal(t, wantFirst, accessLogMarkersIn(t, bootstrapPath))
				assert.NotContains(t, logs.String(), noAccessLogServerWarning)
			}

			bootstrap, err := os.ReadFile(bootstrapPath)
			require.NoError(t, err)
			assert.Contains(t, string(bootstrap), mitmDomain, "the bootstrap must still hold the policy")
			assert.Equal(t, stubProbeToken(t, started), bootstrapProbeToken(t, usr, opts),
				"the bootstrap must still hold the probe token")

			cancel()
			requireProxyShutDown(t, errCh)
			requireStubStopped(t, started)

			assert.NoFileExists(t, usr.ReadyFile, "shutdown must remove the ready file")
		})
	}
}

// TestProxyListenAddressTakenBetweenEnvoys checks that [Proxy] returns
// [ErrListenAddressUnavailable] when another process serves the listen
// address after the proxy stopped its first Envoy. The proxy starts a
// second Envoy without access loggers when its event store does not
// open. No Envoy holds the address between the two. The proxy must
// stop the second Envoy and must not signal readiness.
//
// The stub envoy never listens. The test answers the probe of the
// first stub as its Envoy does, and each later probe as an Envoy with
// the bootstrap of another proxy does.
//
//nolint:paralleltest // sets PATH for the whole process.
func TestProxyListenAddressTakenBetweenEnvoys(t *testing.T) {
	started, _ := stubEnvoy(t)

	dir := t.TempDir()
	usr := stubProxyUser(t, dir, proxyStatsPolicy(t, true, false))
	usr.ReadyFile = filepath.Join(dir, "ready")

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	errCh := make(chan error, 1)

	go func() {
		errCh <- Proxy(t.Context(), usr, noManagedEnvoy(), opts)
	}()

	requireStubStarted(t, started)

	path := "/" + bootstrapProbeToken(t, usr, opts)
	body := stubProbeToken(t, started)

	var probes atomic.Int64

	serveProxyPort(t, opts, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != envoy.ProxyProbeHost || r.URL.Path != path || probes.Add(1) > 1 {
			w.WriteHeader(http.StatusNotFound)

			return
		}

		_, err := w.Write([]byte(body))
		assert.NoError(t, err)
	})

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, ErrListenAddressUnavailable)
		require.NotErrorIs(t, err, ErrEnvoyNotRunning)

	case <-time.After(15 * time.Second):
		t.Fatal("proxy did not return")
	}

	assert.Greater(t, probes.Load(), int64(1), "the proxy must wait for the probe answer of the second envoy")
	requireStubStopped(t, started)
	assert.NoFileExists(t, usr.ReadyFile, "a proxy that does not serve its address must not signal readiness")
	assert.Empty(t, accessLogMarkersIn(t, proxyBootstrapPath(usr, opts)))
}

// hookHandler passes each record to its handler. Before it passes a
// record whose message is msg, it calls hook. The hook therefore runs
// in the goroutine that logs the record, before the code after the log
// call.
type hookHandler struct {
	slog.Handler

	msg  string
	hook func()
}

// Handle passes r to the handler of h. When the message of r is the
// msg of h, it calls the hook of h first.
func (h *hookHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.hook()
	}

	return h.Handler.Handle(ctx, r) //nolint:wrapcheck // test handler.
}

// WithAttrs returns a [hookHandler] with the hook of h.
func (h *hookHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &hookHandler{Handler: h.Handler.WithAttrs(attrs), msg: h.msg, hook: h.hook}
}

// WithGroup returns a [hookHandler] with the hook of h.
func (h *hookHandler) WithGroup(name string) slog.Handler {
	return &hookHandler{Handler: h.Handler.WithGroup(name), msg: h.msg, hook: h.hook}
}

// TestProxyEnvoyRestartFails checks what [Proxy] does when it cannot
// replace its first Envoy with one whose bootstrap does not hold access
// loggers. The event store of the policy does not open, so the proxy
// writes the bootstrap again and starts a second Envoy.
//
// Each case breaks a step of that restart when the proxy logs
// [noAccessLogServerWarning]. The proxy logs that warning after the
// probe answer of the first stub and before the rewrite of the
// bootstrap. In each case the
// proxy must stop the first Envoy, must not start another one, and
// must not signal readiness.
//
// The stub ignores SIGTERM. The end of the context of Envoy when Proxy
// returns therefore does not end the stub. Only the stop of Envoy in
// Proxy ends it, with SIGKILL after the drain timeout. So the stub has
// exited when Proxy returns only when Proxy stopped it.
//
// The test replaces the default logger and sets PATH for the whole
// process, which is incompatible with t.Parallel().
//
//nolint:paralleltest,tparallel // see comment above.
func TestProxyEnvoyRestartFails(t *testing.T) {
	type restart struct {
		bootstrapPath string
		stubPath      string
		cancel        context.CancelFunc
	}

	tests := map[string]struct {
		// atRestart breaks the restart. The proxy calls it when it
		// logs [noAccessLogServerWarning].
		atRestart func(t *testing.T, r restart)
		// err is a string that the error of Proxy holds. It is empty
		// when Proxy must return nil.
		err string
		// errIs is an error that the error of Proxy wraps.
		errIs error
		// wantRewrite is true when the proxy must have written the
		// bootstrap without access loggers.
		wantRewrite bool
	}{
		"bootstrap that cannot be written": {
			atRestart: func(t *testing.T, r restart) {
				t.Helper()

				// A directory at the path of the bootstrap fails the
				// write, also for root.
				assert.NoError(t, os.Remove(r.bootstrapPath))
				assert.NoError(t, os.Mkdir(r.bootstrapPath, 0o755))
			},
			err:   "removing the access loggers of the bootstrap",
			errIs: syscall.EISDIR,
		},
		"binary that does not start": {
			atRestart: func(t *testing.T, r restart) {
				t.Helper()

				// The first stub runs sleep, so it keeps running
				// without its script.
				assert.NoError(t, os.Remove(r.stubPath))
			},
			err:         "starting envoy ",
			errIs:       os.ErrNotExist,
			wantRewrite: true,
		},
		"shutdown before the second start": {
			atRestart: func(t *testing.T, r restart) {
				t.Helper()

				r.cancel()
			},
			wantRewrite: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			started, _ := stubEnvoy(t)
			stubPath := filepath.Join(filepath.Dir(started), envoyCommand)

			// A signal that a process ignores stays ignored when it
			// executes sleep.
			stub, _, _ := stubEnvoyScript(filepath.Dir(started))
			stub = strings.Replace(stub, "#!/bin/sh\n", "#!/bin/sh\ntrap '' TERM\n", 1)
			require.NoError(t, os.WriteFile(stubPath, []byte(stub), 0o755))

			dir := t.TempDir()
			policy := proxyStatsPolicy(t, true, false) + "envoy:\n  drainTimeout: 300ms\n"
			usr := stubProxyUser(t, dir, policy)
			usr.ReadyFile = filepath.Join(dir, "ready")

			opts := proxyOptions{
				envoyPath:   envoyCommand,
				bindAddress: loopbackIPv4,
				httpPort:    freePort(t),
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			r := restart{
				bootstrapPath: proxyBootstrapPath(usr, opts),
				stubPath:      stubPath,
				cancel:        cancel,
			}

			var hooked atomic.Bool

			slog.SetDefault(slog.New(&hookHandler{
				Handler: slog.Default().Handler(),
				msg:     noAccessLogServerWarning,
				hook: func() {
					hooked.Store(true)
					tt.atRestart(t, r)
				},
			}))

			errCh := make(chan error, 1)

			go func() {
				errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
			}()

			requireStubStarted(t, started)

			first := stubPID(t, started)

			serveProxyProbe(t, started, usr, opts)

			var err error

			select {
			case err = <-errCh:
			case <-time.After(15 * time.Second):
				t.Fatal("proxy did not return")
			}

			require.True(t, hooked.Load(), "the proxy did not try to start envoy again")

			if tt.err == "" {
				require.NoError(t, err)
				assert.Contains(t, logs.String(), "proxy: shut down")
			} else {
				require.ErrorContains(t, err, tt.err)
				require.ErrorIs(t, err, tt.errIs)
			}

			assert.Equal(t, first, stubPID(t, started), "the proxy must not start a second envoy")
			requireStubStopped(t, started)
			assert.NoFileExists(t, usr.ReadyFile, "a proxy without a second envoy must not signal readiness")

			if tt.wantRewrite {
				assert.Empty(t, accessLogMarkersIn(t, r.bootstrapPath))
			}
		})
	}
}

// TestProxyListenAddressInUse checks that [Proxy] returns
// [ErrListenAddressUnavailable] when another process holds the listen
// address. The proxy must not take the listener of that process for
// its own, so it starts no Envoy and creates no ready file.
//
// The other process can be a proxy with the same policy, which shares
// the stats paths. The refused proxy must leave the access log socket
// of that proxy in place, and it must not open the event store.
//
//nolint:paralleltest // sets PATH for the whole process.
func TestProxyListenAddressInUse(t *testing.T) {
	started, _ := stubEnvoy(t)

	dir := t.TempDir()
	statsDB := filepath.Join(dir, "stats.db")
	socket := filepath.Join(shortTempDir(t), "accesslog.sock")

	usr := stubProxyUser(t, dir, "stats:\n"+
		"  enabled: true\n"+
		"  path: "+statsDB+"\n"+
		"  socket: "+socket+"\n"+
		"egress: []\n")
	usr.ReadyFile = filepath.Join(dir, "ready")

	// An earlier run that did not shut down cleanly leaves its file.
	// The proxy removes the file although it does not start.
	require.NoError(t, os.WriteFile(usr.ReadyFile, nil, 0o600))

	lc := net.ListenConfig{}

	// The listener stands for the access log socket of the proxy that
	// holds the port.
	accessLog, err := lc.Listen(t.Context(), "unix", socket)
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, accessLog.Close())
	})

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	listenProxyPort(t, opts)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)

	go func() {
		errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
	}()

	select {
	case err = <-errCh:
		require.ErrorIs(t, err, ErrListenAddressUnavailable)
		require.ErrorIs(t, err, syscall.EADDRINUSE)
		require.ErrorContains(t, err, net.JoinHostPort(opts.bindAddress, strconv.Itoa(opts.httpPort)))

	case <-time.After(15 * time.Second):
		t.Fatal("proxy did not return")
	}

	assert.NoFileExists(t, started, "envoy must not start")
	assert.NoFileExists(t, usr.ReadyFile, "a proxy that cannot bind its address must not signal readiness")
	assert.NoFileExists(t, statsDB, "a proxy that cannot bind its address must not open the event store")

	fi, err := os.Stat(socket)
	require.NoError(t, err, "a proxy that cannot bind its address must keep the access log socket of the other proxy")
	assert.Equal(t, os.ModeSocket, fi.Mode().Type())
}

// TestProxyListenAddressTakenAfterStart checks that [Proxy] returns
// [ErrListenAddressUnavailable] when another process answers the probe
// request on the listen address. That process took the address after
// the listen address check, so the Envoy of the proxy runs. The proxy
// must stop it and must not signal readiness.
//
// The other process can be a proxy with the same policy, which shares
// the stats paths. The proxy that does not serve the address must
// leave the access log socket of that proxy in place, and it must not
// open the event store.
//
//nolint:paralleltest,tparallel // sets PATH for the whole process.
func TestProxyListenAddressTakenAfterStart(t *testing.T) {
	tests := map[string]struct {
		handler http.HandlerFunc
	}{
		// Both proxies wrote their bootstraps to one path, and the
		// Envoy of the other proxy loaded the bootstrap of this proxy.
		// It knows the path of the probe request, and it answers with
		// the token from its own environment.
		"envoy of another proxy with the bootstrap of this proxy": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, err := w.Write([]byte("ffffffffffffffffffffffffffffffff"))
				assert.NoError(t, err)
			},
		},
		// An Envoy whose bootstrap holds another token has no route
		// for the path of the probe request.
		"envoy with the bootstrap of another proxy": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			started, _ := stubEnvoy(t)

			dir := t.TempDir()
			statsDB := filepath.Join(dir, "stats.db")
			socket := filepath.Join(shortTempDir(t), "accesslog.sock")

			usr := stubProxyUser(t, dir, "stats:\n"+
				"  enabled: true\n"+
				"  path: "+statsDB+"\n"+
				"  socket: "+socket+"\n"+
				"egress: []\n")
			usr.ReadyFile = filepath.Join(dir, "ready")

			lc := net.ListenConfig{}

			// The listener stands for the access log socket of the
			// proxy that serves the address.
			accessLog, err := lc.Listen(t.Context(), "unix", socket)
			require.NoError(t, err)

			t.Cleanup(func() {
				assert.NoError(t, accessLog.Close())
			})

			opts := proxyOptions{
				envoyPath:   envoyCommand,
				bindAddress: loopbackIPv4,
				httpPort:    freePort(t),
			}

			errCh := make(chan error, 1)

			go func() {
				errCh <- Proxy(t.Context(), usr, noManagedEnvoy(), opts)
			}()

			requireStubStarted(t, started)
			serveProxyPort(t, opts, tt.handler)

			select {
			case err = <-errCh:
				require.ErrorIs(t, err, ErrListenAddressUnavailable)
				require.NotErrorIs(t, err, ErrEnvoyNotRunning)
				require.ErrorContains(t, err, net.JoinHostPort(opts.bindAddress, strconv.Itoa(opts.httpPort)))

			case <-time.After(15 * time.Second):
				t.Fatal("proxy did not return")
			}

			requireStubStopped(t, started)
			assert.NoFileExists(t, usr.ReadyFile, "a proxy that does not serve its address must not signal readiness")
			assert.NoFileExists(t, statsDB, "a proxy that does not serve its address must not open the event store")

			fi, err := os.Stat(socket)
			require.NoError(t, err,
				"a proxy that does not serve its address must keep the access log socket of the other proxy")
			assert.Equal(t, os.ModeSocket, fi.Mode().Type())
		})
	}
}

// TestProxyEnvoyExits checks that [Proxy] returns when its Envoy exits
// before it answers the probe request. Proxy does not wait for the
// startup timeout, and the error gives the exit status of Envoy.
func TestProxyEnvoyExits(t *testing.T) {
	t.Parallel()

	const startupTimeout = time.Minute

	tests := map[string]struct {
		// command exits when it starts, and stands for Envoy.
		command string
		want    string
	}{
		"exit status": {
			command: "false",
			want:    "exit status 1",
		},
		"exit without an error": {
			command: "true",
			want:    "exit status 0",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			usr := stubProxyUser(t, dir, "envoy:\n"+
				"  startupTimeout: "+startupTimeout.String()+"\n"+
				"egress: []\n")
			usr.ReadyFile = filepath.Join(dir, "ready")

			opts := proxyOptions{
				envoyPath:   tt.command,
				bindAddress: loopbackIPv4,
				httpPort:    freePort(t),
			}

			start := time.Now()

			err := Proxy(t.Context(), usr, noManagedEnvoy(), opts)

			elapsed := time.Since(start)

			require.ErrorIs(t, err, ErrEnvoyNotRunning)
			require.ErrorIs(t, err, ErrEnvoyExited)
			require.NotErrorIs(t, err, ErrListenerNotReady)
			require.ErrorContains(t, err, tt.want)
			require.ErrorContains(t, err, net.JoinHostPort(opts.bindAddress, strconv.Itoa(opts.httpPort)))

			assert.Less(t, elapsed, startupTimeout/2,
				"the proxy must not wait for the startup timeout")
			assert.NoFileExists(t, usr.ReadyFile, "a proxy whose envoy exited must not signal readiness")
		})
	}
}

// TestProxyProbeToken checks that [Proxy] gives its Envoy one probe
// token in two places. The bootstrap names the token in the path of
// the probe route, and the environment of Envoy holds the token for
// the body of the probe answer.
//
//nolint:paralleltest // sets PATH for the whole process.
func TestProxyProbeToken(t *testing.T) {
	started, _ := stubEnvoy(t)

	usr := stubProxyUser(t, t.TempDir(), "egress: []\n")

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)

	go func() {
		errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
	}()

	requireStubStarted(t, started)

	token := stubProbeToken(t, started)
	assert.Len(t, token, 32)
	assert.Equal(t, bootstrapProbeToken(t, usr, opts), token)

	cancel()
	requireProxyShutDown(t, errCh)
}

// TestProxyEnvoyProcessGroup checks that [Proxy] starts Envoy outside
// the process group of the proxy. The signals that a terminal sends to
// the group of the proxy, such as the SIGINT of a Ctrl-C, then do not
// reach Envoy. The proxy can therefore keep Envoy running until its
// last flush of the access log.
//
// With a guard, Envoy runs in the group that the guard process leads.
// Without one, Envoy leads its group. See [envoyGuard] for the guard.
//
//nolint:paralleltest // sets PATH for the whole process.
func TestProxyEnvoyProcessGroup(t *testing.T) {
	started, _ := stubEnvoy(t)

	usr := stubProxyUser(t, t.TempDir(), "egress: []\n")

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)

	go func() {
		errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
	}()

	requireStubStarted(t, started)

	pid := stubPID(t, started)

	pgid, err := syscall.Getpgid(pid)
	require.NoError(t, err)

	assert.NotEqual(t, syscall.Getpgrp(), pgid, "envoy must not run in the process group of the proxy")

	if proxyEnvoyGuarded {
		assert.NotEqual(t, pid, pgid, "envoy must run in the process group of its guard")
	} else {
		assert.Equal(t, pid, pgid, "envoy must lead a process group of its own")
	}

	cancel()
	requireProxyShutDown(t, errCh)
	requireStubStopped(t, started)
}

// TestProxyReadyFileError checks that [Proxy] stops Envoy and returns
// the error when it cannot create the ready file. The listener is up
// by then, so Envoy runs.
//
//nolint:paralleltest // sets PATH for the whole process.
func TestProxyReadyFileError(t *testing.T) {
	started, _ := stubEnvoy(t)

	dir := t.TempDir()
	usr := stubProxyUser(t, dir, "egress: []\n")

	// The proxy does not create the directory of the ready file.
	usr.ReadyFile = filepath.Join(dir, "missing", "ready")

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	errCh := make(chan error, 1)

	go func() {
		errCh <- Proxy(t.Context(), usr, noManagedEnvoy(), opts)
	}()

	requireStubStarted(t, started)
	serveProxyProbe(t, started, usr, opts)

	select {
	case err := <-errCh:
		require.ErrorContains(t, err, "creating ready file")
		require.ErrorIs(t, err, os.ErrNotExist)

	case <-time.After(15 * time.Second):
		t.Fatal("proxy did not return")
	}

	requireStubStopped(t, started)
}

// TestProxyReadyFileIsDir checks that [Proxy] refuses a ready file
// path that names a directory, and leaves the directory in place.
//
//nolint:paralleltest,tparallel // sets PATH for the whole process.
func TestProxyReadyFileIsDir(t *testing.T) {
	tests := map[string]struct {
		// file is the name of a file to create in the directory.
		// An empty value leaves the directory empty.
		file string
	}{
		"empty directory":       {},
		"directory with a file": {file: "data"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			started, _ := stubEnvoy(t)

			dir := t.TempDir()
			usr := stubProxyUser(t, dir, "egress: []\n")
			usr.ReadyFile = filepath.Join(dir, "ready")

			require.NoError(t, os.Mkdir(usr.ReadyFile, 0o755))

			if tt.file != "" {
				require.NoError(t, os.WriteFile(filepath.Join(usr.ReadyFile, tt.file), nil, 0o600))
			}

			opts := proxyOptions{
				envoyPath:   envoyCommand,
				bindAddress: loopbackIPv4,
				httpPort:    freePort(t),
			}

			err := Proxy(t.Context(), usr, noManagedEnvoy(), opts)
			require.ErrorIs(t, err, ErrReadyFileIsDir)

			assert.DirExists(t, usr.ReadyFile)
			assert.NoFileExists(t, started, "envoy must not start")

			if tt.file != "" {
				assert.FileExists(t, filepath.Join(usr.ReadyFile, tt.file))
			}
		})
	}
}

// TestProxyReadyFileReplacedByDir checks that the shutdown of [Proxy]
// leaves a directory that replaced the ready file while the proxy ran.
//
//nolint:paralleltest // sets PATH for the whole process.
func TestProxyReadyFileReplacedByDir(t *testing.T) {
	started, _ := stubEnvoy(t)

	dir := t.TempDir()
	usr := stubProxyUser(t, dir, "egress: []\n")
	usr.ReadyFile = filepath.Join(dir, "ready")

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)

	go func() {
		errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
	}()

	requireStubStarted(t, started)
	serveProxyProbe(t, started, usr, opts)
	requireReadyFile(t, usr.ReadyFile)

	require.NoError(t, os.Remove(usr.ReadyFile))
	require.NoError(t, os.Mkdir(usr.ReadyFile, 0o755))

	cancel()
	requireProxyShutDown(t, errCh)

	assert.DirExists(t, usr.ReadyFile)
}

func TestRemoveReadyFile(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// setup creates the fixture in dir and returns the path of
		// the ready file.
		setup func(t *testing.T, dir string) string
		err   error
		// kept is a path relative to dir that must exist afterward.
		kept string
	}{
		"missing file": {
			setup: func(_ *testing.T, dir string) string {
				return filepath.Join(dir, "ready")
			},
		},
		"regular file": {
			setup: func(t *testing.T, dir string) string {
				t.Helper()

				path := filepath.Join(dir, "ready")
				require.NoError(t, os.WriteFile(path, nil, 0o600))

				return path
			},
		},
		"symbolic link to a directory": {
			setup: func(t *testing.T, dir string) string {
				t.Helper()

				path := filepath.Join(dir, "ready")
				require.NoError(t, os.Mkdir(filepath.Join(dir, "target"), 0o755))
				require.NoError(t, os.Symlink("target", path))

				return path
			},
			kept: "target",
		},
		"empty directory": {
			setup: func(t *testing.T, dir string) string {
				t.Helper()

				path := filepath.Join(dir, "ready")
				require.NoError(t, os.Mkdir(path, 0o755))

				return path
			},
			err:  ErrReadyFileIsDir,
			kept: "ready",
		},
		"parent is a regular file": {
			setup: func(t *testing.T, dir string) string {
				t.Helper()

				require.NoError(t, os.WriteFile(filepath.Join(dir, "blocker"), nil, 0o600))

				return filepath.Join(dir, "blocker", "ready")
			},
			err:  syscall.ENOTDIR,
			kept: "blocker",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := tt.setup(t, dir)

			err := removeReadyFile(path)

			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			} else {
				require.NoError(t, err)

				_, statErr := os.Lstat(path)
				require.ErrorIs(t, statErr, os.ErrNotExist)
			}

			if tt.kept != "" {
				_, statErr := os.Lstat(filepath.Join(dir, tt.kept))
				require.NoError(t, statErr)
			}
		})
	}
}

// TestRemoveReadyFileRemoveError checks the error for a file that the
// proxy cannot remove. Procfs refuses to remove its files for every
// user, so the test does not depend on file permissions, which root
// bypasses.
func TestRemoveReadyFileRemoveError(t *testing.T) {
	t.Parallel()

	if runtime.GOOS != "linux" {
		t.Skip("needs procfs")
	}

	err := removeReadyFile("/proc/version")
	require.ErrorContains(t, err, "removing ready file")
	require.ErrorIs(t, err, os.ErrPermission)
}

// TestProxyEnvoyLog checks which --log-path [Proxy] passes to Envoy.
// The stub envoy records its arguments.
//
//nolint:paralleltest,tparallel // sets PATH for the whole process.
func TestProxyEnvoyLog(t *testing.T) {
	tests := map[string]struct {
		// flag and policy are paths relative to the test directory.
		// An empty value leaves the setting out.
		flag   string
		policy string
		want   string
	}{
		"flag path": {
			flag: "logs/envoy.log",
			want: "logs/envoy.log",
		},
		"policy path overrides the flag": {
			flag:   "flag.log",
			policy: "policy/envoy.log",
			want:   "policy/envoy.log",
		},
		"no path": {},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			started, argsPath := stubEnvoy(t)

			dir := t.TempDir()
			policy := "egress: []\n"

			if tt.policy != "" {
				policy += "logging:\n" +
					"  envoy:\n" +
					"    path: " + filepath.Join(dir, tt.policy) + "\n"
			}

			usr := stubProxyUser(t, dir, policy)

			if tt.flag != "" {
				usr.EnvoyLogPath = filepath.Join(dir, tt.flag)
			}

			opts := proxyOptions{
				envoyPath:   envoyCommand,
				bindAddress: loopbackIPv4,
				httpPort:    freePort(t),
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			errCh := make(chan error, 1)

			go func() {
				errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
			}()

			requireStubStarted(t, started)
			cancel()
			requireProxyShutDown(t, errCh)

			data, err := os.ReadFile(argsPath) //nolint:gosec // test fixture path.
			require.NoError(t, err)

			args := strings.Split(strings.TrimSpace(string(data)), "\n")

			if tt.want == "" {
				assert.NotContains(t, args, "--log-path")

				return
			}

			want := filepath.Join(dir, tt.want)

			i := slices.Index(args, "--log-path")
			require.GreaterOrEqual(t, i, 0, "envoy args: %v", args)
			require.Less(t, i+1, len(args))
			assert.Equal(t, want, args[i+1])

			// Envoy does not create the directory of its log file.
			assert.FileExists(t, want)

			if tt.flag != tt.want {
				assert.NoFileExists(t, filepath.Join(dir, tt.flag))
			}
		})
	}
}

// TestProxyEnvoyArgs checks the Envoy arguments of a proxy on each
// operating system. Only the arguments for a system other than Linux
// set --concurrency. The Envoy of those systems logs a debug line to
// its stderr when it counts the CPUs itself.
func TestProxyEnvoyArgs(t *testing.T) {
	t.Parallel()

	const (
		bootstrapPath = "/run/envoy.yaml"
		logPath       = "/logs/envoy.log"
	)

	// The arguments for every system.
	common := []string{
		"-c", bootstrapPath,
		"--log-level", "info",
		"--disable-hot-restart",
	}

	cpus := strconv.Itoa(runtime.NumCPU())

	tests := map[string]struct {
		goos    string
		logPath string
		// want holds the arguments that follow the common ones.
		want []string
	}{
		"linux with a log file": {
			goos:    osLinux,
			logPath: logPath,
			want:    []string{"--log-path", logPath},
		},
		"linux without a log file": {
			goos: osLinux,
		},
		"darwin with a log file": {
			goos:    "darwin",
			logPath: logPath,
			want:    []string{"--log-path", logPath, "--concurrency", cpus},
		},
		"darwin without a log file": {
			goos: "darwin",
			want: []string{"--concurrency", cpus},
		},
		"freebsd without a log file": {
			goos: "freebsd",
			want: []string{"--concurrency", cpus},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := proxyEnvoyArgs(tt.goos, bootstrapPath, "info", tt.logPath)
			assert.Equal(t, append(slices.Clone(common), tt.want...), got)
		})
	}
}

// TestProxyEnvoyConcurrency checks that [Proxy] passes the
// --concurrency argument of the host system to Envoy. See
// [proxyEnvoyArgs] for the systems that get the argument. The stub
// envoy records its arguments.
//
//nolint:paralleltest // sets PATH for the whole process.
func TestProxyEnvoyConcurrency(t *testing.T) {
	started, argsPath := stubEnvoy(t)

	dir := t.TempDir()
	usr := stubProxyUser(t, dir, "egress: []\n")
	usr.EnvoyLogPath = filepath.Join(dir, "envoy.log")

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)

	go func() {
		errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
	}()

	requireStubStarted(t, started)
	cancel()
	requireProxyShutDown(t, errCh)

	data, err := os.ReadFile(argsPath) //nolint:gosec // test fixture path.
	require.NoError(t, err)

	args := strings.Split(strings.TrimSpace(string(data)), "\n")

	if runtime.GOOS == osLinux {
		assert.NotContains(t, args, "--concurrency")

		return
	}

	i := slices.Index(args, "--concurrency")
	require.GreaterOrEqual(t, i, 0, "envoy args: %v", args)
	require.Less(t, i+1, len(args))
	assert.Equal(t, strconv.Itoa(runtime.NumCPU()), args[i+1])
}

// TestProxyCmdEnvoyLog checks which --log-path the proxy command passes
// to Envoy. Without the --envoy-log flag, the path holds the listen
// address, so each proxy and container mode write their own log file.
// The stub envoy records its arguments.
//
//nolint:paralleltest,tparallel // sets PATH and XDG_RUNTIME_DIR for the whole process.
func TestProxyCmdEnvoyLog(t *testing.T) {
	tests := map[string]struct {
		// args builds the --envoy-log arguments from the test
		// directory.
		args func(dir string) []string
		// want builds the expected log path from the test directory,
		// the runtime directory, and the port. An empty result means
		// that Envoy gets no --log-path.
		want func(dir, runtimeDir string, port int) string
	}{
		"no flag": {
			args: func(string) []string { return nil },
			want: func(_, runtimeDir string, port int) string {
				return filepath.Join(runtimeDir, "terrarium",
					"envoy-proxy-127.0.0.1-"+strconv.Itoa(port)+".log")
			},
		},
		"flag path": {
			args: func(dir string) []string {
				return []string{"--envoy-log", filepath.Join(dir, "logs", "envoy.log")}
			},
			want: func(dir, _ string, _ int) string {
				return filepath.Join(dir, "logs", "envoy.log")
			},
		},
		"empty flag": {
			args: func(string) []string { return []string{"--envoy-log="} },
			want: func(string, string, int) string { return "" },
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			started, argsPath := stubEnvoy(t)

			dir := t.TempDir()
			runtimeDir := t.TempDir()
			t.Setenv("XDG_RUNTIME_DIR", runtimeDir)

			port := freePort(t)

			// The command sets the default of every user field, so
			// the test sets the policy path after it.
			usr := config.NewUser()
			cmd := proxyCmd(usr, noManagedEnvoy())
			usr.ConfigPath = stubProxyUser(t, dir, "egress: []\n").ConfigPath

			cmd.SetArgs(append([]string{
				"--envoy-path", envoyCommand,
				"--http-port", strconv.Itoa(port),
				"--ca-dir", filepath.Join(dir, "ca"),
				"--certs-dir", filepath.Join(dir, "certs"),
				"--envoy-config", filepath.Join(dir, "envoy.yaml"),
			}, tt.args(dir)...))

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			errCh := make(chan error, 1)

			go func() {
				errCh <- cmd.ExecuteContext(ctx)
			}()

			requireStubStarted(t, started)
			cancel()
			requireProxyShutDown(t, errCh)

			data, err := os.ReadFile(argsPath) //nolint:gosec // test fixture path.
			require.NoError(t, err)

			args := strings.Split(strings.TrimSpace(string(data)), "\n")

			// The bootstrap sits in the --envoy-config directory, and
			// its name holds the listen address too.
			i := slices.Index(args, "-c")
			require.GreaterOrEqual(t, i, 0, "envoy args: %v", args)
			require.Less(t, i+1, len(args))
			assert.Equal(t,
				filepath.Join(dir, "envoy-proxy-127.0.0.1-"+strconv.Itoa(port)+".yaml"),
				args[i+1])

			want := tt.want(dir, runtimeDir, port)
			if want == "" {
				assert.NotContains(t, args, "--log-path")

				return
			}

			i = slices.Index(args, "--log-path")
			require.GreaterOrEqual(t, i, 0, "envoy args: %v", args)
			require.Less(t, i+1, len(args))
			assert.Equal(t, want, args[i+1])
			assert.FileExists(t, want)
		})
	}
}

func TestProxyInstanceName(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		opts proxyOptions
		want string
	}{
		"IPv4 address": {
			opts: proxyOptions{bindAddress: "127.0.0.1", httpPort: 8080},
			want: "127.0.0.1-8080",
		},
		"another port": {
			opts: proxyOptions{bindAddress: "127.0.0.1", httpPort: 3128},
			want: "127.0.0.1-3128",
		},
		"IPv6 address": {
			opts: proxyOptions{bindAddress: "::1", httpPort: 8080},
			want: "::1-8080",
		},
		"IPv6 address with a zone": {
			opts: proxyOptions{bindAddress: "fe80::1%lo", httpPort: 8080},
			want: "fe80::1%lo-8080",
		},
		"path separators": {
			opts: proxyOptions{bindAddress: "../../etc", httpPort: 8080},
			want: ".._.._etc-8080",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := proxyInstanceName(tt.opts)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, got, filepath.Base(got), "the name must be one path element")
		})
	}
}

// TestGenerateProxyBootstrapPerListenAddress checks that proxies on
// different listen addresses that share every path flag each keep
// their own bootstrap. A shared file holds only the bootstrap of the
// proxy that started last.
func TestGenerateProxyBootstrapPerListenAddress(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	usr := stubProxyUser(t, dir, "egress: []\n")

	listens := []proxyOptions{
		{bindAddress: "127.0.0.1", httpPort: 18080},
		{bindAddress: "127.0.0.1", httpPort: 18081},
		{bindAddress: "::1", httpPort: 18080},
	}

	paths := make([]string, 0, len(listens))

	for _, opts := range listens {
		gen, err := GenerateProxy(t.Context(), usr, opts, "")
		require.NoError(t, err)

		path := gen.bootstrapPath

		assert.Equal(t, dir, filepath.Dir(path))
		assert.NotEqual(t, usr.EnvoyConfigPath, path, "the path must not be the container-mode bootstrap")
		assert.NotContains(t, paths, path)

		paths = append(paths, path)
	}

	// Each bootstrap still names the listen address of its proxy
	// after the other proxies wrote theirs.
	for i, opts := range listens {
		bootstrap, err := os.ReadFile(paths[i])
		require.NoError(t, err)

		assert.Contains(t, string(bootstrap), opts.bindAddress)
		assert.Contains(t, string(bootstrap), "port_value: "+strconv.Itoa(opts.httpPort)+"\n")
	}
}

// TestProxyEnvoyLogError checks that [Proxy] returns the error before
// it starts Envoy when it cannot create the Envoy log file.
//
//nolint:paralleltest // sets PATH for the whole process.
func TestProxyEnvoyLogError(t *testing.T) {
	started, _ := stubEnvoy(t)

	dir := t.TempDir()
	usr := stubProxyUser(t, dir, "egress: []\n")

	// A regular file takes the place of the log directory.
	blocker := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))

	usr.EnvoyLogPath = filepath.Join(blocker, "envoy.log")

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	err := Proxy(t.Context(), usr, noManagedEnvoy(), opts)
	require.ErrorContains(t, err, "creating envoy log directory")

	assert.NoFileExists(t, started, "envoy must not start")
}

func TestPrepareProxyEnvoyLog(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// before is the content of a log file from an earlier run.
		// An empty value means that no file exists.
		before string
	}{
		"new file":      {},
		"existing file": {before: "earlier run\n"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "logs", "envoy.log")

			if tt.before != "" {
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
				require.NoError(t, os.WriteFile(path, []byte(tt.before), 0o600))
			}

			require.NoError(t, prepareProxyEnvoyLog(path))

			got, err := os.ReadFile(path) //nolint:gosec // test fixture path.
			require.NoError(t, err)
			assert.Equal(t, tt.before, string(got))

			info, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		})
	}
}

func TestPrepareProxyEnvoyLogError(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// setup creates the fixture in dir and returns the path of
		// the log file.
		setup func(t *testing.T, dir string) string
		err   string
	}{
		"directory is a regular file": {
			setup: func(t *testing.T, dir string) string {
				t.Helper()

				require.NoError(t, os.WriteFile(filepath.Join(dir, "blocker"), nil, 0o600))

				return filepath.Join(dir, "blocker", "envoy.log")
			},
			err: "creating envoy log directory",
		},
		"path is a directory": {
			setup: func(t *testing.T, dir string) string {
				t.Helper()

				path := filepath.Join(dir, "envoy.log")
				require.NoError(t, os.Mkdir(path, 0o755))

				return path
			},
			err: "creating envoy log file",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := tt.setup(t, t.TempDir())

			require.ErrorContains(t, prepareProxyEnvoyLog(path), tt.err)
		})
	}
}

// proxyHelperDirEnv names the variable that makes [TestProxyHelper]
// run [Proxy]. Its value is the directory of the policy of that proxy.
const proxyHelperDirEnv = "TERRARIUM_TEST_PROXY_HELPER_DIR"

// TestProxyEnvoyParentDeath checks that Envoy does not outlive a proxy
// that a signal kills without a shutdown. Envoy runs outside the
// process group of the proxy, so a signal to the group of the proxy
// does not reach it. A helper process runs [Proxy] with the stub envoy,
// and the test kills the helper with SIGKILL.
func TestProxyEnvoyParentDeath(t *testing.T) {
	t.Parallel()

	binDir := t.TempDir()
	stub, started, _ := stubEnvoyScript(binDir)
	require.NoError(t, os.WriteFile(filepath.Join(binDir, envoyCommand), []byte(stub), 0o755))

	helper := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestProxyHelper$")
	helper.Env = append(os.Environ(),
		proxyHelperDirEnv+"="+t.TempDir(),
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
	)

	require.NoError(t, helper.Start())

	requireStubStarted(t, started)

	pid := stubPID(t, started)

	// A stub that the death of the helper does not kill runs on
	// after the test. The error is ESRCH when the stub has exited.
	t.Cleanup(func() {
		syscall.Kill(pid, syscall.SIGKILL) //nolint:errcheck,gosec // see comment above.
	})

	require.NoError(t, helper.Process.Signal(syscall.SIGKILL))

	err := helper.Wait()

	var exitErr *exec.ExitError

	require.ErrorAs(t, err, &exitErr)

	assert.Eventually(t, func() bool {
		return processEnded(pid)
	}, 5*time.Second, 10*time.Millisecond, "envoy must not outlive the proxy")
}

// TestProxyHelper runs [Proxy] with the envoy on PATH until a signal
// stops or kills its process. [TestProxyEnvoyParentDeath],
// [TestProxyEnvoyOutputPipes], and [TestProxyHangup] start it in a
// process of their own. It skips in every other run of the tests.
func TestProxyHelper(t *testing.T) {
	t.Parallel()

	dir := os.Getenv(proxyHelperDirEnv)
	if dir == "" {
		t.Skip("runs only in the helper process of another test")
	}

	usr := stubProxyUser(t, dir, "egress: []\n")

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	// The stub never listens, so Proxy waits for the listener until
	// a signal reaches this process.
	err := Proxy(t.Context(), usr, noManagedEnvoy(), opts)
	require.NoError(t, err)
}

// proxyReadyHelperDirEnv names the variable that makes
// [TestProxyReadyHelper] run [Proxy]. Its value is the directory of
// the files of that proxy.
const proxyReadyHelperDirEnv = "TERRARIUM_TEST_PROXY_READY_HELPER_DIR"

// The names of the files of [TestProxyReadyHelper] in its directory.
const (
	// proxyReadyHelperBinDir is the directory of the stub envoy and
	// of the files that the stub writes.
	proxyReadyHelperBinDir = "bin"
	// proxyReadyHelperReadyFile is the ready file of the proxy.
	proxyReadyHelperReadyFile = "ready"
	// proxyReadyHelperSocket is the access log socket of the proxy.
	proxyReadyHelperSocket = "accesslog.sock"
)

// TestProxyDeathFiles checks which files outlive a proxy that a signal
// kills without a shutdown. A helper process runs a proxy that is
// ready and that records stats. The proxy has therefore created its
// ready file and its access log socket. The test kills the helper
// with SIGKILL.
//
// With a guard, the guard process must remove both files. Without one,
// no process acts on the death of the proxy, and both files stay. See
// [guardProxyFile].
func TestProxyDeathFiles(t *testing.T) {
	t.Parallel()

	// The path of the socket must fit in a Unix socket address.
	dir := shortTempDir(t)
	binDir := filepath.Join(dir, proxyReadyHelperBinDir)

	require.NoError(t, os.Mkdir(binDir, 0o755))

	stub, started, _ := stubEnvoyScript(binDir)
	require.NoError(t, os.WriteFile(filepath.Join(binDir, envoyCommand), []byte(stub), 0o755))

	helper := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestProxyReadyHelper$")

	helper.Env = append(os.Environ(),
		proxyReadyHelperDirEnv+"="+dir,
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
	)

	require.NoError(t, helper.Start())

	readyFile := filepath.Join(dir, proxyReadyHelperReadyFile)
	socket := filepath.Join(dir, proxyReadyHelperSocket)

	// The proxy opens the socket before it creates the ready file.
	requireReadyFile(t, readyFile)
	require.FileExists(t, socket)

	pid := stubPID(t, started)

	// A stub that the death of the helper does not kill runs on
	// after the test. The error is ESRCH when the stub has exited.
	t.Cleanup(func() {
		syscall.Kill(pid, syscall.SIGKILL) //nolint:errcheck,gosec // see comment above.
	})

	require.NoError(t, helper.Process.Signal(syscall.SIGKILL))

	err := helper.Wait()

	var exitErr *exec.ExitError

	require.ErrorAs(t, err, &exitErr)

	assert.Eventually(t, func() bool {
		return processEnded(pid)
	}, 5*time.Second, 10*time.Millisecond, "envoy must not outlive the proxy")

	if !proxyEnvoyGuarded {
		assert.FileExists(t, readyFile, "no process removes the ready file of a dead proxy without a guard")
		assert.FileExists(t, socket, "no process removes the socket of a dead proxy without a guard")

		return
	}

	assert.Eventually(t, func() bool {
		_, readyErr := os.Lstat(readyFile)
		_, socketErr := os.Lstat(socket)

		return errors.Is(readyErr, os.ErrNotExist) && errors.Is(socketErr, os.ErrNotExist)
	}, 5*time.Second, 10*time.Millisecond, "the guard must remove the ready file and the access log socket")
}

// TestProxyReadyHelper runs [Proxy] with the envoy on PATH and answers
// the probe of that proxy. The proxy records stats, so it opens its
// access log socket and then creates its ready file.
// [TestProxyDeathFiles] starts the helper in a process of its own and
// kills it. The helper skips in every other run of the tests.
func TestProxyReadyHelper(t *testing.T) {
	t.Parallel()

	dir := os.Getenv(proxyReadyHelperDirEnv)
	if dir == "" {
		t.Skip("runs only in the helper process of another test")
	}

	// The test that started this process wrote the stub.
	_, started, _ := stubEnvoyScript(filepath.Join(dir, proxyReadyHelperBinDir))

	policy := "stats:\n" +
		"  enabled: true\n" +
		"  path: " + filepath.Join(dir, "stats.db") + "\n" +
		"  socket: " + filepath.Join(dir, proxyReadyHelperSocket) + "\n" +
		"egress: []\n"

	usr := stubProxyUser(t, dir, policy)
	usr.ReadyFile = filepath.Join(dir, proxyReadyHelperReadyFile)

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	errCh := make(chan error, 1)

	go func() {
		errCh <- Proxy(t.Context(), usr, noManagedEnvoy(), opts)
	}()

	// The stub never listens, so the helper answers the probe.
	requireStubStarted(t, started)
	serveProxyProbe(t, started, usr, opts)

	// The test kills this process before the proxy returns.
	require.NoError(t, <-errCh)
}

// TestGuardProxyFile checks that [guardProxyFile] names its path to
// the guard, and that it does nothing without a guard. It also checks
// that the function logs the error of a guard that cannot take the
// path. A pipe of the test stands for the guard pipe.
//
//nolint:paralleltest // replaces the default logger.
func TestGuardProxyFile(t *testing.T) {
	logs := captureLogs(t)

	const path = "/run/terrarium/ready"

	guardProxyFile(t.Context(), nil, path)

	r, w, err := os.Pipe()
	require.NoError(t, err)

	guard := &envoyGuard{pipe: w}

	guardProxyFile(t.Context(), guard, path)
	require.NoError(t, w.Close())

	got, err := io.ReadAll(r)
	require.NoError(t, err)
	require.NoError(t, r.Close())

	assert.Equal(t, path+"\x00", string(got))
	assert.Empty(t, logs.String())

	// The test closed the write end of the pipe, so the write fails.
	guardProxyFile(t.Context(), guard, path)

	assert.Contains(t, logs.String(), "file stays when the proxy dies without a shutdown")
	assert.Contains(t, logs.String(), "path="+path)
}
