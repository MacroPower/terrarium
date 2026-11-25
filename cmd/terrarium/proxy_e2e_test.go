package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/accesslog"
	"go.jacobcolvin.com/terrarium/certs"
	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/dnstest"
	"go.jacobcolvin.com/terrarium/envoy"
	"go.jacobcolvin.com/terrarium/eventstore"
	"go.jacobcolvin.com/terrarium/internal/re2"
)

// requireEnvoy skips the test when no envoy binary is on PATH.
func requireEnvoy(t *testing.T) {
	t.Helper()

	_, err := exec.LookPath("envoy")
	if err != nil {
		t.Skip("envoy binary not on PATH")
	}
}

// requireUDPLoopback skips the test when UDP datagrams do not flow
// over loopback (some sandboxes drop them), since Envoy's c-ares
// resolver queries the test DNS server over UDP.
func requireUDPLoopback(t *testing.T) {
	t.Helper()

	addr := dnstest.StartServer(t, "127.0.0.1")

	m := new(dns.Msg)
	m.SetQuestion("probe.example.", dns.TypeA)

	c := &dns.Client{Timeout: 2 * time.Second}

	_, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Skipf("UDP loopback unavailable: %v", err)
	}
}

// e2eCerts generates a CA and per-domain leaves in a temp dir and
// returns the CA path plus a TLS config serving the leaves by SNI.
func e2eCerts(t *testing.T, domains ...string) (string, *tls.Config) {
	t.Helper()

	caDir := t.TempDir()
	leafDir := t.TempDir()

	caPath, _, err := certs.GenerateCA(caDir)
	require.NoError(t, err)

	tlsCerts := make([]tls.Certificate, 0, len(domains))

	for _, d := range domains {
		require.NoError(t, certs.GenerateLeaf(caDir, leafDir, d))

		cert, err := tls.LoadX509KeyPair(
			filepath.Join(leafDir, d, "cert.pem"),
			filepath.Join(leafDir, d, "key.pem"),
		)
		require.NoError(t, err)

		tlsCerts = append(tlsCerts, cert)
	}

	return caPath, &tls.Config{Certificates: tlsCerts, MinVersion: tls.VersionTLS12}
}

// fixedBodyHandler answers each request with body.
func fixedBodyHandler(t *testing.T, body string) http.Handler {
	t.Helper()

	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, err := io.WriteString(w, body)
		if err != nil {
			t.Logf("upstream write: %v", err)
		}
	})
}

// startTLSServer serves a fixed body over TLS on addr using cfg,
// failing the test if the port is taken.
func startTLSServer(t *testing.T, addr string, cfg *tls.Config, body string) {
	t.Helper()

	startTLSHandlerServer(t, addr, cfg, fixedBodyHandler(t, body))
}

// startTLSHandlerServer serves handler over TLS on addr using cfg
// until the test ends. The test fails when another process holds the
// port.
func startTLSHandlerServer(t *testing.T, addr string, cfg *tls.Config, handler http.Handler) {
	t.Helper()

	lc := net.ListenConfig{}

	ln, err := lc.Listen(t.Context(), "tcp", addr)
	require.NoError(t, err)

	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}

	go func() {
		serveErr := srv.Serve(tls.NewListener(ln, cfg))
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			t.Logf("upstream serve: %v", serveErr)
		}
	}()

	t.Cleanup(func() {
		assert.NoError(t, srv.Close())
	})
}

// startProxy writes the policy, runs [Proxy] in the background on a
// fresh port, waits for readiness, and returns the proxy URL and the
// user state (for the generated MITM CA). Each setOpts function edits
// the proxy options before the proxy starts. The proxy stops when the
// test ends.
func startProxy(
	t *testing.T, policy, resolverAddr string, setOpts ...func(*proxyOptions),
) (*url.URL, *config.User) {
	t.Helper()

	proxyURL, usr, _ := startStoppableProxy(t, policy, resolverAddr, setOpts...)

	return proxyURL, usr
}

// startStoppableProxy starts a proxy as [startProxy] does. It also
// returns a function that stops the proxy and waits until [Proxy] has
// returned. The test fails when [Proxy] returns an error.
func startStoppableProxy(
	t *testing.T, policy, resolverAddr string, setOpts ...func(*proxyOptions),
) (*url.URL, *config.User, func()) {
	t.Helper()

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	require.NoError(t, os.WriteFile(policyPath, []byte(policy), 0o644))

	usr := &config.User{
		ConfigPath:      policyPath,
		CADir:           filepath.Join(dir, "ca"),
		CertsDir:        filepath.Join(dir, "certs"),
		EnvoyConfigPath: filepath.Join(dir, "envoy.yaml"),
		ReadyFile:       filepath.Join(dir, "ready"),
	}

	port := freePort(t)

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: "127.0.0.1",
		httpPort:    port,
	}
	if resolverAddr != "" {
		opts.resolvers = []string{resolverAddr}
	}

	for _, set := range setOpts {
		set(&opts)
	}

	// context.Background, not t.Context: t.Context is canceled before
	// cleanup functions run, which would race the proxy's graceful
	// SIGTERM drain registered below. The explicit cancel owns the
	// proxy's lifetime.
	//nolint:usetesting // see comment above.
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	returned := make(chan struct{})

	go func() {
		errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)

		close(returned)
	}()

	t.Cleanup(func() {
		cancel()

		select {
		case err := <-errCh:
			assert.NoError(t, err)
		case <-time.After(15 * time.Second):
			t.Error("proxy did not shut down")
		}
	})

	// The cleanup of the test reads the result of the proxy, so stop
	// only waits for the proxy to return.
	stop := func() {
		t.Helper()

		cancel()

		select {
		case <-returned:
		case <-time.After(15 * time.Second):
			t.Fatal("proxy did not shut down")
		}
	}

	// The proxy creates the ready file after its own Envoy answers on
	// the listen address and after it opens the access log socket.
	requireReadyFile(t, usr.ReadyFile)

	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	require.NoError(t, err)

	// Envoy can still reset early requests while its workers start.
	// Send requests until a response with any status comes back, so
	// that the tests do not race the workers.
	waitProxyReady(t, proxyURL)

	return proxyURL, usr, stop
}

// waitProxyReady polls the proxy with a plain HTTP request until Envoy
// responds at the HTTP layer (any status), tolerating the connection
// resets Envoy emits before its workers finish warming up.
func waitProxyReady(t *testing.T, proxyURL *url.URL) {
	t.Helper()

	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	deadline := time.Now().Add(15 * time.Second)

	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(
			t.Context(), http.MethodGet, "http://proxy-readiness.invalid/", http.NoBody)
		require.NoError(t, err)

		resp, err := client.Do(req)
		if err == nil {
			assert.NoError(t, resp.Body.Close())

			return
		}

		time.Sleep(100 * time.Millisecond)
	}

	t.Fatal("proxy did not become ready")
}

// proxyClient returns an HTTP client routed through proxyURL that
// trusts roots for upstream TLS.
func proxyClient(t *testing.T, proxyURL *url.URL, roots *x509.CertPool) *http.Client {
	t.Helper()

	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

// loadPool reads a PEM file into a cert pool.
func loadPool(t *testing.T, path string) *x509.CertPool {
	t.Helper()

	pem, err := os.ReadFile(path) //nolint:gosec // test fixture path.
	require.NoError(t, err)

	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(pem))

	return pool
}

// getStatus performs a GET through client and returns the status
// code, requiring transport success.
func getStatus(t *testing.T, client *http.Client, rawURL string) int {
	t.Helper()

	resp, err := client.Get(rawURL) //nolint:noctx // test client has a timeout.
	require.NoError(t, err)

	defer func() {
		assert.NoError(t, resp.Body.Close())
	}()

	return resp.StatusCode
}

//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EPassthrough(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	caPath, tlsCfg := e2eCerts(t, "test.example", "sub.wild.example")
	startTLSServer(t, "127.0.0.1:18443", tlsCfg, "hello from upstream")

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"      - matchPattern: '*.wild.example'\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"18443\"\n"

	proxyURL, _ := startProxy(t, policy, dnsAddr)
	client := proxyClient(t, proxyURL, loadPool(t, caPath))

	t.Run("allowed exact FQDN", func(t *testing.T) {
		assert.Equal(t, http.StatusOK,
			getStatus(t, client, "https://test.example:18443/"))
	})

	t.Run("allowed wildcard FQDN", func(t *testing.T) {
		assert.Equal(t, http.StatusOK,
			getStatus(t, client, "https://sub.wild.example:18443/"))
	})

	// The Go client keeps the trailing dot in the CONNECT authority
	// and removes it from the SNI.
	t.Run("allowed exact FQDN with a trailing dot", func(t *testing.T) {
		assert.Equal(t, http.StatusOK,
			getStatus(t, client, "https://test.example.:18443/"))
	})

	t.Run("allowed wildcard FQDN with a trailing dot", func(t *testing.T) {
		assert.Equal(t, http.StatusOK,
			getStatus(t, client, "https://sub.wild.example.:18443/"))
	})

	t.Run("denied domain with a trailing dot gets 403 at CONNECT", func(t *testing.T) {
		_, err := client.Get("https://denied.example.:18443/") //nolint:noctx,bodyclose // error expected.
		require.ErrorContains(t, err, "Forbidden")
	})

	t.Run("wildcard depth enforced", func(t *testing.T) {
		// a.b.wild.example has one label more than the single-label *
		// allows. The front listener opens the tunnel, and the internal
		// TLS listener closes it during the TLS handshake, so the
		// client gets no HTTP status.
		_, err := client.Get("https://a.b.wild.example:18443/") //nolint:noctx,bodyclose // error expected.
		require.Error(t, err)
	})

	t.Run("denied domain gets 403 at CONNECT", func(t *testing.T) {
		_, err := client.Get("https://denied.example:18443/") //nolint:noctx,bodyclose // error expected.
		require.ErrorContains(t, err, "Forbidden")
	})

	t.Run("denied port gets 403 at CONNECT", func(t *testing.T) {
		_, err := client.Get("https://test.example:19999/") //nolint:noctx,bodyclose // error expected.
		require.ErrorContains(t, err, "Forbidden")
	})

	t.Run("plain HTTP denied without port 80 rules", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden,
			getStatus(t, client, "http://test.example/"))
	})

	t.Run("HTTP/1.0 CONNECT to an allowed FQDN opens the tunnel", func(t *testing.T) {
		tunnel := connectHTTP10(t, proxyURL, "test.example:18443")

		conn := tls.Client(tunnel, &tls.Config{
			ServerName: "test.example",
			RootCAs:    loadPool(t, caPath),
			MinVersion: tls.VersionTLS12,
		})

		_, err := io.WriteString(conn,
			"GET / HTTP/1.1\r\nHost: test.example:18443\r\nConnection: close\r\n\r\n")
		require.NoError(t, err)

		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)

		defer func() {
			assert.NoError(t, resp.Body.Close())
		}()

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "hello from upstream", string(body))
	})

	t.Run("HTTP/1.0 CONNECT to a denied domain gets 403", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden,
			rawRequestStatus(t, proxyURL, "CONNECT denied.example:18443 HTTP/1.0\r\n\r\n"))
	})

	t.Run("plain HTTP/1.0 to a denied domain gets 403", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden,
			rawRequestStatus(t, proxyURL, "GET http://denied.example/ HTTP/1.0\r\n\r\n"))
	})

	t.Run("HTTP/1.0 request without an authority gets 400", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest,
			rawRequestStatus(t, proxyURL, "GET / HTTP/1.0\r\n\r\n"))
	})
}

// startCountingListener starts a TCP listener on addr that accepts
// each connection and closes it. The function that it returns reports
// the number of connections that the listener accepted. The listener
// closes when the test ends.
func startCountingListener(t *testing.T, addr string) func() int64 {
	t.Helper()

	lc := net.ListenConfig{}

	ln, err := lc.Listen(t.Context(), "tcp", addr)
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, ln.Close())
	})

	var accepted atomic.Int64

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}

			accepted.Add(1)

			closeErr := conn.Close()
			if closeErr != nil {
				t.Logf("upstream close: %v", closeErr)
			}
		}
	}()

	return accepted.Load
}

// startRecordingDNS starts a DNS server that answers each query with
// one A record for 127.0.0.1, as the server of [dnstest.StartServer]
// does. It returns the address of the server and a function that
// reports whether the server received a query for name. The name has
// no trailing dot.
func startRecordingDNS(t *testing.T) (string, func(name string) bool) {
	t.Helper()

	pc, tcpLn, port := dnstest.Listen(t)

	var (
		mu      sync.Mutex
		queried = make(map[string]bool)
	)

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		name := r.Question[0].Name

		mu.Lock()

		queried[strings.ToLower(strings.TrimSuffix(name, "."))] = true
		mu.Unlock()

		resp := new(dns.Msg)
		resp.SetReply(r)

		if r.Question[0].Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.IPv4(127, 0, 0, 1),
			})
		}

		assert.NoError(t, w.WriteMsg(resp))
	})

	for _, srv := range []*dns.Server{
		{PacketConn: pc, Handler: handler},
		{Listener: tcpLn, Handler: handler},
	} {
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }

		go func() {
			serveErr := srv.ActivateAndServe()
			if serveErr != nil {
				t.Logf("recording dns server: %v", serveErr)
			}
		}()

		<-ready

		t.Cleanup(func() {
			assert.NoError(t, srv.Shutdown())
		})
	}

	return fmt.Sprintf("127.0.0.1:%d", port), func(name string) bool {
		mu.Lock()
		defer mu.Unlock()

		return queried[name]
	}
}

// TestProxyE2EDeniedServerNameUpstream checks that the proxy denies a
// tunnel whose server name a wildcard rule does not allow before it
// resolves the name and before it connects to the upstream. The rule
// "*.wild.example" allows one label before "wild.example". The front
// listener opens a tunnel for each authority that ends in
// ".wild.example", and the internal TLS listener then applies the rule
// to the server name.
//
//nolint:paralleltest // e2e tests set env and run envoy subprocesses.
func TestProxyE2EDeniedServerNameUpstream(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	t.Setenv("XDG_RUNTIME_DIR", shortTempDir(t))

	port := strconv.Itoa(freePort(t))
	accepted := startCountingListener(t, "127.0.0.1:"+port)
	dnsAddr, queried := startRecordingDNS(t)
	dbPath := filepath.Join(t.TempDir(), "stats.db")

	policy := "stats:\n" +
		"  enabled: true\n" +
		"  path: " + dbPath + "\n" +
		"  flushIntervalMs: 100\n" +
		"egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchPattern: '*.wild.example'\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"" + port + "\"\n"

	proxyURL, _ := startProxy(t, policy, dnsAddr)

	// handshake starts a TLS handshake with serverName inside a tunnel
	// to the same name. The handshake fails for every name, because the
	// upstream closes each connection.
	handshake := func(serverName string) {
		conn := tls.Client(connectHTTP10(t, proxyURL, serverName+":"+port), &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		})
		require.Error(t, conn.HandshakeContext(t.Context()))
	}

	// events returns the Envoy events of domain in the stats DB.
	events := func(domain string) []eventstore.StoredEvent {
		r, err := eventstore.OpenReader(t.Context(), dbPath)
		if err != nil {
			return nil
		}

		defer func() { assert.NoError(t, r.Close()) }()

		page, err := r.Events(t.Context(), eventstore.EventsQuery{
			Filter: eventstore.Filter{Source: eventstore.SourceEnvoy, Domain: domain},
			Limit:  -1,
		})
		if err != nil {
			return nil
		}

		return page.Events
	}

	const (
		denied  = "a.b.wild.example"
		allowed = "sub.wild.example"
	)

	handshake(denied)

	// Envoy records the connection when the connection closes, which
	// is after each filter of its chain ran.
	require.Eventually(t, func() bool {
		return len(events(denied)) > 0
	}, 15*time.Second, 100*time.Millisecond)

	got := events(denied)
	require.Len(t, got, 1)
	assert.Equal(t, eventstore.DecisionDeny, got[0].Decision)
	assert.Equal(t, eventstore.ProtocolTCP, got[0].Protocol)
	assert.False(t, got[0].DstIP.IsValid(), "the deny event must not hold the address of an upstream")

	assert.False(t, queried(denied), "the proxy must not resolve a denied server name")
	assert.Zero(t, accepted(), "the proxy must not connect to the upstream of a denied server name")

	// A server name that the rule allows shows that the resolver and
	// the listener observe the proxy.
	handshake(allowed)

	require.Eventually(t, func() bool {
		return accepted() == 1
	}, 15*time.Second, 100*time.Millisecond)

	assert.True(t, queried(allowed))
	assert.False(t, queried(denied))
}

//nolint:paralleltest // e2e tests bind fixed ports, set env, and run envoy subprocesses.
func TestProxyE2EMITM(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The MITM upstream connects on the TLS default port; binding 443
	// needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start (macOS allows it unprivileged).
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:443")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:443: %v", err)
	}

	require.NoError(t, probe.Close())

	caPath, tlsCfg := e2eCerts(t, "test.example", "plain.example")
	// The upstream of the decrypted requests answers the path
	// /allowed/host with the Host header that it received.
	mitmMux := http.NewServeMux()
	mitmMux.Handle("/", fixedBodyHandler(t, "mitm upstream"))
	mitmMux.Handle("/allowed/host", headerEchoHandler(t, "Host"))

	startTLSHandlerServer(t, "127.0.0.1:443", tlsCfg, mitmMux)
	startTLSServer(t, "127.0.0.1:18444", tlsCfg, "tunneled upstream")

	// The proxy validates its re-encrypted upstream connection against
	// the system bundle; point it at the test CA.
	t.Setenv("SSL_CERT_FILE", caPath)

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"443\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /allowed.*\n" +
		"  - toFQDNs:\n" +
		"      - matchName: plain.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"18444\"\n"

	bundlePath := filepath.Join(t.TempDir(), "bundle.pem")

	proxyURL, usr := startProxy(t, policy, dnsAddr, func(o *proxyOptions) {
		o.caBundleOut = bundlePath
	})

	// The client sees the proxy's MITM leaf, so it must trust the
	// generated terrarium CA, not the upstream's.
	client := proxyClient(t, proxyURL, loadPool(t, filepath.Join(usr.CADir, "ca.pem")))

	t.Run("allowed path", func(t *testing.T) {
		assert.Equal(t, http.StatusOK,
			getStatus(t, client, "https://test.example/allowed"))
	})

	t.Run("denied path", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden,
			getStatus(t, client, "https://test.example/forbidden"))
	})

	// The Go client keeps the trailing dot in the CONNECT authority
	// and in the Host header, and removes it from the SNI.
	t.Run("allowed path with a trailing dot on the host", func(t *testing.T) {
		assert.Equal(t, http.StatusOK,
			getStatus(t, client, "https://test.example./allowed"))
	})

	t.Run("denied path with a trailing dot on the host", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden,
			getStatus(t, client, "https://test.example./forbidden"))
	})

	// The proxy removes the trailing dot from the Host header of a
	// decrypted request, and it does not add the port of the upstream.
	hostTests := map[string]string{
		"upstream receives the Host header of the client":            "https://test.example/allowed/host",
		"upstream receives the Host header without the trailing dot": "https://test.example./allowed/host",
	}

	for name, rawURL := range hostTests {
		t.Run(name, func(t *testing.T) {
			resp, err := client.Get(rawURL) //nolint:noctx // test client has a timeout.
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, resp.Body.Close())
			}()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
			assert.Equal(t, "Host=test.example\n", string(body))
		})
	}

	// The proxy applies the L7 rules to an HTTP/1.0 request inside the
	// TLS session as it does to an HTTP/1.1 request. Without a Host
	// header, the proxy has no host to match against the rules.
	http10Tests := map[string]struct {
		request string
		want    int
	}{
		"HTTP/1.0 request for an allowed path": {
			request: "GET /allowed HTTP/1.0\r\nHost: test.example\r\n\r\n",
			want:    http.StatusOK,
		},
		"HTTP/1.0 request for a denied path gets 403": {
			request: "GET /forbidden HTTP/1.0\r\nHost: test.example\r\n\r\n",
			want:    http.StatusForbidden,
		},
		"HTTP/1.0 request without a Host header gets 400": {
			request: "GET /allowed HTTP/1.0\r\n\r\n",
			want:    http.StatusBadRequest,
		},
	}

	for name, tc := range http10Tests {
		t.Run(name, func(t *testing.T) {
			conn := tls.Client(connectHTTP10(t, proxyURL, "test.example:443"), &tls.Config{
				ServerName: "test.example",
				RootCAs:    loadPool(t, filepath.Join(usr.CADir, "ca.pem")),
				MinVersion: tls.VersionTLS12,
			})

			status, body := rawRoundTrip(t, conn, tc.request)
			require.Equal(t, tc.want, status)

			if tc.want == http.StatusOK {
				assert.Equal(t, "mitm upstream", body)
			}
		})
	}

	// A client that trusts only the exported bundle verifies both the
	// MITM leaf and the upstream certificate of a tunneled host.
	bundleClient := proxyClient(t, proxyURL, loadPool(t, bundlePath))

	t.Run("bundle trusts the MITM leaf", func(t *testing.T) {
		assert.Equal(t, http.StatusOK,
			getStatus(t, bundleClient, "https://test.example/allowed"))
	})

	t.Run("bundle trusts tunneled hosts", func(t *testing.T) {
		assert.Equal(t, http.StatusOK,
			getStatus(t, bundleClient, "https://plain.example:18444/"))
	})
}

// TestProxyE2EMITMPort checks that the proxy sends a decrypted request
// to the port of the CONNECT request, for an HTTP rule on TLS ports
// other than 443. It also checks that the upstream receives that port
// in the Host header.
//
//nolint:paralleltest // e2e tests bind fixed ports, set env, and run envoy subprocesses.
func TestProxyE2EMITMPort(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	caPath, tlsCfg := e2eCerts(t, "test.example")

	// Each upstream answers the path /allowed/host with its name and
	// the Host header that it received, and every other path with its
	// name.
	upstream := func(name string) http.Handler {
		mux := http.NewServeMux()
		mux.Handle("/", fixedBodyHandler(t, name))
		mux.HandleFunc("/allowed/host", func(w http.ResponseWriter, r *http.Request) {
			_, err := io.WriteString(w, name+" Host="+r.Host)
			if err != nil {
				t.Logf("upstream write: %v", err)
			}
		})

		return mux
	}

	startTLSHandlerServer(t, "127.0.0.1:18445", tlsCfg, upstream("upstream 18445"))
	startTLSHandlerServer(t, "127.0.0.1:18446", tlsCfg, upstream("upstream 18446"))

	// The proxy validates its re-encrypted upstream connection against
	// the system bundle, so point the bundle at the test CA.
	t.Setenv("SSL_CERT_FILE", caPath)

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"18445\"\n" +
		"            protocol: TCP\n" +
		"          - port: \"18446\"\n" +
		"            protocol: TCP\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /allowed.*\n"

	proxyURL, usr := startProxy(t, policy, dnsAddr)
	client := proxyClient(t, proxyURL, loadPool(t, filepath.Join(usr.CADir, "ca.pem")))

	// Both ports serve one host, so each request reaches its upstream
	// only when the proxy keeps the port of the request.
	allowedTests := map[string]struct {
		url  string
		want string
	}{
		"allowed path on the first port": {
			url:  "https://test.example:18445/allowed",
			want: "upstream 18445",
		},
		"allowed path on the second port": {
			url:  "https://test.example:18446/allowed",
			want: "upstream 18446",
		},
	}

	for name, tc := range allowedTests {
		t.Run(name, func(t *testing.T) {
			resp, err := client.Get(tc.url) //nolint:noctx // test client has a timeout.
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, resp.Body.Close())
			}()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
			assert.Equal(t, tc.want, string(body))
		})
	}

	t.Run("denied path", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden,
			getStatus(t, client, "https://test.example:18445/forbidden"))
	})

	// The Go client sends the port of the URL in the Host header,
	// because the port is not the default port of the scheme.
	hostTests := map[string]struct {
		url  string
		want string
	}{
		"upstream of the first port receives the Host header of the client": {
			url:  "https://test.example:18445/allowed/host",
			want: "upstream 18445 Host=test.example:18445",
		},
		"upstream of the second port receives the Host header of the client": {
			url:  "https://test.example:18446/allowed/host",
			want: "upstream 18446 Host=test.example:18446",
		},
		"upstream receives the Host header without the trailing dot": {
			url:  "https://test.example.:18445/allowed/host",
			want: "upstream 18445 Host=test.example:18445",
		},
	}

	for name, tc := range hostTests {
		t.Run(name, func(t *testing.T) {
			resp, err := client.Get(tc.url) //nolint:noctx // test client has a timeout.
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, resp.Body.Close())
			}()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
			assert.Equal(t, tc.want, string(body))
		})
	}

	// The port in the Host header of the client selects neither the
	// upstream nor the port that the upstream receives. Each request
	// goes through a tunnel to port 18445.
	rawHostTests := map[string]string{
		"Host header without a port":           "test.example",
		"Host header with the port of the URL": "test.example:18445",
		"Host header with another rule's port": "test.example:18446",
		"Host header with a port of no rule":   "test.example:18999",
	}

	for name, host := range rawHostTests {
		t.Run(name, func(t *testing.T) {
			conn := tls.Client(connectHTTP10(t, proxyURL, "test.example:18445"), &tls.Config{
				ServerName: "test.example",
				RootCAs:    loadPool(t, filepath.Join(usr.CADir, "ca.pem")),
				MinVersion: tls.VersionTLS12,
			})

			status, body := rawRoundTrip(t, conn,
				"GET /allowed/host HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, "upstream 18445 Host=test.example:18445", body)
		})
	}
}

// startHeaderEchoServer serves plain HTTP on addr. The body of each
// response holds one line for each name in names, as "name=values".
// The values are the values of that request header, joined with
// commas in the order that the server received them. The Go server
// moves the Host header out of the header map, so the value for the
// name "Host" is the host of the request.
func startHeaderEchoServer(t *testing.T, addr string, names ...string) {
	t.Helper()

	startHTTPServer(t, addr, headerEchoHandler(t, names...))
}

// headerEchoHandler answers each request with the body that
// [startHeaderEchoServer] describes.
func headerEchoHandler(t *testing.T, names ...string) http.Handler {
	t.Helper()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body strings.Builder

		for _, name := range names {
			values := r.Header.Values(name)
			if http.CanonicalHeaderKey(name) == "Host" {
				values = []string{r.Host}
			}

			fmt.Fprintf(&body, "%s=%s\n", name, strings.Join(values, ","))
		}

		_, err := io.WriteString(w, body.String())
		if err != nil {
			t.Logf("upstream write: %v", err)
		}
	})
}

// startHeaderListServer serves plain HTTP on addr. The body of each
// response holds one line for each name in names, as "name=values".
// The values are the Go syntax of the list of values of that request
// header. A header with an empty value gives `[""]`, and a missing
// header gives `[]`.
func startHeaderListServer(t *testing.T, addr string, names ...string) {
	t.Helper()

	startHTTPServer(t, addr, headerListHandler(t, names...))
}

// headerListHandler answers each request with the body that
// [startHeaderListServer] describes.
func headerListHandler(t *testing.T, names ...string) http.Handler {
	t.Helper()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body strings.Builder

		for _, name := range names {
			fmt.Fprintf(&body, "%s=%q\n", name, r.Header.Values(name))
		}

		_, err := io.WriteString(w, body.String())
		if err != nil {
			t.Logf("upstream write: %v", err)
		}
	})
}

// startHTTPServer serves plain HTTP on addr with handler until the
// test ends.
func startHTTPServer(t *testing.T, addr string, handler http.Handler) {
	t.Helper()

	lc := net.ListenConfig{}

	ln, err := lc.Listen(t.Context(), "tcp", addr)
	require.NoError(t, err)

	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}

	go func() {
		serveErr := srv.Serve(ln)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			t.Logf("upstream serve: %v", serveErr)
		}
	}()

	t.Cleanup(func() {
		assert.NoError(t, srv.Close())
	})
}

// TestProxyE2EHeaderMismatchAdd checks the request headers that reach
// the upstream through rules whose headerMatches use the ADD mismatch
// action. The proxy must append the value of the policy to each header
// that does not hold it. It must leave every other header as the
// client sent it. The upstream must receive each value of the policy
// as it is, also a value with a "%". A "%" starts a command in an
// Envoy format string.
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EHeaderMismatchAdd(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy forwards plain HTTP to port 80 only. Binding port 80
	// needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start.
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	startHeaderEchoServer(t, "127.0.0.1:80", "X-One", "X-Two", "X-Rep")

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /add\n" +
		"              headerMatches:\n" +
		"                - name: X-One\n" +
		"                  mismatch: ADD\n" +
		"                  value: one\n" +
		"            - path: /two\n" +
		"              headerMatches:\n" +
		"                - name: X-One\n" +
		"                  mismatch: ADD\n" +
		"                  value: one\n" +
		"                - name: X-Two\n" +
		"                  mismatch: ADD\n" +
		"                  value: two\n" +
		"            - path: /mixed\n" +
		"              headerMatches:\n" +
		"                - name: X-One\n" +
		"                  mismatch: ADD\n" +
		"                  value: one\n" +
		"                - name: X-Rep\n" +
		"                  mismatch: REPLACE\n" +
		"                  value: rep\n" +
		"            - path: /percent\n" +
		"              headerMatches:\n" +
		"                - name: X-One\n" +
		"                  mismatch: ADD\n" +
		"                  value: \"50%\"\n" +
		"                - name: X-Rep\n" +
		"                  mismatch: REPLACE\n" +
		"                  value: \"%DOWNSTREAM_REMOTE_ADDRESS%\"\n"

	proxyURL, _ := startProxy(t, policy, dnsAddr)
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	tests := map[string]struct {
		path    string
		headers map[string]string
		want    string
	}{
		"missing header gets the value": {
			path: "/add",
			want: "X-One=one\nX-Two=\nX-Rep=\n",
		},
		"matching header stays single": {
			path:    "/add",
			headers: map[string]string{"X-One": "one"},
			want:    "X-One=one\nX-Two=\nX-Rep=\n",
		},
		"header with another value keeps it and gets the value": {
			path:    "/add",
			headers: map[string]string{"X-One": "user"},
			want:    "X-One=user,one\nX-Two=\nX-Rep=\n",
		},
		"two headers both missing": {
			path: "/two",
			want: "X-One=one\nX-Two=two\nX-Rep=\n",
		},
		"two headers both matching": {
			path:    "/two",
			headers: map[string]string{"X-One": "one", "X-Two": "two"},
			want:    "X-One=one\nX-Two=two\nX-Rep=\n",
		},
		"matching header stays single when another header is missing": {
			path:    "/two",
			headers: map[string]string{"X-One": "one"},
			want:    "X-One=one\nX-Two=two\nX-Rep=\n",
		},
		"matching header stays single when another header has another value": {
			path:    "/two",
			headers: map[string]string{"X-One": "user", "X-Two": "two"},
			want:    "X-One=user,one\nX-Two=two\nX-Rep=\n",
		},
		"two headers with other values": {
			path:    "/two",
			headers: map[string]string{"X-One": "user", "X-Two": "user"},
			want:    "X-One=user,one\nX-Two=user,two\nX-Rep=\n",
		},
		"matching header stays single when a REPLACE header mismatches": {
			path:    "/mixed",
			headers: map[string]string{"X-One": "one", "X-Rep": "user"},
			want:    "X-One=one\nX-Two=\nX-Rep=rep\n",
		},
		"ADD and REPLACE headers both mismatch": {
			path:    "/mixed",
			headers: map[string]string{"X-One": "user"},
			want:    "X-One=user,one\nX-Two=\nX-Rep=rep\n",
		},
		"ADD header mismatches and REPLACE header matches": {
			path:    "/mixed",
			headers: map[string]string{"X-Rep": "rep"},
			want:    "X-One=one\nX-Two=\nX-Rep=rep\n",
		},
		"values with a percent sign reach the upstream as they are": {
			path: "/percent",
			want: "X-One=50%\nX-Two=\nX-Rep=%DOWNSTREAM_REMOTE_ADDRESS%\n",
		},
		"headers that hold the values with a percent sign match": {
			path: "/percent",
			headers: map[string]string{
				"X-One": "50%",
				"X-Rep": "%DOWNSTREAM_REMOTE_ADDRESS%",
			},
			want: "X-One=50%\nX-Two=\nX-Rep=%DOWNSTREAM_REMOTE_ADDRESS%\n",
		},
		"header with another value keeps it and gets the value with a percent sign": {
			path:    "/percent",
			headers: map[string]string{"X-One": "user", "X-Rep": "user"},
			want:    "X-One=user,50%\nX-Two=\nX-Rep=%DOWNSTREAM_REMOTE_ADDRESS%\n",
		},
	}

	//nolint:paralleltest // The subtests share the proxy of the parent test.
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(
				t.Context(), http.MethodGet, "http://test.example"+tt.path, http.NoBody)
			require.NoError(t, err)

			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}

			resp, err := client.Do(req)
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, resp.Body.Close())
			}()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
			assert.Equal(t, tt.want, string(body))
		})
	}
}

// TestProxyE2EHeaderMismatchDelete checks the request headers that
// reach the upstream through rules whose headerMatches use the DELETE
// mismatch action with a value. The proxy must remove each DELETE
// header that holds another value. It must keep a DELETE header that
// holds the value of the policy, also when another header of the rule
// mismatches.
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EHeaderMismatchDelete(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy forwards plain HTTP to port 80 only. Binding port 80
	// needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start.
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	startHeaderListServer(t, "127.0.0.1:80", "X-Del", "X-Two", "X-Other")

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /delete\n" +
		"              headerMatches:\n" +
		"                - name: X-Del\n" +
		"                  mismatch: DELETE\n" +
		"                  value: del\n" +
		"            - path: /two\n" +
		"              headerMatches:\n" +
		"                - name: X-Del\n" +
		"                  mismatch: DELETE\n" +
		"                  value: del\n" +
		"                - name: X-Two\n" +
		"                  mismatch: DELETE\n" +
		"                  value: two\n" +
		"            - path: /add\n" +
		"              headerMatches:\n" +
		"                - name: X-Other\n" +
		"                  mismatch: ADD\n" +
		"                  value: other\n" +
		"                - name: X-Del\n" +
		"                  mismatch: DELETE\n" +
		"                  value: del\n" +
		"            - path: /replace\n" +
		"              headerMatches:\n" +
		"                - name: X-Del\n" +
		"                  mismatch: DELETE\n" +
		"                  value: del\n" +
		"                - name: X-Other\n" +
		"                  mismatch: REPLACE\n" +
		"                  value: other\n" +
		"            - path: /log\n" +
		"              headerMatches:\n" +
		"                - name: X-Del\n" +
		"                  mismatch: DELETE\n" +
		"                  value: del\n" +
		"                - name: X-Other\n" +
		"                  mismatch: LOG\n" +
		"                  value: other\n"

	proxyURL, _ := startProxy(t, policy, dnsAddr)
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	tests := map[string]struct {
		path    string
		headers map[string]string
		want    string
	}{
		"missing header stays missing": {
			path: "/delete",
			want: "X-Del=[]\nX-Two=[]\nX-Other=[]\n",
		},
		"matching header stays": {
			path:    "/delete",
			headers: map[string]string{"X-Del": "del"},
			want:    "X-Del=[\"del\"]\nX-Two=[]\nX-Other=[]\n",
		},
		"header with another value goes": {
			path:    "/delete",
			headers: map[string]string{"X-Del": "user"},
			want:    "X-Del=[]\nX-Two=[]\nX-Other=[]\n",
		},
		"two headers both matching": {
			path:    "/two",
			headers: map[string]string{"X-Del": "del", "X-Two": "two"},
			want:    "X-Del=[\"del\"]\nX-Two=[\"two\"]\nX-Other=[]\n",
		},
		"matching header stays when another DELETE header has another value": {
			path:    "/two",
			headers: map[string]string{"X-Del": "del", "X-Two": "user"},
			want:    "X-Del=[\"del\"]\nX-Two=[]\nX-Other=[]\n",
		},
		"two headers with other values": {
			path:    "/two",
			headers: map[string]string{"X-Del": "user", "X-Two": "user"},
			want:    "X-Del=[]\nX-Two=[]\nX-Other=[]\n",
		},
		"matching header stays when an ADD header is missing": {
			path:    "/add",
			headers: map[string]string{"X-Del": "del"},
			want:    "X-Del=[\"del\"]\nX-Two=[]\nX-Other=[\"other\"]\n",
		},
		"matching header stays when an ADD header has another value": {
			path:    "/add",
			headers: map[string]string{"X-Del": "del", "X-Other": "user"},
			want:    "X-Del=[\"del\"]\nX-Two=[]\nX-Other=[\"user\" \"other\"]\n",
		},
		"header with another value goes when an ADD header matches": {
			path:    "/add",
			headers: map[string]string{"X-Del": "user", "X-Other": "other"},
			want:    "X-Del=[]\nX-Two=[]\nX-Other=[\"other\"]\n",
		},
		"DELETE and ADD headers both mismatch": {
			path:    "/add",
			headers: map[string]string{"X-Del": "user", "X-Other": "user"},
			want:    "X-Del=[]\nX-Two=[]\nX-Other=[\"user\" \"other\"]\n",
		},
		"matching header stays when a REPLACE header is missing": {
			path:    "/replace",
			headers: map[string]string{"X-Del": "del"},
			want:    "X-Del=[\"del\"]\nX-Two=[]\nX-Other=[\"other\"]\n",
		},
		"matching header stays when a REPLACE header has another value": {
			path:    "/replace",
			headers: map[string]string{"X-Del": "del", "X-Other": "user"},
			want:    "X-Del=[\"del\"]\nX-Two=[]\nX-Other=[\"other\"]\n",
		},
		"header with another value goes when a REPLACE header matches": {
			path:    "/replace",
			headers: map[string]string{"X-Del": "user", "X-Other": "other"},
			want:    "X-Del=[]\nX-Two=[]\nX-Other=[\"other\"]\n",
		},
		"matching header stays when a LOG header is missing": {
			path:    "/log",
			headers: map[string]string{"X-Del": "del"},
			want:    "X-Del=[\"del\"]\nX-Two=[]\nX-Other=[]\n",
		},
		"header with another value goes when a LOG header mismatches": {
			path:    "/log",
			headers: map[string]string{"X-Del": "user", "X-Other": "user"},
			want:    "X-Del=[]\nX-Two=[]\nX-Other=[\"user\"]\n",
		},
	}

	//nolint:paralleltest // The subtests share the proxy of the parent test.
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(
				t.Context(), http.MethodGet, "http://test.example"+tt.path, http.NoBody)
			require.NoError(t, err)

			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}

			resp, err := client.Do(req)
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, resp.Body.Close())
			}()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
			assert.Equal(t, tt.want, string(body))
		})
	}
}

// TestProxyE2EHeaderMismatchRules checks the request headers that
// reach the upstream when a request matches more than one HTTP rule.
// The proxy must apply the mismatch actions of every rule that the
// request matches, as Cilium does. It must not apply the actions of a
// rule that the request does not match.
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EHeaderMismatchRules(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy forwards plain HTTP to port 80 only. Binding port 80
	// needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start.
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	startHTTPServer(t, "127.0.0.1:80", headerEchoHandler(t, "X-One", "X-Two", "X-Rep"))

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	// Each rule of rules.example has a mismatch action. The domain
	// plain.example has a rule without a mismatch action that matches
	// each GET request, and a rule with one for the path. Both rules
	// of same.example replace one header with one value.
	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: rules.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /a/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-One\n" +
		"                  mismatch: ADD\n" +
		"                  value: one\n" +
		"            - headerMatches:\n" +
		"                - name: X-Two\n" +
		"                  mismatch: ADD\n" +
		"                  value: two\n" +
		"            - method: GET\n" +
		"              headerMatches:\n" +
		"                - name: X-Rep\n" +
		"                  mismatch: REPLACE\n" +
		"                  value: rep\n" +
		"  - toFQDNs:\n" +
		"      - matchName: plain.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - method: GET\n" +
		"            - path: /a/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-One\n" +
		"                  mismatch: ADD\n" +
		"                  value: one\n" +
		"  - toFQDNs:\n" +
		"      - matchName: same.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /a/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Rep\n" +
		"                  mismatch: REPLACE\n" +
		"                  value: rep\n" +
		"            - method: GET\n" +
		"              headerMatches:\n" +
		"                - name: X-Rep\n" +
		"                  mismatch: REPLACE\n" +
		"                  value: rep\n" +
		"                - name: X-One\n" +
		"                  mismatch: ADD\n" +
		"                  value: one\n"

	proxyURL, _ := startProxy(t, policy, dnsAddr)
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	tests := map[string]struct {
		headers map[string]string
		host    string
		method  string
		path    string
		want    string
	}{
		"request that matches three rules gets the actions of all": {
			host:   "rules.example",
			method: http.MethodGet,
			path:   "/a/x",
			want:   "X-One=one\nX-Two=two\nX-Rep=rep\n",
		},
		"each rule changes only the header that mismatches": {
			host:    "rules.example",
			method:  http.MethodGet,
			path:    "/a/x",
			headers: map[string]string{"X-One": "one", "X-Two": "user", "X-Rep": "user"},
			want:    "X-One=one\nX-Two=user,two\nX-Rep=rep\n",
		},
		"request that holds every value stays unchanged": {
			host:    "rules.example",
			method:  http.MethodGet,
			path:    "/a/x",
			headers: map[string]string{"X-One": "one", "X-Two": "two", "X-Rep": "rep"},
			want:    "X-One=one\nX-Two=two\nX-Rep=rep\n",
		},
		"request with another method gets the actions of two rules": {
			host:    "rules.example",
			method:  http.MethodPost,
			path:    "/a/x",
			headers: map[string]string{"X-Rep": "user"},
			want:    "X-One=one\nX-Two=two\nX-Rep=user\n",
		},
		"request with another path gets the actions of two rules": {
			host:    "rules.example",
			method:  http.MethodGet,
			path:    "/other",
			headers: map[string]string{"X-One": "user"},
			want:    "X-One=user\nX-Two=two\nX-Rep=rep\n",
		},
		"request that matches one rule gets its action": {
			host:   "rules.example",
			method: http.MethodPost,
			path:   "/other",
			want:   "X-One=\nX-Two=two\nX-Rep=\n",
		},
		"rule without an action does not hide the action of another rule": {
			host:   "plain.example",
			method: http.MethodGet,
			path:   "/a/x",
			want:   "X-One=one\nX-Two=\nX-Rep=\n",
		},
		"rule without an action allows a request that matches no other rule": {
			host:    "plain.example",
			method:  http.MethodGet,
			path:    "/other",
			headers: map[string]string{"X-Two": "user"},
			want:    "X-One=\nX-Two=user\nX-Rep=\n",
		},
		"rule with an action allows a request that matches no other rule": {
			host:   "plain.example",
			method: http.MethodPost,
			path:   "/a/x",
			want:   "X-One=one\nX-Two=\nX-Rep=\n",
		},
		"two rules that replace one header give it one value": {
			host:    "same.example",
			method:  http.MethodGet,
			path:    "/a/x",
			headers: map[string]string{"X-Rep": "user"},
			want:    "X-One=one\nX-Two=\nX-Rep=rep\n",
		},
		"one of two rules replaces the header": {
			host:    "same.example",
			method:  http.MethodPost,
			path:    "/a/x",
			headers: map[string]string{"X-Rep": "user"},
			want:    "X-One=\nX-Two=\nX-Rep=rep\n",
		},
	}

	//nolint:paralleltest // The subtests share the proxy of the parent test.
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(
				t.Context(), tt.method, "http://"+tt.host+tt.path, http.NoBody)
			require.NoError(t, err)

			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}

			resp, err := client.Do(req)
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, resp.Body.Close())
			}()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
			assert.Equal(t, tt.want, string(body))
		})
	}
}

// TestProxyE2EHeaderMismatchHostPort checks two HTTP rules of one
// domain whose hosts share only a host with a port, and whose paths
// differ. Envoy removes the port of the Host header before it selects
// the virtual host. The virtual host of the domain takes only the name
// of the domain, so the rule whose host has a port does not match a
// request. The validation therefore accepts the two rules, although one
// Envoy route cannot apply the actions of both. The proxy must start
// with that policy, and it must apply only the action of the rule whose
// host has no port.
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EHeaderMismatchHostPort(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy forwards plain HTTP to port 80 only. Binding port 80
	// needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start.
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	startHTTPServer(t, "127.0.0.1:80", headerEchoHandler(t, "X-One", "X-Two"))

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - host: 'test\\.example'\n" +
		"              path: /a/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-One\n" +
		"                  mismatch: ADD\n" +
		"                  value: one\n" +
		"            - host: 'test\\.example:8443'\n" +
		"              path: /a/b/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Two\n" +
		"                  mismatch: ADD\n" +
		"                  value: two\n"

	proxyURL, _ := startProxy(t, policy, dnsAddr)

	// Each request has a path that both rules match.
	tests := map[string]struct {
		host string
		body string
		want int
	}{
		"host without a port matches the rule without a port": {
			host: "test.example",
			want: http.StatusOK,
			body: "X-One=one\nX-Two=\n",
		},
		"host with the port of the other rule reaches the routes without it": {
			host: "test.example:8443",
			want: http.StatusOK,
			body: "X-One=one\nX-Two=\n",
		},
		"host with two ports reaches no route of the domain": {
			host: "test.example:8443:80",
			want: http.StatusForbidden,
		},
		"host with a port of more than 32 bits reaches no route of the domain": {
			host: "test.example:4294967296",
			want: http.StatusForbidden,
		},
	}

	//nolint:paralleltest // The subtests share the proxy of the parent test.
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			// The proxy passes the tunnel to the listener that
			// applies the HTTP rules, whatever Host header the
			// requests of the tunnel hold.
			tunnel := connectHTTP10(t, proxyURL, "test.example:80")

			status, body := rawRoundTrip(t, tunnel,
				"GET /a/b/x HTTP/1.1\r\nHost: "+tt.host+"\r\nConnection: close\r\n\r\n")

			require.Equal(t, tt.want, status, body)

			if tt.want == http.StatusOK {
				assert.Equal(t, tt.body, body)
			}
		})
	}
}

// envoyStderrWrapper writes a script that runs the Envoy of the host
// and appends the stderr of Envoy to a file. It returns the path of
// the script and the path of the file. The proxy gives its own stderr
// to Envoy, so a test runs the script as Envoy to read the access log
// lines that Envoy writes to stderr.
func envoyStderrWrapper(t *testing.T) (string, string) {
	t.Helper()

	hostEnvoy, err := exec.LookPath(envoyCommand)
	require.NoError(t, err)

	dir := t.TempDir()
	stderrPath := filepath.Join(dir, "envoy-stderr")
	wrapperPath := filepath.Join(dir, "envoy-wrapper")
	wrapper := "#!/bin/sh\nexec '" + hostEnvoy + "' \"$@\" 2>>'" + stderrPath + "'\n"
	require.NoError(t, os.WriteFile(wrapperPath, []byte(wrapper), 0o755))

	return wrapperPath, stderrPath
}

// headerMismatchLines returns the lines that the HEADER_MISMATCH access
// logger of Envoy wrote to the file at path, each without its
// timestamp.
func headerMismatchLines(t *testing.T, path string) []string {
	t.Helper()

	out, err := os.ReadFile(path)
	require.NoError(t, err)

	var lines []string

	for line := range strings.Lines(string(out)) {
		_, entry, found := strings.Cut(strings.TrimSuffix(line, "\n"), "] HEADER_MISMATCH ")
		if found {
			lines = append(lines, "HEADER_MISMATCH "+entry)
		}
	}

	return lines
}

// TestProxyE2EHeaderMismatchLog checks rules whose headerMatches use
// the LOG mismatch action. The proxy must forward each request that
// matches the other conditions of the rule. It must leave the headers
// of the request as the client sent them. Envoy must write one
// HEADER_MISMATCH line to its stderr for each request whose LOG header
// does not hold the value of the policy. It must not write a line for
// a request whose LOG header holds the value, also when another header
// of the rule mismatches.
//
// The test covers the plain HTTP listener and the listener that
// terminates TLS, because each has its own access loggers.
//
//nolint:paralleltest // e2e tests bind fixed ports, set env, and run envoy subprocesses.
func TestProxyE2EHeaderMismatchLog(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy forwards plain HTTP to port 80 and TLS to port 443.
	// Binding these ports needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start.
	lc := net.ListenConfig{}

	for _, addr := range []string{"127.0.0.1:80", "127.0.0.1:443"} {
		probe, err := lc.Listen(t.Context(), "tcp", addr)
		if err != nil {
			t.Skipf("cannot bind %s: %v", addr, err)
		}

		require.NoError(t, probe.Close())
	}

	wrapperPath, stderrPath := envoyStderrWrapper(t)

	caPath, tlsCfg := e2eCerts(t, "test.example")

	startHeaderEchoServer(t, "127.0.0.1:80", "X-Log", "X-Rep")
	startTLSServer(t, "127.0.0.1:443", tlsCfg, "tls upstream")

	// The proxy validates its re-encrypted upstream connection against
	// the system bundle. Point it at the test CA.
	t.Setenv("SSL_CERT_FILE", caPath)

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"          - port: \"443\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /log/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Log\n" +
		"                  mismatch: LOG\n" +
		"                  value: expected\n" +
		"            - path: /mixed/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Log\n" +
		"                  mismatch: LOG\n" +
		"                  value: expected\n" +
		"                - name: X-Rep\n" +
		"                  mismatch: REPLACE\n" +
		"                  value: rep\n" +
		"            - path: /quiet/.*\n"

	tests := []struct {
		headers map[string]string
		name    string
		url     string
		want    string
	}{
		{
			name:    "plain HTTP with the value",
			url:     "http://test.example/log/http-match",
			headers: map[string]string{"X-Log": "expected"},
			want:    "X-Log=expected\nX-Rep=\n",
		},
		{
			name:    "plain HTTP with another value",
			url:     "http://test.example/log/http-other",
			headers: map[string]string{"X-Log": "other"},
			want:    "X-Log=other\nX-Rep=\n",
		},
		{
			name: "plain HTTP without the header",
			url:  "http://test.example/log/http-missing",
			want: "X-Log=\nX-Rep=\n",
		},
		{
			name: "plain HTTP through a rule without headerMatches",
			url:  "http://test.example/quiet/http",
			want: "X-Log=\nX-Rep=\n",
		},
		{
			name:    "plain HTTP with the LOG value and another REPLACE value",
			url:     "http://test.example/mixed/http-log-match-rep-other",
			headers: map[string]string{"X-Log": "expected", "X-Rep": "other"},
			want:    "X-Log=expected\nX-Rep=rep\n",
		},
		{
			name:    "plain HTTP with the LOG value and without the REPLACE header",
			url:     "http://test.example/mixed/http-log-match-rep-missing",
			headers: map[string]string{"X-Log": "expected"},
			want:    "X-Log=expected\nX-Rep=rep\n",
		},
		{
			name:    "plain HTTP with another LOG value and the REPLACE value",
			url:     "http://test.example/mixed/http-log-other-rep-match",
			headers: map[string]string{"X-Log": "other", "X-Rep": "rep"},
			want:    "X-Log=other\nX-Rep=rep\n",
		},
		{
			name:    "plain HTTP with another LOG value and another REPLACE value",
			url:     "http://test.example/mixed/http-log-other-rep-other",
			headers: map[string]string{"X-Log": "other", "X-Rep": "other"},
			want:    "X-Log=other\nX-Rep=rep\n",
		},
		{
			name:    "TLS with the value",
			url:     "https://test.example/log/tls-match",
			headers: map[string]string{"X-Log": "expected"},
			want:    "tls upstream",
		},
		{
			name:    "TLS with another value",
			url:     "https://test.example/log/tls-other",
			headers: map[string]string{"X-Log": "other"},
			want:    "tls upstream",
		},
		{
			name: "TLS without the header",
			url:  "https://test.example/log/tls-missing",
			want: "tls upstream",
		},
		{
			name: "TLS through a rule without headerMatches",
			url:  "https://test.example/quiet/tls",
			want: "tls upstream",
		},
		{
			name:    "TLS with the LOG value and another REPLACE value",
			url:     "https://test.example/mixed/tls-log-match-rep-other",
			headers: map[string]string{"X-Log": "expected", "X-Rep": "other"},
			want:    "tls upstream",
		},
		{
			name:    "TLS with another LOG value and another REPLACE value",
			url:     "https://test.example/mixed/tls-log-other-rep-other",
			headers: map[string]string{"X-Log": "other", "X-Rep": "other"},
			want:    "tls upstream",
		},
	}

	// Envoy buffers its access log lines, and it writes every line
	// that it still holds when it exits. The proxy stops when this
	// subtest ends, so the file holds every line after the subtest.
	//
	//nolint:paralleltest // The subtest owns the proxy of the parent test.
	t.Run("requests", func(t *testing.T) {
		proxyURL, usr := startProxy(t, policy, dnsAddr, func(o *proxyOptions) {
			o.envoyPath = wrapperPath
		})

		// The client sees the MITM leaf of the proxy, so it must trust
		// the generated terrarium CA.
		client := proxyClient(t, proxyURL, loadPool(t, filepath.Join(usr.CADir, "ca.pem")))

		//nolint:paralleltest // The subtests share the proxy of the parent test.
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tt.url, http.NoBody)
				require.NoError(t, err)

				for name, value := range tt.headers {
					req.Header.Set(name, value)
				}

				resp, err := client.Do(req)
				require.NoError(t, err)

				defer func() {
					assert.NoError(t, resp.Body.Close())
				}()

				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)

				require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
				assert.Equal(t, tt.want, string(body))
			})
		}
	})

	// Each line names the authority that the upstream receives, which
	// is the authority of the client.
	assert.ElementsMatch(t, []string{
		"HEADER_MISMATCH headers=X-Log GET test.example/log/http-other 200",
		"HEADER_MISMATCH headers=X-Log GET test.example/log/http-missing 200",
		"HEADER_MISMATCH headers=X-Log GET test.example/log/tls-other 200",
		"HEADER_MISMATCH headers=X-Log GET test.example/log/tls-missing 200",
		"HEADER_MISMATCH headers=X-Log GET test.example/mixed/http-log-other-rep-match 200",
		"HEADER_MISMATCH headers=X-Log GET test.example/mixed/http-log-other-rep-other 200",
		"HEADER_MISMATCH headers=X-Log GET test.example/mixed/tls-log-other-rep-other 200",
	}, headerMismatchLines(t, stderrPath))
}

// TestProxyE2EHeaderMatchWithoutValue checks rules whose headerMatches
// have no value. Such an entry matches each request that holds the
// header, with any value. The proxy must start with these entries, and
// it must treat each request as Cilium does. Without a mismatch
// action, the proxy denies a request that lacks the header. ADD and
// REPLACE give such a request the header with an empty value, LOG
// logs the request, and DELETE changes no request.
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EHeaderMatchWithoutValue(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy forwards plain HTTP to port 80 only. Binding port 80
	// needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start.
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	wrapperPath, stderrPath := envoyStderrWrapper(t)

	startHeaderListServer(t, "127.0.0.1:80", "X-Val", "X-Other")

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /deny/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"            - path: /log/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: LOG\n" +
		"            - path: /add/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: ADD\n" +
		"            - path: /delete/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: DELETE\n" +
		"            - path: /replace/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: REPLACE\n" +
		"            - path: /delete-mixed/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: DELETE\n" +
		"                - name: X-Other\n" +
		"                  mismatch: REPLACE\n" +
		"                  value: other\n" +
		"            - path: /replace-mixed/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: REPLACE\n" +
		"                - name: X-Other\n" +
		"                  mismatch: REPLACE\n" +
		"                  value: other\n"

	tests := map[string]struct {
		headers    map[string]string
		path       string
		want       string
		wantStatus int
	}{
		"no action denies a request without the header": {
			path:       "/deny/missing",
			wantStatus: http.StatusForbidden,
		},
		"no action forwards a request with the header": {
			path:       "/deny/present",
			headers:    map[string]string{"X-Val": "user"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"user\"]\nX-Other=[]\n",
		},
		"LOG forwards a request without the header": {
			path:       "/log/missing",
			wantStatus: http.StatusOK,
			want:       "X-Val=[]\nX-Other=[]\n",
		},
		"LOG forwards a request with the header": {
			path:       "/log/present",
			headers:    map[string]string{"X-Val": "user"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"user\"]\nX-Other=[]\n",
		},
		"ADD gives a request without the header an empty value": {
			path:       "/add/missing",
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"\"]\nX-Other=[]\n",
		},
		"ADD keeps the header of a request": {
			path:       "/add/present",
			headers:    map[string]string{"X-Val": "user"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"user\"]\nX-Other=[]\n",
		},
		"DELETE forwards a request without the header": {
			path:       "/delete/missing",
			wantStatus: http.StatusOK,
			want:       "X-Val=[]\nX-Other=[]\n",
		},
		"DELETE keeps the header of a request": {
			path:       "/delete/present",
			headers:    map[string]string{"X-Val": "user"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"user\"]\nX-Other=[]\n",
		},
		"REPLACE gives a request without the header an empty value": {
			path:       "/replace/missing",
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"\"]\nX-Other=[]\n",
		},
		"REPLACE keeps the header of a request": {
			path:       "/replace/present",
			headers:    map[string]string{"X-Val": "user"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"user\"]\nX-Other=[]\n",
		},
		"DELETE keeps the header when another header mismatches": {
			path:       "/delete-mixed/present",
			headers:    map[string]string{"X-Val": "user", "X-Other": "user"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"user\"]\nX-Other=[\"other\"]\n",
		},
		"REPLACE keeps the header when another header mismatches": {
			path:       "/replace-mixed/present",
			headers:    map[string]string{"X-Val": "user", "X-Other": "user"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"user\"]\nX-Other=[\"other\"]\n",
		},
	}

	// Envoy buffers its access log lines, and it writes every line
	// that it still holds when it exits. The proxy stops when this
	// subtest ends, so the file holds every line after the subtest.
	//
	//nolint:paralleltest // The subtest owns the proxy of the parent test.
	t.Run("requests", func(t *testing.T) {
		proxyURL, _ := startProxy(t, policy, dnsAddr, func(o *proxyOptions) {
			o.envoyPath = wrapperPath
		})
		client := proxyClient(t, proxyURL, x509.NewCertPool())

		//nolint:paralleltest // The subtests share the proxy of the parent test.
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				req, err := http.NewRequestWithContext(
					t.Context(), http.MethodGet, "http://test.example"+tt.path, http.NoBody)
				require.NoError(t, err)

				for k, v := range tt.headers {
					req.Header.Set(k, v)
				}

				resp, err := client.Do(req)
				require.NoError(t, err)

				defer func() {
					assert.NoError(t, resp.Body.Close())
				}()

				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)

				require.Equal(t, tt.wantStatus, resp.StatusCode, string(body))

				if tt.wantStatus == http.StatusOK {
					assert.Equal(t, tt.want, string(body))
				}
			})
		}
	})

	assert.Equal(t, []string{
		"HEADER_MISMATCH headers=X-Val GET test.example/log/missing 200",
	}, headerMismatchLines(t, stderrPath))
}

// TestProxyE2EHeadersEntries checks rules whose headers entries have a
// value, such as "X-Val: true". The proxy must treat each request as
// Cilium does. Such an entry holds the name of the header before its
// first space and the value after it. The name loses each ":" at its
// end. The proxy forwards a request only when the header holds exactly
// that value. An entry without a space matches each request that holds
// the header, with any value.
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EHeadersEntries(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy forwards plain HTTP to port 80 only. Binding port 80
	// needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start.
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	// The body of each response holds the values of both headers, as
	// [startHeaderListServer] describes.
	startHTTPServer(t, "127.0.0.1:80", headerListHandler(t, "X-Val", "X-Other"))

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /value/.*\n" +
		"              headers:\n" +
		"                - \"X-Val: true\"\n" +
		"            - path: /bare/.*\n" +
		"              headers:\n" +
		"                - \"X-Val true\"\n" +
		"            - path: /phrase/.*\n" +
		"              headers:\n" +
		"                - \"X-Val: two words: here\"\n" +
		"            - path: /both/.*\n" +
		"              headers:\n" +
		"                - \"X-Val: true\"\n" +
		"                - X-Other\n" +
		"            - path: /name/.*\n" +
		"              headers:\n" +
		"                - X-Val\n"

	// A request holds one field of a header for each of its values.
	tests := map[string]struct {
		headers    map[string][]string
		path       string
		want       string
		wantStatus int
	}{
		"a value forwards a request whose header holds it": {
			path:       "/value/match",
			headers:    map[string][]string{"X-Val": {"true"}},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"true\"]\nX-Other=[]\n",
		},
		"a value denies a request whose header holds another value": {
			path:       "/value/other",
			headers:    map[string][]string{"X-Val": {"false"}},
			wantStatus: http.StatusForbidden,
		},
		"a value denies a request whose header holds more text": {
			path:       "/value/longer",
			headers:    map[string][]string{"X-Val": {"true or false"}},
			wantStatus: http.StatusForbidden,
		},
		"a value denies a request whose header holds the whole entry": {
			path:       "/value/entry",
			headers:    map[string][]string{"X-Val": {"X-Val: true"}},
			wantStatus: http.StatusForbidden,
		},
		"a value denies a request without the header": {
			path:       "/value/missing",
			wantStatus: http.StatusForbidden,
		},
		"a value denies a request that holds it in two fields": {
			path:       "/value/twice",
			headers:    map[string][]string{"X-Val": {"true", "true"}},
			wantStatus: http.StatusForbidden,
		},
		"an entry without a colon forwards a request whose header holds the value": {
			path:       "/bare/match",
			headers:    map[string][]string{"X-Val": {"true"}},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"true\"]\nX-Other=[]\n",
		},
		"an entry without a colon denies a request whose header holds another value": {
			path:       "/bare/other",
			headers:    map[string][]string{"X-Val": {"false"}},
			wantStatus: http.StatusForbidden,
		},
		"a value with spaces forwards a request whose header holds it": {
			path:       "/phrase/match",
			headers:    map[string][]string{"X-Val": {"two words: here"}},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"two words: here\"]\nX-Other=[]\n",
		},
		"a value with spaces denies a request whose header holds its first word": {
			path:       "/phrase/first",
			headers:    map[string][]string{"X-Val": {"two"}},
			wantStatus: http.StatusForbidden,
		},
		"a value and a name forward a request with both headers": {
			path:       "/both/match",
			headers:    map[string][]string{"X-Val": {"true"}, "X-Other": {"any"}},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"true\"]\nX-Other=[\"any\"]\n",
		},
		"a value and a name deny a request without the named header": {
			path:       "/both/missing",
			headers:    map[string][]string{"X-Val": {"true"}},
			wantStatus: http.StatusForbidden,
		},
		"a value and a name deny a request whose header holds another value": {
			path:       "/both/other",
			headers:    map[string][]string{"X-Val": {"false"}, "X-Other": {"any"}},
			wantStatus: http.StatusForbidden,
		},
		"a name forwards a request whose header holds any value": {
			path:       "/name/any",
			headers:    map[string][]string{"X-Val": {"false"}},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"false\"]\nX-Other=[]\n",
		},
		"a name denies a request without the header": {
			path:       "/name/missing",
			wantStatus: http.StatusForbidden,
		},
	}

	proxyURL, _ := startProxy(t, policy, dnsAddr)
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	//nolint:paralleltest // The subtests share the proxy of the parent test.
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(
				t.Context(), http.MethodGet, "http://test.example"+tt.path, http.NoBody)
			require.NoError(t, err)

			for k, values := range tt.headers {
				for _, v := range values {
					req.Header.Add(k, v)
				}
			}

			resp, err := client.Do(req)
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, resp.Body.Close())
			}()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			require.Equal(t, tt.wantStatus, resp.StatusCode, string(body))

			if tt.wantStatus == http.StatusOK {
				assert.Equal(t, tt.want, string(body))
			}
		})
	}
}

// TestProxyE2EHeaderMatchRepeated checks rules whose headerMatches
// have a value against requests that repeat the header. The proxy
// must compare the value of the policy with all values of the header,
// joined with commas in the order of the request, as Cilium does. A
// request whose header holds the value in one field and another value
// in a second field mismatches. A request whose fields give the value
// of the policy when joined matches.
//
// The test sends each request over plain HTTP and over TLS, because
// each listener has its own HTTP filters and routes.
//
//nolint:paralleltest // e2e tests bind fixed ports, set env, and run envoy subprocesses.
func TestProxyE2EHeaderMatchRepeated(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy forwards plain HTTP to port 80 and TLS to port 443.
	// Binding these ports needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start.
	lc := net.ListenConfig{}

	for _, addr := range []string{"127.0.0.1:80", "127.0.0.1:443"} {
		probe, err := lc.Listen(t.Context(), "tcp", addr)
		if err != nil {
			t.Skipf("cannot bind %s: %v", addr, err)
		}

		require.NoError(t, probe.Close())
	}

	wrapperPath, stderrPath := envoyStderrWrapper(t)

	caPath, tlsCfg := e2eCerts(t, "test.example")

	const header = "X-Val"

	startHeaderListServer(t, "127.0.0.1:80", header)
	startTLSHandlerServer(t, "127.0.0.1:443", tlsCfg, headerListHandler(t, header))

	// The proxy validates its re-encrypted upstream connection against
	// the system bundle. Point it at the test CA.
	t.Setenv("SSL_CERT_FILE", caPath)

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"          - port: \"443\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /deny/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  value: one\n" +
		"            - path: /deny-list/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  value: one,two\n" +
		"            - path: /deny-hyphen/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  value: \"-\"\n" +
		"            - path: /deny-name/.*\n" +
		"              headerMatches:\n" +
		"                - name: \"X-It's%Val\"\n" +
		"                  value: one\n" +
		"            - path: /add/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: ADD\n" +
		"                  value: one\n" +
		"            - path: /delete/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: DELETE\n" +
		"                  value: one\n" +
		"            - path: /replace/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: REPLACE\n" +
		"                  value: one\n" +
		"            - path: /log/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: LOG\n" +
		"                  value: one\n" +
		"            - path: /log-list/.*\n" +
		"              headerMatches:\n" +
		"                - name: X-Val\n" +
		"                  mismatch: LOG\n" +
		"                  value: one,two\n"

	// Each path gets the scheme of the request as a suffix, so each
	// HEADER_MISMATCH line names one request. A request holds one
	// field of the header for each value in values. The header is
	// X-Val when a test names no header.
	tests := []struct {
		name       string
		path       string
		header     string
		want       string
		values     []string
		wantStatus int
	}{
		{
			name:       "no action forwards one field with the value",
			path:       "/deny/single-",
			values:     []string{"one"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"one\"]\n",
		},
		{
			name:       "no action denies the value before another field",
			path:       "/deny/first-",
			values:     []string{"one", "other"},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "no action denies the value after another field",
			path:       "/deny/last-",
			values:     []string{"other", "one"},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "no action denies the value in two fields",
			path:       "/deny/twice-",
			values:     []string{"one", "one"},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "no action forwards two fields that join to the value",
			path:       "/deny-list/fields-",
			values:     []string{"one", "two"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"one\" \"two\"]\n",
		},
		{
			name:       "no action forwards one field with a value that holds a comma",
			path:       "/deny-list/single-",
			values:     []string{"one,two"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"one,two\"]\n",
		},
		{
			name:       "no action denies two fields in another order",
			path:       "/deny-list/reversed-",
			values:     []string{"two", "one"},
			wantStatus: http.StatusForbidden,
		},
		// Envoy formats a missing value as a hyphen by default. A
		// request without the header must not match that value.
		{
			name:       "no action denies a request without the header for a hyphen",
			path:       "/deny-hyphen/missing-",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "no action forwards a hyphen",
			path:       "/deny-hyphen/single-",
			values:     []string{"-"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"-\"]\n",
		},
		// The proxy reads the header in an expression, where a quote
		// ends a string and a percent sign ends the expression.
		{
			name:       "no action forwards one field of a header with a quote in its name",
			path:       "/deny-name/single-",
			header:     "X-It's%Val",
			values:     []string{"one"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[]\n",
		},
		{
			name:       "no action denies two fields of a header with a quote in its name",
			path:       "/deny-name/first-",
			header:     "X-It's%Val",
			values:     []string{"one", "other"},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "ADD keeps one field with the value",
			path:       "/add/single-",
			values:     []string{"one"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"one\"]\n",
		},
		{
			name:       "ADD appends the value to two fields that hold it",
			path:       "/add/first-",
			values:     []string{"one", "other"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"one\" \"other\" \"one\"]\n",
		},
		{
			name:       "DELETE keeps one field with the value",
			path:       "/delete/single-",
			values:     []string{"one"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"one\"]\n",
		},
		{
			name:       "DELETE removes two fields that hold the value",
			path:       "/delete/last-",
			values:     []string{"other", "one"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[]\n",
		},
		{
			name:       "REPLACE keeps one field with the value",
			path:       "/replace/single-",
			values:     []string{"one"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"one\"]\n",
		},
		{
			name:       "REPLACE replaces two fields that hold the value",
			path:       "/replace/first-",
			values:     []string{"one", "other"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"one\"]\n",
		},
		{
			name:       "LOG does not log one field with the value",
			path:       "/log/single-",
			values:     []string{"one"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"one\"]\n",
		},
		{
			name:       "LOG logs two fields that hold the value",
			path:       "/log/last-",
			values:     []string{"other", "one"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"other\" \"one\"]\n",
		},
		{
			name:       "LOG does not log two fields that join to the value",
			path:       "/log-list/fields-",
			values:     []string{"one", "two"},
			wantStatus: http.StatusOK,
			want:       "X-Val=[\"one\" \"two\"]\n",
		},
	}

	schemes := []string{"http", "https"}

	// Envoy buffers its access log lines, and it writes every line
	// that it still holds when it exits. The proxy stops when this
	// subtest ends, so the file holds every line after the subtest.
	//
	//nolint:paralleltest // The subtest owns the proxy of the parent test.
	t.Run("requests", func(t *testing.T) {
		proxyURL, usr := startProxy(t, policy, dnsAddr, func(o *proxyOptions) {
			o.envoyPath = wrapperPath
		})

		// The client sees the MITM leaf of the proxy, so it must trust
		// the generated terrarium CA.
		client := proxyClient(t, proxyURL, loadPool(t, filepath.Join(usr.CADir, "ca.pem")))

		//nolint:paralleltest // The subtests share the proxy of the parent test.
		for _, scheme := range schemes {
			for _, tt := range tests {
				t.Run(scheme+" "+tt.name, func(t *testing.T) {
					req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
						scheme+"://test.example"+tt.path+scheme, http.NoBody)
					require.NoError(t, err)

					name := cmp.Or(tt.header, header)
					for _, value := range tt.values {
						req.Header.Add(name, value)
					}

					resp, err := client.Do(req)
					require.NoError(t, err)

					defer func() {
						assert.NoError(t, resp.Body.Close())
					}()

					body, err := io.ReadAll(resp.Body)
					require.NoError(t, err)

					require.Equal(t, tt.wantStatus, resp.StatusCode, string(body))

					if tt.wantStatus == http.StatusOK {
						assert.Equal(t, tt.want, string(body))
					}
				})
			}
		}

		// Envoy rejects a request for an upgrade other than websocket
		// before it reads the headers of the request for the rules.
		// The header of these requests holds the value, so Envoy must
		// not write a HEADER_MISMATCH line for them. Each request goes
		// through a tunnel, because the proxy listener itself rejects
		// the upgrade of a request that it forwards.
		const upgrade = "Host: test.example\r\nX-Val: one\r\nConnection: Upgrade\r\nUpgrade: unknown\r\n\r\n"

		t.Run("http LOG does not log a rejected upgrade with the value", func(t *testing.T) {
			conn := connectHTTP10(t, proxyURL, "test.example:80")

			status, body := rawRoundTrip(t, conn, "GET /log/upgrade-http HTTP/1.1\r\n"+upgrade)
			assert.Equal(t, http.StatusForbidden, status, body)
		})

		t.Run("https LOG does not log a rejected upgrade with the value", func(t *testing.T) {
			conn := tls.Client(connectHTTP10(t, proxyURL, "test.example:443"), &tls.Config{
				ServerName: "test.example",
				RootCAs:    loadPool(t, filepath.Join(usr.CADir, "ca.pem")),
				MinVersion: tls.VersionTLS12,
			})

			status, body := rawRoundTrip(t, conn, "GET /log/upgrade-https HTTP/1.1\r\n"+upgrade)
			assert.Equal(t, http.StatusForbidden, status, body)
		})
	})

	assert.ElementsMatch(t, []string{
		"HEADER_MISMATCH headers=X-Val GET test.example/log/last-http 200",
		"HEADER_MISMATCH headers=X-Val GET test.example/log/last-https 200",
	}, headerMismatchLines(t, stderrPath))
}

// TestProxyE2EPlainHTTP checks the plain HTTP requests that the proxy
// forwards to port 80 of an allowed FQDN. A trailing dot on the host
// names the same FQDN, so it matches the same rule.
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EPlainHTTP(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy connects to the HTTP default port of the upstream.
	// Binding port 80 needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start (macOS allows it unprivileged).
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	// The upstream answers with the Host header that it received.
	startHeaderEchoServer(t, "127.0.0.1:80", "Host")

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"      - matchPattern: '*.wild.example'\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n"

	proxyURL, _ := startProxy(t, policy, dnsAddr)
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	// The proxy removes the trailing dot and the port from the Host
	// header, and it adds no port of its own. The upstream of a request
	// without them therefore receives the Host header of the client.
	tests := map[string]struct {
		url      string
		wantHost string
		want     int
	}{
		"allowed exact FQDN": {
			url:      "http://test.example/",
			want:     http.StatusOK,
			wantHost: "test.example",
		},
		"allowed exact FQDN with a trailing dot": {
			url:      "http://test.example./",
			want:     http.StatusOK,
			wantHost: "test.example",
		},
		"allowed exact FQDN with a trailing dot and a port": {
			url:      "http://test.example.:80/",
			want:     http.StatusOK,
			wantHost: "test.example",
		},
		"allowed wildcard FQDN with a trailing dot": {
			url:      "http://sub.wild.example./",
			want:     http.StatusOK,
			wantHost: "sub.wild.example",
		},
		"wildcard depth enforced with a trailing dot": {
			url:  "http://a.b.wild.example./",
			want: http.StatusForbidden,
		},
		"denied domain with a trailing dot": {
			url:  "http://denied.example./",
			want: http.StatusForbidden,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			resp, err := client.Get(tc.url) //nolint:noctx // test client has a timeout.
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, resp.Body.Close())
			}()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, tc.want, resp.StatusCode)

			if tc.want == http.StatusOK {
				assert.Equal(t, "Host="+tc.wantHost+"\n", string(body))
			}
		})
	}

	// The proxy checks the Host header of a request inside a tunnel to
	// port 80 on its own, after it checked the CONNECT authority.
	t.Run("CONNECT to port 80 with a trailing dot", func(t *testing.T) {
		tunnel := connectHTTP10(t, proxyURL, "test.example.:80")

		_, err := io.WriteString(tunnel,
			"GET / HTTP/1.1\r\nHost: test.example.\r\nConnection: close\r\n\r\n")
		require.NoError(t, err)

		resp, err := http.ReadResponse(bufio.NewReader(tunnel), nil)
		require.NoError(t, err)

		defer func() {
			assert.NoError(t, resp.Body.Close())
		}()

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "Host=test.example\n", string(body))
	})

	// The proxy applies the policy to an HTTP/1.0 request inside a
	// tunnel to port 80 as it does to an HTTP/1.1 request.
	t.Run("HTTP/1.0 request in a tunnel to an allowed FQDN", func(t *testing.T) {
		tunnel := connectHTTP10(t, proxyURL, "test.example:80")

		status, body := rawRoundTrip(t, tunnel, "GET / HTTP/1.0\r\nHost: test.example\r\n\r\n")
		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, "Host=test.example\n", body)
	})

	t.Run("HTTP/1.0 request in a tunnel to a denied domain gets 403", func(t *testing.T) {
		tunnel := connectHTTP10(t, proxyURL, "test.example:80")

		status, _ := rawRoundTrip(t, tunnel, "GET / HTTP/1.0\r\nHost: denied.example\r\n\r\n")
		assert.Equal(t, http.StatusForbidden, status)
	})

	// Without a Host header, the proxy has no host to match against
	// the policy.
	t.Run("HTTP/1.0 request in a tunnel without a Host header gets 400", func(t *testing.T) {
		tunnel := connectHTTP10(t, proxyURL, "test.example:80")

		status, _ := rawRoundTrip(t, tunnel, "GET / HTTP/1.0\r\n\r\n")
		assert.Equal(t, http.StatusBadRequest, status)
	})

	t.Run("plain HTTP/1.0 to an allowed FQDN", func(t *testing.T) {
		assert.Equal(t, http.StatusOK,
			rawRequestStatus(t, proxyURL, "GET http://test.example/ HTTP/1.0\r\n\r\n"))
	})
}

// TestProxyE2EPlainHTTPHost checks the Host header that the upstream
// of a plain HTTP request receives. The proxy must not add the port of
// the upstream to the header, because some upstreams compare the
// header as text. Each policy sends the request through another route
// of the proxy.
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EPlainHTTPHost(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy connects to the HTTP default port of the upstream.
	// Binding port 80 needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start (macOS allows it unprivileged).
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	// The upstream answers with the Host header that it received.
	startHTTPServer(t, "127.0.0.1:80", headerEchoHandler(t, "Host"))

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	tests := map[string]struct {
		want   map[string]string
		policy string
	}{
		"unrestricted policy": {
			// The proxy forwards every request, and it keeps the port
			// that the client sent in the Host header.
			policy: "{}\n",
			want: map[string]string{
				"http://test.example/":    "test.example",
				"http://test.example./":   "test.example",
				"http://test.example:80/": "test.example:80",
			},
		},
		"rule that opens port 80": {
			policy: "egress:\n" +
				"  - toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n",
			want: map[string]string{
				"http://test.example/":    "test.example",
				"http://test.example./":   "test.example",
				"http://test.example:80/": "test.example",
			},
		},
		"FQDN rule with an HTTP rule": {
			policy: "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: test.example\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - method: GET\n",
			want: map[string]string{
				"http://test.example/":    "test.example",
				"http://test.example./":   "test.example",
				"http://test.example:80/": "test.example",
			},
		},
	}

	//nolint:paralleltest // Each subtest runs a proxy, and all share the upstream on port 80.
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			proxyURL, _ := startProxy(t, tt.policy, dnsAddr)
			client := proxyClient(t, proxyURL, x509.NewCertPool())

			for rawURL, wantHost := range tt.want {
				resp, err := client.Get(rawURL) //nolint:noctx // test client has a timeout.
				require.NoError(t, err)

				body, err := io.ReadAll(resp.Body)
				require.NoError(t, resp.Body.Close())
				require.NoError(t, err)

				require.Equal(t, http.StatusOK, resp.StatusCode, "%s: %s", rawURL, body)
				assert.Equal(t, "Host="+wantHost+"\n", string(body), rawURL)
			}
		})
	}
}

// TestProxyE2EPlainHTTPServerNames checks that the serverNames of a
// toFQDNs rule do not allow a plain HTTP request. An entry with
// serverNames allows only the TLS connections that name a listed
// server name, and the proxy reads plain HTTP on port 80. So the proxy
// must deny a request whose Host header names a listed server name or
// a domain of the rule. The upstream answers every Host header, so a
// request that the proxy forwards gets status 200.
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EPlainHTTPServerNames(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy connects to the HTTP default port of the upstream.
	// Binding port 80 needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start (macOS allows it unprivileged).
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	startHTTPServer(t, "127.0.0.1:80", headerEchoHandler(t, "Host"))

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	// The first rule lists its server name on port 80. The second
	// rule lists its server name on every port. The third rule gives
	// the proxy its listener for plain HTTP.
	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: port.fqdn.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"            protocol: TCP\n" +
		"        serverNames:\n" +
		"          - port.sni.example\n" +
		"  - toFQDNs:\n" +
		"      - matchName: every.fqdn.example\n" +
		"    toPorts:\n" +
		"      - serverNames:\n" +
		"          - every.sni.example\n" +
		"  - toFQDNs:\n" +
		"      - matchName: plain.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n"

	proxyURL, _ := startProxy(t, policy, dnsAddr)
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	tests := map[string]struct {
		url  string
		want int
	}{
		"domain of a rule without serverNames": {
			url:  "http://plain.example/",
			want: http.StatusOK,
		},
		"server name of port 80": {
			url:  "http://port.sni.example/",
			want: http.StatusForbidden,
		},
		"domain of the rule with a server name of port 80": {
			url:  "http://port.fqdn.example/",
			want: http.StatusForbidden,
		},
		"server name of every port": {
			url:  "http://every.sni.example/",
			want: http.StatusForbidden,
		},
		"domain of the rule with a server name of every port": {
			url:  "http://every.fqdn.example/",
			want: http.StatusForbidden,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, getStatus(t, client, tt.url))
		})
	}

	// The proxy checks the Host header of a request inside a tunnel
	// to port 80 on its own, after it checked the CONNECT authority.
	t.Run("server name of port 80 in a tunnel to an allowed FQDN", func(t *testing.T) {
		tunnel := connectHTTP10(t, proxyURL, "plain.example:80")

		status, _ := rawRoundTrip(t, tunnel, "GET / HTTP/1.0\r\nHost: port.sni.example\r\n\r\n")
		assert.Equal(t, http.StatusForbidden, status)
	})
}

// TestProxyE2EHTTPRuleControlCharacters checks HTTP rules whose method,
// path, or host holds a NUL or a tab. The proxy must match each request
// against the regular expression that the policy holds. A request does
// not hold a NUL or a tab in its method, in its path, or in its Host
// header. So a rule that requires one of them does not match any
// request.
//
// The YAML parser of Envoy changes some plain scalars. It reads a NUL,
// "x", and two hexadecimal digits as the character of that code. It
// drops a tab at either end of the scalar. With the regular expressions
// of this policy as plain scalars, Envoy forwards each request that the
// proxy must deny.
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EHTTPRuleControlCharacters(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy forwards plain HTTP to port 80 only. Binding port 80
	// needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start.
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	startHTTPServer(t, "127.0.0.1:80", fixedBodyHandler(t, "upstream"))

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	// In a YAML double-quoted scalar, "\0" is a NUL and "\t" is a tab.
	// The code of "." is 2e, and the code of "O" is 4f. The last rule
	// matches a request, because each of its classes excludes only a
	// NUL and a tab.
	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: \"/path/\\0x2e*\"\n" +
		"            - path: \"\\t/tab\\t\"\n" +
		"            - path: \"/method/.*\"\n" +
		"              method: \"P\\0x4fST\"\n" +
		"            - path: \"/host/.*\"\n" +
		"              host: \"test\\0x2eexample\"\n" +
		"            - path: \"/class/[^\\0\\t]+\"\n" +
		"              method: \"[^\\0\\t]+\"\n" +
		"              host: \"[^\\0\\t]+\"\n"

	tests := map[string]struct {
		method string
		path   string
		want   int
	}{
		"a path with a NUL before hexadecimal digits denies a path without the NUL": {
			method: http.MethodGet,
			path:   "/path/abc",
			want:   http.StatusForbidden,
		},
		"a path with a tab at each end denies the path without the tabs": {
			method: http.MethodGet,
			path:   "/tab",
			want:   http.StatusForbidden,
		},
		"a method with a NUL before hexadecimal digits denies a method without the NUL": {
			method: http.MethodPost,
			path:   "/method/a",
			want:   http.StatusForbidden,
		},
		"a host with a NUL before hexadecimal digits denies a host without the NUL": {
			method: http.MethodGet,
			path:   "/host/a",
			want:   http.StatusForbidden,
		},
		"classes that exclude a NUL and a tab forward a request": {
			method: http.MethodGet,
			path:   "/class/abc",
			want:   http.StatusOK,
		},
	}

	proxyURL, _ := startProxy(t, policy, dnsAddr)
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	//nolint:paralleltest // The subtests share the proxy of the parent test.
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(
				t.Context(), tt.method, "http://test.example"+tt.path, http.NoBody)
			require.NoError(t, err)

			resp, err := client.Do(req)
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, resp.Body.Close())
			}()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			assert.Equal(t, tt.want, resp.StatusCode, string(body))
		})
	}
}

// TestProxyE2EHTTPRuleOpenQuotes checks HTTP rules whose method, path,
// or host ends inside a quote. A quote starts with "\Q" and ends with
// the next "\E", and each character of a quote is a literal. The proxy
// must match each request against the pattern of the policy, as Cilium
// does. The method "\QGET" therefore matches a GET request.
//
// The proxy matches the whole method against the pattern of a rule, so
// the method "GE" does not match a GET request. A route that holds the
// method between "^" and "$" gives the same result for that method.
// But the "$" of such a route is a literal after an open quote. The
// route of the method "\QGET" then matches only the method "GET$".
//
//nolint:paralleltest // e2e tests bind fixed ports and run envoy subprocesses.
func TestProxyE2EHTTPRuleOpenQuotes(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	// The proxy forwards plain HTTP to port 80 only. Binding port 80
	// needs CAP_NET_BIND_SERVICE or a permissive
	// ip_unprivileged_port_start.
	lc := net.ListenConfig{}

	probe, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:80: %v", err)
	}

	require.NoError(t, probe.Close())

	startHTTPServer(t, "127.0.0.1:80", fixedBodyHandler(t, "upstream"))

	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	// A YAML single-quoted scalar holds each backslash as it is.
	policy := "egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: test.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: '/method/.*'\n" +
		"              method: '\\QGET'\n" +
		"            - path: '/alternative/.*'\n" +
		"              method: 'HEAD|\\QPOST'\n" +
		"            - path: '/part/.*'\n" +
		"              method: 'GE'\n" +
		"            - path: '/host/.*'\n" +
		"              host: '\\Qtest.example'\n" +
		"            - path: '/path/\\Qa.b'\n"

	tests := map[string]struct {
		method string
		path   string
		want   int
	}{
		"a method with an open quote forwards its method": {
			method: http.MethodGet,
			path:   "/method/a",
			want:   http.StatusOK,
		},
		"a method with an open quote denies another method": {
			method: http.MethodPost,
			path:   "/method/a",
			want:   http.StatusForbidden,
		},
		"an alternative with an open quote forwards its method": {
			method: http.MethodPost,
			path:   "/alternative/a",
			want:   http.StatusOK,
		},
		"an alternative before an open quote forwards its method": {
			method: http.MethodHead,
			path:   "/alternative/a",
			want:   http.StatusOK,
		},
		"an alternative with an open quote denies another method": {
			method: http.MethodGet,
			path:   "/alternative/a",
			want:   http.StatusForbidden,
		},
		"a method that is the start of another method denies that method": {
			method: http.MethodGet,
			path:   "/part/a",
			want:   http.StatusForbidden,
		},
		"a host with an open quote forwards its host": {
			method: http.MethodGet,
			path:   "/host/a",
			want:   http.StatusOK,
		},
		"a path with an open quote forwards its path": {
			method: http.MethodGet,
			path:   "/path/a.b",
			want:   http.StatusOK,
		},
		"a path with an open quote reads a dot as a literal": {
			method: http.MethodGet,
			path:   "/path/axb",
			want:   http.StatusForbidden,
		},
	}

	proxyURL, _ := startProxy(t, policy, dnsAddr)
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	//nolint:paralleltest // The subtests share the proxy of the parent test.
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(
				t.Context(), tt.method, "http://test.example"+tt.path, http.NoBody)
			require.NoError(t, err)

			resp, err := client.Do(req)
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, resp.Body.Close())
			}()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			assert.Equal(t, tt.want, resp.StatusCode, string(body))
		})
	}
}

//nolint:paralleltest // e2e tests run envoy subprocesses.
func TestProxyE2EBlocked(t *testing.T) {
	requireEnvoy(t)

	// Blocked mode performs no DNS resolution, so it runs even where
	// UDP loopback is unavailable.
	proxyURL, _ := startProxy(t, "egress: []\n", "")
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	t.Run("CONNECT denied", func(t *testing.T) {
		_, err := client.Get("https://anything.example/") //nolint:noctx,bodyclose // error expected.
		require.ErrorContains(t, err, "Forbidden")
	})

	t.Run("plain HTTP denied", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden,
			getStatus(t, client, "http://anything.example/"))
	})

	t.Run("HTTP/1.0 CONNECT denied", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden,
			rawRequestStatus(t, proxyURL, "CONNECT anything.example:443 HTTP/1.0\r\n\r\n"))
	})

	t.Run("plain HTTP/1.0 denied", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden,
			rawRequestStatus(t, proxyURL, "GET http://anything.example/ HTTP/1.0\r\n\r\n"))
	})
}

// TestProxyE2EListenAddressNotShared checks that a second Envoy cannot
// bind the listen address of a running proxy. A second proxy that
// passes the listen address check at the same moment as the first
// proxy starts such an Envoy. When both Envoys bind the address, the
// kernel shares the connections between two policies.
//
//nolint:paralleltest // e2e tests run envoy subprocesses.
func TestProxyE2EListenAddressNotShared(t *testing.T) {
	requireEnvoy(t)

	proxyURL, usr := startProxy(t, "egress: []\n", "")

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	port, err := strconv.Atoi(proxyURL.Port())
	require.NoError(t, err)

	opts := proxyOptions{bindAddress: proxyURL.Hostname(), httpPort: port}

	// The bootstrap of the running proxy names the same listen address.
	cmd := exec.CommandContext(ctx, "envoy",
		"-c", proxyBootstrapPath(usr, opts), "--disable-hot-restart")

	// Envoy rejects the bootstrap without the probe token variable.
	cmd.Env = append(os.Environ(), envoy.ProxyProbeTokenEnv+"=second")

	out, err := cmd.CombinedOutput()
	require.NoError(t, ctx.Err(), "the second envoy must exit, output:\n%s", out)

	var exitErr *exec.ExitError

	require.ErrorAs(t, err, &exitErr, string(out))
	assert.Contains(t, string(out), "cannot bind")

	// The first proxy still serves the address.
	client := proxyClient(t, proxyURL, x509.NewCertPool())
	assert.Equal(t, http.StatusForbidden,
		getStatus(t, client, "http://anything.example/"))
}

// TestProxyE2ESimultaneousStart checks that exactly one of two proxies
// that start on the same address at the same moment keeps running. The
// other proxy returns an error, whether the listen address check or
// its Envoy finds the address taken.
//
//nolint:paralleltest // e2e tests run envoy subprocesses.
func TestProxyE2ESimultaneousStart(t *testing.T) {
	requireEnvoy(t)

	opts := proxyOptions{
		envoyPath:   envoyCommand,
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	// See startProxy for the reason not to use t.Context.
	//nolint:usetesting // see comment above.
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 2)
	running := 2

	for range running {
		usr := stubProxyUser(t, t.TempDir(), "egress: []\n")

		go func() {
			errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
		}()
	}

	t.Cleanup(func() {
		cancel()

		for range running {
			select {
			case err := <-errCh:
				assert.NoError(t, err)
			case <-time.After(15 * time.Second):
				t.Error("proxy did not shut down")
			}
		}
	})

	select {
	case err := <-errCh:
		running--

		require.Error(t, err)
		assert.True(t,
			errors.Is(err, ErrListenAddressUnavailable) || errors.Is(err, ErrEnvoyNotRunning),
			"unexpected error: %v", err)

	case <-time.After(20 * time.Second):
		t.Fatal("both proxies keep running on one address")
	}

	addr := net.JoinHostPort(opts.bindAddress, strconv.Itoa(opts.httpPort))

	proxyURL, err := url.Parse("http://" + addr)
	require.NoError(t, err)

	waitProxyReady(t, proxyURL)

	client := proxyClient(t, proxyURL, x509.NewCertPool())
	assert.Equal(t, http.StatusForbidden,
		getStatus(t, client, "http://anything.example/"))

	select {
	case err := <-errCh:
		running--

		t.Fatalf("no proxy keeps running, the second proxy returned: %v", err)

	default:
	}
}

// TestProxyE2EManagedEnvoy checks that a proxy without an Envoy
// override installs the managed build and serves with it. The managed
// build of the test is the envoy on PATH, which a local server offers
// for download.
//
//nolint:paralleltest // e2e tests run envoy subprocesses.
func TestProxyE2EManagedEnvoy(t *testing.T) {
	requireEnvoy(t)

	hostEnvoy, err := exec.LookPath(envoyCommand)
	require.NoError(t, err)

	binary, err := os.ReadFile(hostEnvoy) //nolint:gosec // G304: the envoy on PATH.
	require.NoError(t, err)

	inst, path, requests := managedEnvoyInstaller(t, binary)

	dir := t.TempDir()
	usr := stubProxyUser(t, dir, "egress: []\n")
	usr.ReadyFile = filepath.Join(dir, "ready")

	opts := proxyOptions{
		bindAddress: loopbackIPv4,
		httpPort:    freePort(t),
	}

	// See startProxy for the reason not to use t.Context.
	//nolint:usetesting // see comment above.
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)

	go func() {
		errCh <- Proxy(ctx, usr, inst, opts)
	}()

	t.Cleanup(func() {
		cancel()

		select {
		case err := <-errCh:
			assert.NoError(t, err)
		case <-time.After(15 * time.Second):
			t.Error("proxy did not shut down")
		}
	})

	requireReadyFile(t, usr.ReadyFile)

	assert.Equal(t, int64(1), requests.Load())
	assert.FileExists(t, path)

	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", opts.httpPort))
	require.NoError(t, err)

	waitProxyReady(t, proxyURL)

	client := proxyClient(t, proxyURL, x509.NewCertPool())
	assert.Equal(t, http.StatusForbidden,
		getStatus(t, client, "http://anything.example/"))
}

// startProbeEnvoy starts Envoy with the bootstrap at bootstrapPath and with
// probeToken in its environment, as [Proxy] does. It stops Envoy when
// the test ends.
func startProbeEnvoy(t *testing.T, bootstrapPath, probeToken string) {
	t.Helper()

	// See startProxy for the reason not to use t.Context.
	//nolint:usetesting // see comment above.
	ctx, cancel := context.WithCancel(context.Background())

	cmd := exec.CommandContext(ctx, "envoy",
		"-c", bootstrapPath, "--log-level", "error", "--disable-hot-restart")

	cmd.Env = append(os.Environ(), envoy.ProxyProbeTokenEnv+"="+probeToken)
	cmd.Stderr = os.Stderr
	cmd.WaitDelay = 5 * time.Second
	cmd.Cancel = func() error {
		return cmd.Process.Signal(syscall.SIGTERM)
	}

	err := cmd.Start()
	if err != nil {
		cancel()
		require.NoError(t, err)
	}

	t.Cleanup(func() {
		cancel()

		// Envoy exits with status 0 after SIGTERM, and Wait then
		// returns the error of the canceled context.
		waitErr := cmd.Wait()
		if waitErr != nil && !errors.Is(waitErr, context.Canceled) {
			t.Errorf("envoy did not stop cleanly: %v", waitErr)
		}
	})
}

// TestProxyE2EProbeAnswer checks the probe answer of Envoy. The wait
// of a proxy must accept the answer only when the Envoy that the proxy
// started serves the address with the bootstrap of that proxy. Two
// proxies that write their bootstraps to one path produce the other
// combinations.
//
//nolint:paralleltest // e2e tests run envoy subprocesses.
func TestProxyE2EProbeAnswer(t *testing.T) {
	requireEnvoy(t)

	const (
		own   = "0123456789abcdef0123456789abcdef"
		other = "ffffffffffffffffffffffffffffffff"
	)

	tests := map[string]struct {
		// bootstrapToken is the probe token in the bootstrap that
		// Envoy loads.
		bootstrapToken string
		// envToken is the probe token in the environment of Envoy.
		envToken string
		err      error
	}{
		"own envoy with own bootstrap": {
			bootstrapToken: own,
			envToken:       own,
		},
		"envoy of another proxy with own bootstrap": {
			bootstrapToken: own,
			envToken:       other,
			err:            ErrListenAddressUnavailable,
		},
		"own envoy with the bootstrap of another proxy": {
			bootstrapToken: other,
			envToken:       own,
			err:            ErrListenAddressUnavailable,
		},
		"envoy of another proxy with its own bootstrap": {
			bootstrapToken: other,
			envToken:       other,
			err:            ErrListenAddressUnavailable,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			port := freePort(t)
			cfg := parseProxyConfig(t, "egress: []\n")

			bootstrap, err := GenerateProxyEnvoyFromConfig(
				t.Context(), cfg, "", "", loopbackIPv4, port, nil, tt.bootstrapToken)
			require.NoError(t, err)

			path := filepath.Join(t.TempDir(), "envoy-proxy.yaml")
			require.NoError(t, os.WriteFile(path, []byte(bootstrap), 0o644))

			startProbeEnvoy(t, path, tt.envToken)

			addr := net.JoinHostPort(loopbackIPv4, strconv.Itoa(port))

			err = waitForProxyListener(t.Context(), addr, own, nil, 15*time.Second)
			if tt.err == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tt.err)
		})
	}
}

// TestProxyE2ESharedBootstrap checks two proxies that start on the
// same address at the same moment and write their bootstraps to one
// path. The Envoy of one proxy can then load the bootstrap of the
// other proxy, which holds the policy of the other proxy.
//
// A proxy must report that it is ready only when its own Envoy serves
// the address with its own policy. At most one proxy keeps running.
// Both proxies return an error when the Envoy that takes the address
// loaded the bootstrap of the other proxy.
//
//nolint:paralleltest // e2e tests run envoy subprocesses.
func TestProxyE2ESharedBootstrap(t *testing.T) {
	requireEnvoy(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	// The startup timeout bounds the wait of a proxy whose Envoy
	// never serves the address.
	const envoySettings = "envoy:\n  startupTimeout: 5s\n"

	// The proxies differ in the status of a request for the upstream,
	// so the status shows which policy serves the address.
	policies := []struct {
		policy string
		status int
	}{
		{policy: envoySettings + "egress: []\n", status: http.StatusForbidden},
		{policy: envoySettings, status: http.StatusOK},
	}

	type proxyRun struct {
		usr    *config.User
		errCh  chan error
		status int
		done   bool
	}

	// The outcome depends on the order in which the proxies and their
	// Envoys run, so the test starts the pair several times.
	for round := range 3 {
		t.Run(strconv.Itoa(round), func(t *testing.T) {
			opts := proxyOptions{
				envoyPath:   envoyCommand,
				bindAddress: loopbackIPv4,
				httpPort:    freePort(t),
			}

			// See startProxy for the reason not to use t.Context.
			//nolint:usetesting // see comment above.
			ctx, cancel := context.WithCancel(context.Background())

			bootstrapDir := t.TempDir()
			runs := make([]*proxyRun, 0, len(policies))

			for _, p := range policies {
				dir := t.TempDir()

				usr := stubProxyUser(t, dir, p.policy)
				usr.EnvoyConfigPath = filepath.Join(bootstrapDir, "envoy.yaml")
				usr.ReadyFile = filepath.Join(dir, "ready")

				runs = append(runs, &proxyRun{
					usr:    usr,
					errCh:  make(chan error, 1),
					status: p.status,
				})
			}

			for _, r := range runs {
				go func() {
					r.errCh <- Proxy(ctx, r.usr, noManagedEnvoy(), opts)
				}()
			}

			t.Cleanup(func() {
				cancel()

				for _, r := range runs {
					if r.done {
						continue
					}

					select {
					case err := <-r.errCh:
						assert.NoError(t, err)
					case <-time.After(15 * time.Second):
						t.Error("proxy did not shut down")
					}
				}
			})

			// The start ends when each proxy either returned or
			// reports that it is ready, and at least one returned.
			require.Eventually(t, func() bool {
				returned := 0
				settled := 0

				for _, r := range runs {
					if !r.done {
						select {
						case err := <-r.errCh:
							r.done = true

							assert.True(t,
								errors.Is(err, ErrListenAddressUnavailable) || errors.Is(err, ErrEnvoyNotRunning),
								"unexpected error: %v", err)

						default:
						}
					}

					_, statErr := os.Stat(r.usr.ReadyFile)

					switch {
					case r.done:
						returned++
						settled++

					case statErr == nil:
						settled++
					}
				}

				return returned > 0 && settled == len(runs)
			}, 30*time.Second, 20*time.Millisecond, "both proxies keep running on one address")

			proxyURL, err := url.Parse("http://" + net.JoinHostPort(opts.bindAddress, strconv.Itoa(opts.httpPort)))
			require.NoError(t, err)

			client := proxyClient(t, proxyURL, x509.NewCertPool())

			for _, r := range runs {
				if r.done {
					assert.NoFileExists(t, r.usr.ReadyFile, "a proxy that returned must not signal readiness")

					continue
				}

				// The proxy reports that it is ready, so its Envoy
				// must serve the address with its policy.
				t.Logf("the proxy that answers the upstream request with status %d keeps running", r.status)
				assert.Equal(t, r.status, getStatus(t, client, upstream.URL))
			}
		})
	}
}

// TestProxyE2EEnvoyLog checks that Envoy writes its process log to
// the file that the proxy names.
//
//nolint:paralleltest // e2e tests run envoy subprocesses.
func TestProxyE2EEnvoyLog(t *testing.T) {
	requireEnvoy(t)

	logPath := filepath.Join(t.TempDir(), "logs", "envoy.log")

	// Envoy logs its startup at the info level.
	policy := "logging:\n" +
		"  envoy:\n" +
		"    level: info\n" +
		"    path: " + logPath + "\n" +
		"egress: []\n"

	startProxy(t, policy, "")

	assert.Eventually(t, func() bool {
		info, err := os.Stat(logPath)

		return err == nil && info.Size() > 0
	}, 15*time.Second, 100*time.Millisecond, "envoy did not write to its log file")
}

// TestProxyE2EEnvoyStderr checks that Envoy writes its whole output to
// its log file when it starts with the arguments of a proxy that has a
// log file. The stderr of that Envoy is the stderr of the proxy, which
// must hold only the log lines of terrarium.
//
// Envoy writes a line to its stderr when it logs the line before it
// applies --log-path. See [proxyEnvoyArgs] for the line that the
// arguments prevent.
//
//nolint:paralleltest // e2e tests run envoy subprocesses.
func TestProxyE2EEnvoyStderr(t *testing.T) {
	requireEnvoy(t)

	const token = "0123456789abcdef0123456789abcdef"

	dir := t.TempDir()
	port := freePort(t)
	cfg := parseProxyConfig(t, "egress: []\n")

	bootstrap, err := GenerateProxyEnvoyFromConfig(
		t.Context(), cfg, "", "", loopbackIPv4, port, nil, token)
	require.NoError(t, err)

	bootstrapPath := filepath.Join(dir, "envoy-proxy.yaml")
	require.NoError(t, os.WriteFile(bootstrapPath, []byte(bootstrap), 0o644))

	logPath := filepath.Join(dir, "logs", "envoy.log")
	require.NoError(t, prepareProxyEnvoyLog(logPath))

	// Envoy logs its startup at the info level.
	args := proxyEnvoyArgs(runtime.GOOS, bootstrapPath, "info", logPath)

	// See startProxy for the reason not to use t.Context.
	//nolint:usetesting // see comment above.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, envoyCommand, args...)

	cmd.Env = append(os.Environ(), envoy.ProxyProbeTokenEnv+"="+token)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 5 * time.Second
	cmd.Cancel = func() error {
		return cmd.Process.Signal(syscall.SIGTERM)
	}

	require.NoError(t, cmd.Start())

	// Envoy has applied its arguments when it serves the address.
	addr := net.JoinHostPort(loopbackIPv4, strconv.Itoa(port))
	waitErr := waitForProxyListener(t.Context(), addr, token, nil, 15*time.Second)

	cancel()

	// Envoy exits with status 0 after SIGTERM, and Wait then returns
	// the error of the canceled context. Wait also returns only after
	// the buffers hold the whole output of Envoy.
	require.ErrorIs(t, cmd.Wait(), context.Canceled)
	require.NoError(t, waitErr)

	assert.Empty(t, stderr.String(), "envoy wrote to its stderr")
	assert.Empty(t, stdout.String(), "envoy wrote to its stdout")

	info, err := os.Stat(logPath)
	require.NoError(t, err)
	assert.Positive(t, info.Size(), "envoy did not write to its log file")
}

// shortTempDir creates a temp dir directly under /tmp and removes it
// when the test ends. A Unix socket path has a small length limit, and
// the [testing.T.TempDir] path on macOS uses most of it.
func shortTempDir(t *testing.T) string {
	t.Helper()

	//nolint:usetesting // t.TempDir is too long, see comment above.
	dir, err := os.MkdirTemp("/tmp", "terrarium-")
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, os.RemoveAll(dir))
	})

	return dir
}

// countEnvoyEvents returns the number of Envoy events for domain in
// the stats DB at dbPath, or zero when the DB is not readable yet.
func countEnvoyEvents(t *testing.T, dbPath, domain string) int {
	t.Helper()

	db, err := eventstore.OpenReadOnly(t.Context(), dbPath)
	if err != nil {
		return 0
	}

	defer func() {
		assert.NoError(t, db.Close())
	}()

	var n int

	err = db.QueryRowContext(t.Context(),
		`SELECT COUNT(*) FROM events WHERE source = 'envoy' AND domain = ?`, domain).Scan(&n)
	if err != nil {
		return 0
	}

	return n
}

// countEnvoyStatusEvents returns the number of Envoy events with the
// HTTP status in the stats DB at dbPath, or zero when the DB is not
// readable yet.
func countEnvoyStatusEvents(t *testing.T, dbPath string, status int) int {
	t.Helper()

	db, err := eventstore.OpenReadOnly(t.Context(), dbPath)
	if err != nil {
		return 0
	}

	defer func() {
		assert.NoError(t, db.Close())
	}()

	var n int

	err = db.QueryRowContext(t.Context(),
		`SELECT COUNT(*) FROM events WHERE source = 'envoy' AND http_status = ?`, status).Scan(&n)
	if err != nil {
		return 0
	}

	return n
}

// rawRequestStatus writes request to the proxy at proxyURL over a new
// connection and returns the status of the response.
func rawRequestStatus(t *testing.T, proxyURL *url.URL, request string) int {
	t.Helper()

	dialer := net.Dialer{Timeout: 5 * time.Second}

	conn, err := dialer.DialContext(t.Context(), "tcp", proxyURL.Host)
	require.NoError(t, err)

	defer func() {
		assert.NoError(t, conn.Close())
	}()

	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = io.WriteString(conn, request)
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)

	defer func() {
		assert.NoError(t, resp.Body.Close())
	}()

	return resp.StatusCode
}

// tunnelConn is the connection of a client after the proxy answered
// its CONNECT request. It reads through the buffer that read the
// answer, so it returns the bytes of the tunnel that the buffer holds.
type tunnelConn struct {
	net.Conn

	r *bufio.Reader
}

// Read reads the next bytes of the tunnel.
func (c *tunnelConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// connectHTTP10 sends an HTTP/1.0 CONNECT request for authority to the
// proxy at proxyURL, in the form that `openssl s_client -proxy` sends
// it. It requires status 200 and returns the connection, which then
// carries the tunnel. The connection closes when the test ends.
func connectHTTP10(t *testing.T, proxyURL *url.URL, authority string) net.Conn {
	t.Helper()

	dialer := net.Dialer{Timeout: 5 * time.Second}

	conn, err := dialer.DialContext(t.Context(), "tcp", proxyURL.Host)
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, conn.Close())
	})

	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))

	_, err = io.WriteString(conn, "CONNECT "+authority+" HTTP/1.0\r\n\r\n")
	require.NoError(t, err)

	r := bufio.NewReader(conn)

	// The request tells ReadResponse that the answer to a CONNECT has
	// no body, so the bytes after the header stay in the buffer.
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)

	return &tunnelConn{Conn: conn, r: r}
}

// rawRoundTrip writes request to conn as it is, and returns the status
// and the body of the response. The caller sets the deadline of conn
// and closes it.
func rawRoundTrip(t *testing.T, conn io.ReadWriter, request string) (int, string) {
	t.Helper()

	_, err := io.WriteString(conn, request)
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)

	defer func() {
		assert.NoError(t, resp.Body.Close())
	}()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, string(body)
}

// TestProxyE2EStatsDefaultSocket checks that the proxy records Envoy
// access events when the policy omits stats.socket. The default
// socket sits in a per-user directory, so the proxy can create it
// without root. The name of the socket holds the listen address, so
// each proxy has its own socket.
//
//nolint:paralleltest // e2e tests set env and run envoy subprocesses.
func TestProxyE2EStatsDefaultSocket(t *testing.T) {
	requireEnvoy(t)

	runtimeDir := shortTempDir(t)
	dbPath := filepath.Join(t.TempDir(), "stats.db")

	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)

	policy := "stats:\n" +
		"  enabled: true\n" +
		"  path: " + dbPath + "\n" +
		"  flushIntervalMs: 100\n" +
		"egress: []\n"

	proxyURL, _ := startProxy(t, policy, "")
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	fi, err := os.Stat(filepath.Join(runtimeDir, "terrarium",
		"accesslog-127.0.0.1-"+proxyURL.Port()+".sock"))
	require.NoError(t, err)
	assert.Equal(t, os.ModeSocket, fi.Mode().Type())

	// Only the owner can connect. The events counted at the end of the
	// test show that Envoy, which runs as the same user, still does.
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	assert.Equal(t, http.StatusForbidden,
		getStatus(t, client, "http://recorded.example/"))

	assert.Eventually(t, func() bool {
		return countEnvoyEvents(t, dbPath, "recorded.example") > 0
	}, 15*time.Second, 250*time.Millisecond)

	// The proxy sent its probe request before the request of the
	// client. The probe is not traffic of a client, so the access
	// loggers skip it.
	assert.Zero(t, countEnvoyEvents(t, dbPath, envoy.ProxyProbeHost))

	// A request without a Host header has no authority. The access
	// loggers must not take it for the probe request.
	assert.Zero(t, countEnvoyStatusEvents(t, dbPath, http.StatusBadRequest))
	assert.Equal(t, http.StatusBadRequest,
		rawRequestStatus(t, proxyURL, "GET / HTTP/1.1\r\n\r\n"))

	assert.Eventually(t, func() bool {
		return countEnvoyStatusEvents(t, dbPath, http.StatusBadRequest) > 0
	}, 15*time.Second, 250*time.Millisecond)
}

// TestProxyE2EStatsWithoutAccessLogServer checks a proxy whose event
// store does not open, and a proxy whose access log socket does not
// bind. Each proxy must still serve its listen address and enforce its
// policy. Its Envoy must run a bootstrap that holds neither an access
// logger nor the access log cluster.
//
// That Envoy is the second one that the proxy starts. The test
// therefore also shows that the second Envoy binds the address that
// the first one held.
//
// The test replaces the default logger, which is incompatible with
// t.Parallel().
//
//nolint:paralleltest,tparallel // see comment above.
func TestProxyE2EStatsWithoutAccessLogServer(t *testing.T) {
	requireEnvoy(t)

	tests := map[string]struct {
		badPath   bool
		badSocket bool
	}{
		"no event store":          {badPath: true},
		"socket that cannot bind": {badSocket: true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)

			proxyURL, usr := startProxy(t, proxyStatsPolicy(t, tt.badPath, tt.badSocket), "")
			client := proxyClient(t, proxyURL, x509.NewCertPool())

			port, err := strconv.Atoi(proxyURL.Port())
			require.NoError(t, err)

			bootstrapPath := proxyBootstrapPath(usr, proxyOptions{bindAddress: "127.0.0.1", httpPort: port})

			assert.Empty(t, accessLogMarkersIn(t, bootstrapPath))
			assert.Contains(t, logs.String(), noAccessLogServerWarning)

			// The policy allows only its domain on port 443.
			assert.Equal(t, http.StatusForbidden,
				getStatus(t, client, "http://denied.example/"))
		})
	}
}

// proxyEvent holds the fields of an Envoy event that
// [TestProxyE2EStatsEvents] compares.
type proxyEvent struct {
	Decision eventstore.Decision
	Protocol eventstore.Protocol
	Domain   string
	Method   string
	Path     string
	Status   int
	Port     int

	// Upstream is true when an allow event holds the address of an
	// upstream. It is false for every other event, because a deny
	// event holds an address only when Envoy chose the upstream before
	// it denied the connection.
	Upstream bool
}

// envoyEvents returns the Envoy events in the stats DB at dbPath,
// without the events of the requests that [waitProxyReady] sent.
func envoyEvents(t *testing.T, dbPath string) []proxyEvent {
	t.Helper()

	r, err := eventstore.OpenReader(t.Context(), dbPath)
	require.NoError(t, err)

	defer func() { assert.NoError(t, r.Close()) }()

	page, err := r.Events(t.Context(), eventstore.EventsQuery{
		Filter: eventstore.Filter{Source: eventstore.SourceEnvoy},
		Limit:  -1,
	})
	require.NoError(t, err)

	var events []proxyEvent

	for i := range page.Events {
		ev := &page.Events[i]
		if ev.Domain == "proxy-readiness.invalid" {
			continue
		}

		events = append(events, proxyEvent{
			Decision: ev.Decision,
			Protocol: ev.Protocol,
			Domain:   ev.Domain,
			Method:   ev.HTTPMethod,
			Path:     ev.HTTPPath,
			Status:   ev.HTTPStatus,
			Port:     ev.Port,
			Upstream: ev.Decision == eventstore.DecisionAllow && ev.DstIP.IsValid(),
		})
	}

	return events
}

// TestProxyE2EStatsEvents checks that a proxy with a filtered policy
// records one event for each decision. The front listener sends plain
// HTTP requests and the payload of tunnels to internal listeners, which
// apply the policy. The internal listener records such a request, and
// the front listener records only the requests that it answers itself.
//
//nolint:paralleltest // e2e tests set env and run envoy subprocesses.
func TestProxyE2EStatsEvents(t *testing.T) {
	requireEnvoy(t)
	requireUDPLoopback(t)

	caPath, tlsCfg := e2eCerts(t, "tunnel.example", "l7.example")

	ports := freePorts(t, 2)
	tunnelPort, l7Port := strconv.Itoa(ports[0]), strconv.Itoa(ports[1])

	startTLSServer(t, "127.0.0.1:"+tunnelPort, tlsCfg, "tunneled upstream")
	startTLSServer(t, "127.0.0.1:"+l7Port, tlsCfg, "mitm upstream")

	// The proxy connects to the HTTP default port of the upstream of
	// an allowed plain HTTP request. Not every host lets the test bind
	// port 80, and the test then sends no such request.
	lc := net.ListenConfig{}

	ln80, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:80")
	port80 := err == nil

	if port80 {
		require.NoError(t, ln80.Close())
		startHTTPServer(t, "127.0.0.1:80", fixedBodyHandler(t, "plain upstream"))
	}

	// The proxy validates its re-encrypted upstream connection against
	// the system bundle, so point the bundle at the test CA.
	t.Setenv("SSL_CERT_FILE", caPath)
	t.Setenv("XDG_RUNTIME_DIR", shortTempDir(t))

	dbPath := filepath.Join(t.TempDir(), "stats.db")
	dnsAddr := dnstest.StartServer(t, "127.0.0.1")

	policy := "stats:\n" +
		"  enabled: true\n" +
		"  path: " + dbPath + "\n" +
		"  flushIntervalMs: 100\n" +
		"egress:\n" +
		"  - toFQDNs:\n" +
		"      - matchName: plain.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"80\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /allowed.*\n" +
		"  - toFQDNs:\n" +
		"      - matchName: tunnel.example\n" +
		"      - matchPattern: '*.wild.example'\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"" + tunnelPort + "\"\n" +
		"  - toFQDNs:\n" +
		"      - matchName: l7.example\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"" + l7Port + "\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - path: /allowed.*\n"

	proxyURL, usr := startProxy(t, policy, dnsAddr)

	// The client of the tunneled host sees the certificate of the
	// upstream. The client of the host with L7 rules sees the MITM
	// leaf of the proxy.
	tunnelClient := proxyClient(t, proxyURL, loadPool(t, caPath))
	mitmPool := loadPool(t, filepath.Join(usr.CADir, "ca.pem"))

	httpEvent := func(
		decision eventstore.Decision, domain, method, path string, status, port int, upstream bool,
	) proxyEvent {
		return proxyEvent{
			Decision: decision,
			Protocol: eventstore.ProtocolHTTP,
			Domain:   domain,
			Method:   method,
			Path:     path,
			Status:   status,
			Port:     port,
			Upstream: upstream,
		}
	}

	var want []proxyEvent

	// The internal HTTP listener denies these plain HTTP requests.
	// Envoy chose no upstream for them, and their authority names no
	// port, so their events hold the default port of HTTP.
	assert.Equal(t, http.StatusForbidden,
		getStatus(t, tunnelClient, "http://denied.example/"))
	assert.Equal(t, http.StatusForbidden,
		getStatus(t, tunnelClient, "http://plain.example/forbidden"))

	want = append(want,
		httpEvent(eventstore.DecisionDeny, "denied.example", "GET", "/", http.StatusForbidden, 80, false),
		httpEvent(eventstore.DecisionDeny, "plain.example", "GET", "/forbidden", http.StatusForbidden, 80, false),
	)

	// The front listener denies a plain HTTP request for another port
	// than 80, a CONNECT request for an authority outside the policy,
	// and a CONNECT request for a host of the policy on a port that
	// the policy does not allow. Each event holds the port of the
	// authority, so the last event differs from an event of the port
	// that the policy allows.
	assert.Equal(t, http.StatusForbidden,
		getStatus(t, tunnelClient, "http://plain.example:8080/"))

	for _, authority := range []string{"denied.example:443", "tunnel.example:8443"} {
		assert.Equal(t, http.StatusForbidden, rawRequestStatus(t, proxyURL,
			"CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\n\r\n"))
	}

	want = append(want,
		httpEvent(eventstore.DecisionDeny, "plain.example", "GET", "/", http.StatusForbidden, 8080, false),
		httpEvent(eventstore.DecisionDeny, "denied.example", "CONNECT", "", http.StatusForbidden, 443, false),
		httpEvent(eventstore.DecisionDeny, "tunnel.example", "CONNECT", "", http.StatusForbidden, 8443, false),
	)

	// The front listener also answers a request that matches no route,
	// such as a request without a Host header. The request names no
	// authority, so its event holds no port.
	assert.Equal(t, http.StatusBadRequest,
		rawRequestStatus(t, proxyURL, "GET / HTTP/1.1\r\n\r\n"))

	want = append(want,
		httpEvent(eventstore.DecisionError, "", "GET", "/", http.StatusBadRequest, 0, false))

	if port80 {
		assert.Equal(t, http.StatusOK,
			getStatus(t, tunnelClient, "http://plain.example/allowed"))

		want = append(want,
			httpEvent(eventstore.DecisionAllow, "plain.example", "GET", "/allowed", http.StatusOK, 80, true))
	}

	// Envoy records the connection of a tunneled host when the
	// connection closes.
	assert.Equal(t, http.StatusOK,
		getStatus(t, tunnelClient, "https://tunnel.example:"+tunnelPort+"/"))
	tunnelClient.CloseIdleConnections()

	want = append(want, proxyEvent{
		Decision: eventstore.DecisionAllow,
		Protocol: eventstore.ProtocolTCP,
		Domain:   "tunnel.example",
		Port:     ports[0],
		Upstream: true,
	})

	// The front listener opens a tunnel for an authority that matches
	// the wildcard. The internal TLS listener then denies the
	// connection, because its server name has one label too many.
	// Envoy denies the connection before it chooses an upstream, so the
	// event holds no port.
	deep := tls.Client(connectHTTP10(t, proxyURL, "a.b.wild.example:"+tunnelPort), &tls.Config{
		ServerName: "a.b.wild.example",
		RootCAs:    loadPool(t, caPath),
		MinVersion: tls.VersionTLS12,
	})
	require.Error(t, deep.HandshakeContext(t.Context()))

	want = append(want, proxyEvent{
		Decision: eventstore.DecisionDeny,
		Protocol: eventstore.ProtocolTCP,
		Domain:   "a.b.wild.example",
	})

	// The internal TLS listener denies a tunnel whose server name the
	// policy does not allow on the port. It also denies a tunnel
	// without a server name, and the client sends no server name for
	// an IP address.
	for _, serverName := range []string{"other.example", "127.0.0.1"} {
		conn := tls.Client(connectHTTP10(t, proxyURL, "tunnel.example:"+tunnelPort), &tls.Config{
			ServerName: serverName,
			RootCAs:    loadPool(t, caPath),
			MinVersion: tls.VersionTLS12,
		})
		require.Error(t, conn.HandshakeContext(t.Context()))
	}

	// The event of a tunnel without a server name has no domain.
	want = append(want,
		proxyEvent{
			Decision: eventstore.DecisionDeny,
			Protocol: eventstore.ProtocolTCP,
			Domain:   "other.example",
		},
		proxyEvent{
			Decision: eventstore.DecisionDeny,
			Protocol: eventstore.ProtocolTCP,
		},
	)

	// The front listener tunnels a CONNECT request for port 80 into the
	// internal HTTP listener, which records each request inside the
	// tunnel.
	plainTunnel := connectHTTP10(t, proxyURL, "plain.example:80")
	status, _ := rawRoundTrip(t, plainTunnel,
		"GET /forbidden HTTP/1.1\r\nHost: plain.example\r\n\r\n")
	assert.Equal(t, http.StatusForbidden, status)

	want = append(want,
		httpEvent(eventstore.DecisionDeny, "plain.example", "GET", "/forbidden", http.StatusForbidden, 80, false))

	// Envoy records each request inside the tunnel to a host with L7
	// rules, and it records the tunnel when the tunnel closes. Each
	// request gets its own client, so each request opens one tunnel.
	// The event of the denied request holds no port, because Envoy
	// chose no upstream and the authority of a request inside a TLS
	// tunnel names no port.
	l7Tunnel := proxyEvent{
		Decision: eventstore.DecisionAllow,
		Protocol: eventstore.ProtocolTCP,
		Domain:   "l7.example",
	}

	for _, req := range []struct {
		path   string
		status int
		event  proxyEvent
	}{
		{
			path:   "/allowed",
			status: http.StatusOK,
			event: httpEvent(
				eventstore.DecisionAllow, "l7.example", "GET", "/allowed", http.StatusOK, ports[1], true),
		},
		{
			path:   "/forbidden",
			status: http.StatusForbidden,
			event: httpEvent(
				eventstore.DecisionDeny, "l7.example", "GET", "/forbidden", http.StatusForbidden, 0, false),
		},
	} {
		l7Client := proxyClient(t, proxyURL, mitmPool)
		assert.Equal(t, req.status, getStatus(t, l7Client, "https://l7.example:"+l7Port+req.path))
		l7Client.CloseIdleConnections()

		want = append(want, req.event, l7Tunnel)
	}

	// A tunnel to a host with L7 rules can carry no request, such as
	// the tunnel of a client that does not trust the MITM CA of the
	// proxy. Envoy closes the tunnel after the handshake fails, and it
	// records the tunnel as an error, because no data passed.
	untrusting := tls.Client(connectHTTP10(t, proxyURL, "l7.example:"+l7Port), &tls.Config{
		ServerName: "l7.example",
		RootCAs:    loadPool(t, caPath),
		MinVersion: tls.VersionTLS12,
	})
	require.Error(t, untrusting.HandshakeContext(t.Context()))

	want = append(want, proxyEvent{
		Decision: eventstore.DecisionError,
		Protocol: eventstore.ProtocolTCP,
		Domain:   "l7.example",
	})

	// A tunnel that the client closes before it starts the TLS
	// handshake records no event. The internal TLS listener reads no
	// server name, so it applies no filter chain to the connection.
	for _, authority := range []string{"tunnel.example:" + tunnelPort, "l7.example:" + l7Port} {
		assert.Equal(t, http.StatusOK, rawRequestStatus(t, proxyURL,
			"CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\n\r\n"))
	}

	require.Eventually(t, func() bool {
		return len(envoyEvents(t, dbPath)) >= len(want)
	}, 15*time.Second, 100*time.Millisecond)

	// Envoy sends its events every 100 milliseconds, so an event that
	// the proxy must not record arrives within this second.
	time.Sleep(time.Second)

	assert.ElementsMatch(t, want, envoyEvents(t, dbPath))
}

// TestProxyE2EStatsEventsUnrestricted checks the events of a proxy
// with an unrestricted policy. Such a proxy has no internal listener,
// so the front listener records each request, and a tunnel is one
// CONNECT request.
//
//nolint:paralleltest // e2e tests set env and run envoy subprocesses.
func TestProxyE2EStatsEventsUnrestricted(t *testing.T) {
	requireEnvoy(t)

	caPath, tlsCfg := e2eCerts(t, "tunnel.example")

	ports := freePorts(t, 2)
	httpPort, tlsPort := strconv.Itoa(ports[0]), strconv.Itoa(ports[1])

	startHTTPServer(t, "127.0.0.1:"+httpPort, fixedBodyHandler(t, "plain upstream"))
	startTLSServer(t, "127.0.0.1:"+tlsPort, tlsCfg, "tunneled upstream")

	t.Setenv("XDG_RUNTIME_DIR", shortTempDir(t))

	dbPath := filepath.Join(t.TempDir(), "stats.db")

	policy := "stats:\n" +
		"  enabled: true\n" +
		"  path: " + dbPath + "\n" +
		"  flushIntervalMs: 100\n"

	proxyURL, _ := startProxy(t, policy, "")
	// The requests name their upstream by address, so the test does
	// not depend on the resolver of the host. The client checks the
	// certificate of the upstream against the name of the leaf.
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				ServerName: "tunnel.example",
				RootCAs:    loadPool(t, caPath),
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	assert.Equal(t, http.StatusOK,
		getStatus(t, client, "http://127.0.0.1:"+httpPort+"/plain"))

	// Envoy records the CONNECT request when the tunnel closes.
	assert.Equal(t, http.StatusOK,
		getStatus(t, client, "https://127.0.0.1:"+tlsPort+"/"))
	client.CloseIdleConnections()

	want := []proxyEvent{
		{
			Decision: eventstore.DecisionAllow,
			Protocol: eventstore.ProtocolHTTP,
			Domain:   "127.0.0.1",
			Method:   "GET",
			Path:     "/plain",
			Status:   http.StatusOK,
			Port:     ports[0],
			Upstream: true,
		},
		{
			Decision: eventstore.DecisionAllow,
			Protocol: eventstore.ProtocolHTTP,
			Domain:   "127.0.0.1",
			Method:   "CONNECT",
			Status:   http.StatusOK,
			Port:     ports[1],
			Upstream: true,
		},
	}

	require.Eventually(t, func() bool {
		return len(envoyEvents(t, dbPath)) >= len(want)
	}, 15*time.Second, 100*time.Millisecond)

	// Envoy sends its events every 100 milliseconds, so an event that
	// the proxy must not record arrives within this second.
	time.Sleep(time.Second)

	assert.ElementsMatch(t, want, envoyEvents(t, dbPath))
}

// TestProxyE2EStatsEventsAtShutdown checks that a proxy that stops
// records the events of the requests that it served immediately before
// the stop. Envoy sends its events once in each flush interval, so the
// proxy must keep Envoy running until that flush.
//
//nolint:paralleltest // e2e tests set env and run envoy subprocesses.
func TestProxyE2EStatsEventsAtShutdown(t *testing.T) {
	requireEnvoy(t)

	port := freePort(t)
	upstreamPort := strconv.Itoa(port)
	startHTTPServer(t, "127.0.0.1:"+upstreamPort, fixedBodyHandler(t, "plain upstream"))

	t.Setenv("XDG_RUNTIME_DIR", shortTempDir(t))

	dbPath := filepath.Join(t.TempDir(), "stats.db")

	// The policy keeps the default flush interval of one second. The
	// test stops the proxy a few milliseconds after the last response,
	// so Envoy still holds the events at that moment.
	policy := "stats:\n" +
		"  enabled: true\n" +
		"  path: " + dbPath + "\n"

	proxyURL, _, stop := startStoppableProxy(t, policy, "")
	client := proxyClient(t, proxyURL, x509.NewCertPool())

	paths := []string{"/last-1", "/last-2", "/last-3"}
	want := make([]proxyEvent, 0, len(paths))

	// The requests name their upstream by address, so the test does
	// not depend on the resolver of the host.
	for _, path := range paths {
		assert.Equal(t, http.StatusOK,
			getStatus(t, client, "http://127.0.0.1:"+upstreamPort+path))

		want = append(want, proxyEvent{
			Decision: eventstore.DecisionAllow,
			Protocol: eventstore.ProtocolHTTP,
			Domain:   "127.0.0.1",
			Method:   "GET",
			Path:     path,
			Status:   http.StatusOK,
			Port:     port,
			Upstream: true,
		})
	}

	stop()

	assert.ElementsMatch(t, want, envoyEvents(t, dbPath))
	requireHeartbeatAfterEvents(t, dbPath)
}

// requireHeartbeatAfterEvents checks that the latest heartbeat of the
// only instance of the store at dbPath holds the time of a write that
// is no earlier than the newest event. A heartbeat from before the
// write of the last events holds an older time or none.
func requireHeartbeatAfterEvents(t *testing.T, dbPath string) {
	t.Helper()

	r, err := eventstore.OpenReader(t.Context(), dbPath)
	require.NoError(t, err)

	defer func() { assert.NoError(t, r.Close()) }()

	instances, err := r.Instances(t.Context())
	require.NoError(t, err)
	require.Len(t, instances, 1)

	page, err := r.Events(t.Context(), eventstore.EventsQuery{Limit: -1})
	require.NoError(t, err)
	require.NotEmpty(t, page.Events)

	var newest time.Time

	for i := range page.Events {
		if page.Events[i].Time.After(newest) {
			newest = page.Events[i].Time
		}
	}

	hb, ok, err := r.LatestHeartbeat(t.Context(), instances[0].ID)
	require.NoError(t, err)
	require.True(t, ok)
	require.False(t, hb.EventStoreLastWrite.IsZero(),
		"latest heartbeat holds no write")
	assert.False(t, hb.EventStoreLastWrite.Before(newest),
		"latest heartbeat holds the write %s, before the newest event %s",
		hb.EventStoreLastWrite, newest)
}

// TestProxyE2EPolicySnapshot checks that a proxy with stats enabled
// records the policy that it serves. The store holds one snapshot of
// the proxy, and the instance row names the listen address and the
// config file. The policy injects a header value, which the database
// files must not hold.
//
//nolint:paralleltest // e2e tests set env and run envoy subprocesses.
func TestProxyE2EPolicySnapshot(t *testing.T) {
	requireEnvoy(t)

	dbDir := t.TempDir()
	dbPath := filepath.Join(dbDir, "stats.db")

	t.Setenv("XDG_RUNTIME_DIR", shortTempDir(t))

	policy := "stats:\n" +
		"  enabled: true\n" +
		"  path: " + dbPath + "\n" +
		snapshotSecretEgress

	proxyURL, usr := startProxy(t, policy, "")

	// The proxy records the snapshot before it creates the ready
	// file, and the writer goroutine of the store adds the row.
	require.Eventually(t, func() bool { return len(policySnapshots(t, dbPath)) > 0 },
		15*time.Second, 50*time.Millisecond)

	infos := policySnapshots(t, dbPath)
	require.Len(t, infos, 1)
	assert.Equal(t, eventstore.SecurityFiltered, infos[0].Mode)
	assert.Equal(t, usr.ConfigPath, infos[0].ConfigPath)

	got := latestPolicy(t, dbPath, infos[0].InstanceID)

	parsed, err := config.ParseConfig(t.Context(), []byte(got.YAML))
	require.NoError(t, err, "stored document:\n%s", got.YAML)
	assert.Equal(t, parseProxyConfig(t, policy).Redacted(), parsed)

	requireNoSecretInDir(t, dbDir, snapshotSecret)

	r, err := eventstore.OpenReader(t.Context(), dbPath)
	require.NoError(t, err)

	t.Cleanup(func() { assert.NoError(t, r.Close()) })

	instances, err := r.Instances(t.Context())
	require.NoError(t, err)
	require.Len(t, instances, 1)
	assert.Equal(t, infos[0].InstanceID, instances[0].ID)
	assert.Equal(t, eventstore.ModeProxy, instances[0].Mode)
	assert.Equal(t, "127.0.0.1-"+proxyURL.Port(), instances[0].Name)
	assert.Equal(t, usr.ConfigPath, instances[0].ConfigPath)
}

// TestProxyE2EHeartbeat checks that a proxy with stats enabled records
// a heartbeat when it starts and one more when its context ends,
// before it closes the store. The age of the heartbeat is how a reader
// of the store finds a proxy that stopped without recording its end.
//
//nolint:paralleltest // e2e tests set env and run envoy subprocesses.
func TestProxyE2EHeartbeat(t *testing.T) {
	requireEnvoy(t)

	dbPath := filepath.Join(t.TempDir(), "stats.db")

	t.Setenv("XDG_RUNTIME_DIR", shortTempDir(t))

	policy := "stats:\n" +
		"  enabled: true\n" +
		"  path: " + dbPath + "\n" +
		"egress: []\n"

	// The time of the heartbeat of the start, which the test sets
	// before it returns.
	var firstHeartbeat time.Time

	// Cleanup functions run in reverse order, so this function runs
	// after the cleanup of startProxy has stopped the proxy.
	t.Cleanup(func() {
		if !firstHeartbeat.IsZero() {
			requireFinalProxyHeartbeat(t, dbPath, firstHeartbeat)
		}
	})

	startProxy(t, policy, "")

	firstHeartbeat = requireStartProxyHeartbeat(t, dbPath)
}

// TestProxyE2EHeartbeatEnvoyExit checks that a proxy whose Envoy exits
// records its final heartbeat before it closes the store. The context
// of the proxy does not end, so the final heartbeat comes from the
// stop function of the heartbeat, which must run before the store
// closes.
//
//nolint:paralleltest // e2e tests set env and run envoy subprocesses.
func TestProxyE2EHeartbeatEnvoyExit(t *testing.T) {
	requireEnvoy(t)

	hostEnvoy, err := exec.LookPath("envoy")
	require.NoError(t, err)

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "stats.db")
	pidPath := filepath.Join(dir, "envoy.pid")

	// The wrapper records its PID, which exec keeps for Envoy.
	wrapperPath := filepath.Join(dir, "envoy-wrapper")
	wrapper := "#!/bin/sh\necho $$ >'" + pidPath + "'\nexec '" + hostEnvoy + "' \"$@\"\n"
	require.NoError(t, os.WriteFile(wrapperPath, []byte(wrapper), 0o755))

	t.Setenv("XDG_RUNTIME_DIR", shortTempDir(t))

	policyPath := filepath.Join(dir, "policy.yaml")
	require.NoError(t, os.WriteFile(policyPath, []byte("stats:\n"+
		"  enabled: true\n"+
		"  path: "+dbPath+"\n"+
		"egress: []\n"), 0o644))

	usr := &config.User{
		ConfigPath:      policyPath,
		CADir:           filepath.Join(dir, "ca"),
		CertsDir:        filepath.Join(dir, "certs"),
		EnvoyConfigPath: filepath.Join(dir, "envoy.yaml"),
		ReadyFile:       filepath.Join(dir, "ready"),
	}

	opts := proxyOptions{
		envoyPath:   wrapperPath,
		bindAddress: "127.0.0.1",
		httpPort:    freePort(t),
	}

	// The cancel stops a proxy that the test leaves running after a
	// failed check.
	//nolint:usetesting // t.Context ends before the proxy returns.
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)

	go func() {
		errCh <- Proxy(ctx, usr, noManagedEnvoy(), opts)
	}()

	t.Cleanup(func() {
		cancel()

		select {
		case <-errCh:
		case <-time.After(15 * time.Second):
			t.Error("proxy did not shut down")
		}
	})

	requireReadyFile(t, usr.ReadyFile)

	firstHeartbeat := requireStartProxyHeartbeat(t, dbPath)

	pidText, err := os.ReadFile(pidPath)
	require.NoError(t, err)

	pid, err := strconv.Atoi(strings.TrimSpace(string(pidText)))
	require.NoError(t, err)

	require.NoError(t, syscall.Kill(pid, syscall.SIGTERM))

	select {
	case err = <-errCh:
		require.ErrorIs(t, err, ErrEnvoyNotRunning)

		// The cleanup must not wait for the result again.
		errCh <- err

	case <-time.After(15 * time.Second):
		t.Fatal("proxy did not return after its envoy exited")
	}

	requireFinalProxyHeartbeat(t, dbPath, firstHeartbeat)
}

// requireStartProxyHeartbeat waits for the heartbeat that the only
// instance of the store at dbPath records at its start, and returns
// the time of that heartbeat. The instance must be a proxy.
func requireStartProxyHeartbeat(t *testing.T, dbPath string) time.Time {
	t.Helper()

	r, err := eventstore.OpenReader(t.Context(), dbPath)
	require.NoError(t, err)

	defer func() { assert.NoError(t, r.Close()) }()

	instances, err := r.Instances(t.Context())
	require.NoError(t, err)
	require.Len(t, instances, 1)
	require.Equal(t, eventstore.ModeProxy, instances[0].Mode)

	// The writer goroutine of the store adds the row.
	require.Eventually(t, func() bool {
		_, ok, hbErr := r.LatestHeartbeat(t.Context(), instances[0].ID)
		return hbErr == nil && ok
	}, 15*time.Second, 50*time.Millisecond)

	hb, ok, err := r.LatestHeartbeat(t.Context(), instances[0].ID)
	require.NoError(t, err)
	require.True(t, ok)
	assert.WithinDuration(t, time.Now(), hb.RecordedAt, time.Minute)

	// A proxy has no firewall log and no DNS cache.
	assert.Zero(t, hb.NFLogKernelDrops)
	assert.Zero(t, hb.NFLogParseErrors)
	assert.True(t, hb.NFLogLastEvent.IsZero())
	assert.Zero(t, hb.DNSCacheSize)
	assert.Zero(t, hb.DNSCacheEvictions)

	return hb.RecordedAt
}

// requireFinalProxyHeartbeat checks the store at dbPath after its only
// instance stopped. The instance must have recorded its end and a
// heartbeat after first. The store drops a heartbeat that arrives after
// it closed, so the later heartbeat shows that the instance recorded
// its final heartbeat before it closed the store.
func requireFinalProxyHeartbeat(t *testing.T, dbPath string, first time.Time) {
	t.Helper()

	// The test context has ended when a cleanup calls this function.
	//nolint:usetesting // see comment above.
	ctx := context.Background()

	r, err := eventstore.OpenReader(ctx, dbPath)
	require.NoError(t, err)

	defer func() { assert.NoError(t, r.Close()) }()

	instances, err := r.Instances(ctx)
	require.NoError(t, err)
	require.Len(t, instances, 1)
	assert.False(t, instances[0].EndedAt.IsZero(), "proxy recorded no end")

	hb, ok, err := r.LatestHeartbeat(ctx, instances[0].ID)
	require.NoError(t, err)
	require.True(t, ok)
	assert.True(t, hb.RecordedAt.After(first),
		"latest heartbeat %s is not after the heartbeat of the start %s",
		hb.RecordedAt, first)
}

// TestProxyBootstrapStatsSocketTooLong checks that Envoy accepts the
// proxy bootstrap when stats.socket is longer than the platform limit.
// Envoy rejects a bootstrap that names such a path, so the bootstrap
// must leave the access loggers out.
func TestProxyBootstrapStatsSocketTooLong(t *testing.T) {
	t.Parallel()
	requireEnvoy(t)

	cfg := parseProxyConfig(t, "stats:\n"+
		"  enabled: true\n"+
		"  socket: /"+strings.Repeat("a", accesslog.MaxSocketPathLen)+"\n"+
		"egress: []\n")

	requireEnvoyLoadsProxyBootstrap(t, cfg, "")
}

// TestProxyBootstrapReservedHeaderMatches checks that Envoy accepts
// the proxy bootstrap of each headerMatches entry that the config
// validation allows for the Host header and for a header whose name
// starts with ":". Envoy rejects a route that adds or removes one of
// these headers, so the entries must generate a route without such a
// change.
func TestProxyBootstrapReservedHeaderMatches(t *testing.T) {
	t.Parallel()
	requireEnvoy(t)

	// The bootstrap of an HTTP rule names the CA bundle that verifies
	// the upstream certificates, and Envoy reads that file.
	caPath, _ := e2eCerts(t, "test.example")

	tests := map[string]struct {
		entry string
	}{
		"Host without mismatch": {
			entry: "name: Host, value: other.example",
		},
		"Host LOG": {
			entry: "name: Host, value: other.example, mismatch: LOG",
		},
		"Host DELETE without value": {
			entry: "name: Host, mismatch: DELETE",
		},
		"authority without mismatch": {
			entry: `name: ":authority", value: other.example`,
		},
		"authority LOG": {
			entry: `name: ":authority", value: other.example, mismatch: LOG`,
		},
		"path DELETE without value": {
			entry: `name: ":path", mismatch: DELETE`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := parseProxyConfig(t, "egress:\n"+
				"  - toFQDNs:\n"+
				"      - matchName: test.example\n"+
				"    toPorts:\n"+
				"      - ports:\n"+
				"          - port: \"80\"\n"+
				"        rules:\n"+
				"          http:\n"+
				"            - method: GET\n"+
				"              headerMatches:\n"+
				"                - {"+tt.entry+"}\n")

			requireEnvoyLoadsProxyBootstrap(t, cfg, caPath)
		})
	}
}

// TestProxyBootstrapHeaderNamesAndValues checks that Envoy accepts the
// proxy bootstrap of header names and header values that the config
// validation accepts. The rules hold a name with every character of an
// HTTP token, and a name and a value of the maximum length. One value
// holds a tab and bytes past ASCII. The validation rejects each name
// and each value past these limits, because Envoy does not accept them.
//
// The bootstrap escapes some characters, and an escape makes the text
// in the bootstrap longer than the name or the value. Other rules
// therefore hold a name of the maximum length with characters that the
// bootstrap escapes, and values of the maximum length with a "%".
//
// Other values hold a character that Envoy reads as syntax unless the
// bootstrap escapes it. Envoy reads the value of a header that a route
// adds as a format string, where "%" starts a command. The YAML parser
// of Envoy reads the plain scalar "?" as the key of a mapping.
func TestProxyBootstrapHeaderNamesAndValues(t *testing.T) {
	t.Parallel()
	requireEnvoy(t)

	// The bootstrap of an HTTP rule names the CA bundle that verifies
	// the upstream certificates, and Envoy reads that file.
	caPath, _ := e2eCerts(t, "test.example")

	const symbols = "!#$%&'*+-.^_`|~09azAZ"

	longest := strings.Repeat("a", 16384)

	tests := map[string]struct {
		rule string
	}{
		"headers entry with every token character": {
			rule: `headers: ["` + symbols + `"]`,
		},
		"headers entry with a leading colon": {
			rule: `headers: [":authority"]`,
		},
		"headers entry with a value": {
			rule: `headers: ["X-My-Header: true"]`,
		},
		"headers entry with every token character and a value": {
			rule: `headers: ["` + symbols + `: v"]`,
		},
		"headers entry with a name and a value of the maximum length": {
			rule: `headers: ["` + strings.Repeat(".", 16384) + `: ` + longest[1:] + `%"]`,
		},
		"headers entry with a tab and bytes past ASCII in its value": {
			rule: `headers: ["X-A: a\tb \xE9"]`,
		},
		"headers entry of the maximum length": {
			rule: `headers: ["` + longest + `"]`,
		},
		"headerMatches name with every token character REPLACE": {
			rule: `headerMatches: [{name: "` + symbols + `", value: v, mismatch: REPLACE}]`,
		},
		"headerMatches name with every token character DELETE without value": {
			rule: `headerMatches: [{name: "` + symbols + `", mismatch: DELETE}]`,
		},
		"headerMatches name of the maximum length ADD": {
			rule: `headerMatches: [{name: "` + longest + `", value: v, mismatch: ADD}]`,
		},
		"headerMatches value of the maximum length REPLACE": {
			rule: `headerMatches: [{name: X-A, value: "` + longest + `", mismatch: REPLACE}]`,
		},
		// The YAML escape "\xE9" gives a character that UTF-8 encodes
		// as two bytes past ASCII.
		"headerMatches value with a tab and bytes past ASCII ADD": {
			rule: `headerMatches: [{name: X-A, value: "a\tb \xE9", mismatch: ADD}]`,
		},
	}

	// The expression that reads the header of an entry with a value
	// holds the name of the header. It holds each character of the name
	// other than a letter, a digit, "-", and "_" as an escape sequence.
	// The CEL parser of Envoy does not read an expression of more than
	// 100000 characters.
	dots := strings.Repeat(".", 16384)

	for _, mismatch := range []string{"", "ADD", "REPLACE", "LOG", "DELETE"} {
		name := "headerMatches name of the maximum length with escaped characters"
		rule := `headerMatches: [{name: "` + dots + `", value: v`

		if mismatch != "" {
			name += " " + mismatch
			rule += ", mismatch: " + mismatch
		}

		tests[name] = struct{ rule string }{rule: rule + "}]"}
	}

	// The route of an ADD or REPLACE entry adds the value as a format
	// string, which holds each "%" twice. A value with a "%" is
	// therefore one byte shorter than the maximum length there. An
	// entry without that action compares the value as it is.
	percents := []struct{ name, mismatch, value string }{
		{name: "with a percent sign", value: longest[1:] + "%"},
		{name: "with a percent sign", mismatch: "ADD", value: longest[2:] + "%"},
		{name: "with a percent sign", mismatch: "REPLACE", value: longest[2:] + "%"},
		{name: "with a percent sign", mismatch: "LOG", value: longest[1:] + "%"},
		{name: "with a percent sign", mismatch: "DELETE", value: longest[1:] + "%"},
		{name: "of percent signs", mismatch: "ADD", value: strings.Repeat("%", 8192)},
	}

	for _, p := range percents {
		name := "headerMatches value of the maximum length " + p.name
		rule := `headerMatches: [{name: X-A, value: "` + p.value + `"`

		if p.mismatch != "" {
			name += " " + p.mismatch
			rule += ", mismatch: " + p.mismatch
		}

		tests[name] = struct{ rule string }{rule: rule + "}]"}
	}

	values := map[string]string{
		"a percent sign":              "50%",
		"an escaped slash":            "Bearer abc%2Fdef",
		"a format command":            "%DOWNSTREAM_REMOTE_ADDRESS%",
		"one percent sign":            "%",
		"one question mark":           "?",
		"a question mark and a space": "? a",
	}

	for name, value := range values {
		for _, mismatch := range []string{"", "ADD", "REPLACE"} {
			name := "headerMatches value with " + name
			rule := "headerMatches: [{name: X-A, value: " + strconv.Quote(value)

			if mismatch != "" {
				name += " " + mismatch
				rule += ", mismatch: " + mismatch
			}

			tests[name] = struct{ rule string }{rule: rule + "}]"}
		}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := parseProxyConfig(t, "egress:\n"+
				"  - toFQDNs:\n"+
				"      - matchName: test.example\n"+
				"    toPorts:\n"+
				"      - ports:\n"+
				"          - port: \"80\"\n"+
				"        rules:\n"+
				"          http:\n"+
				"            - "+tt.rule+"\n")

			requireEnvoyLoadsProxyBootstrap(t, cfg, caPath)
		})
	}
}

// TestProxyBootstrapHTTPRuleControlCharacters checks that Envoy accepts
// the proxy bootstrap of HTTP rules whose method, path, or host holds a
// control character. The config validation accepts each control
// character there, because each is a literal of a regular expression.
//
// The YAML parser of Envoy reads a NUL in a plain scalar as the start
// of an escape sequence. It does not read a plain scalar that holds a
// NUL before a character that no escape sequence starts with, such as
// "T", "]", or a second NUL.
func TestProxyBootstrapHTTPRuleControlCharacters(t *testing.T) {
	t.Parallel()
	requireEnvoy(t)

	// The bootstrap of an HTTP rule names the CA bundle that verifies
	// the upstream certificates, and Envoy reads that file.
	caPath, _ := e2eCerts(t, "test.example")

	patterns := map[string]string{
		"a NUL before a letter":             "G\x00T",
		"a NUL in a character class":        "[^\x00]+",
		"two NULs":                          "a\x00\x00b",
		"a NUL at its end":                  "a\x00",
		"a tab at each end":                 "\ta\t",
		"a carriage return":                 "a\rb",
		"a carriage return and a line feed": "a\r\nb",
		"the other control characters":      "a\x01\x07\x08\x0b\x0c\x1b\x1f\x7fb",
	}

	for name, pattern := range patterns {
		for _, field := range []string{"method", "path", "host"} {
			t.Run(field+" with "+name, func(t *testing.T) {
				t.Parallel()

				// [strconv.Quote] writes each control character as an
				// escape sequence of a YAML double-quoted scalar.
				cfg := parseProxyConfig(t, "egress:\n"+
					"  - toFQDNs:\n"+
					"      - matchName: test.example\n"+
					"    toPorts:\n"+
					"      - ports:\n"+
					"          - port: \"80\"\n"+
					"        rules:\n"+
					"          http:\n"+
					"            - "+field+": "+strconv.Quote(pattern)+"\n")

				requireEnvoyLoadsProxyBootstrap(t, cfg, caPath)
			})
		}
	}
}

// TestProxyBootstrapHTTPRuleHosts checks that Envoy accepts the proxy
// bootstrap of HTTP rules whose route does not hold the host as the
// policy holds it. The route holds the host in a group. It leaves out
// each "^" and "\A" anchor at the start and each "$" anchor at the end
// of each top-level alternative of the host. It keeps the anchor before
// a repetition operator, and it keeps each "$" that a backslash escapes
// or that a character class holds. It ends a quote that the host
// leaves open.
//
// Envoy does not load a route that leaves out an escaped "$" or that
// leaves a quote open. The ")" of the group is then a literal, so the
// group has no end. A route that reads the "[" at the end of a range as
// the start of a POSIX class name leaves the quote after that class
// open.
//
// Envoy does not load a route that leaves out the anchor before a
// repetition operator, because the operator then has no operand.
//
// Validation rejects a host whose RE2 program holds more than
// [config.MaxRegexProgramSize] instructions, and Envoy rejects such a
// program too. The RE2 program of the host at the size limit holds that
// many instructions, and a second "^" before the group adds one more.
// RE2 shares the long prefix of two alternatives only when no anchor
// comes before the second alternative. Without that sharing, the program
// of the alternatives that share a long prefix is larger than the limit.
func TestProxyBootstrapHTTPRuleHosts(t *testing.T) {
	t.Parallel()
	requireEnvoy(t)

	// The bootstrap of an HTTP rule names the CA bundle that verifies
	// the upstream certificates, and Envoy reads that file.
	caPath, _ := e2eCerts(t, "test.example")

	atLimit := `^[a-z]+` + strings.Repeat("x{1000}", 9) + `x{978}\.example\.com$`

	size, err := re2.ProgramSize(config.ResolvedHTTPRule{Host: atLimit}.HostRegex())
	require.NoError(t, err)
	require.Equal(t, config.MaxRegexProgramSize, size)

	// The prefix of each alternative compiles to 5000 instructions.
	longPrefix := strings.Repeat("x{1000}", 5)

	hosts := map[string]string{
		"anchors at both ends":                      `^test\.example$`,
		"repeated anchor":                           `^*test\.example`,
		"repeated second anchor":                    `^^+test\.example`,
		"optional anchor before a flag":             `^(?m)?test\.example`,
		"anchor before a class at the size limit":   atLimit,
		"only an anchor":                            `$`,
		"escaped dollar sign":                       `a\$`,
		"escaped dollar sign and an anchor":         `a\$$`,
		"only an escaped dollar sign and an anchor": `\$$`,
		"escaped backslash and an anchor":           `a\\$`,
		"alternatives":                              `test\.example|other\.example`,
		"alternatives after a flag":                 `(?i)test\.example|other\.example`,
		"anchored alternatives":                     `^test\.example$|^other\.example$`,
		"anchors after a flag":                      `(?i)^test\.example$|^other\.example$`,
		"repeated anchor in a later alternative":    `other\.example|^^+test\.example`,
		"repeated anchor after an empty quote":      `^\Q\E*test\.example`,
		"class that holds a dollar sign and a bar":  `[]$|]$|test\.example`,
		"class that holds a POSIX class":            `[[:alpha:]$|]$|test\.example`,
		"range that ends with a bracket":            `[A-[:]\Q:]]|test\.example`,
		"open quote":                                `\Qtest.example`,
		"open quote that ends with a dollar sign":   `\Qa$`,
		"open quote that ends with a backslash":     `\Qa\`,
		"quote that ends after a backslash":         `\Qa\\Eb`,
		"alternatives that share a prefix": `payments-api-service\.prod\.internal\.example\.com|` +
			`^payments-api-service\.staging\.internal\.example\.com`,
		"alternatives that share a prefix after a begin text anchor": `payments-api-service\.prod\.internal\.example\.com|` +
			`\Apayments-api-service\.staging\.internal\.example\.com`,
		"alternatives that share a long prefix":                           longPrefix + `a\.example\.com|^` + longPrefix + `b\.example\.com`,
		"alternatives that share a long prefix after a begin text anchor": longPrefix + `a\.example\.com|\A` + longPrefix + `b\.example\.com`,
		"repeated begin text anchor":                                      `\A*test\.example`,
		"repeated anchor after a begin text anchor":                       `\A^*test\.example`,
	}

	for name, host := range hosts {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// A YAML single-quoted scalar holds each backslash as it is.
			cfg := parseProxyConfig(t, "egress:\n"+
				"  - toFQDNs:\n"+
				"      - matchName: test.example\n"+
				"    toPorts:\n"+
				"      - ports:\n"+
				"          - port: \"80\"\n"+
				"        rules:\n"+
				"          http:\n"+
				"            - host: '"+host+"'\n")

			requireEnvoyLoadsProxyBootstrap(t, cfg, caPath)
		})
	}
}

// TestProxyBootstrapHTTPRuleLargePatterns checks that Envoy accepts the
// proxy bootstrap of HTTP rules whose method, path, or host compiles to
// a large RE2 program. Envoy does not load a regular expression whose
// program holds more than 100 instructions unless the bootstrap raises
// that limit. The bootstrap raises it to [config.MaxRegexProgramSize],
// and the config validation accepts each pattern whose program fits in
// that size.
func TestProxyBootstrapHTTPRuleLargePatterns(t *testing.T) {
	t.Parallel()
	requireEnvoy(t)

	// The bootstrap of an HTTP rule names the CA bundle that verifies
	// the upstream certificates, and Envoy reads that file.
	caPath, _ := e2eCerts(t, "test.example")

	// The program of this pattern holds 9000 instructions that match a
	// character.
	large := strings.Repeat("a{1000}", 9)

	tests := map[string]struct {
		rule config.HTTPRule
	}{
		"path with a repetition of 101": {
			rule: config.HTTPRule{Path: "/a{101}"},
		},
		"method with a repetition of 101": {
			rule: config.HTTPRule{Method: "/a{101}"},
		},
		"host with a repetition of 101": {
			rule: config.HTTPRule{Host: "/a{101}"},
		},
		"path of 97 literal characters": {
			rule: config.HTTPRule{Path: strings.Repeat("a", 97)},
		},
		"path of 151 literal characters": {
			rule: config.HTTPRule{Path: "/" + strings.Repeat("a", 150)},
		},
		"path of literal characters before a wildcard": {
			rule: config.HTTPRule{Path: "/" + strings.Repeat("a", 95) + "/.*"},
		},
		"method with a long alternative": {
			rule: config.HTTPRule{Method: strings.Repeat("a", 95) + "|GET"},
		},
		"host of literal characters after a wildcard": {
			rule: config.HTTPRule{Host: `.*\.` + strings.Repeat("a", 90)},
		},
		"host with a repetition of 1000": {
			rule: config.HTTPRule{Host: "a{1000}"},
		},
		"path with a repetition of a class": {
			rule: config.HTTPRule{Path: "[a-z]{1000}"},
		},
		"method with nested repetitions": {
			rule: config.HTTPRule{Method: "(((a{10}){10}){10})"},
		},
		// The config validation computes 10000 instructions for the
		// regular expression that the bootstrap holds for each of these
		// patterns. It rejects a pattern with one repetition more.
		"path with a program of the maximum size": {
			rule: config.HTTPRule{Path: large + "a{996}"},
		},
		"method with a program of the maximum size": {
			rule: config.HTTPRule{Method: large + "a{996}"},
		},
		"host with a program of the maximum size": {
			rule: config.HTTPRule{Host: large + "a{992}"},
		},
		// RE2 copies the class of each inner loop into the lists of the
		// outer loops when it flattens the program.
		"path of nested loops with a program of the maximum size": {
			rule: config.HTTPRule{Path: `(?:(?s:(?:|\PS)*)*){263}aa`},
		},
		"path of a Unicode class with a program of the maximum size": {
			rule: config.HTTPRule{Path: `\pP{666}a{6}`},
		},
		"path of an alternation with a program of the maximum size": {
			rule: config.HTTPRule{Path: strings.Repeat(`(.|\n){1000}`, 3) + `(.|\n){332}`},
		},
		"path of a character of two bytes with a program of the maximum size": {
			rule: config.HTTPRule{Path: strings.Repeat("[\u00e9]{1000}", 4) + "[\u00e9]{998}"},
		},
		// RE2 compiles this path to the most instructions that its
		// memory budget holds. The class at the end of the path does not
		// match a byte in Latin-1 mode, so the program never matches and
		// keeps one instruction.
		"path at the memory budget of RE2": {
			rule: config.HTTPRule{Path: strings.Repeat(`\PS{1000}`, 22) + `\PS{548}aaaa[^\x00-\xff]`},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// [strconv.Quote] writes each backslash as the escape
			// sequence of a backslash in a YAML double-quoted scalar.
			// An empty pattern stands for a field that the rule does
			// not set.
			cfg := parseProxyConfig(t, "egress:\n"+
				"  - toFQDNs:\n"+
				"      - matchName: test.example\n"+
				"    toPorts:\n"+
				"      - ports:\n"+
				"          - port: \"80\"\n"+
				"        rules:\n"+
				"          http:\n"+
				"            - path: "+strconv.Quote(tt.rule.Path)+"\n"+
				"              method: "+strconv.Quote(tt.rule.Method)+"\n"+
				"              host: "+strconv.Quote(tt.rule.Host)+"\n")

			requireEnvoyLoadsProxyBootstrap(t, cfg, caPath)
		})
	}
}

// TestProxyBootstrapLongWildcardPatterns checks that Envoy accepts the
// proxy bootstrap of a wildcard domain of the maximum length on a
// plain HTTP port. The RBAC filter of such a port holds a regular
// expression that the generator builds from the wildcard domain. The
// RE2 program of a long wildcard domain holds more than 100
// instructions. Envoy does not load such a regular expression unless
// the bootstrap raises that limit.
func TestProxyBootstrapLongWildcardPatterns(t *testing.T) {
	t.Parallel()
	requireEnvoy(t)

	// A label holds at most 63 characters.
	label := strings.Repeat("a", 63)

	patterns := map[string]string{
		"wildcard labels":                          strings.Repeat("*.", 127) + "*",
		"wildcards between letters":                strings.Repeat("*a", 127) + "*",
		"wildcard labels at any depth":             "**." + strings.Repeat("*.", 125) + "a",
		"wildcard label before long labels":        "*." + strings.Repeat(label+".", 3) + label[:61],
		"wildcard at any depth before long labels": "**." + strings.Repeat(label+".", 3) + label[:60],
	}

	for name, pattern := range patterns {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := parseProxyConfig(t, "egress:\n"+
				"  - toFQDNs:\n"+
				"      - matchPattern: \""+pattern+"\"\n"+
				"    toPorts:\n"+
				"      - ports:\n"+
				"          - port: \"80\"\n")

			requireEnvoyLoadsProxyBootstrap(t, cfg, "")
		})
	}
}

// requireEnvoyLoadsProxyBootstrap fails the test when the envoy on PATH
// rejects the proxy bootstrap of cfg. The bootstrap verifies upstream
// certificates against the CA bundle at caBundlePath.
func requireEnvoyLoadsProxyBootstrap(t *testing.T, cfg *config.Config, caBundlePath string) {
	t.Helper()

	bootstrap, err := GenerateProxyEnvoyFromConfig(
		t.Context(), cfg, "", caBundlePath, "127.0.0.1", 8080, nil, loadProbeToken)
	require.NoError(t, err)

	requireEnvoyLoadsBootstrap(t, bootstrap, func(args ...string) *exec.Cmd {
		return exec.CommandContext(t.Context(), envoyCommand, args...)
	})
}
