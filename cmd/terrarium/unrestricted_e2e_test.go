//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/config"
)

// enterNetNS moves the goroutine of the test to a new network
// namespace and brings the loopback interface of that namespace up.
// The sockets that the goroutine creates and the processes that it
// starts then belong to the namespace. The goroutine keeps its thread
// to itself, and the Go runtime ends the thread when the test returns.
// So no other goroutine runs in the namespace, and that includes each
// goroutine that the test starts. The test must therefore create each
// socket and start each process itself.
//
// The test skips when the process cannot create a network namespace.
// Root in the user namespace of `unshare -rn` can create one.
func enterNetNS(t *testing.T) {
	t.Helper()

	runtime.LockOSThread()

	err := unix.Unshare(unix.CLONE_NEWNET)
	if err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a network namespace: %v", err)
	}

	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(lo))
}

// redirectTCPFrom loads a NAT rule into the network namespace of the
// test. The rule redirects each TCP connection that a process of the
// namespace opens from the IPv4 address source to port on 127.0.0.1.
// In nft syntax, the rule is "ip saddr <source> meta l4proto tcp
// redirect to :<port>".
//
// The rule stands for the rules of the firewall that redirect the TCP
// of the workload to a listener of Envoy. Those rules tell the
// workload from Envoy by the user ID, and the process of the test has
// one user ID. So this rule tells the two apart by the source address.
//
// The test skips when the process cannot load nftables rules in the
// namespace.
func redirectTCPFrom(t *testing.T, source netip.Addr, port uint16) {
	t.Helper()

	conn, err := nftables.New()
	require.NoError(t, err)

	table := conn.AddTable(&nftables.Table{Name: "redirect", Family: nftables.TableFamilyIPv4})

	chain := conn.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityNATDest,
	})

	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			// The source address of the IPv4 header.
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: source.AsSlice()},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Immediate{Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
			&expr.Redir{RegisterProtoMin: 1},
		},
	})

	err = conn.Flush()
	if err != nil {
		t.Skipf("cannot load nftables rules in the namespace: %v", err)
	}
}

// serveHTTPOn starts an HTTP server on port 80 of addr in the network
// namespace of the test. The server answers each request with name,
// the protocol version of the request, and the Host header of the
// request in quotes.
func serveHTTPOn(t *testing.T, addr netip.Addr, name string) {
	t.Helper()

	lc := net.ListenConfig{}

	ln, err := lc.Listen(t.Context(), "tcp4", netip.AddrPortFrom(addr, 80).String())
	require.NoError(t, err)

	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, writeErr := fmt.Fprintf(w, "%s %s %q", name, r.Proto, r.Host)
			assert.NoError(t, writeErr)
		}),
	}

	done := make(chan error, 1)

	go func() { done <- srv.Serve(ln) }()

	t.Cleanup(func() {
		assert.NoError(t, srv.Close())
		assert.ErrorIs(t, <-done, http.ErrServerClosed)
	})
}

// httpResponseFrom opens a TCP connection from the address source to
// port 80 of the address server, and it sends request on that
// connection. It returns the status code and the body of the response.
//
// The function creates the socket on the goroutine of the test, so the
// connection belongs to the network namespace of the test.
func httpResponseFrom(t *testing.T, source, server netip.Addr, request string) (int, string) {
	t.Helper()

	dialer := net.Dialer{
		Timeout:   5 * time.Second,
		LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0)),
	}

	conn, err := dialer.DialContext(t.Context(), "tcp4", netip.AddrPortFrom(server, 80).String())
	require.NoError(t, err)

	defer func() {
		assert.NoError(t, conn.Close())
	}()

	require.NoError(t, conn.SetDeadline(time.Now().Add(30*time.Second)))

	_, err = io.WriteString(conn, request)
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	return resp.StatusCode, string(body)
}

// TestUnrestrictedHTTPReachesOriginalDestination checks, in a real
// Envoy, where the listener of port 80 of an unrestricted policy sends
// HTTP. Such a policy allows every TCP connection. So each request
// must reach the server at the address that the client connected to,
// whatever the Host header of the request names.
//
// The test runs Envoy with the container-mode bootstrap of the policy
// in a new network namespace. A NAT rule redirects the connections of
// the client to the listener, as the firewall does for the TCP of
// port 80. Two servers listen on port 80. The client connects to one
// of them, and the Host header of one request names the other one.
//
// The test skips when PATH does not hold `envoy`, and when the process
// cannot create a network namespace or cannot load nftables rules in
// it. Root in the user namespace of `unshare -rn` can do both.
func TestUnrestrictedHTTPReachesOriginalDestination(t *testing.T) {
	t.Parallel()

	requireEnvoy(t)
	enterNetNS(t)
	requireTransparentSockets(t)

	var (
		// The address that the client connects to.
		connected = netip.MustParseAddr("127.0.0.1")
		// The address of the client. The NAT rule redirects only the
		// connections from this address. The connections of Envoy
		// have the source address 127.0.0.1.
		client = netip.MustParseAddr("127.0.0.2")
		// The address of the server that a Host header names.
		named = netip.MustParseAddr("127.0.0.3")
	)

	redirectTCPFrom(t, client, config.ProxyPortBase+80)

	serveHTTPOn(t, connected, "connected")
	serveHTTPOn(t, named, "named")

	ctx := t.Context()

	bootstrap, err := GenerateEnvoyFromConfig(ctx, &config.Config{}, "", "", false)
	require.NoError(t, err)

	dir := t.TempDir()
	bootstrapPath := filepath.Join(dir, "envoy.yaml")
	logPath := filepath.Join(dir, "envoy.log")

	require.NoError(t, os.WriteFile(bootstrapPath, []byte(bootstrap), 0o644))

	t.Cleanup(func() {
		if !t.Failed() {
			return
		}

		envoyLog, readErr := os.ReadFile(logPath)
		if readErr == nil {
			t.Logf("envoy log:\n%s", envoyLog)
		}
	})

	socket, err := newReadySocket(ctx, shortTempDir(t), os.Getgid())
	require.NoError(t, err)

	overlay, err := readyOverlayYAML(socket)
	require.NoError(t, err)

	// The goroutine of the test starts Envoy itself, so that Envoy
	// runs in the network namespace of the test. A start on another
	// goroutine, as in [startEnvoyProcess], runs Envoy in the network
	// namespace of the process.
	cmd := exec.CommandContext(ctx, "envoy", initEnvoyArgs(bootstrapPath, overlay, "info", logPath)...)
	require.NoError(t, cmd.Start())

	// The context of the test ends before this function runs, and the
	// command kills Envoy then.
	t.Cleanup(func() {
		assert.Error(t, cmd.Wait(), "envoy must run until the end of the test")
	})

	require.NoError(t, waitForEnvoy(ctx, socket, nil, 30*time.Second))

	tests := map[string]struct {
		request string
		want    string
	}{
		"Host header that names another server": {
			request: "GET / HTTP/1.1\r\nHost: " + named.String() + "\r\nConnection: close\r\n\r\n",
			want:    `connected HTTP/1.1 "127.0.0.3"`,
		},
		"Host header that no DNS server resolves": {
			request: "GET / HTTP/1.1\r\nHost: unresolved.invalid\r\nConnection: close\r\n\r\n",
			want:    `connected HTTP/1.1 "unresolved.invalid"`,
		},
		"HTTP/1.0 request with a Host header": {
			request: "GET / HTTP/1.0\r\nHost: " + named.String() + "\r\n\r\n",
			want:    `connected HTTP/1.0 "127.0.0.3"`,
		},
		"HTTP/1.0 request without a Host header": {
			request: "GET / HTTP/1.0\r\n\r\n",
			want:    `connected HTTP/1.0 ""`,
		},
	}

	// A subtest runs on another goroutine, which is not in the network
	// namespace of the test. So the cases run on this goroutine.
	for name, tt := range tests {
		status, body := httpResponseFrom(t, client, connected, tt.request)

		assert.Equal(t, http.StatusOK, status, name)
		assert.Equal(t, tt.want, body, name)
	}
}
