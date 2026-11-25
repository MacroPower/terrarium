//go:build linux

package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

// http2Preface is the connection preface of HTTP/2, which a client
// sends first on a connection that speaks HTTP/2 without TLS.
const http2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// echoRequestComplete reports whether data holds a whole request of
// [TestUnrestrictedHTTPReachesServerUnchanged]. Each of those requests
// ends with an empty line and has no other empty line. The connection
// preface of HTTP/2 is the exception, because it holds two empty
// lines.
func echoRequestComplete(data []byte) bool {
	// The part of the preface that ends with its first empty line.
	prefaceStart := strings.TrimSuffix(http2Preface, "SM\r\n\r\n")

	return bytes.HasSuffix(data, []byte("\r\n\r\n")) && string(data) != prefaceStart
}

// echoResponse returns the bytes with which the server of
// [serveEchoOn] with the name name answers the bytes request. The body
// of the response holds name and request. The names of the header
// fields have capital letters, and an HTTP proxy such as the HTTP
// connection manager of Envoy writes them in lowercase.
func echoResponse(name, request string) string {
	body := name + " " + request

	return fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: echo\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

// serveEchoOn starts a TCP server on port 80 of addr in the network
// namespace of the test. The server does not parse HTTP. It reads the
// bytes of one request from each connection, see
// [echoRequestComplete]. It answers them with the bytes of
// [echoResponse] and closes the connection. So a test can compare the
// bytes that the server received with the bytes that the client sent.
//
// The server closes a connection without an answer when the request
// does not end within 10 seconds.
func serveEchoOn(t *testing.T, addr netip.Addr, name string) {
	t.Helper()

	lc := net.ListenConfig{}

	ln, err := lc.Listen(t.Context(), "tcp4", netip.AddrPortFrom(addr, 80).String())
	require.NoError(t, err)

	var conns sync.WaitGroup

	serve := func(conn net.Conn) {
		defer func() {
			assert.NoError(t, conn.Close())
		}()

		deadlineErr := conn.SetDeadline(time.Now().Add(10 * time.Second))
		if deadlineErr != nil {
			t.Errorf("server %s cannot set the deadline of a connection: %v", name, deadlineErr)

			return
		}

		var request []byte

		buf := make([]byte, 4096)

		for !echoRequestComplete(request) {
			n, readErr := conn.Read(buf)
			if readErr != nil {
				t.Logf("server %s read %q and then got: %v", name, request, readErr)

				return
			}

			request = append(request, buf[:n]...)
		}

		_, writeErr := io.WriteString(conn, echoResponse(name, string(request)))
		assert.NoError(t, writeErr)
	}

	done := make(chan struct{})

	go func() {
		defer close(done)

		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}

			conns.Go(func() { serve(conn) })
		}
	}()

	t.Cleanup(func() {
		assert.NoError(t, ln.Close())
		<-done
		conns.Wait()
	})
}

// exchangeFrom opens a TCP connection from the address source to port
// 80 of the address server, and it sends request on that connection.
// It returns the bytes that it reads until the server closes the
// connection.
//
// The function creates the socket on the goroutine of the test, so the
// connection belongs to the network namespace of the test.
func exchangeFrom(t *testing.T, source, server netip.Addr, request string) string {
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

	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))

	_, err = io.WriteString(conn, request)
	require.NoError(t, err)

	response, err := io.ReadAll(conn)
	require.NoError(t, err, "the client read %q before the error", response)

	return string(response)
}

// TestUnrestrictedHTTPReachesServerUnchanged checks, in a real Envoy,
// what the listener of port 80 of an unrestricted policy does with
// HTTP. Such a policy allows every TCP connection. So each request
// must reach the server at the address that the client connected to,
// with the bytes that the client sent. The response must reach the
// client with the bytes that the server sent. The same requests pass
// that way on a port that Envoy handles with its catch-all listener,
// such as 8080.
//
// An HTTP proxy does not pass these requests unchanged. The HTTP
// connection manager of Envoy changes them in these ways:
//
//   - It merges the slashes of a path, and it removes the port of a
//     Host header.
//   - It answers a path with an escaped slash with a redirect.
//   - It answers an HTTP/1.1 request without a Host header with
//     status 400.
//   - It adds header fields to each request and to each response.
//   - It sends the requests of an HTTP/2 connection to the server in
//     HTTP/1.1.
//
// The test runs Envoy with the container-mode bootstrap of the policy
// in a new network namespace. A NAT rule redirects the connections of
// the client to the listener, as the firewall does for the TCP of
// port 80. Two servers listen on port 80. The client connects to one
// of them, and the Host header of some requests names the other one.
//
// The test skips when PATH does not hold `envoy`, and when the process
// cannot create a network namespace or cannot load nftables rules in
// it. Root in the user namespace of `unshare -rn` can do both.
func TestUnrestrictedHTTPReachesServerUnchanged(t *testing.T) {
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

	serveEchoOn(t, connected, "connected")
	serveEchoOn(t, named, "named")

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

	// Each request ends with an empty line, see [echoRequestComplete].
	tests := map[string]string{
		"Host header that names another server":   "GET / HTTP/1.1\r\nHost: " + named.String() + "\r\n\r\n",
		"Host header that no DNS server resolves": "GET / HTTP/1.1\r\nHost: unresolved.invalid\r\n\r\n",
		"Host header with a port":                 "GET / HTTP/1.1\r\nHost: " + named.String() + ":8080\r\n\r\n",
		"Host header with a trailing dot":         "GET / HTTP/1.1\r\nHost: unresolved.invalid.\r\n\r\n",
		"path with two slashes in a row":          "GET /a//b HTTP/1.1\r\nHost: unresolved.invalid\r\n\r\n",
		"path with an escaped slash":              "GET /x%2Fy HTTP/1.1\r\nHost: unresolved.invalid\r\n\r\n",
		"path with a dot segment":                 "GET /a/../b HTTP/1.1\r\nHost: unresolved.invalid\r\n\r\n",
		"request target in absolute form":         "GET http://unresolved.invalid/a HTTP/1.1\r\nHost: unresolved.invalid\r\n\r\n",
		"HTTP/1.1 request without a Host header":  "GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
		"HTTP/1.0 request with a Host header":     "GET / HTTP/1.0\r\nHost: " + named.String() + "\r\n\r\n",
		"HTTP/1.0 request without a Host header":  "GET / HTTP/1.0\r\n\r\n",
		"connection preface of HTTP/2":            http2Preface,
	}

	// A subtest runs on another goroutine, which is not in the network
	// namespace of the test. So the cases run on this goroutine.
	for name, request := range tests {
		assert.Equal(t, echoResponse("connected", request), exchangeFrom(t, client, connected, request), name)
	}
}
