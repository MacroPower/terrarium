package main

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startDNSServer starts a DNS server on a loopback port of the given
// network, which is "udp" or "tcp". The server replies to each query
// with the response code rcode. When rcode is [dns.RcodeSuccess], the
// reply holds one A record for each address of ips, in the order of
// ips. When cname is not empty, the reply first holds a CNAME record
// that points the name of the query at cname. Each A record then names
// cname. It returns the "host:port" address of the server.
func startDNSServer(t *testing.T, network string, ips []string, cname string, rcode int) string {
	t.Helper()

	srv := &dns.Server{
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetRcode(r, rcode)

			if rcode == dns.RcodeSuccess {
				name := r.Question[0].Name

				if cname != "" {
					resp.Answer = append(resp.Answer, &dns.CNAME{
						Hdr: dns.RR_Header{
							Name:   name,
							Rrtype: dns.TypeCNAME,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						Target: cname,
					})

					name = cname
				}

				for _, ip := range ips {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{
							Name:   name,
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						A: net.ParseIP(ip),
					})
				}
			}

			assert.NoError(t, w.WriteMsg(resp))
		}),
	}

	var (
		lc   net.ListenConfig
		addr string
	)

	if network == "udp" {
		pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		require.NoError(t, err)

		srv.PacketConn = pc
		addr = pc.LocalAddr().String()
	} else {
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)

		srv.Listener = ln
		addr = ln.Addr().String()
	}

	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }

	go func() {
		err := srv.ActivateAndServe()
		if err != nil {
			slog.Debug("test dns server exited", slog.Any("err", err))
		}
	}()

	<-ready

	t.Cleanup(func() {
		assert.NoError(t, srv.Shutdown())
	})

	return addr
}

// closedTCPAddr returns the "host:port" address of a loopback TCP port
// that refuses each connection for the rest of the test. The test
// holds the port with a socket that is bound and does not listen. No
// other test or process can therefore start a listener on the port.
func closedTCPAddr(t *testing.T) string {
	t.Helper()

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, syscall.Close(fd))
	})

	require.NoError(t, syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}))

	sa, err := syscall.Getsockname(fd)
	require.NoError(t, err)

	sa4, ok := sa.(*syscall.SockaddrInet4)
	require.True(t, ok)

	return net.JoinHostPort("127.0.0.1", strconv.Itoa(sa4.Port))
}

// acceptingTCPAddr returns the "host:port" address of a loopback TCP
// port whose listener accepts each connection and closes it.
func acceptingTCPAddr(t *testing.T) string {
	t.Helper()

	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	done := make(chan struct{})

	go func() {
		defer close(done)

		for {
			conn, err := ln.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					slog.Debug("test listener exited", slog.Any("err", err))
				}

				return
			}

			err = conn.Close()
			if err != nil {
				slog.Debug("closing connection", slog.Any("err", err))
			}
		}
	}()

	t.Cleanup(func() {
		assert.NoError(t, ln.Close())
		<-done
	})

	return ln.Addr().String()
}

func TestAssertDNSAnswer(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		// The network that the server listens on. The server does not
		// start when it is empty, and the query goes to a closed port.
		serverNetwork string
		// The target of a CNAME record that the server puts before the
		// A records. The answer does not hold a CNAME record when it is
		// empty.
		cname string
		// The addresses of the A records of the answer, in order.
		answers  []string
		network  string
		expected string
		want     string
		// Text that the detail of the result must hold. Each failure
		// case names the text of the branch under test, so the case
		// fails when another branch fails the query.
		detail string
		rcode  int
	}{
		"udp answer with the expected address": {
			serverNetwork: "udp",
			answers:       []string{"192.0.2.53"},
			network:       "udp",
			expected:      "192.0.2.53",
			want:          statusPass,
		},
		"answer with a CNAME before the address": {
			serverNetwork: "udp",
			cname:         "alias.example.",
			answers:       []string{"192.0.2.53"},
			network:       "udp",
			expected:      "192.0.2.53",
			want:          statusPass,
		},
		"tcp answer with the expected address": {
			serverNetwork: "tcp",
			answers:       []string{"192.0.2.53"},
			network:       "tcp",
			expected:      "192.0.2.53",
			want:          statusPass,
		},
		"expected address after another address": {
			serverNetwork: "udp",
			answers:       []string{"192.0.2.1", "192.0.2.53"},
			network:       "udp",
			expected:      "192.0.2.53",
			want:          statusPass,
		},
		"answer with two other addresses": {
			serverNetwork: "udp",
			answers:       []string{"192.0.2.1", "192.0.2.2"},
			network:       "udp",
			expected:      "192.0.2.53",
			want:          statusFail,
			detail:        "got [192.0.2.1 192.0.2.2]",
		},
		"udp answer with another address": {
			serverNetwork: "udp",
			answers:       []string{"192.0.2.1"},
			network:       "udp",
			expected:      "192.0.2.53",
			want:          statusFail,
			detail:        "expected the address 192.0.2.53 in the answer",
		},
		"tcp answer with another address": {
			serverNetwork: "tcp",
			answers:       []string{"192.0.2.1"},
			network:       "tcp",
			expected:      "192.0.2.53",
			want:          statusFail,
			detail:        "expected the address 192.0.2.53 in the answer",
		},
		"name error": {
			serverNetwork: "udp",
			rcode:         dns.RcodeNameError,
			network:       "udp",
			expected:      "192.0.2.53",
			want:          statusFail,
			detail:        "expected NOERROR, got NXDOMAIN",
		},
		"refused query": {
			serverNetwork: "tcp",
			rcode:         dns.RcodeRefused,
			network:       "tcp",
			expected:      "192.0.2.53",
			want:          statusFail,
			detail:        "expected NOERROR, got REFUSED",
		},
		"no server": {
			network:  "tcp",
			expected: "192.0.2.53",
			want:     statusFail,
			detail:   "DNS query:",
		},
		"unknown network": {
			serverNetwork: "tcp",
			answers:       []string{"192.0.2.53"},
			network:       "tcp-tls",
			expected:      "192.0.2.53",
			want:          statusFail,
			detail:        `unknown network "tcp-tls"`,
		},
		"invalid expected address": {
			serverNetwork: "udp",
			answers:       []string{"192.0.2.53"},
			network:       "udp",
			expected:      "not-an-address",
			want:          statusFail,
			detail:        `invalid expected address "not-an-address"`,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			addr := closedTCPAddr(t)
			if tc.serverNetwork != "" {
				addr = startDNSServer(t, tc.serverNetwork, tc.answers, tc.cname, tc.rcode)
			}

			got := runAssertion(t.Context(), assertion{
				Type:     "dns_answer",
				Network:  tc.network,
				Addr:     addr,
				Domain:   "name.example",
				Expected: tc.expected,
				Desc:     name,
			})

			assert.Equal(t, tc.want, got.Status, got.Detail)
			assert.Equal(t, name, got.Desc)

			if tc.detail != "" {
				assert.Contains(t, got.Detail, tc.detail)
			}
		})
	}
}

func TestAssertTCPRefused(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		addr func(t *testing.T) string
		want string
		// Text that the detail of the result must hold. Each failure
		// case names the text of the branch under test, so the case
		// fails when another branch fails the connection.
		detail string
	}{
		"closed port": {
			addr: closedTCPAddr,
			want: statusPass,
		},
		"listening port": {
			addr:   acceptingTCPAddr,
			want:   statusFail,
			detail: "but the connection opened",
		},
		"address without a port": {
			addr:   func(*testing.T) string { return "127.0.0.1" },
			want:   statusFail,
			detail: "expected a refused connection, got: ",
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := runAssertion(t.Context(), assertion{
				Type: "tcp_refused",
				Addr: tc.addr(t),
				Desc: name,
			})

			assert.Equal(t, tc.want, got.Status, got.Detail)
			assert.Equal(t, name, got.Desc)

			if tc.detail != "" {
				assert.Contains(t, got.Detail, tc.detail)
			}
		})
	}
}

// headerRequest holds the fields of one request that a server of
// [startHeaderServer] received.
type headerRequest struct {
	host   string
	tokens []string
}

// headerRecorder holds the requests that a server of
// [startHeaderServer] received, in order.
type headerRecorder struct {
	reqs []headerRequest
	mu   sync.Mutex
}

// add appends req to the requests of r.
func (r *headerRecorder) add(req headerRequest) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.reqs = append(r.reqs, req)
}

// requests returns a copy of the requests of r.
func (r *headerRecorder) requests() []headerRequest {
	r.mu.Lock()
	defer r.mu.Unlock()

	return slices.Clone(r.reqs)
}

// startHeaderServer starts an HTTP server on a loopback port. The
// server answers each request with status and with a body that holds
// "TOKEN=" and the X-Token fields of the request, joined with a comma.
// It returns the URL of the server and the [headerRecorder] that holds
// each request that the server received.
func startHeaderServer(t *testing.T, status int) (string, *headerRecorder) {
	t.Helper()

	rec := &headerRecorder{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokens := r.Header.Values("X-Token")
		rec.add(headerRequest{host: r.Host, tokens: tokens})

		w.WriteHeader(status)

		_, err := io.WriteString(w, "TOKEN="+strings.Join(tokens, ","))
		assert.NoError(t, err)
	}))
	t.Cleanup(srv.Close)

	return srv.URL, rec
}

func TestAssertL7BodyWithHeader(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		headers []string
		body    string
		// The host that the server must receive. The server must
		// receive its own address when it is empty.
		wantHost string
		// The X-Token fields that the server must receive, in order.
		wantTokens []string
	}{
		"no header": {
			body: "TOKEN=",
		},
		"one field": {
			headers:    []string{"X-Token: one"},
			body:       "TOKEN=one",
			wantTokens: []string{"one"},
		},
		"two fields with one name": {
			headers:    []string{"X-Token: one", "X-Token: two"},
			body:       "TOKEN=one,two",
			wantTokens: []string{"one", "two"},
		},
		"two fields with one name in the other order": {
			headers:    []string{"X-Token: two", "X-Token: one"},
			body:       "TOKEN=two,one",
			wantTokens: []string{"two", "one"},
		},
		"value that holds the separator": {
			headers:    []string{"X-Token: a: b"},
			wantTokens: []string{"a: b"},
		},
		"host entry beside a field": {
			headers:    []string{"Host: other.example", "X-Token: one"},
			wantHost:   "other.example",
			wantTokens: []string{"one"},
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			url, rec := startHeaderServer(t, http.StatusOK)

			got := runAssertion(t.Context(), assertion{
				Type:    "l7_body_with_header",
				URL:     url,
				Headers: tc.headers,
				Body:    tc.body,
				Desc:    name,
			})

			assert.Equal(t, statusPass, got.Status, got.Detail)
			assert.Equal(t, name, got.Desc)

			wantHost := tc.wantHost
			if wantHost == "" {
				wantHost = strings.TrimPrefix(url, "http://")
			}

			reqs := rec.requests()
			require.Len(t, reqs, 1)
			assert.Equal(t, wantHost, reqs[0].host)
			assert.Equal(t, tc.wantTokens, reqs[0].tokens)
		})
	}
}

func TestAssertL7DeniedWithHeader(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		headers []string
		want    string
		// Text that the detail of the result must hold. Each failure
		// case names the text of the branch under test, so the case
		// fails when another branch fails the request.
		detail string
		// The host that the server must receive. The server must
		// receive its own address when it is empty.
		wantHost string
		// The X-Token fields that the server must receive, in order.
		wantTokens []string
		status     int
		// The server must not receive a request when noRequest is true.
		noRequest bool
	}{
		"forbidden request with two fields with one name": {
			status:     http.StatusForbidden,
			headers:    []string{"X-Token: one", "X-Token: other"},
			want:       statusPass,
			wantTokens: []string{"one", "other"},
		},
		"request with a host entry that finds no route": {
			status:   http.StatusNotFound,
			headers:  []string{"Host: other.example"},
			want:     statusPass,
			wantHost: "other.example",
		},
		"allowed request": {
			status:     http.StatusOK,
			headers:    []string{"X-Token: one"},
			want:       statusFail,
			detail:     "expected HTTP 403 or 404, got HTTP 200",
			wantTokens: []string{"one"},
		},
		"entry without a space after the colon": {
			status:    http.StatusForbidden,
			headers:   []string{"X-Token: one", "X-Token:other"},
			want:      statusFail,
			detail:    `building request: header "X-Token:other" is not in the form "Name: value"`,
			noRequest: true,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			url, rec := startHeaderServer(t, tc.status)

			got := runAssertion(t.Context(), assertion{
				Type:    "l7_denied_with_header",
				URL:     url,
				Headers: tc.headers,
				Desc:    name,
			})

			assert.Equal(t, tc.want, got.Status, got.Detail)
			assert.Equal(t, name, got.Desc)

			if tc.detail != "" {
				assert.Contains(t, got.Detail, tc.detail)
			}

			reqs := rec.requests()

			if tc.noRequest {
				assert.Empty(t, reqs)

				return
			}

			wantHost := tc.wantHost
			if wantHost == "" {
				wantHost = strings.TrimPrefix(url, "http://")
			}

			require.Len(t, reqs, 1)
			assert.Equal(t, wantHost, reqs[0].host)
			assert.Equal(t, tc.wantTokens, reqs[0].tokens)
		})
	}
}

func TestNewHeaderRequestFormat(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		header string
	}{
		"empty entry":                           {header: ""},
		"name without a value":                  {header: "X-Token"},
		"entry without a space after the colon": {header: "X-Token:one"},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			headers := []string{"X-Token: one", tc.header}

			_, err := newHeaderRequest(t.Context(), http.MethodGet, "http://127.0.0.1/", headers)
			require.ErrorContains(t, err, "header "+strconv.Quote(tc.header)+` is not in the form "Name: value"`)
		})
	}
}

// stubPing puts a stub terrarium first on PATH. The stub stands for
// `terrarium exec` and for the ping that it runs. It prints out and
// exits with status.
func stubPing(t *testing.T, out string, status int) {
	t.Helper()

	binDir := t.TempDir()
	outPath := filepath.Join(binDir, "out")

	terrarium := "#!/bin/sh\n" +
		"case \"$*\" in\n" +
		"'exec --reuid=1000 --regid=1000 --clear-groups -- ping '*) ;;\n" +
		"*) exit 64 ;;\n" +
		"esac\n" +
		"cat '" + outPath + "'\n" +
		"exit " + strconv.Itoa(status) + "\n"

	require.NoError(t, os.WriteFile(outPath, []byte(out), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "terrarium"), []byte(terrarium), 0o755))

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestAssertPingDenied runs the assertion with the stub terrarium of
// [stubPing]. Each case holds the output and the exit status of iputils
// ping, or of terrarium exec when it does not start ping.
//
// The test sets PATH, which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestAssertPingDenied(t *testing.T) {
	tests := map[string]struct {
		out    string
		want   string
		detail string
		status int
	}{
		"request without a reply": {
			out: "PING target-b (10.213.0.3) 56(84) bytes of data.\n\n" +
				"--- target-b ping statistics ---\n" +
				"1 packets transmitted, 0 received, 100% packet loss, time 0ms\n\n",
			status: 1,
			want:   statusPass,
		},
		"reply": {
			out: "PING target-b (10.213.0.3) 56(84) bytes of data.\n" +
				"64 bytes from 10.213.0.3: icmp_seq=1 ttl=64 time=0.017 ms\n\n" +
				"--- target-b ping statistics ---\n" +
				"1 packets transmitted, 1 received, 0% packet loss, time 0ms\n" +
				"rtt min/avg/max/mdev = 0.017/0.017/0.017/0.000 ms\n",
			status: 0,
			want:   statusFail,
			detail: "ping succeeded unexpectedly",
		},
		"name that does not resolve": {
			out:    "ping: target-b: Name or service not known\n",
			status: 2,
			want:   statusFail,
			detail: "expected a lost echo request, got exit status 2: ping: target-b: Name or service not known",
		},
		"no route to the host": {
			out:    "ping: connect: Network is unreachable\n",
			status: 2,
			want:   statusFail,
			detail: "expected a lost echo request, got exit status 2: ping: connect: Network is unreachable",
		},
		"terrarium exec does not find ping": {
			out:    "terrarium exec: resolving ping: ping: not found in PATH\n",
			status: 1,
			want:   statusFail,
			detail: "expected a lost echo request, got exit status 1: " +
				"terrarium exec: resolving ping: ping: not found in PATH",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			stubPing(t, tc.out, tc.status)

			got := assertPingDenied(t.Context(), assertion{Type: "ping_denied", Host: "target-b", Desc: name})

			assert.Equal(t, tc.want, got.Status)
			assert.Equal(t, name, got.Desc)
			assert.Equal(t, tc.detail, got.Detail)
		})
	}
}
