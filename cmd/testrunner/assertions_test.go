package main

import (
	"errors"
	"log/slog"
	"net"
	"strconv"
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
