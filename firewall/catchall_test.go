//go:build linux

package firewall_test

import (
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"syscall"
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
	"go.jacobcolvin.com/terrarium/firewall"
)

// envoyOriginalDstReject returns the expressions of the rule that
// rejects the TCP of Envoy to port of an address of the host. In nft
// syntax, the rule is "meta skuid <envoy> tcp dport <port> fib daddr
// type local reject with tcp reset".
func envoyOriginalDstReject(envoyUID uint32, port uint16) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(envoyUID)},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.BigEndian.PutUint16(port),
		},
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL),
		},
		&expr.Reject{Type: unix.NFT_REJECT_TCP_RST},
	}
}

// The ports of the listeners of Envoy for ports 80 and 443. Under an
// unrestricted policy, those listeners forward a connection to its
// original destination.
const (
	httpListenerPort = config.ProxyPortBase + 80
	tlsListenerPort  = config.ProxyPortBase + 443
)

// ruleHasReject reports whether a rule rejects packets.
func ruleHasReject(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if _, ok := e.(*expr.Reject); ok {
			return true
		}
	}

	return false
}

// TestApplyRules_EnvoyOriginalDstReject checks the rules that keep
// Envoy from its own listeners under an unrestricted policy. The
// catch-all TCP listener and the listeners of ports 80 and 443 forward
// a connection to its original destination. So a connection of Envoy
// to one of them makes Envoy connect to that listener again.
//
// The rules follow the guard mark and precede every accept of the
// output chain. The chain accepts loopback traffic, and a connection
// to an address of the host leaves on the loopback interface. Under a
// blocked policy, the bootstrap does not hold the listeners. Under a
// filtered policy, the catch-all TCP listener rejects every
// connection. The firewall also keeps TCP to an address of the host
// from each listener that forwards to the original destination. So
// those rule sets do not hold the rules.
func TestApplyRules_EnvoyOriginalDstReject(t *testing.T) {
	t.Parallel()

	for name, tc := range policyModeCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, tc.cfg, tc.uids)
			require.NoError(t, err)

			var rejects []*nftables.Rule

			for _, r := range rec.rules {
				if ruleHasReject(r) {
					rejects = append(rejects, r)
				}
			}

			if !tc.cfg.IsEgressUnrestricted() {
				assert.Empty(t, rejects)

				return
			}

			ports := []uint16{config.CatchAllProxyPort, httpListenerPort, tlsListenerPort}

			outputRules := rec.rulesForChain("output")
			require.Greater(t, len(outputRules), len(ports)+1)

			assert.True(t, ruleWritesMark(outputRules[0]), "the guard mark is the first rule")

			require.Len(t, rejects, len(ports))

			for i, port := range ports {
				assert.Equal(t, envoyOriginalDstReject(tc.uids.Envoy, port), outputRules[i+1].Exprs)
				assert.Same(t, outputRules[i+1], rejects[i])
			}

			verdict, _ := ruleVerdict(outputRules[len(ports)+1])
			assert.Equal(t, expr.VerdictAccept, verdict, "the loopback accepts follow the reject rules")
		})
	}
}

// TestApplyRules_EnvoyOriginalDstRejectTCPForward checks the reject
// rules of an unrestricted policy with a TCP forward on port 80 or on
// port 443. The listener of the forward takes the place of the
// listener of that port, and it forwards each connection to the host
// of the forward. A connection of Envoy to it ends at that host, so
// the rule set does not hold a reject rule for its port.
func TestApplyRules_EnvoyOriginalDstRejectTCPForward(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		forwards []config.TCPForward
		want     []uint16
	}{
		"forward on port 80": {
			forwards: []config.TCPForward{{Port: 80, Host: "web.example.com"}},
			want:     []uint16{config.CatchAllProxyPort, tlsListenerPort},
		},
		"forward on port 443": {
			forwards: []config.TCPForward{{Port: 443, Host: "web.example.com"}},
			want:     []uint16{config.CatchAllProxyPort, httpListenerPort},
		},
		"forwards on ports 80 and 443": {
			forwards: []config.TCPForward{
				{Port: 80, Host: "web.example.com"},
				{Port: 443, Host: "web.example.com"},
			},
			want: []uint16{config.CatchAllProxyPort},
		},
		"forward on another port": {
			forwards: []config.TCPForward{{Port: 22, Host: "git.example.com"}},
			want:     []uint16{config.CatchAllProxyPort, httpListenerPort, tlsListenerPort},
		},
	}

	for name, tc := range tests {
		for mode, uids := range map[string]firewall.UIDs{"container": testUIDs, "vm": testVMUIDs} {
			t.Run(name+", "+mode, func(t *testing.T) {
				t.Parallel()

				rec := &ruleRecorder{}

				cfg := &config.Config{TCPForwards: tc.forwards}
				require.True(t, cfg.IsEgressUnrestricted())

				err := firewall.ApplyRules(t.Context(), rec, cfg, uids)
				require.NoError(t, err)

				var got [][]expr.Any

				for _, r := range rec.rules {
					if ruleHasReject(r) {
						got = append(got, r.Exprs)
					}
				}

				want := make([][]expr.Any, 0, len(tc.want))
				for _, port := range tc.want {
					want = append(want, envoyOriginalDstReject(uids.Envoy, port))
				}

				assert.Equal(t, want, got)
			})
		}
	}
}

// requireNftables skips the test when the kernel does not load an
// nftables table in the network namespace of the test.
func requireNftables(t *testing.T) {
	t.Helper()

	conn, err := nftables.New()
	require.NoError(t, err)

	conn.AddTable(&nftables.Table{Name: "probe", Family: nftables.TableFamilyINet})

	err = conn.Flush()
	if err != nil {
		t.Skipf("cannot load nftables rules in the namespace: %v", err)
	}
}

// addLoopbackAddresses gives the loopback interface of the network
// namespace of the test more addresses. It returns each address of
// the namespace that a test connects to.
//
// The second address of the IPv4 subnet is a secondary address. For a
// connection to it, the kernel selects the first address of the subnet
// as the source address. So the two addresses of the connection
// differ. The result holds IPv6 addresses only when the interface
// holds [::1].
func addLoopbackAddresses(t *testing.T) []string {
	t.Helper()

	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)

	addrs := []string{"127.0.0.1", "127.0.0.2", "192.0.2.1", "192.0.2.2"}
	cidrs := []string{"192.0.2.1/24", "192.0.2.2/24"}

	addrs6, err := netlink.AddrList(lo, unix.AF_INET6)
	require.NoError(t, err)

	if len(addrs6) > 0 {
		addrs = append(addrs, "::1", "2001:db8::1")
		cidrs = append(cidrs, "2001:db8::1/64")
	}

	for _, cidr := range cidrs {
		addr, err := netlink.ParseAddr(cidr)
		require.NoError(t, err)
		require.NoError(t, netlink.AddrAdd(lo, addr))
	}

	return addrs
}

// listenTCP listens on port of every address of the network namespace
// of the test, and it closes each connection that it accepts. It
// returns the port of the listener, which is a free port when port is
// zero.
func listenTCP(t *testing.T, port int) int {
	t.Helper()

	lc := net.ListenConfig{}

	ln, err := lc.Listen(t.Context(), "tcp", net.JoinHostPort("", strconv.Itoa(port)))
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, ln.Close())
	})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			assert.NoError(t, conn.Close())
		}
	}()

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)

	return tcpAddr.Port
}

// dialTCP connects to port of addr and closes the connection.
func dialTCP(t *testing.T, addr string, port int) error {
	t.Helper()

	dialer := net.Dialer{Timeout: 5 * time.Second}

	conn, err := dialer.DialContext(t.Context(), "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("connecting: %w", err)
	}

	require.NoError(t, conn.Close())

	return nil
}

// TestApplyRules_EnvoyOriginalDstRejectInKernel loads the rules of an
// unrestricted policy into the kernel. It then connects to a listener
// on each port of a listener of Envoy that forwards a connection to
// its original destination. Those listeners stand for the listeners
// of Envoy.
//
// The process of the test has one user ID, and the rules tell Envoy
// from the workload by that ID. With the ID of Envoy, the kernel
// refuses each connection to the port of such a listener on an
// address of the host. So a connection that Envoy forwards to its own
// listener fails, and Envoy does not forward it again. With the ID of
// the workload, each connection reaches a listener. Connections to
// another port succeed with both IDs.
//
// The listener of a TCP forward on port 443 does not forward to the
// original destination. So with that forward, the kernel accepts the
// connections of Envoy to the port of that listener.
//
// The test skips when the process cannot create a network namespace
// or cannot load nftables rules in it. Root in the user namespace of
// `unshare -rn` can do both.
func TestApplyRules_EnvoyOriginalDstRejectInKernel(t *testing.T) {
	t.Parallel()

	// The numeric ID of the process, as the socket owner match of the
	// rules sees it.
	uid := uint32(os.Getuid())

	everyPort := []int{config.CatchAllProxyPort, httpListenerPort, tlsListenerPort}

	tests := map[string]struct {
		forwards []config.TCPForward
		// refused holds the ports of the listeners that refuse the
		// connections of the process. It is empty when the process
		// connects as the workload.
		refused []int
		uids    firewall.UIDs
	}{
		"container, as envoy": {
			uids:    firewall.UIDs{Terrarium: uid + 1, Envoy: uid, Root: uid + 2},
			refused: everyPort,
		},
		"container, as the workload": {
			uids: firewall.UIDs{Terrarium: uid, Envoy: uid + 1, Root: uid + 2},
		},
		"vm, as envoy": {
			uids:    firewall.UIDs{Envoy: uid, Root: uid + 2, VMMode: true},
			refused: everyPort,
		},
		"vm, as the workload": {
			uids: firewall.UIDs{Envoy: uid + 1, Root: uid + 2, VMMode: true},
		},
		"container, as envoy, forward on port 443": {
			forwards: []config.TCPForward{{Port: 443, Host: "192.0.2.10"}},
			uids:     firewall.UIDs{Terrarium: uid + 1, Envoy: uid, Root: uid + 2},
			refused:  []int{config.CatchAllProxyPort, httpListenerPort},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			enterNetNS(t)
			requireNftables(t)

			addrs := addLoopbackAddresses(t)

			for _, port := range everyPort {
				listenTCP(t, port)
			}

			otherPort := listenTCP(t, 0)

			// Without the rules, each listener accepts a connection
			// to each address.
			for _, addr := range addrs {
				for _, port := range everyPort {
					require.NoError(t, dialTCP(t, addr, port), "address %s, port %d", addr, port)
				}
			}

			conn, err := nftables.New()
			require.NoError(t, err)

			err = firewall.ApplyRules(t.Context(), conn, &config.Config{TCPForwards: tc.forwards}, tc.uids)
			require.NoError(t, err)

			for _, addr := range addrs {
				for _, port := range everyPort {
					err := dialTCP(t, addr, port)
					if slices.Contains(tc.refused, port) {
						require.ErrorIs(t, err, syscall.ECONNREFUSED, "address %s, port %d", addr, port)
					} else {
						require.NoError(t, err, "address %s, port %d", addr, port)
					}
				}

				require.NoError(t, dialTCP(t, addr, otherPort), "address %s, another port", addr)
			}
		})
	}
}
