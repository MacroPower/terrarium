//go:build linux

package firewall_test

import (
	"fmt"
	"net"
	"os"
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

// envoyCatchAllReject returns the expressions of the rule that rejects
// the TCP of Envoy to the catch-all TCP listener port of an address of
// the host. In nft syntax, the rule is "meta skuid <envoy> tcp dport
// 15001 fib daddr type local reject with tcp reset".
func envoyCatchAllReject(envoyUID uint32) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(envoyUID)},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.BigEndian.PutUint16(config.CatchAllProxyPort),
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

// ruleHasReject reports whether a rule rejects packets.
func ruleHasReject(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if _, ok := e.(*expr.Reject); ok {
			return true
		}
	}

	return false
}

// TestApplyRules_EnvoyCatchAllReject checks the rule that keeps Envoy
// from its own catch-all TCP listener under an unrestricted policy.
// That listener forwards each connection to its original destination,
// so a connection of Envoy to the listener makes Envoy connect to the
// listener again.
//
// The rule follows the guard mark and precedes every accept of the
// output chain. The chain accepts loopback traffic, and a connection
// to an address of the host leaves on the loopback interface. Under a
// blocked policy, the bootstrap does not hold the listener. Under a
// filtered policy, the listener rejects every connection. So those
// rule sets do not hold the rule.
func TestApplyRules_EnvoyCatchAllReject(t *testing.T) {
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

			outputRules := rec.rulesForChain("output")
			require.Greater(t, len(outputRules), 2)

			assert.True(t, ruleWritesMark(outputRules[0]), "the guard mark is the first rule")
			assert.Equal(t, envoyCatchAllReject(tc.uids.Envoy), outputRules[1].Exprs)

			verdict, _ := ruleVerdict(outputRules[2])
			assert.Equal(t, expr.VerdictAccept, verdict, "the loopback accepts follow the reject rule")

			require.Len(t, rejects, 1)
			assert.Same(t, outputRules[1], rejects[0])
		})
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

// TestApplyRules_EnvoyCatchAllRejectInKernel loads the rules of an
// unrestricted policy into the kernel. It then connects to a listener
// on the catch-all TCP listener port. That listener stands for the
// listener of Envoy.
//
// The process of the test has one user ID, and the rules tell Envoy
// from the workload by that ID. With the ID of Envoy, the kernel
// refuses each connection to the port of the listener on an address
// of the host. So a connection that Envoy forwards to its own
// listener fails, and Envoy does not forward it again. With the ID of
// the workload, each connection reaches the listener. Connections to
// another port succeed with both IDs.
//
// The test skips when the process cannot create a network namespace
// or cannot load nftables rules in it. Root in the user namespace of
// `unshare -rn` can do both.
func TestApplyRules_EnvoyCatchAllRejectInKernel(t *testing.T) {
	t.Parallel()

	// The numeric ID of the process, as the socket owner match of the
	// rules sees it.
	uid := uint32(os.Getuid())

	tests := map[string]struct {
		uids firewall.UIDs
		// refused states that the process connects as Envoy, so the
		// rules refuse its connections to the listener port.
		refused bool
	}{
		"container, as envoy": {
			uids:    firewall.UIDs{Terrarium: uid + 1, Envoy: uid, Root: uid + 2},
			refused: true,
		},
		"container, as the workload": {
			uids: firewall.UIDs{Terrarium: uid, Envoy: uid + 1, Root: uid + 2},
		},
		"vm, as envoy": {
			uids:    firewall.UIDs{Envoy: uid, Root: uid + 2, VMMode: true},
			refused: true,
		},
		"vm, as the workload": {
			uids: firewall.UIDs{Envoy: uid + 1, Root: uid + 2, VMMode: true},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			enterNetNS(t)
			requireNftables(t)

			addrs := addLoopbackAddresses(t)

			listenTCP(t, config.CatchAllProxyPort)

			otherPort := listenTCP(t, 0)

			// Without the rules, the listener accepts a connection
			// to each address.
			for _, addr := range addrs {
				require.NoError(t, dialTCP(t, addr, config.CatchAllProxyPort), "address %s", addr)
			}

			conn, err := nftables.New()
			require.NoError(t, err)

			err = firewall.ApplyRules(t.Context(), conn, &config.Config{}, tc.uids)
			require.NoError(t, err)

			for _, addr := range addrs {
				err := dialTCP(t, addr, config.CatchAllProxyPort)
				if tc.refused {
					require.ErrorIs(t, err, syscall.ECONNREFUSED, "address %s", addr)
				} else {
					require.NoError(t, err, "address %s", addr)
				}

				require.NoError(t, dialTCP(t, addr, otherPort), "address %s, another port", addr)
			}
		})
	}
}
