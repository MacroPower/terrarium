//go:build linux

package firewall_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/firewall"
	"go.jacobcolvin.com/terrarium/sysctl"
)

const (
	// policyMark is the fwmark of the packets that the policy rule
	// matches.
	policyMark = 0x1

	// policyTable is the routing table that holds the policy route.
	policyTable = 100
)

// writeSysctl creates the file of a kernel parameter under root.
func writeSysctl(t *testing.T, root, param, value string) {
	t.Helper()

	path := filepath.Join(root, filepath.FromSlash(param))
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(value), 0o644))
}

// readSysctl returns the content of the file of a kernel parameter
// under root.
func readSysctl(t *testing.T, root, param string) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(param)))
	require.NoError(t, err)

	return string(data)
}

// enterNetNS moves the goroutine of the test to a new network
// namespace and brings the loopback interface of that namespace up.
// The netlink calls and the kernel parameters of the goroutine then
// belong to the namespace. The goroutine keeps its thread to itself,
// and the Go runtime ends the thread when the test returns, so no
// other goroutine runs in the namespace.
//
// The test skips when the process cannot create a network namespace
// or cannot write the kernel parameters of the namespace. Root in the
// user namespace of `unshare -rn` can do both.
func enterNetNS(t *testing.T) {
	t.Helper()

	runtime.LockOSThread()

	err := unix.Unshare(unix.CLONE_NEWNET)
	if err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a network namespace: %v", err)
	}

	err = unix.Access("/proc/sys/net/ipv4/conf/lo/rp_filter", unix.W_OK)
	if err != nil {
		t.Skipf("cannot write the kernel parameters of the namespace: %v", err)
	}

	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(lo))
}

// setIPv6Disabled writes the sysctl net.ipv6.conf.all.disable_ipv6.
// The kernel copies the value to every interface. The test skips on a
// kernel without an IPv6 stack, which does not have the parameter.
func setIPv6Disabled(t *testing.T, sys *sysctl.Sysctl, disabled bool) {
	t.Helper()

	value := "0"
	if disabled {
		value = "1"
	}

	err := sys.Write(value, "net", "ipv6", "conf", "all", "disable_ipv6")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("the kernel has no IPv6 stack")
	}

	require.NoError(t, err)
}

func TestSetupPolicyRouting(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// ipv6Disabled is the state of the IPv6 stack, and the
		// caller passes the same value to SetupPolicyRouting.
		ipv6Disabled bool
	}{
		"IPv6 enabled":  {ipv6Disabled: false},
		"IPv6 disabled": {ipv6Disabled: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			enterNetNS(t)

			sys := sysctl.New()
			setIPv6Disabled(t, sys, tc.ipv6Disabled)

			// Init calls the function once, and each reload of the
			// daemon calls it again.
			for range 2 {
				err := firewall.SetupPolicyRouting(t.Context(), sys, tc.ipv6Disabled)
				require.NoError(t, err)
			}

			lo, err := netlink.LinkByName("lo")
			require.NoError(t, err)

			families := map[string]struct {
				family int
				want   bool
			}{
				"IPv4": {family: unix.AF_INET, want: true},
				"IPv6": {family: unix.AF_INET6, want: !tc.ipv6Disabled},
			}

			for familyName, f := range families {
				rules, err := netlink.RuleListFiltered(
					f.family, &netlink.Rule{Table: policyTable}, netlink.RT_FILTER_TABLE,
				)
				require.NoError(t, err, familyName)

				routes, err := netlink.RouteListFiltered(
					f.family, &netlink.Route{Table: policyTable}, netlink.RT_FILTER_TABLE,
				)
				require.NoError(t, err, familyName)

				if !f.want {
					assert.Empty(t, rules, familyName)
					assert.Empty(t, routes, familyName)

					continue
				}

				require.Len(t, rules, 1, familyName)
				assert.Equal(t, uint32(policyMark), rules[0].Mark, familyName)

				require.Len(t, routes, 1, familyName)
				assert.Equal(t, unix.RTN_LOCAL, routes[0].Type, familyName)
				assert.Equal(t, lo.Attrs().Index, routes[0].LinkIndex, familyName)

				ones, _ := routes[0].Dst.Mask.Size()
				assert.Zero(t, ones, familyName)
			}

			for _, iface := range []string{"lo", "all"} {
				rpFilter, err := sys.Read("net", "ipv4", "conf", iface, "rp_filter")
				require.NoError(t, err)
				assert.Equal(t, "2", rpFilter, iface)
			}
		})
	}
}

func TestSetupForwardRouting(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// defaultRPFilter is the value that the host gives new
		// interfaces.
		defaultRPFilter string
	}{
		"default rp_filter off":    {defaultRPFilter: "0\n"},
		"default rp_filter strict": {defaultRPFilter: "1\n"},
		"default rp_filter loose":  {defaultRPFilter: "2\n"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			writeSysctl(t, root, "net/ipv4/conf/all/route_localnet", "0\n")
			// SetupPolicyRouting leaves loose mode for all
			// interfaces.
			writeSysctl(t, root, "net/ipv4/conf/all/rp_filter", "2\n")
			writeSysctl(t, root, "net/ipv4/conf/default/rp_filter", tc.defaultRPFilter)

			err := firewall.SetupForwardRouting(t.Context(), sysctl.New(sysctl.WithProcRoot(root)))
			require.NoError(t, err)

			assert.Equal(t, "1", readSysctl(t, root, "net/ipv4/conf/all/route_localnet"))
			assert.Equal(t, "0", readSysctl(t, root, "net/ipv4/conf/all/rp_filter"))

			// The host owns the value of new interfaces.
			assert.Equal(t, tc.defaultRPFilter, readSysctl(t, root, "net/ipv4/conf/default/rp_filter"))
		})
	}
}

func TestSetupForwardRouting_MissingParameter(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// params are the kernel parameters that exist.
		params []string
	}{
		"no all directory": {
			params: []string{"net/ipv4/conf/default/rp_filter"},
		},
		"no default rp_filter": {
			params: []string{
				"net/ipv4/conf/all/route_localnet",
				"net/ipv4/conf/all/rp_filter",
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			for _, param := range tc.params {
				writeSysctl(t, root, param, "0\n")
			}

			err := firewall.SetupForwardRouting(t.Context(), sysctl.New(sysctl.WithProcRoot(root)))
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestSetupForwardRouting_InvalidDefault(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeSysctl(t, root, "net/ipv4/conf/all/route_localnet", "0\n")
	writeSysctl(t, root, "net/ipv4/conf/all/rp_filter", "2\n")
	writeSysctl(t, root, "net/ipv4/conf/default/rp_filter", "loose\n")

	err := firewall.SetupForwardRouting(t.Context(), sysctl.New(sysctl.WithProcRoot(root)))
	require.ErrorContains(t, err, "reading default rp_filter")
}
