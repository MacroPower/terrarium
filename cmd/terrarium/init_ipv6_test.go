//go:build linux

package main

import (
	"errors"
	"net"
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

// loopbackDisableIPv6 is the path of the kernel parameter
// net.ipv6.conf.lo.disable_ipv6 under the root of the kernel
// parameters.
const loopbackDisableIPv6 = "net/ipv6/conf/lo/disable_ipv6"

// writeSysctlFile creates the file of a kernel parameter under root.
func writeSysctlFile(t *testing.T, root, param, value string) {
	t.Helper()

	path := filepath.Join(root, filepath.FromSlash(param))
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(value), 0o644))
}

// readOnlySysctlRoot returns a directory that holds the file of one
// kernel parameter, which the test can read but cannot write.
//
// Without root, the mode of the file denies the write. The kernel does
// not check the mode for root, so root gets the file on a read-only
// tmpfs. The function then moves the goroutine of the test to a new
// mount namespace, which keeps the mount away from the host. The
// goroutine keeps its thread to itself, and the Go runtime ends the
// thread when the test returns.
//
// The test skips when root cannot create a mount namespace.
func readOnlySysctlRoot(t *testing.T, param, value string) string {
	t.Helper()

	root := t.TempDir()

	if os.Geteuid() != 0 {
		writeSysctlFile(t, root, param, value)
		require.NoError(t, os.Chmod(filepath.Join(root, filepath.FromSlash(param)), 0o444))

		return root
	}

	runtime.LockOSThread()

	err := unix.Unshare(unix.CLONE_NEWNS)
	if err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}

	// The mounts of the test must not propagate to the mount namespace
	// of the host.
	require.NoError(t, unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	require.NoError(t, unix.Mount("tmpfs", root, "tmpfs", 0, ""))

	// The test removes the directory after this function unmounts the
	// tmpfs, because the cleanup functions run in reverse order.
	t.Cleanup(func() {
		assert.NoError(t, unix.Unmount(root, unix.MNT_DETACH))
	})

	writeSysctlFile(t, root, param, value)
	require.NoError(t, unix.Mount("", root, "", unix.MS_REMOUNT|unix.MS_RDONLY, ""))

	return root
}

func TestEnableLoopbackIPv6(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// before is the content of the file of the kernel parameter.
		before string
		// want is the content of the file after the call. A call that
		// does not write the file leaves the newline in place.
		want string
	}{
		"enabled":               {before: "0\n", want: "0\n"},
		"disabled":              {before: "1\n", want: "0"},
		"disabled, other value": {before: "2\n", want: "0"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			writeSysctlFile(t, root, loopbackDisableIPv6, tc.before)

			err := enableLoopbackIPv6(t.Context(), sysctl.New(sysctl.WithProcRoot(root)))
			require.NoError(t, err)

			got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(loopbackDisableIPv6)))
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(got))
		})
	}
}

// TestEnableLoopbackIPv6Errors checks that each error names the
// kernel parameter, so that the user of init finds the cause.
func TestEnableLoopbackIPv6Errors(t *testing.T) {
	t.Parallel()

	t.Run("parameter is missing", func(t *testing.T) {
		t.Parallel()

		err := enableLoopbackIPv6(t.Context(), sysctl.New(sysctl.WithProcRoot(t.TempDir())))
		require.ErrorIs(t, err, os.ErrNotExist)
		require.NotErrorIs(t, err, ErrLoopbackIPv6Disabled)
		require.ErrorContains(t, err, "net.ipv6.conf.lo.disable_ipv6")
	})

	t.Run("parameter is read-only", func(t *testing.T) {
		t.Parallel()

		root := readOnlySysctlRoot(t, loopbackDisableIPv6, "1\n")

		err := enableLoopbackIPv6(t.Context(), sysctl.New(sysctl.WithProcRoot(root)))
		require.ErrorIs(t, err, ErrLoopbackIPv6Disabled)
		require.ErrorContains(t, err, "net.ipv6.conf.lo.disable_ipv6")

		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(loopbackDisableIPv6)))
		require.NoError(t, err)
		assert.Equal(t, "1\n", string(got))
	})
}

// hasLoopbackAddr reports whether the loopback interface of the
// network namespace of the test holds [::1].
func hasLoopbackAddr(t *testing.T) bool {
	t.Helper()

	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)

	addrs, err := netlink.AddrList(lo, netlink.FAMILY_V6)
	require.NoError(t, err)

	for _, addr := range addrs {
		if addr.IP.Equal(net.IPv6loopback) {
			return true
		}
	}

	return false
}

// TestPrepareIPv6 runs prepareIPv6 in a network namespace for each
// IPv6 state of a host. It then configures policy routing with the
// result, as init and each reload of the daemon do. The kernel rejects
// the IPv6 policy route when IPv6 is disabled on the loopback
// interface.
//
// The test skips when the process cannot create a network namespace
// or cannot write the kernel parameters of the namespace. Root in the
// user namespace of `unshare -rn` can do both. The test also skips on
// a kernel without an IPv6 stack, which does not have the parameters.
func TestPrepareIPv6(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// all and lo are the values of net.ipv6.conf.all.disable_ipv6
		// and of net.ipv6.conf.lo.disable_ipv6 before the call. The
		// test writes all first, because the kernel copies that value
		// to every interface.
		all string
		lo  string
		// want is the result of the call, which is true when IPv6 is
		// disabled.
		want bool
	}{
		"IPv6 enabled":                   {all: "0", lo: "0", want: false},
		"IPv6 disabled on loopback only": {all: "0", lo: "1", want: false},
		"IPv6 disabled":                  {all: "1", lo: "1", want: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			enterNetNS(t)

			sys := sysctl.New()

			err := sys.Write(tc.all, "net", "ipv6", "conf", "all", "disable_ipv6")
			if errors.Is(err, os.ErrNotExist) {
				t.Skip("the kernel has no IPv6 stack")
			}

			if errors.Is(err, os.ErrPermission) {
				t.Skipf("cannot write the kernel parameters of the namespace: %v", err)
			}

			require.NoError(t, err)
			require.NoError(t, sys.Write(tc.lo, "net", "ipv6", "conf", "lo", "disable_ipv6"))
			require.Equal(t, tc.lo == "0", hasLoopbackAddr(t))

			// Init calls the function once, and each reload of the
			// daemon calls it again.
			for range 2 {
				got, err := prepareIPv6(t.Context(), sys)
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)

				require.NoError(t, firewall.SetupPolicyRouting(t.Context(), sys, got))
			}

			disabled := "0"
			if tc.want {
				disabled = "1"
			}

			for _, iface := range []string{"all", "lo"} {
				got, err := sys.Read("net", "ipv6", "conf", iface, "disable_ipv6")
				require.NoError(t, err)
				assert.Equal(t, disabled, got, iface)
			}

			assert.Equal(t, !tc.want, hasLoopbackAddr(t))

			// The policy route of IPv6 goes through the loopback
			// interface.
			routes, err := netlink.RouteListFiltered(
				unix.AF_INET6, &netlink.Route{Table: 100}, netlink.RT_FILTER_TABLE,
			)
			require.NoError(t, err)

			if tc.want {
				assert.Empty(t, routes)

				return
			}

			require.Len(t, routes, 1)
			assert.Equal(t, unix.RTN_LOCAL, routes[0].Type)
		})
	}
}
