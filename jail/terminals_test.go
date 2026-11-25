//go:build linux

package jail_test

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/jail"
)

// namespaceRootEnv names the directory on which the child process of
// [TestIsolateTerminals] mounts its root directory. The variable also
// tells the test that it runs in that child process.
const namespaceRootEnv = "TERRARIUM_JAIL_TEST_ROOT"

// testDevptsOptions are the options of the devpts instance that the
// child process of [TestIsolateTerminals] mounts. Each option differs
// from the default of devpts, so the options of a covering instance
// show whether it took them from the covered mount. Mountinfo shows the
// owner and the group as the IDs of the initial user namespace that
// root of the child process maps to.
const testDevptsOptions = "uid=0,gid=0,mode=620,ptmxmode=666,max=8"

// testDevptsModes are the options of testDevptsOptions other than the
// owner and the group.
const testDevptsModes = "mode=620,ptmxmode=666,max=8"

// readTimeout is the time that [readLine] waits for a line. A terminal
// whose line another reader took never has input, and the timeout turns
// that state into a test failure.
const readTimeout = 5 * time.Second

// chrootParent is the mount point of the tmpfs mount that holds
// [chrootDir].
const chrootParent = "/outer"

// chrootDir is the directory that [mountChroot] builds, and the root
// directory of a caller of the jail that runs in a chroot.
const chrootDir = chrootParent + "/chroot"

// errNoInput indicates that a terminal did not hold a line after
// [readTimeout].
var errNoInput = errors.New("terminal does not hold input")

// TestIsolateTerminals runs [jail.IsolateTerminals] against real mounts.
//
// The test starts itself again in a new user namespace and a new mount
// namespace. In those namespaces, it can mount file systems without
// privileges on the host. The child process runs [isolateInTestRoot],
// whose subtests are incompatible with t.Parallel().
//
//nolint:tparallel // see comment above.
func TestIsolateTerminals(t *testing.T) {
	t.Parallel()

	root := os.Getenv(namespaceRootEnv)
	if root == "" {
		runInNamespaces(t, "^TestIsolateTerminals$")

		return
	}

	isolateInTestRoot(t, root)
}

// isolateInTestRoot builds a root directory at root that holds one
// devpts instance, and it plays three roles there. It is the session
// whose terminal the workload must not open, the caller of the jail,
// and the workload.
//
// Its subtests run one after another, because each one changes state
// that the whole process shares, such as the working directory and the
// mounts.
func isolateInTestRoot(t *testing.T, root string) {
	t.Helper()

	enterTestRoot(t, root)

	mounted := devptsMounts(t)
	require.Len(t, mounted.options, 1)

	shown := mounted.options[0]
	require.Regexp(t, `^uid=\d+,gid=\d+,`+testDevptsModes+`$`, shown)

	// The working directory is still the directory of the package,
	// which is on the old root directory and so outside the root
	// directory.
	require.ErrorIs(t, jail.CheckWorkingDir("/proc"), jail.ErrInheritedDirectory)

	// The workload can inherit a working directory on the root of a
	// mount that no other mount covers.
	require.NoError(t, unix.Chdir("/proc"))
	require.NoError(t, jail.CheckWorkingDir("/proc"))

	require.NoError(t, unix.Chdir("/"))
	require.NoError(t, jail.CheckWorkingDir("/proc"))

	// The terminal of another session takes index 0, and that session
	// types a line.
	other, index, err := openPty()
	require.NoError(t, err)
	require.Equal(t, uint32(0), index)

	_, err = unix.Write(other, []byte("typed-secret\n"))
	require.NoError(t, err)

	// The terminal that the workload inherits takes index 1.
	inherited, index, err := openPty()
	require.NoError(t, err)
	require.Equal(t, uint32(1), index)

	terminal, err := unix.Open("/dev/pts/1", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)

	mountOtherDevpts(t)

	caller := devptsState{
		options: []string{shown},
		points:  []string{"/dev/console", "/dev/pts", "/hidden/gone", "/hidden/pts"},
	}
	require.Equal(t, caller, devptsMounts(t))

	t.Run("refuses a working directory on devpts", func(t *testing.T) {
		require.NoError(t, unix.Chdir("/dev/pts"))

		var got error

		onNewThread(func() { got = jail.IsolateTerminals("/proc") })

		require.NoError(t, unix.Chdir("/"))
		require.ErrorIs(t, got, jail.ErrInheritedDirectory)
	})

	t.Run("refuses a removed working directory", func(t *testing.T) {
		require.NoError(t, os.Mkdir("/removed", 0o755))
		require.NoError(t, unix.Chdir("/removed"))
		require.NoError(t, os.Remove("/removed"))

		var got error

		onNewThread(func() { got = jail.IsolateTerminals("/proc") })

		require.NoError(t, unix.Chdir("/"))
		require.ErrorIs(t, got, jail.ErrInheritedDirectory)
		require.ErrorContains(t, got, "working directory is removed")
	})

	t.Run("refuses a working directory that another mount covers", func(t *testing.T) {
		// /covered/pts holds the terminals of the caller. After a tmpfs
		// mount covers /covered, no path from the root directory
		// reaches them. A path relative to the working directory, such
		// as pts/0 or ../pts/0, still reaches them. /covered/mnt is the
		// root of a mount of its own.
		for _, dir := range []string{"/covered", "/covered/sub", "/covered/mnt"} {
			require.NoError(t, os.MkdirAll("/covered/pts", 0o755))
			require.NoError(t, os.MkdirAll("/covered/sub", 0o755))
			require.NoError(t, os.MkdirAll("/covered/mnt", 0o755))
			require.NoError(t, unix.Mount("/dev/pts", "/covered/pts", "", unix.MS_BIND, ""))
			require.NoError(t, unix.Mount("tmpfs", "/covered/mnt", "tmpfs", 0, "mode=755"))
			require.NoError(t, unix.Chdir(dir))
			require.NoError(t, unix.Mount("tmpfs", "/covered", "tmpfs", 0, "mode=755"))

			var got error

			onNewThread(func() { got = jail.IsolateTerminals("/proc") })

			require.NoError(t, unix.Chdir("/"))
			require.NoError(t, unix.Unmount("/covered", 0))
			require.NoError(t, unix.Unmount("/covered/mnt", 0))
			require.NoError(t, unix.Unmount("/covered/pts", 0))
			require.NoError(t, os.RemoveAll("/covered"))

			require.ErrorIs(t, got, jail.ErrInheritedDirectory, dir)
			require.ErrorContains(t, got, "covered by another mount", dir)
		}

		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("checks a working directory that refuses lookups", func(t *testing.T) {
		// A FUSE mount that another user mounted without the
		// allow_other option refuses each lookup of root from the
		// working directory with EACCES. A directory of mode 0 does the
		// same for a thread without the capabilities that bypass the
		// permission checks.
		cases := map[string]struct {
			dir   string
			cover bool
		}{
			"root of the mount":                   {dir: "/refusing"},
			"directory below the root":            {dir: "/refusing/sub"},
			"directory that another mount covers": {dir: "/refusing/sub", cover: true},
		}

		for name, tc := range cases {
			require.NoError(t, os.Mkdir("/refusing", 0o755), name)
			require.NoError(t, unix.Mount("tmpfs", "/refusing", "tmpfs", 0, "mode=755"), name)
			require.NoError(t, os.Mkdir("/refusing/sub", 0o755), name)
			require.NoError(t, unix.Chdir(tc.dir), name)
			require.NoError(t, os.Chmod("/refusing", 0), name)
			require.NoError(t, os.Chmod("/refusing/sub", 0), name)

			if tc.cover {
				require.NoError(t, unix.Mount("tmpfs", "/refusing/sub", "tmpfs", 0, "mode=755"), name)
			}

			var lookup, got error

			onNewThread(func() {
				got = dropDACCapabilities()
				if got != nil {
					return
				}

				var st unix.Statx_t

				lookup = unix.Statx(unix.AT_FDCWD, ".", 0, 0, &st)
				got = jail.IsolateTerminals("/proc")
			})

			require.NoError(t, unix.Chdir("/"), name)
			require.NoError(t, os.Chmod("/refusing", 0o755), name)

			if tc.cover {
				require.NoError(t, unix.Unmount("/refusing/sub", 0), name)
			}

			require.NoError(t, unix.Unmount("/refusing", 0), name)
			require.NoError(t, os.Remove("/refusing"), name)

			require.ErrorIs(t, lookup, unix.EACCES, name)

			if tc.cover {
				require.ErrorIs(t, got, jail.ErrInheritedDirectory, name)
				require.ErrorContains(t, got, "covered by another mount", name)
			} else {
				require.NoError(t, got, name)
			}
		}

		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("refuses a directory that stays open", func(t *testing.T) {
		dir, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0)
		require.NoError(t, err)

		var got error

		onNewThread(func() { got = jail.IsolateTerminals("/proc") })

		require.NoError(t, unix.Close(dir))
		require.ErrorIs(t, got, jail.ErrInheritedDirectory)
	})

	t.Run("refuses to cover a shared mount", func(t *testing.T) {
		var got error

		// A new mount namespace alone leaves each mount in the peer
		// group of the mount that it is a copy of.
		onNewThread(func() {
			got = unix.Unshare(unix.CLONE_NEWNS)
			if got == nil {
				got = jail.CoverDevpts("/proc")
			}
		})

		require.ErrorIs(t, got, jail.ErrSharedMount)
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("translates the owner and the group with the ID maps", func(t *testing.T) {
		// Mountinfo shows the IDs of the initial user namespace. These
		// ID maps translate those IDs to root of the child process,
		// also when the parent of its user namespace is not the
		// initial one.
		uids := "0 " + shownID(t, shown, "uid") + " 1\n"
		gids := "0 " + shownID(t, shown, "gid") + " 1\n"

		got := coverWithIDMaps(t, uids, gids)

		assert.Equal(t, []string{shown, shown}, got.options,
			"the covering instance must show the owner and the group of the mount that it covers")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("leaves out an owner and a group that the ID maps do not hold", func(t *testing.T) {
		got := coverWithIDMaps(t, "0 4294967294 1\n", "0 4294967294 1\n")

		assert.Equal(t, []string{shown, testDevptsModes}, got.options,
			"the covering instance must leave out the owner and the group that its user namespace cannot name")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("checks the owner and the group that the covering instance shows", func(t *testing.T) {
		// A copy of the mountinfo of the new mount namespace does not
		// list the covering instance. So the check does not find the
		// owner and the group that the instance shows.
		procRoot := fakeProcRoot(t, "0 0 1\n", "0 0 1\n", []byte{})
		copied := filepath.Join(procRoot, "thread-self", "mountinfo")

		var got error

		onNewThread(func() {
			got = unix.Unshare(unix.CLONE_NEWNS)
			if got == nil {
				got = unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
			}

			var mountinfo []byte

			if got == nil {
				mountinfo, got = os.ReadFile("/proc/thread-self/mountinfo")
			}

			if got == nil {
				got = os.WriteFile(copied, mountinfo, 0o600)
			}

			if got == nil {
				got = jail.CoverDevpts(procRoot)
			}
		})

		require.ErrorIs(t, got, jail.ErrDevptsIDs)
		require.ErrorContains(t, got, "is missing from")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("allocates in the instance of the workload through a bound multiplexer", func(t *testing.T) {
		// LXC binds the multiplexer node of the devpts instance of a
		// container to /dev/ptmx.
		require.NoError(t, os.WriteFile("/dev/ptmx", nil, 0o600))
		require.NoError(t, unix.Mount("/dev/pts/ptmx", "/dev/ptmx", "", unix.MS_BIND, ""))

		var got allocated

		onNewThread(func() { got = allocateThroughPtmx() })

		require.NoError(t, unix.Unmount("/dev/ptmx", 0))
		require.NoError(t, os.Remove("/dev/ptmx"))

		require.NoError(t, got.err)
		assert.Equal(t, uint32(0), got.index, "the workload must allocate in an instance of its own")
		assert.Equal(t, []string{"0", "ptmx"}, got.entries,
			"the terminal that the workload allocates must have a path in the /dev/pts of the workload")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("leaves the multiplexer of an instance that no covered mount shows", func(t *testing.T) {
		// After the unmount of /other, only /dev/ptmx2 shows the
		// instance of /other.
		require.NoError(t, os.Mkdir("/other", 0o755))
		require.NoError(t, unix.Mount("devpts", "/other", "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, testDevptsOptions))
		require.NoError(t, os.WriteFile("/dev/ptmx2", nil, 0o600))
		require.NoError(t, unix.Mount("/other/ptmx", "/dev/ptmx2", "", unix.MS_BIND, ""))
		require.NoError(t, unix.Unmount("/other", 0))
		require.NoError(t, os.Remove("/other"))

		want, err := mountsAt("/dev/ptmx2")
		require.NoError(t, err)
		require.Len(t, want, 1)

		got := isolateAndListMounts("/dev/ptmx2")

		require.NoError(t, unix.Unmount("/dev/ptmx2", 0))
		require.NoError(t, os.Remove("/dev/ptmx2"))

		require.NoError(t, got.err)
		assert.Equal(t, want, got.mounts,
			"the mount of the multiplexer of an instance that no covered mount shows must stay as it is")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("leaves a multiplexer mount that no path reaches", func(t *testing.T) {
		// After the tmpfs mount on /cover, the path /cover/ptmx
		// resolves to a file of that tmpfs mount.
		require.NoError(t, os.Mkdir("/cover", 0o755))
		require.NoError(t, os.WriteFile("/cover/ptmx", nil, 0o600))
		require.NoError(t, unix.Mount("/dev/pts/ptmx", "/cover/ptmx", "", unix.MS_BIND, ""))
		require.NoError(t, unix.Mount("tmpfs", "/cover", "tmpfs", 0, "mode=755"))
		require.NoError(t, os.WriteFile("/cover/ptmx", nil, 0o600))

		want, err := mountsAt("/cover/ptmx")
		require.NoError(t, err)
		require.Len(t, want, 1)

		got := isolateAndListMounts("/cover/ptmx")

		require.NoError(t, unix.Unmount("/cover", 0))
		require.NoError(t, unix.Unmount("/cover/ptmx", 0))
		require.NoError(t, os.RemoveAll("/cover"))

		require.NoError(t, got.err)
		assert.Equal(t, want, got.mounts,
			"a mount of the multiplexer that no path reaches must stay as it is")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("refuses to bind over a shared multiplexer mount", func(t *testing.T) {
		require.NoError(t, os.WriteFile("/dev/ptmx", nil, 0o600))
		require.NoError(t, unix.Mount("/dev/pts/ptmx", "/dev/ptmx", "", unix.MS_BIND, ""))

		var got error

		// The mount on /dev/pts is private, so only the mount on
		// /dev/ptmx stays in the peer group of the caller.
		onNewThread(func() {
			got = unix.Unshare(unix.CLONE_NEWNS)
			if got == nil {
				got = unix.Mount("", "/dev/pts", "", unix.MS_PRIVATE, "")
			}

			if got == nil {
				got = jail.CoverDevpts("/proc")
			}
		})

		require.NoError(t, unix.Unmount("/dev/ptmx", 0))
		require.NoError(t, os.Remove("/dev/ptmx"))

		require.ErrorIs(t, got, jail.ErrSharedMount)
		require.ErrorContains(t, got, "/dev/ptmx")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("leaves a mount of one pseudoterminal that no path reaches", func(t *testing.T) {
		// After the tmpfs mount on /cover, the path /cover/console
		// resolves to a file of that tmpfs mount.
		require.NoError(t, os.Mkdir("/cover", 0o755))
		require.NoError(t, os.WriteFile("/cover/console", nil, 0o600))
		require.NoError(t, unix.Mount("/dev/pts/0", "/cover/console", "", unix.MS_BIND, ""))
		require.NoError(t, unix.Mount("tmpfs", "/cover", "tmpfs", 0, "mode=755"))
		require.NoError(t, os.WriteFile("/cover/console", nil, 0o600))

		want, err := mountsAt("/cover/console")
		require.NoError(t, err)
		require.Len(t, want, 1)

		got := isolateAndListMounts("/cover/console")

		require.NoError(t, unix.Unmount("/cover", 0))
		require.NoError(t, unix.Unmount("/cover/console", 0))
		require.NoError(t, os.RemoveAll("/cover"))

		require.NoError(t, got.err)
		assert.Equal(t, want, got.mounts,
			"a mount of one pseudoterminal that no path reaches must stay as it is")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("refuses to bind over a shared mount of one pseudoterminal", func(t *testing.T) {
		var got error

		// The mount on /dev/pts is private, so the mount on
		// /dev/console stays in the peer group of the caller.
		onNewThread(func() {
			got = unix.Unshare(unix.CLONE_NEWNS)
			if got == nil {
				got = unix.Mount("", "/dev/pts", "", unix.MS_PRIVATE, "")
			}

			if got == nil {
				got = jail.CoverDevpts("/proc")
			}
		})

		require.ErrorIs(t, got, jail.ErrSharedMount)
		require.ErrorContains(t, got, "/dev/console")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("refuses to cover a pseudoterminal with another file than the null device", func(t *testing.T) {
		// The mount of a regular file covers the null device.
		require.NoError(t, os.WriteFile("/regular", nil, 0o600))
		require.NoError(t, unix.Mount("/regular", "/dev/null", "", unix.MS_BIND, ""))

		got := isolateAndListMounts("/dev/console")

		require.NoError(t, unix.Unmount("/dev/null", 0))
		require.NoError(t, os.Remove("/regular"))

		require.ErrorIs(t, got.err, jail.ErrNullDevice)
		require.ErrorContains(t, got.err, "/dev/console")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("refuses to cover a pseudoterminal with another device than the null device", func(t *testing.T) {
		// The mount of a pseudoterminal covers the null device. The
		// pseudoterminal is a character device with another device
		// number, and it holds the line of another session.
		require.NoError(t, unix.Mount("/dev/pts/0", "/dev/null", "", unix.MS_BIND, ""))

		got := isolateAndListMounts("/dev/console")

		require.NoError(t, unix.Unmount("/dev/null", 0))

		// The mount on /dev/null is also a mount of one pseudoterminal,
		// so the error can name either mount point.
		require.ErrorIs(t, got.err, jail.ErrNullDevice)
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("refuses to cover a pseudoterminal without a null device", func(t *testing.T) {
		// enterTestRoot bound the null device of the host to /dev/null.
		// The descriptor holds a copy of that mount, so that the test
		// can mount it again. A descriptor of the mount itself keeps
		// the mount busy.
		null, err := unix.OpenTree(unix.AT_FDCWD, "/dev/null", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
		require.NoError(t, err)

		defer unix.Close(null) //nolint:errcheck // the result of the test does not depend on the close.

		require.NoError(t, unix.Unmount("/dev/null", 0))
		require.NoError(t, os.Remove("/dev/null"))

		got := isolateAndListMounts("/dev/console")

		require.NoError(t, os.WriteFile("/dev/null", nil, 0o600))
		require.NoError(t, unix.MoveMount(null, "", unix.AT_FDCWD, "/dev/null", unix.MOVE_MOUNT_F_EMPTY_PATH))

		// Isolation checks the null device before it binds the null
		// device onto the first mount of one pseudoterminal.
		require.ErrorIs(t, got.err, unix.ENOENT)
		require.ErrorContains(t, got.err, "covering /dev/console")
		require.NotErrorIs(t, got.err, jail.ErrNullDevice)
		assert.Equal(t, caller, devptsMounts(t))

		var st unix.Stat_t

		require.NoError(t, unix.Stat("/dev/null", &st))
		assert.Equal(t, unix.Mkdev(1, 3), st.Rdev, "the test must restore the null device")
	})

	t.Run("lists the mounts below a mount in pages", func(t *testing.T) {
		root := rootMountID(t)

		want, err := jail.ListMounts(root, 1024)
		require.NoError(t, err)

		// The mounts file lists the mount of the root directory and
		// each mount below it.
		data, err := os.ReadFile("/proc/thread-self/mountinfo")
		require.NoError(t, err)
		require.Len(t, want, strings.Count(string(data), "\n")-1)
		require.Greater(t, len(want), 4)

		for _, page := range []int{1, 2, len(want) - 1, len(want), len(want) + 1} {
			got, err := jail.ListMounts(root, page)
			require.NoError(t, err, page)
			assert.Equal(t, want, got, page)
		}
	})

	t.Run("refuses a devpts mount outside the root directory", func(t *testing.T) {
		// The devpts mounts of the caller are outside the chroot, so
		// they do not have a path that the jail can mount on.
		mountChroot(t)

		var got error

		onNewThread(func() {
			got = enterChroot()
			if got == nil {
				got = jail.IsolateTerminals("/proc")
			}
		})

		unmountChroot(t)

		require.ErrorIs(t, got, jail.ErrDevptsOutsideRoot)
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("refuses a mount of one pseudoterminal outside the root directory", func(t *testing.T) {
		mountChroot(t)

		var got error

		// The thread unmounts each devpts instance outside the chroot
		// in a mount namespace of its own. That namespace keeps the
		// mount of one pseudoterminal on /dev/console, which is
		// outside the chroot.
		onNewThread(func() {
			got = unmountDevptsInstances()
			if got == nil {
				got = enterChroot()
			}

			if got == nil {
				got = jail.IsolateTerminals("/proc")
			}
		})

		unmountChroot(t)

		require.ErrorIs(t, got, jail.ErrDevptsOutsideRoot)
		require.ErrorContains(t, got, "node /1 of device")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("covers the devpts mounts of a chroot that holds every devpts mount", func(t *testing.T) {
		mountChroot(t)

		var (
			got devptsState
			err error
		)

		// The thread unmounts each devpts mount outside the chroot in
		// a mount namespace of its own. That namespace keeps the
		// mounts of the other file systems outside the chroot.
		onNewThread(func() {
			err = unmountDevptsMounts()
			if err == nil {
				err = enterChroot()
			}

			if err == nil {
				err = jail.IsolateTerminals("/proc")
			}

			if err == nil {
				got, err = readDevptsState()
			}
		})

		unmountChroot(t)

		require.NoError(t, err)
		assert.Equal(t, []string{"/dev/pts", "/dev/pts"}, got.points,
			"the workload must get one more devpts mount, on the mount of the chroot")
		assert.Equal(t, caller, devptsMounts(t))
	})

	t.Run("refuses a mount outside the root directory that receives mounts", func(t *testing.T) {
		tests := map[string]struct {
			// The propagation type that the mount of [chrootParent]
			// gets in the mount namespace of the caller.
			propagation uintptr
		}{
			"peer":  {propagation: unix.MS_SHARED},
			"slave": {propagation: unix.MS_SLAVE},
		}

		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				mountChroot(t)

				var got error

				// The chroot holds every devpts mount of the
				// namespace of the caller. But the mount of
				// chrootParent outside the chroot receives the mounts
				// of the namespace that the thread leaves.
				onNewThread(func() {
					got = unmountDevptsMounts()
					if got != nil {
						return
					}

					ns, err := shareChrootParent(tc.propagation)
					if err != nil {
						got = err

						return
					}

					got = enterChroot()
					if got == nil {
						got = jail.IsolateTerminals("/proc")
					}

					got = errors.Join(got, unix.Close(ns))
				})

				unmountChroot(t)

				require.ErrorIs(t, got, jail.ErrSharedOutsideRoot)
				assert.Equal(t, caller, devptsMounts(t))
			})
		}
	})

	t.Run("hides the terminals of the caller", func(t *testing.T) {
		var got isolated

		onNewThread(func() { got = observeIsolated(inherited, terminal) })

		require.NoError(t, got.err)

		require.ErrorIs(t, got.openOther, unix.ENOENT,
			"the workload must not open the terminal of another session by its path")
		assert.Equal(t, []string{"ptmx"}, got.entries)
		assert.Equal(t, []string{shown, coverOptions(t, shown)}, got.mounts.options,
			"the covering instance must take the options of the mount that it covers")
		assert.Equal(t, []string{"/dev/console", "/dev/pts", "/dev/pts", "/hidden/gone", "/hidden/pts"},
			got.mounts.points,
			"the workload must get one more devpts mount, on the mount that holds the terminals")
		assert.Equal(t, uint32(0), got.index, "the workload must allocate in an instance of its own")
		assert.Equal(t, unix.Mkdev(1, 3), got.consoleDevice,
			"the workload must find the null device on the mount of one pseudoterminal")
		assert.Empty(t, got.consoleInput,
			"the workload must not read the pseudoterminal of the caller through the mount of its node")
		assert.Equal(t, "inherited-line\n", got.line, "the workload must keep the terminal that it inherits")
		require.ErrorIs(t, got.readNew, unix.EAGAIN,
			"the terminal that the workload allocates must not hold the input of another session")

		// The caller shares its mounts with a peer group, and the mounts
		// of the workload must not propagate to them.
		assert.Equal(t, caller, devptsMounts(t))

		console, err := mountsAt("/dev/console")
		require.NoError(t, err)
		assert.Len(t, console, 1, "the caller must keep the mount of the pseudoterminal uncovered")

		session, err := unix.Open("/dev/pts/0", unix.O_RDONLY|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)

		line, err := readLine(session)
		require.NoError(t, err)
		assert.Equal(t, "typed-secret\n", line, "the caller must still read the terminal by its path")
	})
}

// runInNamespaces runs the tests that match pattern in a child process
// with a new user namespace and a new mount namespace. The child process
// runs as root in the user namespace. runInNamespaces skips the test on
// a host that does not let the user create the namespaces.
func runInNamespaces(t *testing.T, pattern string) {
	t.Helper()

	child := exec.CommandContext(
		t.Context(),
		os.Args[0],
		"-test.run="+pattern,
		"-test.v",
	) //nolint:gosec // the test binary.
	child.Env = append(os.Environ(), namespaceRootEnv+"="+t.TempDir())
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}

	out, err := child.CombinedOutput()
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("the host does not allow a new user namespace: %v", err)
	}

	require.NoError(t, err, "child process:\n%s", out)

	if strings.Contains(string(out), "--- SKIP") {
		t.Skipf("the child process skipped the test:\n%s", out)
	}
}

// enterTestRoot gives the process a root directory on a tmpfs mount at
// root. The root directory holds one devpts instance on /dev/pts, the
// null device of the host on /dev/null, and the proc file system on
// /proc. It also holds each device node of the host that nodes names,
// on the path of that node. It shares its mounts with a peer
// group, as the root directory of a host that runs systemd does.
//
// EnterTestRoot changes the root directory with pivot_root(2) and
// detaches the old root directory, as a container runtime does. So the
// mount namespace does not hold the devpts mounts of the host, which
// [jail.IsolateTerminals] refuses outside the root directory. The
// working directory stays on the old root directory.
//
// EnterTestRoot skips the test on a host that does not have
// listmount(2) or does not allow the call.
func enterTestRoot(t *testing.T, root string, nodes ...string) {
	t.Helper()

	// The test process of the parent runs other tests at the same
	// time. The child inherits each descriptor that those tests hold
	// open without the close-on-exec flag.
	closeInheritedOnExec(t)

	err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		t.Skipf("the host does not allow mounts in a user namespace: %v", err)
	}

	require.NoError(t, err)

	require.NoError(t, unix.Mount("tmpfs", root, "tmpfs", 0, "mode=755"))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "dev", "pts"), 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(root, "proc"), 0o755))
	require.NoError(t, unix.Mount("devpts", filepath.Join(root, "dev", "pts"), "devpts",
		unix.MS_NOSUID|unix.MS_NOEXEC, testDevptsOptions))
	require.NoError(t, unix.Mount("/proc", filepath.Join(root, "proc"), "", unix.MS_BIND|unix.MS_REC, ""))

	// A user namespace cannot create a device node, so the root
	// directory takes each device from a mount of the host.
	for _, node := range append([]string{"/dev/null"}, nodes...) {
		require.NoError(t, os.WriteFile(filepath.Join(root, node), nil, 0o600))
		require.NoError(t, unix.Mount(node, filepath.Join(root, node), "", unix.MS_BIND, ""))
	}

	cwd, err := unix.Open(".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)

	// The kernel puts the old root directory on the new one, and the
	// unmount of "." detaches the old root directory. pivot_root(2)
	// describes the calls.
	require.NoError(t, unix.Chdir(root))
	require.NoError(t, unix.PivotRoot(".", "."))
	require.NoError(t, unix.Unmount(".", unix.MNT_DETACH))
	require.NoError(t, unix.Fchdir(cwd))
	require.NoError(t, unix.Close(cwd))

	// The kernel refuses pivot_root(2) on a shared mount.
	require.NoError(t, unix.Mount("", "/", "", unix.MS_REC|unix.MS_SHARED, ""))

	_, err = jail.ListMounts(rootMountID(t), 1)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		t.Skipf("the host does not allow listmount(2): %v", err)
	}

	require.NoError(t, err)
}

// rootMountID returns the unique mount ID of the mount of the root
// directory. It skips the test on a kernel that does not report unique
// mount IDs, which Linux 6.8 and later report.
func rootMountID(t *testing.T) uint64 {
	t.Helper()

	var stx unix.Statx_t

	require.NoError(t, unix.Statx(unix.AT_FDCWD, "/", unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID_UNIQUE, &stx))

	if stx.Mask&unix.STATX_MNT_ID_UNIQUE == 0 {
		t.Skip("the kernel does not report unique mount IDs")
	}

	return stx.Mnt_id
}

// mountChroot builds the root directory of a chroot at [chrootDir]. The
// directory is the root of a tmpfs mount. It holds a devpts instance
// of its own on /dev/pts and the proc file system on /proc.
//
// The mount of the chroot is on a tmpfs mount at [chrootParent]. The
// mount of the root directory of the test holds the devpts mounts of
// the test. So that mount is not the parent of the mount of the
// chroot.
func mountChroot(t *testing.T) {
	t.Helper()

	require.NoError(t, os.Mkdir(chrootParent, 0o755))
	require.NoError(t, unix.Mount("tmpfs", chrootParent, "tmpfs", 0, "mode=755"))
	require.NoError(t, os.Mkdir(chrootDir, 0o755))
	require.NoError(t, unix.Mount("tmpfs", chrootDir, "tmpfs", 0, "mode=755"))
	require.NoError(t, os.MkdirAll(filepath.Join(chrootDir, "dev", "pts"), 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(chrootDir, "proc"), 0o755))
	require.NoError(t, unix.Mount("devpts", filepath.Join(chrootDir, "dev", "pts"), "devpts",
		unix.MS_NOSUID|unix.MS_NOEXEC, testDevptsOptions))
	require.NoError(t, unix.Mount("/proc", filepath.Join(chrootDir, "proc"), "", unix.MS_BIND|unix.MS_REC, ""))
}

// unmountChroot removes the mounts and the directory of [mountChroot].
func unmountChroot(t *testing.T) {
	t.Helper()

	// The mount on /proc holds the mounts of the proc file system of
	// the host, and only a detach unmounts all of them.
	require.NoError(t, unix.Unmount(filepath.Join(chrootDir, "proc"), unix.MNT_DETACH))
	require.NoError(t, unix.Unmount(filepath.Join(chrootDir, "dev", "pts"), 0))
	require.NoError(t, unix.Unmount(chrootDir, 0))
	require.NoError(t, unix.Unmount(chrootParent, 0))
	require.NoError(t, os.Remove(chrootParent))
}

// enterChroot makes [chrootDir] the root directory and the working
// directory of the calling thread only. The other threads of the
// process keep their root directory.
func enterChroot() error {
	err := unix.Unshare(unix.CLONE_FS)
	if err != nil {
		return fmt.Errorf("unsharing the root directory: %w", err)
	}

	err = unix.Chroot(chrootDir)
	if err != nil {
		return fmt.Errorf("changing the root directory: %w", err)
	}

	err = unix.Chdir("/")
	if err != nil {
		return fmt.Errorf("changing the working directory: %w", err)
	}

	return nil
}

// unmountDevptsInstances moves the calling thread into a new mount
// namespace and unmounts each devpts instance that
// [isolateInTestRoot] mounted under the root directory. It leaves the
// instance of [mountChroot] and the mount of one pseudoterminal on
// /dev/console.
func unmountDevptsInstances() error {
	err := unix.Unshare(unix.CLONE_NEWNS)
	if err != nil {
		return fmt.Errorf("creating a mount namespace: %w", err)
	}

	// The unmounts must not propagate to the mount namespace of the
	// test.
	err = unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
	if err != nil {
		return fmt.Errorf("making the mounts private: %w", err)
	}

	// The tmpfs mount on /hidden covers two of the instances. The
	// terminals of the test keep the instance on /dev/pts busy, so
	// only a detach unmounts it.
	for _, point := range []string{"/hidden", "/hidden/pts", "/hidden/gone", "/dev/pts"} {
		err = unix.Unmount(point, unix.MNT_DETACH)
		if err != nil {
			return fmt.Errorf("unmounting %s: %w", point, err)
		}
	}

	return nil
}

// unmountDevptsMounts moves the calling thread into a new mount
// namespace and unmounts each devpts mount that [isolateInTestRoot]
// mounted under the root directory. It leaves the instance of
// [mountChroot].
func unmountDevptsMounts() error {
	err := unmountDevptsInstances()
	if err != nil {
		return err
	}

	err = unix.Unmount("/dev/console", 0)
	if err != nil {
		return fmt.Errorf("unmounting /dev/console: %w", err)
	}

	return nil
}

// shareChrootParent makes the mount of [chrootParent] shared, and it
// moves the calling thread into a new mount namespace. In that
// namespace, the mount of chrootParent is a peer of the mount in the
// namespace that the thread leaves. With propagation [unix.MS_SLAVE],
// the mount is a slave of that mount instead.
//
// ShareChrootParent returns a descriptor of the namespace that the
// thread leaves, which keeps that namespace and its mounts. When the
// last mount of a peer group goes away, the kernel makes each slave of
// the group private.
func shareChrootParent(propagation uintptr) (int, error) {
	err := unix.Mount("", chrootParent, "", unix.MS_SHARED, "")
	if err != nil {
		return -1, fmt.Errorf("sharing %s: %w", chrootParent, err)
	}

	ns, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("opening the mount namespace: %w", err)
	}

	err = unix.Unshare(unix.CLONE_NEWNS)
	if err == nil {
		err = unix.Mount("", chrootParent, "", propagation, "")
	}

	if err != nil {
		closeErr := unix.Close(ns)
		if closeErr != nil {
			return -1, fmt.Errorf("closing the mount namespace: %w", closeErr)
		}

		return -1, fmt.Errorf("moving %s into a new mount namespace: %w", chrootParent, err)
	}

	return ns, nil
}

// mountOtherDevpts adds these devpts mounts:
//
//   - /dev/console is a mount of the node of pseudoterminal 1, as a
//     container runtime creates it. [jail.CoverDevpts] must bind the
//     null device onto it.
//   - /hidden/pts and /hidden/gone are devpts instances under a
//     directory that a tmpfs mount then covers. The path /hidden/pts
//     resolves to a directory of that tmpfs mount, and the path
//     /hidden/gone does not exist. [jail.CoverDevpts] must leave them
//     as they are.
func mountOtherDevpts(t *testing.T) {
	t.Helper()

	require.NoError(t, os.WriteFile("/dev/console", nil, 0o600))
	require.NoError(t, unix.Mount("/dev/pts/1", "/dev/console", "", unix.MS_BIND, ""))

	for _, dir := range []string{"/hidden/pts", "/hidden/gone"} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, unix.Mount("devpts", dir, "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, testDevptsOptions))
	}

	require.NoError(t, unix.Mount("tmpfs", "/hidden", "tmpfs", 0, "mode=755"))
	require.NoError(t, os.Mkdir("/hidden/pts", 0o755))
}

// coverWithIDMaps calls [jail.CoverDevpts] in a new mount namespace,
// with the ID maps uids and gids in place of the maps of the process.
// It returns the devpts mounts of that mount namespace.
func coverWithIDMaps(t *testing.T, uids, gids string) devptsState {
	t.Helper()

	procRoot := fakeProcRoot(t, uids, gids, nil)

	var (
		got devptsState
		err error
	)

	onNewThread(func() {
		err = unix.Unshare(unix.CLONE_NEWNS)
		if err == nil {
			err = unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
		}

		if err == nil {
			err = jail.CoverDevpts(procRoot)
		}

		if err == nil {
			got, err = readDevptsState()
		}
	})

	require.NoError(t, err)

	return got
}

// fakeProcRoot creates a directory that [jail.CoverDevpts] reads in
// place of /proc. Its ID maps hold uids and gids. Its mountinfo file
// holds mountinfo, or it links to the mountinfo file of the calling
// thread when mountinfo is nil.
func fakeProcRoot(t *testing.T, uids, gids string, mountinfo []byte) string {
	t.Helper()

	// The directory of t.TempDir is outside the root directory of the
	// test.
	procRoot, err := os.MkdirTemp("/", "proc") //nolint:usetesting // see comment above.
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, os.RemoveAll(procRoot))
	})

	threadSelf := filepath.Join(procRoot, "thread-self")
	require.NoError(t, os.Mkdir(threadSelf, 0o755))

	if mountinfo == nil {
		require.NoError(t, os.Symlink("/proc/thread-self/mountinfo", filepath.Join(threadSelf, "mountinfo")))
	} else {
		require.NoError(t, os.WriteFile(filepath.Join(threadSelf, "mountinfo"), mountinfo, 0o600))
	}

	require.NoError(t, os.WriteFile(filepath.Join(threadSelf, "uid_map"), []byte(uids), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(threadSelf, "gid_map"), []byte(gids), 0o600))

	return procRoot
}

// shownID returns the value of the option key, such as "uid", in the
// mount options shown.
func shownID(t *testing.T, shown, key string) string {
	t.Helper()

	for opt := range strings.SplitSeq(shown, ",") {
		k, value, _ := strings.Cut(opt, "=")
		if k == key {
			return value
		}
	}

	require.Failf(t, "missing option", "%s in %q", key, shown)

	return ""
}

// coverOptions returns the options that mountinfo shows for the devpts
// instance that covers a mount whose options are shown. The covering
// instance keeps the uid and gid options when the ID maps of the child
// process hold their IDs. The maps hold them when the parent of the
// user namespace of the child process is the initial user namespace,
// such as on a host that runs the test outside a container.
func coverOptions(t *testing.T, shown string) string {
	t.Helper()

	outside := map[string]string{
		"uid": mapOutside(t, "/proc/self/uid_map"),
		"gid": mapOutside(t, "/proc/self/gid_map"),
	}

	var opts []string

	for opt := range strings.SplitSeq(shown, ",") {
		key, value, _ := strings.Cut(opt, "=")

		if want, ok := outside[key]; ok && value != want {
			continue
		}

		opts = append(opts, opt)
	}

	return strings.Join(opts, ",")
}

// mapOutside returns the ID of the parent user namespace that the ID
// map at path maps root to. The child process maps only root.
func mapOutside(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path)
	require.NoError(t, err)

	fields := strings.Fields(string(data))
	require.Len(t, fields, 3, path)
	require.Equal(t, "0", fields[0], path)

	return fields[1]
}

// closeInheritedOnExec sets the close-on-exec flag on each descriptor
// of the process other than the standard streams.
func closeInheritedOnExec(t *testing.T) {
	t.Helper()

	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)

	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		require.NoError(t, err)

		if fd > 2 {
			// The listing names the descriptor that read it, and
			// os.ReadDir closed that descriptor.
			unix.CloseOnExec(fd)
		}
	}
}

// isolated holds what a workload observes after
// [jail.IsolateTerminals].
type isolated struct {
	// err is the error of [jail.IsolateTerminals].
	err error
	// openOther is the error of an open of /dev/pts/0, which is the
	// path of the terminal of another session.
	openOther error
	// readNew is the error of a read of the terminal that the workload
	// allocates.
	readNew error
	// line is the line that the workload reads from the terminal that
	// it inherits.
	line string
	// consoleInput is what the workload reads from /dev/console while
	// the pseudoterminal of that mount holds a line.
	consoleInput string
	// entries are the names in /dev/pts before the workload allocates
	// a pseudoterminal.
	entries []string
	// mounts are the devpts mounts of the workload.
	mounts devptsState
	// consoleDevice is the device number of the file that the
	// workload finds at /dev/console.
	consoleDevice uint64
	// index is the index of the pseudoterminal that the workload
	// allocates.
	index uint32
}

// observeIsolated calls [jail.IsolateTerminals] and plays the workload
// on the calling thread. The workload inherits the descriptor terminal,
// and master is the other end of that terminal.
func observeIsolated(master, terminal int) isolated {
	var got isolated

	got.err = jail.IsolateTerminals("/proc")
	if got.err != nil {
		return got
	}

	_, got.openOther = unix.Open("/dev/pts/0", unix.O_RDONLY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)

	entries, err := os.ReadDir("/dev/pts")
	if err != nil {
		got.err = err

		return got
	}

	for _, entry := range entries {
		got.entries = append(got.entries, entry.Name())
	}

	got.mounts, got.err = readDevptsState()
	if got.err != nil {
		return got
	}

	_, got.index, got.err = openPty()
	if got.err != nil {
		return got
	}

	// The terminal that the workload allocates has the path of the
	// terminal of the other session.
	allocated, err := unix.Open("/dev/pts/0", unix.O_RDONLY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		got.err = err

		return got
	}

	_, got.readNew = unix.Read(allocated, make([]byte, 64))

	_, got.err = unix.Write(master, []byte("inherited-line\n"))
	if got.err != nil {
		return got
	}

	// In the mount namespace of the caller, /dev/console is a mount of
	// the terminal that the workload inherits, which now holds a line.
	got.consoleDevice, got.consoleInput, got.err = readConsole()
	if got.err != nil {
		return got
	}

	got.line, got.err = readLine(terminal)

	return got
}

// readConsole opens /dev/console in the mount namespace of the calling
// thread. It returns the device number of the file and the bytes that
// one read returns, which are empty at the end of the file.
func readConsole() (uint64, string, error) {
	console, err := unix.Open("/dev/console", unix.O_RDONLY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, "", fmt.Errorf("opening /dev/console: %w", err)
	}

	defer unix.Close(console) //nolint:errcheck // the result of the test does not depend on the close.

	var st unix.Stat_t

	err = unix.Fstat(console, &st)
	if err != nil {
		return 0, "", fmt.Errorf("reading the type of /dev/console: %w", err)
	}

	buf := make([]byte, 64)

	n, err := unix.Read(console, buf)
	if err != nil {
		return 0, "", fmt.Errorf("reading /dev/console: %w", err)
	}

	return st.Rdev, string(buf[:n]), nil
}

// allocated holds what a workload observes after it allocates a
// pseudoterminal through /dev/ptmx.
type allocated struct {
	// err is the first error of [allocateThroughPtmx] or of
	// [allocate].
	err error
	// entries are the names in /dev/pts after the allocation.
	entries []string
	// index is the index of the pseudoterminal.
	index uint32
}

// allocateThroughPtmx calls [jail.IsolateTerminals] and allocates a
// pseudoterminal on the calling thread, as [allocate] describes.
func allocateThroughPtmx() allocated {
	err := jail.IsolateTerminals("/proc")
	if err != nil {
		return allocated{err: err}
	}

	return allocate()
}

// allocate allocates a pseudoterminal through /dev/ptmx on the calling
// thread. It opens the terminal of that pseudoterminal with
// TIOCGPTPEER, which fails when the pseudoterminal is in another
// instance than the mount of /dev/pts.
func allocate() allocated {
	var got allocated

	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		got.err = fmt.Errorf("opening /dev/ptmx: %w", err)

		return got
	}

	defer unix.Close(master) //nolint:errcheck // the result of the test does not depend on the close.

	got.err = unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0)
	if got.err != nil {
		return got
	}

	got.index, got.err = unix.IoctlGetUint32(master, unix.TIOCGPTN)
	if got.err != nil {
		return got
	}

	peer, err := unix.IoctlRetInt(master, unix.TIOCGPTPEER)
	if err != nil {
		got.err = fmt.Errorf("opening the terminal of the pseudoterminal: %w", err)

		return got
	}

	defer unix.Close(peer) //nolint:errcheck // the result of the test does not depend on the close.

	entries, err := os.ReadDir("/dev/pts")
	if err != nil {
		got.err = err

		return got
	}

	for _, entry := range entries {
		got.entries = append(got.entries, entry.Name())
	}

	return got
}

// listedMounts holds the mounts on one mount point of a workload.
type listedMounts struct {
	// err is the first error of [isolateAndListMounts].
	err error
	// mounts are the mounts on the mount point, as [mountsAt] returns
	// them.
	mounts []string
}

// isolateAndListMounts calls [jail.IsolateTerminals] on a new thread
// and returns the mounts on point in the mount namespace of that
// thread.
func isolateAndListMounts(point string) listedMounts {
	var got listedMounts

	onNewThread(func() {
		got.err = jail.IsolateTerminals("/proc")
		if got.err == nil {
			got.mounts, got.err = mountsAt(point)
		}
	})

	return got
}

// mountsAt returns the device number and the root of each mount on
// point in the mount namespace of the calling thread, such as
// "0:37 /ptmx", in the order of mountinfo. A mount of a new devpts
// instance on point shows another device number.
func mountsAt(point string) ([]string, error) {
	data, err := os.ReadFile("/proc/thread-self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("reading the mounts: %w", err)
	}

	var mounts []string

	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Split(line, " ")
		if len(fields) > 4 && fields[4] == point {
			mounts = append(mounts, fields[2]+" "+fields[3])
		}
	}

	return mounts, nil
}

// onNewThread runs fn on a thread that the Go runtime ends when fn
// returns. So fn can move the thread into another mount namespace.
func onNewThread(fn func()) {
	done := make(chan struct{})

	go func() {
		defer close(done)

		// The goroutine ends with the thread locked, and the Go
		// runtime then ends the thread instead of using it again.
		runtime.LockOSThread()

		fn()
	}()

	<-done
}

// dropDACCapabilities removes CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH
// from the effective capabilities of the calling thread. The thread
// then gets EACCES from a directory whose mode does not allow it.
func dropDACCapabilities() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}

	var data [2]unix.CapUserData

	err := unix.Capget(&hdr, &data[0])
	if err != nil {
		return fmt.Errorf("reading the capabilities: %w", err)
	}

	data[0].Effective &^= 1<<unix.CAP_DAC_OVERRIDE | 1<<unix.CAP_DAC_READ_SEARCH

	err = unix.Capset(&hdr, &data[0])
	if err != nil {
		return fmt.Errorf("dropping the capabilities: %w", err)
	}

	return nil
}

// openPty allocates a pseudoterminal in the devpts instance on /dev/pts
// and unlocks it. It returns the descriptor of the master and the index
// of the pseudoterminal.
func openPty() (int, uint32, error) {
	master, err := unix.Open("/dev/pts/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, 0, fmt.Errorf("opening the pseudoterminal multiplexer: %w", err)
	}

	err = unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0)
	if err != nil {
		return -1, 0, fmt.Errorf("unlocking the pseudoterminal: %w", err)
	}

	index, err := unix.IoctlGetUint32(master, unix.TIOCGPTN)
	if err != nil {
		return -1, 0, fmt.Errorf("reading the index of the pseudoterminal: %w", err)
	}

	return master, index, nil
}

// readLine reads one line from the terminal fd. It returns [errNoInput]
// when the terminal does not hold a line after [readTimeout].
func readLine(fd int) (string, error) {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}} //nolint:gosec // a descriptor fits in 32 bits.
	deadline := time.Now().Add(readTimeout)

	for {
		ready, err := unix.Poll(fds, int(max(0, time.Until(deadline).Milliseconds())))
		if errors.Is(err, unix.EINTR) {
			continue
		}

		if err != nil {
			return "", fmt.Errorf("waiting for a line: %w", err)
		}

		if ready == 0 {
			return "", errNoInput
		}

		break
	}

	buf := make([]byte, 64)

	n, err := unix.Read(fd, buf)
	if err != nil {
		return "", fmt.Errorf("reading a line: %w", err)
	}

	return string(buf[:n]), nil
}

// devptsState holds the devpts mounts of one mount namespace.
type devptsState struct {
	// options are the options of each devpts mount on /dev/pts, without
	// the "rw" option that every mount has.
	options []string
	// points are the mount points of every devpts mount, in sorted
	// order.
	points []string
}

// devptsMounts returns the devpts mounts in the mount namespace of the
// calling thread.
func devptsMounts(t *testing.T) devptsState {
	t.Helper()

	state, err := readDevptsState()
	require.NoError(t, err)

	return state
}

// readDevptsState returns the devpts mounts in the mount namespace of
// the calling thread.
func readDevptsState() (devptsState, error) {
	var state devptsState

	data, err := os.ReadFile("/proc/thread-self/mountinfo")
	if err != nil {
		return state, fmt.Errorf("reading the mounts: %w", err)
	}

	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Split(line, " ")

		// The file system type follows the "-" that ends the optional
		// fields, and the options of the instance are the last field.
		sep := slices.Index(fields, "-")
		if sep < 0 || sep+3 >= len(fields) || fields[sep+1] != "devpts" {
			continue
		}

		state.points = append(state.points, fields[4])

		if fields[4] == "/dev/pts" {
			state.options = append(state.options, strings.TrimPrefix(fields[sep+3], "rw,"))
		}
	}

	slices.Sort(state.points)

	return state, nil
}

// TestStatmountLayout verifies that the result of statmount(2) holds
// its strings where the kernel writes them, which is after the 512
// bytes of struct statmount.
func TestStatmountLayout(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 512, int(jail.StatmountStringsOffset))
}

func TestCheckDevptsIDs(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		err   error
		super string
		want  []string
		// missing leaves the mount of the test out of mountinfo.
		missing bool
	}{
		"same owner and group": {
			super: "rw,uid=5,gid=6,mode=620",
			want:  []string{"uid=5", "gid=6"},
		},
		"same group without an owner": {
			super: "rw,gid=6,mode=620",
			want:  []string{"gid=6"},
		},
		"neither owner nor group": {
			super: "rw,mode=620",
		},
		"other owner": {
			super: "rw,uid=5,gid=6,mode=620",
			want:  []string{"uid=7", "gid=6"},
			err:   jail.ErrDevptsIDs,
		},
		"other group": {
			super: "rw,uid=5,gid=6,mode=620",
			want:  []string{"uid=5", "gid=7"},
			err:   jail.ErrDevptsIDs,
		},
		"owner that the covered mount does not show": {
			super: "rw,uid=5,gid=6,mode=620",
			want:  []string{"gid=6"},
			err:   jail.ErrDevptsIDs,
		},
		"owner that the instance does not show": {
			super: "rw,gid=6,mode=620",
			want:  []string{"uid=5", "gid=6"},
			err:   jail.ErrDevptsIDs,
		},
		"mount that mountinfo does not list": {
			super:   "rw,uid=5,gid=6,mode=620",
			want:    []string{"uid=5", "gid=6"},
			missing: true,
			err:     jail.ErrDevptsIDs,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			point := t.TempDir()

			var stx unix.Statx_t

			require.NoError(t, unix.Statx(unix.AT_FDCWD, point, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &stx))
			require.NotZero(t, stx.Mask&unix.STATX_MNT_ID, "the kernel must report the mount ID")

			id := stx.Mnt_id
			if tc.missing {
				id++
			}

			procRoot := t.TempDir()
			threadSelf := filepath.Join(procRoot, "thread-self")
			require.NoError(t, os.Mkdir(threadSelf, 0o755))

			// The first line names another mount, whose ID differs from
			// the ID of the mount of the test in every case.
			mountinfo := fmt.Sprintf("%d 0 0:1 / / rw - rootfs rootfs rw\n", stx.Mnt_id+2) +
				fmt.Sprintf("%d 1 0:99 / /dev/pts rw,nosuid,noexec - devpts devpts %s\n", id, tc.super)
			require.NoError(t, os.WriteFile(filepath.Join(threadSelf, "mountinfo"), []byte(mountinfo), 0o600))

			err := jail.CheckDevptsIDs(procRoot, point, tc.want)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				if tc.missing {
					require.ErrorContains(t, err, "is missing from")
				}

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestCheckWorkingDir(t *testing.T) {
	t.Parallel()

	// The working directory of the test is the directory of the
	// package. These mounts files do not list its mount, or they do
	// not parse.
	tcs := map[string]struct {
		err       error
		mountinfo string
	}{
		"mount that the mounts file does not list": {
			mountinfo: "999999999 999999999 0:1 / / rw - rootfs rootfs rw\n",
			err:       jail.ErrInheritedDirectory,
		},
		"malformed mounts file": {
			mountinfo: "1 1 0:1 / / rw rootfs rootfs rw\n",
			err:       jail.ErrMountinfoSyntax,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			procRoot := t.TempDir()
			threadSelf := filepath.Join(procRoot, "thread-self")
			require.NoError(t, os.Mkdir(threadSelf, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(threadSelf, "mountinfo"), []byte(tc.mountinfo), 0o600))

			require.ErrorIs(t, jail.CheckWorkingDir(procRoot), tc.err)
		})
	}

	t.Run("missing mounts file", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, jail.CheckWorkingDir(t.TempDir()), os.ErrNotExist)
	})
}

func TestCheckInheritedDirs(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		err error
		// flags are the flags that open the directory or the file.
		flags int
		// file opens a regular file in place of a directory.
		file bool
	}{
		"directory that stays open across execve": {
			flags: unix.O_RDONLY | unix.O_DIRECTORY,
			err:   jail.ErrInheritedDirectory,
		},
		"directory with the close-on-exec flag": {
			flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		},
		"regular file that stays open across execve": {
			flags: unix.O_RDONLY,
			file:  true,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			procRoot := t.TempDir()
			fdDir := filepath.Join(procRoot, "thread-self", "fd")
			require.NoError(t, os.MkdirAll(fdDir, 0o755))

			path := t.TempDir()
			if tc.file {
				path = filepath.Join(path, "file")
				require.NoError(t, os.WriteFile(path, nil, 0o600))
			}

			// A child process that another test starts inherits a
			// descriptor without the close-on-exec flag. The lock
			// keeps each such start out of the time that the
			// descriptor is open.
			syscall.ForkLock.RLock()
			defer syscall.ForkLock.RUnlock()

			fd, err := unix.Open(path, tc.flags, 0)
			require.NoError(t, err)

			defer unix.Close(fd) //nolint:errcheck // the descriptor is read-only.

			require.NoError(t, os.WriteFile(filepath.Join(fdDir, strconv.Itoa(fd)), nil, 0o600))

			err = jail.CheckInheritedDirs(procRoot)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.ErrorContains(t, err, "descriptor "+strconv.Itoa(fd))

				return
			}

			require.NoError(t, err)
		})
	}

	t.Run("descriptor that is closed", func(t *testing.T) {
		t.Parallel()

		procRoot := t.TempDir()
		fdDir := filepath.Join(procRoot, "thread-self", "fd")
		require.NoError(t, os.MkdirAll(fdDir, 0o755))

		// No process holds a descriptor with this number, which is
		// more than every limit on open files.
		require.NoError(t, os.WriteFile(filepath.Join(fdDir, strconv.Itoa(math.MaxInt32)), nil, 0o600))

		require.NoError(t, jail.CheckInheritedDirs(procRoot))
	})

	t.Run("name that is not a number", func(t *testing.T) {
		t.Parallel()

		procRoot := t.TempDir()
		fdDir := filepath.Join(procRoot, "thread-self", "fd")
		require.NoError(t, os.MkdirAll(fdDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(fdDir, "stdin"), nil, 0o600))

		err := jail.CheckInheritedDirs(procRoot)

		require.ErrorContains(t, err, `parsing descriptor "stdin"`)
		require.NotErrorIs(t, err, jail.ErrInheritedDirectory)
	})

	t.Run("missing descriptor directory", func(t *testing.T) {
		t.Parallel()

		err := jail.CheckInheritedDirs(t.TempDir())

		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func TestParseMountinfo(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		err  error
		data string
		want []jail.MountEntry
	}{
		"shared devpts mount": {
			data: "45 44 0:37 / /dev/pts rw,nosuid,noexec,relatime shared:6 - devpts devpts rw,gid=3,mode=620,ptmxmode=666\n",
			want: []jail.MountEntry{
				jail.NewMountEntry(45, 44, "0:37", "/", "/dev/pts", "devpts", "rw,gid=3,mode=620,ptmxmode=666", true),
			},
		},
		"private mount without optional fields": {
			data: "36 35 98:0 / /mnt rw,noatime - ext3 /dev/root rw,errors=continue\n",
			want: []jail.MountEntry{
				jail.NewMountEntry(36, 35, "98:0", "/", "/mnt", "ext3", "rw,errors=continue", false),
			},
		},
		"slave mount": {
			data: "36 35 98:0 / /mnt rw master:1 - ext3 /dev/root rw\n",
			want: []jail.MountEntry{
				jail.NewMountEntry(36, 35, "98:0", "/", "/mnt", "ext3", "rw", false),
			},
		},
		"shared mount that is also a slave": {
			data: "36 35 98:0 / /mnt rw shared:2 master:1 - ext3 /dev/root rw\n",
			want: []jail.MountEntry{
				jail.NewMountEntry(36, 35, "98:0", "/", "/mnt", "ext3", "rw", true),
			},
		},
		"mount of one devpts node": {
			data: "90 80 0:37 /0 /dev/console rw,nosuid,noexec - devpts devpts rw,gid=5,mode=620,ptmxmode=666\n",
			want: []jail.MountEntry{
				jail.NewMountEntry(
					90,
					80,
					"0:37",
					"/0",
					"/dev/console",
					"devpts",
					"rw,gid=5,mode=620,ptmxmode=666",
					false,
				),
			},
		},
		"escaped mount point": {
			data: `50 40 0:40 /a\134b /mnt/with\040space\011tab rw - tmpfs tmpfs rw` + "\n",
			want: []jail.MountEntry{
				jail.NewMountEntry(50, 40, "0:40", `/a\b`, "/mnt/with space\ttab", "tmpfs", "rw", false),
			},
		},
		"empty mount source": {
			data: "30 1 0:26 / /run rw - tmpfs  rw,mode=755\n",
			want: []jail.MountEntry{
				jail.NewMountEntry(30, 1, "0:26", "/", "/run", "tmpfs", "rw,mode=755", false),
			},
		},
		"several mounts and no final newline": {
			data: "1 0 0:1 / / rw - rootfs rootfs rw\n\n" +
				"2 1 0:2 / /proc rw shared:1 - proc proc rw",
			want: []jail.MountEntry{
				jail.NewMountEntry(1, 0, "0:1", "/", "/", "rootfs", "rw", false),
				jail.NewMountEntry(2, 1, "0:2", "/", "/proc", "proc", "rw", true),
			},
		},
		"no mounts": {},
		"missing separator": {
			data: "36 35 98:0 / /mnt rw ext3 /dev/root rw\n",
			err:  jail.ErrMountinfoSyntax,
		},
		"missing superblock options": {
			data: "36 35 98:0 / /mnt rw - ext3 /dev/root\n",
			err:  jail.ErrMountinfoSyntax,
		},
		"mount ID that is not a number": {
			data: "x 35 98:0 / /mnt rw - ext3 /dev/root rw\n",
			err:  jail.ErrMountinfoSyntax,
		},
		"parent ID that is not a number": {
			data: "36 x 98:0 / /mnt rw - ext3 /dev/root rw\n",
			err:  jail.ErrMountinfoSyntax,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := jail.ParseMountinfo(tc.data)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestDevptsOptions(t *testing.T) {
	t.Parallel()

	// identity is the ID map of the initial user namespace.
	identity := []jail.IDMapping{jail.NewIDMapping(0, 0, math.MaxUint32)}

	// container maps the IDs of an unprivileged container, which start
	// at 100000 in the initial user namespace.
	container := []jail.IDMapping{jail.NewIDMapping(0, 100000, 65536)}

	tcs := map[string]struct {
		err   error
		uids  []jail.IDMapping
		gids  []jail.IDMapping
		super string
		want  string
		shown []string
	}{
		"group and modes": {
			uids:  identity,
			gids:  identity,
			super: "rw,gid=3,mode=620,ptmxmode=666",
			want:  "gid=3,mode=620,ptmxmode=666",
			shown: []string{"gid=3"},
		},
		"every devpts option": {
			uids:  identity,
			gids:  identity,
			super: "rw,uid=1000,gid=5,mode=620,ptmxmode=000,max=16",
			want:  "uid=1000,gid=5,mode=620,ptmxmode=000,max=16",
			shown: []string{"uid=1000", "gid=5"},
		},
		"option of another kernel subsystem": {
			uids:  identity,
			gids:  identity,
			super: "rw,seclabel,gid=5,mode=620,ptmxmode=000",
			want:  "gid=5,mode=620,ptmxmode=000",
			shown: []string{"gid=5"},
		},
		"no devpts option": {
			uids:  identity,
			gids:  identity,
			super: "rw",
			want:  "",
		},
		"owner and group of an unprivileged container": {
			uids:  container,
			gids:  container,
			super: "rw,uid=101000,gid=100005,mode=620,ptmxmode=666",
			want:  "uid=1000,gid=5,mode=620,ptmxmode=666",
			shown: []string{"uid=101000", "gid=100005"},
		},
		"group that the user namespace does not map": {
			uids:  container,
			gids:  []jail.IDMapping{jail.NewIDMapping(0, 1000, 1)},
			super: "rw,uid=100000,gid=5,mode=620,ptmxmode=666",
			want:  "uid=0,mode=620,ptmxmode=666",
			shown: []string{"uid=100000"},
		},
		"owner that the user namespace does not map": {
			uids:  []jail.IDMapping{jail.NewIDMapping(0, 1000, 1)},
			gids:  container,
			super: "rw,uid=0,gid=100005,mode=620",
			want:  "gid=5,mode=620",
			shown: []string{"gid=100005"},
		},
		"group that is not a number": {
			uids:  identity,
			gids:  identity,
			super: "rw,gid=tty,mode=620",
			err:   jail.ErrMountinfoSyntax,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := jail.NewMountEntry(1, 0, "0:1", "/", "/dev/pts", "devpts", tc.super, false)

			got, shown, err := m.DevptsOptions(tc.uids, tc.gids)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.shown, shown)
		})
	}
}

func TestParseIDMap(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		err  error
		data string
		want []jail.IDMapping
	}{
		"initial user namespace": {
			data: "         0          0 4294967295\n",
			want: []jail.IDMapping{jail.NewIDMapping(0, 0, math.MaxUint32)},
		},
		"several lines": {
			data: "         0       1000          1\n         1     100000      65536\n",
			want: []jail.IDMapping{
				jail.NewIDMapping(0, 1000, 1),
				jail.NewIDMapping(1, 100000, 65536),
			},
		},
		"map that is not written": {},
		"missing count": {
			data: "0 1000\n",
			err:  jail.ErrIDMapSyntax,
		},
		"ID that is not a number": {
			data: "0 root 1\n",
			err:  jail.ErrIDMapSyntax,
		},
		"ID that does not fit in 32 bits": {
			data: "0 4294967296 1\n",
			err:  jail.ErrIDMapSyntax,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := jail.ParseIDMap(tc.data)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestReadIDMap(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		err error
		// data is the content of the map file. A nil data leaves the
		// file out, as a kernel without user namespaces does.
		data []byte
		// dir makes the path of the map file a directory.
		dir  bool
		want []jail.IDMapping
	}{
		"map of a user namespace": {
			data: []byte("         0     100000      65536\n"),
			want: []jail.IDMapping{jail.NewIDMapping(0, 100000, 65536)},
		},
		"kernel without user namespaces": {
			want: []jail.IDMapping{jail.NewIDMapping(0, 0, math.MaxUint32)},
		},
		"malformed map": {
			data: []byte("0 100000\n"),
			err:  jail.ErrIDMapSyntax,
		},
		"map that is not a file": {
			dir: true,
			err: syscall.EISDIR,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "uid_map")

			switch {
			case tc.dir:
				require.NoError(t, os.Mkdir(path, 0o755))
			case tc.data != nil:
				require.NoError(t, os.WriteFile(path, tc.data, 0o600))
			}

			got, err := jail.ReadIDMap(path)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestMountCovers(t *testing.T) {
	t.Parallel()

	// Mount 30 is the root directory, and it attaches to itself. Mount
	// 40 on /home/u/fuse stands for a FUSE mount that refuses the
	// caller. Mount 50 on /mnt covers mount 45, and mount 81 covers
	// the root directory of mount 75.
	const mountinfo = "30 30 0:26 / / rw - ext4 /dev/vda rw\n" +
		"40 30 0:40 / /home/u/fuse rw - fuse.sshfs host: rw,user_id=1000,group_id=1000\n" +
		"41 40 0:41 / /home/u/fuse/a/b rw - tmpfs tmpfs rw\n" +
		"42 30 0:42 / /home/u/fuse/a rw - tmpfs tmpfs rw\n" +
		"45 30 0:45 / /mnt rw - tmpfs tmpfs rw\n" +
		"46 45 0:46 / /mnt/data rw - tmpfs tmpfs rw\n" +
		"50 45 0:50 / /mnt rw - tmpfs tmpfs rw\n" +
		"60 30 0:60 /sub /srv\\040x rw - tmpfs tmpfs rw\n" +
		"61 60 0:61 / /srv\\040x/y rw - tmpfs tmpfs rw\n" +
		"81 75 0:81 / / rw - tmpfs tmpfs rw\n"

	mounts, err := jail.ParseMountinfo(mountinfo)
	require.NoError(t, err)

	tcs := map[string]struct {
		cwd    string
		parent uint64
		want   bool
	}{
		"root of the mount": {
			parent: 40,
			cwd:    "/home/u/fuse",
		},
		"directory below the root of the mount": {
			parent: 40,
			cwd:    "/home/u/fuse/c/d",
		},
		"mount on the working directory": {
			parent: 40,
			cwd:    "/home/u/fuse/a/b",
			want:   true,
		},
		"mount on a parent directory": {
			parent: 40,
			cwd:    "/home/u/fuse/a/b/c",
			want:   true,
		},
		"mount on a path that shares a prefix": {
			parent: 40,
			cwd:    "/home/u/fuse/a/bc",
		},
		"mount on a parent directory of another mount": {
			parent: 30,
			cwd:    "/home/u/fuse/a/b",
			want:   true,
		},
		"mount on the mount point of the mount": {
			parent: 45,
			cwd:    "/mnt",
			want:   true,
		},
		"mount below the working directory": {
			parent: 30,
			cwd:    "/home/u",
		},
		"mount on a path that starts with the working directory": {
			parent: 30,
			cwd:    "/srv",
		},
		"escaped mount point": {
			parent: 60,
			cwd:    "/srv x/y/z",
			want:   true,
		},
		"root directory of a mount that attaches to itself": {
			parent: 30,
			cwd:    "/",
		},
		"mount on the root directory": {
			parent: 75,
			cwd:    "/etc",
			want:   true,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, jail.MountCovers(mounts, tc.parent, tc.cwd))
		})
	}
}

func TestMapID(t *testing.T) {
	t.Parallel()

	maps := []jail.IDMapping{
		jail.NewIDMapping(0, 1000, 1),
		jail.NewIDMapping(1, 100000, 65536),
	}

	tcs := map[string]struct {
		id     uint64
		want   uint64
		mapped bool
	}{
		"ID of a line of one ID": {
			id:     1000,
			want:   0,
			mapped: true,
		},
		"first ID of a range": {
			id:     100000,
			want:   1,
			mapped: true,
		},
		"ID inside a range": {
			id:     100005,
			want:   6,
			mapped: true,
		},
		"last ID of a range": {
			id:     165535,
			want:   65536,
			mapped: true,
		},
		"ID after a range": {
			id: 165536,
		},
		"ID before every range": {
			id: 5,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, mapped := jail.MapID(maps, tc.id)

			assert.Equal(t, tc.mapped, mapped)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("empty map", func(t *testing.T) {
		t.Parallel()

		_, mapped := jail.MapID(nil, 0)

		assert.False(t, mapped)
	})
}
