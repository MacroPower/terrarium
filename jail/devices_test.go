//go:build linux

package jail_test

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/jail"
)

// The paths of the device nodes that [jail.ProtectDevices] makes mount
// points of.
const (
	nullPath = "/dev/null"
	zeroPath = "/dev/zero"
	fullPath = "/dev/full"
	ttyPath  = "/dev/tty"
	ptmxPath = "/dev/ptmx"
)

// muxPath is the path of the multiplexer node of the devpts instance
// on /dev/pts.
const muxPath = "/dev/pts/ptmx"

// closedDevptsOptions are the options of the devpts instance of
// [TestProtectDevices]. With ptmxmode=000, the multiplexer node of the
// instance opens only for a process that bypasses the permission
// checks. A devpts instance has that mode unless its mount sets the
// option.
const closedDevptsOptions = "uid=0,gid=0,mode=620,ptmxmode=000"

// permissionBits selects the permission bits of a file mode.
const permissionBits = 0o7777

// TestProtectDevices runs [jail.ProtectDevices] against real mounts.
//
// The test starts itself again in a new user namespace and a new mount
// namespace, as [TestIsolateTerminals] does. The child process runs
// [protectInTestRoot], whose subtests are incompatible with
// t.Parallel().
//
//nolint:tparallel // see comment above.
func TestProtectDevices(t *testing.T) {
	t.Parallel()

	root := os.Getenv(namespaceRootEnv)
	if root == "" {
		runInNamespaces(t, "^TestProtectDevices$")

		return
	}

	protectInTestRoot(t, root)
}

// protectInTestRoot builds a root directory at root, and it plays the
// caller of the jail and the workload there. It skips the test on a
// host that does not let a user namespace create a whiteout device.
//
// The /dev directory of the root directory holds these nodes:
//
//   - /dev/null is a mount of the null device of the host.
//   - /dev/zero, /dev/full, and /dev/tty are whiteout devices. A user
//     namespace can create only that character device. The kernel
//     does not open it, and it stands for a device node that is not a
//     mount point.
//   - /dev/ptmx is a mount of the multiplexer node of the host, when
//     the host has that node outside a devpts instance. A container
//     has a symbolic link to pts/ptmx there instead. The subtests
//     that need the node do not run in such a container.
//
// Its subtests run one after another, because each one changes the
// mounts and the files that the whole process shares.
func protectInTestRoot(t *testing.T, root string) {
	t.Helper()

	hostPtmx := isPtmxNode(t)

	if hostPtmx {
		enterTestRoot(t, root, ptmxPath)
	} else {
		enterTestRoot(t, root)
	}

	require.NoError(t, unix.Chdir("/"))
	require.NoError(t, unix.Mount("devpts", "/dev/pts", "devpts",
		unix.MS_REMOUNT|unix.MS_NOSUID|unix.MS_NOEXEC, closedDevptsOptions))

	plain := []string{zeroPath, fullPath, ttyPath}
	for _, path := range plain {
		err := unix.Mknod(path, unix.S_IFCHR|0o666, 0)
		if errors.Is(err, unix.EPERM) {
			t.Skipf("the host does not allow a whiteout device in a user namespace: %v", err)
		}

		require.NoError(t, err)
	}

	caller := allMounts(t)

	t.Run("keeps each device node at its path", func(t *testing.T) {
		var got protected

		onNewThread(func() { got = observeProtected(append(slices.Clone(plain), nullPath)) })

		require.NoError(t, got.err)

		for path, node := range got.nodes {
			require.ErrorIs(t, node.unlink, unix.EBUSY,
				"the workload must not remove %s", path)
			require.ErrorIs(t, node.renameAway, unix.EBUSY,
				"the workload must not give %s another name", path)
			require.ErrorIs(t, node.renameOver, unix.EBUSY,
				"the workload must not put another file on %s", path)
			require.ErrorIs(t, node.chmod, unix.EROFS,
				"the workload must not change the mode of %s", path)
			require.ErrorIs(t, node.chown, unix.EROFS,
				"the workload must not change the owner of %s", path)
		}

		require.ErrorIs(t, got.unlinkInCopy, unix.EBUSY,
			"the workload must not remove a node in a copy of its mount namespace")

		for _, path := range plain {
			assert.Len(t, got.mounts[path], 1, "the node must be a mount point: %s", path)
		}

		// The mount of the null device of the host is below the mount
		// of the workload, and both are mounts of the same node.
		require.Len(t, got.mounts[nullPath], 2)
		assert.Equal(t, got.mounts[nullPath][0], got.mounts[nullPath][1])
		assert.Equal(t, unix.Mkdev(1, 3), got.nullDevice, "the workload must still find the null device")
		require.NoError(t, got.nullWrite, "the workload must still write to the null device")

		// The caller shares its mounts with a peer group, and the mounts
		// of the workload must not propagate to them.
		assert.Equal(t, caller, allMounts(t))

		for _, path := range plain {
			var st unix.Stat_t

			require.NoError(t, unix.Lstat(path, &st), path)
		}
	})

	t.Run("opens inherited descriptors again through the read-only mounts", func(t *testing.T) {
		// The caller opens these descriptors through its own mounts,
		// before the mounts of the workload exist.
		null, err := unix.Open(nullPath, unix.O_WRONLY|unix.O_APPEND, 0)
		require.NoError(t, err)

		defer unix.Close(null) //nolint:errcheck // the result of the test does not depend on the close.

		// The kernel does not open a whiteout device, so the
		// descriptor of /dev/zero holds only its path.
		zero, err := unix.Open(zeroPath, unix.O_PATH, 0)
		require.NoError(t, err)

		defer unix.Close(zero) //nolint:errcheck // the result of the test does not depend on the close.

		// The descriptor closes at execve, so the workload does not
		// inherit it.
		closed, err := unix.Open(nullPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)

		defer unix.Close(closed) //nolint:errcheck // the result of the test does not depend on the close.

		var got inherited

		onNewThread(func() { got = observeInherited(null, zero, closed) })

		require.NoError(t, got.err)

		require.ErrorIs(t, got.fchmod, unix.EROFS,
			"the workload must not change the mode of /dev/null through an inherited descriptor")
		require.ErrorIs(t, got.fchown, unix.EROFS,
			"the workload must not change the owner of /dev/null through an inherited descriptor")
		require.ErrorIs(t, got.chmodNull, unix.EROFS,
			"the workload must not change the mode of /dev/null through the path of a descriptor")
		require.ErrorIs(t, got.chmodZero, unix.EROFS,
			"the workload must not change the mode of /dev/zero through the path of a descriptor")

		assert.True(t, got.nullReadOnly, "the descriptor of /dev/null must hold the mount of the workload")
		assert.True(t, got.zeroReadOnly, "the descriptor of /dev/zero must hold the mount of the workload")
		assert.False(t, got.closedReadOnly, "a descriptor that closes at execve must keep its mount")

		assert.Equal(t, unix.O_WRONLY|unix.O_APPEND, got.nullFlags&(unix.O_ACCMODE|unix.O_APPEND),
			"the descriptor of /dev/null must keep its access mode and its status flags")
		assert.NotZero(t, got.zeroFlags&unix.O_PATH, "the descriptor of /dev/zero must keep O_PATH")
		assert.Zero(t, got.nullFD&unix.FD_CLOEXEC, "the descriptor of /dev/null must stay open across execve")
		assert.Equal(t, unix.Mkdev(1, 3), got.nullDevice, "the descriptor must still name the null device")
		require.NoError(t, got.nullWrite, "the workload must still write to the null device")

		assert.Equal(t, caller, allMounts(t))
	})

	if hostPtmx {
		t.Run("allocates through a multiplexer node that the workload cannot remove", func(t *testing.T) {
			var node unix.Stat_t

			require.NoError(t, unix.Lstat(ptmxPath, &node))

			want := node.Mode & permissionBits
			require.NotZero(t, want, "the multiplexer node of the host must have another mode than the instance")

			var got protected

			onNewThread(func() { got = observeProtected([]string{ptmxPath}) })

			require.NoError(t, got.err)

			require.ErrorIs(t, got.nodes[ptmxPath].unlink, unix.EBUSY)
			require.ErrorIs(t, got.nodes[ptmxPath].renameAway, unix.EBUSY)
			require.ErrorIs(t, got.nodes[ptmxPath].renameOver, unix.EBUSY)
			require.ErrorIs(t, got.nodes[ptmxPath].chmod, unix.EROFS)
			require.ErrorIs(t, got.nodes[ptmxPath].chown, unix.EROFS)

			// The multiplexer node of the instance of the workload
			// covers the mount of the node of the host.
			require.Len(t, got.mounts[ptmxPath], 2)
			assert.NotEqual(t, got.mounts[ptmxPath][0], got.mounts[ptmxPath][1])
			assert.True(t, got.ptmxInDevpts, "the workload must find a node of a devpts instance on /dev/ptmx")

			require.NoError(t, got.pty.err)
			assert.Equal(t, uint32(0), got.pty.index, "the workload must allocate in an instance of its own")
			assert.Equal(t, []string{"0", "ptmx"}, got.pty.entries,
				"the terminal that the workload allocates must have a path in the /dev/pts of the workload")

			assert.Equal(t, want, got.ptmx.Mode&permissionBits,
				"/dev/ptmx must keep the mode that it has for the caller")
			assert.Equal(t, want, got.mux.Mode&permissionBits,
				"both multiplexer nodes of the workload must have the same mode")

			// The child process maps only root. So the user namespace
			// maps the owner of the node of the host only when that
			// owner is root. The same holds for the group. Root also
			// owns the instance.
			assert.Equal(t, uint32(0), got.ptmx.Uid)
			assert.Equal(t, uint32(0), got.ptmx.Gid)

			assert.Equal(t, caller, allMounts(t))
		})

		t.Run("binds the multiplexer node on itself without a devpts instance", func(t *testing.T) {
			var (
				got      []string
				readOnly bool
				err      error
			)

			onNewThread(func() {
				err = isolateAndProtect(unmountPts)
				if err == nil {
					got, err = mountsAt(ptmxPath)
				}

				if err == nil {
					readOnly, err = isReadOnly(ptmxPath)
				}
			})

			require.NoError(t, err)
			require.Len(t, got, 2)
			assert.Equal(t, got[0], got[1], "both mounts must be mounts of the node of the host")
			assert.True(t, readOnly, "the mount of the workload on /dev/ptmx must be read-only")
			assert.Equal(t, caller, allMounts(t))
		})
	}

	t.Run("leaves the mount of a multiplexer node of a devpts instance", func(t *testing.T) {
		// LXC binds the multiplexer node of the devpts instance of a
		// container to /dev/ptmx.
		if !hostPtmx {
			require.NoError(t, os.WriteFile(ptmxPath, nil, 0o600))
		}

		require.NoError(t, unix.Mount(muxPath, ptmxPath, "", unix.MS_BIND, ""))

		var (
			isolated, got []string
			err           error
		)

		onNewThread(func() {
			err = isolateAndProtect(func() error {
				var err error

				isolated, err = mountsAt(ptmxPath)

				return err
			})
			if err == nil {
				got, err = mountsAt(ptmxPath)
			}
		})

		require.NoError(t, unix.Unmount(ptmxPath, 0))

		if !hostPtmx {
			require.NoError(t, os.Remove(ptmxPath))
		}

		require.NoError(t, err)
		require.NotEmpty(t, isolated)
		assert.Equal(t, isolated, got, "the isolation of the terminals already covered the mount")
		assert.Equal(t, caller, allMounts(t))
	})

	t.Run("binds another character device than the multiplexer on itself", func(t *testing.T) {
		// A whiteout device stands for the other device. A mount of it
		// covers the node of the host, so the later subtests find that
		// node again after the unmount.
		other := ptmxPath + ".other"
		require.NoError(t, unix.Mknod(other, unix.S_IFCHR|0o666, 0))

		if !hostPtmx {
			require.NoError(t, os.WriteFile(ptmxPath, nil, 0o600))
		}

		require.NoError(t, unix.Mount(other, ptmxPath, "", unix.MS_BIND, ""))

		before, err := mountsAt(ptmxPath)
		require.NoError(t, err)

		var (
			got      []string
			mux      unix.Stat_t
			inDevpts bool
			readOnly bool
		)

		onNewThread(func() {
			err = isolateAndProtect(nil)
			if err == nil {
				got, err = mountsAt(ptmxPath)
			}

			var fs unix.Statfs_t

			if err == nil {
				err = unix.Statfs(ptmxPath, &fs)
				inDevpts = fs.Type == unix.DEVPTS_SUPER_MAGIC
			}

			if err == nil {
				err = unix.Lstat(muxPath, &mux)
			}

			if err == nil {
				readOnly, err = isReadOnly(ptmxPath)
			}
		})

		require.NoError(t, unix.Unmount(ptmxPath, 0))
		require.NoError(t, os.Remove(other))

		if !hostPtmx {
			require.NoError(t, os.Remove(ptmxPath))
		}

		require.NoError(t, err)
		require.Len(t, got, len(before)+1, "the workload must find one more mount on /dev/ptmx")
		assert.Equal(t, before[len(before)-1], got[len(got)-1],
			"the mount of the workload must be a mount of the other device")
		assert.False(t, inDevpts, "the workload must not find a node of a devpts instance on /dev/ptmx")
		assert.True(t, readOnly, "the mount of the workload on /dev/ptmx must be read-only")
		assert.Zero(t, mux.Mode&permissionBits,
			"the multiplexer node of the instance must keep the mode of its ptmxmode option")
		assert.Equal(t, caller, allMounts(t))
	})

	// The subtest runs last, because it takes device nodes out of the
	// root directory.
	t.Run("leaves a path that is not a character device", func(t *testing.T) {
		if hostPtmx {
			require.NoError(t, unix.Unmount(ptmxPath, 0))
		}

		// A container has the link on /dev/ptmx.
		require.NoError(t, os.RemoveAll(ptmxPath))
		require.NoError(t, os.Symlink("pts/ptmx", ptmxPath))
		require.NoError(t, os.Remove(zeroPath))
		require.NoError(t, os.Remove(fullPath))
		require.NoError(t, os.WriteFile(fullPath, nil, 0o600))

		got := map[string][]string{}

		var err error

		onNewThread(func() {
			err = isolateAndProtect(nil)

			for _, path := range []string{ptmxPath, zeroPath, fullPath, ttyPath} {
				if err == nil {
					got[path], err = mountsAt(path)
				}
			}
		})

		require.NoError(t, err)
		assert.Empty(t, got[ptmxPath], "a symbolic link must not get a mount")
		assert.Empty(t, got[zeroPath], "a path that does not exist must not get a mount")
		assert.Empty(t, got[fullPath], "a regular file must not get a mount")
		assert.Len(t, got[ttyPath], 1, "the other device nodes must still get their mounts")
	})
}

// isPtmxNode reports whether /dev/ptmx is the multiplexer node of the
// host outside a devpts instance. A container runtime puts a symbolic
// link to pts/ptmx or a mount of the multiplexer node of a devpts
// instance on that path instead.
func isPtmxNode(t *testing.T) bool {
	t.Helper()

	var st unix.Stat_t

	err := unix.Lstat(ptmxPath, &st)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Rdev != unix.Mkdev(5, 2) {
		return false
	}

	var fs unix.Statfs_t

	require.NoError(t, unix.Statfs(ptmxPath, &fs))

	return fs.Type != unix.DEVPTS_SUPER_MAGIC
}

// isReadOnly reports whether the mount that holds the file at path is
// read-only.
func isReadOnly(path string) (bool, error) {
	var fs unix.Statfs_t

	err := unix.Statfs(path, &fs)
	if err != nil {
		return false, fmt.Errorf("reading the mount of %s: %w", path, err)
	}

	return fs.Flags&unix.ST_RDONLY != 0, nil
}

// allMounts returns the content of the mounts file of the calling
// thread.
func allMounts(t *testing.T) string {
	t.Helper()

	data, err := os.ReadFile("/proc/thread-self/mountinfo")
	require.NoError(t, err)

	return string(data)
}

// isolateAndProtect calls [jail.IsolateTerminals] and
// [jail.ProtectDevices] on the calling thread, as [jail.Exec] does. It
// calls between, when between is not nil, after the first of the two.
func isolateAndProtect(between func() error) error {
	err := jail.IsolateTerminals("/proc")
	if err != nil {
		return fmt.Errorf("isolating terminals: %w", err)
	}

	if between != nil {
		err = between()
		if err != nil {
			return err
		}
	}

	err = jail.ProtectDevices("/proc")
	if err != nil {
		return fmt.Errorf("protecting device nodes: %w", err)
	}

	return nil
}

// unmountPts unmounts the devpts instance of the workload and the
// instance that it covers. The path /dev/pts then names a directory of
// the root directory.
func unmountPts() error {
	for range 2 {
		err := unix.Unmount("/dev/pts", unix.MNT_DETACH)
		if err != nil {
			return fmt.Errorf("unmounting /dev/pts: %w", err)
		}
	}

	return nil
}

// replaced holds the errors of a workload that tries to take a device
// node out of its path or to change its attributes.
type replaced struct {
	// unlink is the error of the removal of the node.
	unlink error
	// renameAway is the error of the rename of the node to another
	// name.
	renameAway error
	// renameOver is the error of the rename of a regular file to the
	// path of the node.
	renameOver error
	// chmod is the error of a change of the mode of the node.
	chmod error
	// chown is the error of a change of the owner and the group of
	// the node.
	chown error
}

// replaceNode tries to take the device node at path out of that path,
// in each way that the kernel has for it. It also tries to change the
// attributes of the node.
//
// The changes of the attributes keep the mode, the owner, and the
// group of the node. On a mount that is not read-only, they leave the
// node as it was.
func replaceNode(path string) (replaced, error) {
	var (
		got  replaced
		node unix.Stat_t
	)

	err := unix.Lstat(path, &node)
	if err != nil {
		return got, fmt.Errorf("reading the attributes of %s: %w", path, err)
	}

	got.chmod = unix.Chmod(path, node.Mode&permissionBits)
	// An ID of -1 keeps the owner or the group.
	got.chown = unix.Lchown(path, -1, -1)
	got.unlink = unix.Unlink(path)
	got.renameAway = unix.Rename(path, path+".moved")

	replacement := path + ".replacement"

	err = os.WriteFile(replacement, nil, 0o600)
	if err != nil {
		return got, fmt.Errorf("creating a replacement: %w", err)
	}

	got.renameOver = unix.Rename(replacement, path)

	// A rename that the kernel allows moved the replacement.
	err = os.Remove(replacement)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return got, fmt.Errorf("removing the replacement: %w", err)
	}

	return got, nil
}

// protected holds what a workload observes after [isolateAndProtect].
type protected struct {
	// err is the first error of [observeProtected] that is not the
	// result of an attempt of the workload.
	err error
	// nullWrite is the error of a write to /dev/null.
	nullWrite error
	// unlinkInCopy is the error of the removal of the first node in a
	// copy of the mount namespace of the workload.
	unlinkInCopy error
	// nodes holds the attempts to replace each node, by its path.
	nodes map[string]replaced
	// mounts holds the mounts on each node, by its path, as
	// [mountsAt] returns them.
	mounts map[string][]string
	// pty is the result of an allocation through /dev/ptmx. Only a
	// workload that observes /dev/ptmx allocates.
	pty allocated
	// ptmx and mux hold the attributes of /dev/ptmx and of
	// /dev/pts/ptmx. Only a workload that observes /dev/ptmx reads
	// them.
	ptmx, mux unix.Stat_t
	// nullDevice is the device number of /dev/null.
	nullDevice uint64
	// ptmxInDevpts reports whether /dev/ptmx is in a devpts instance.
	ptmxInDevpts bool
}

// inherited holds what a workload observes on the descriptors that it
// inherits from the caller.
type inherited struct {
	// err is the first error of [observeInherited] that is not the
	// result of an attempt of the workload.
	err error
	// fchmod and fchown are the errors of a change of the mode and of
	// the owner through the descriptor of /dev/null.
	fchmod, fchown error
	// chmodNull and chmodZero are the errors of a change of the mode
	// through the paths in /proc of the descriptors of /dev/null and
	// /dev/zero.
	chmodNull, chmodZero error
	// nullWrite is the error of a write to the descriptor of
	// /dev/null.
	nullWrite error
	// nullFlags and zeroFlags hold the status flags of the
	// descriptors of /dev/null and /dev/zero.
	nullFlags, zeroFlags int
	// nullFD holds the descriptor flags of the descriptor of
	// /dev/null.
	nullFD int
	// nullDevice is the device number of the descriptor of /dev/null.
	nullDevice uint64
	// nullReadOnly, zeroReadOnly, and closedReadOnly report whether
	// the mount of each descriptor is read-only.
	nullReadOnly, zeroReadOnly, closedReadOnly bool
}

// observeInherited calls [isolateAndProtect] and plays the workload on
// the calling thread. Null and zero are descriptors of /dev/null and
// /dev/zero that the workload inherits. Closed is a descriptor that
// closes at execve.
func observeInherited(null, zero, closed int) inherited {
	var got inherited

	got.err = isolateAndProtect(nil)
	if got.err != nil {
		return got
	}

	var st unix.Stat_t

	got.err = unix.Fstat(null, &st)
	if got.err != nil {
		return got
	}

	got.fchmod = unix.Fchmod(null, st.Mode&permissionBits)
	// An ID of -1 keeps the owner or the group.
	got.fchown = unix.Fchown(null, -1, -1)
	got.chmodNull = unix.Chmod(fmt.Sprintf("/proc/thread-self/fd/%d", null), st.Mode&permissionBits)
	got.chmodZero = unix.Chmod(fmt.Sprintf("/proc/thread-self/fd/%d", zero), 0o666)
	got.nullDevice = st.Rdev
	_, got.nullWrite = unix.Write(null, []byte("discarded\n"))

	for fd, flags := range map[int]*int{null: &got.nullFlags, zero: &got.zeroFlags} {
		*flags, got.err = unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if got.err != nil {
			return got
		}
	}

	got.nullFD, got.err = unix.FcntlInt(uintptr(null), unix.F_GETFD, 0)
	if got.err != nil {
		return got
	}

	for fd, readOnly := range map[int]*bool{
		null:   &got.nullReadOnly,
		zero:   &got.zeroReadOnly,
		closed: &got.closedReadOnly,
	} {
		var fs unix.Statfs_t

		got.err = unix.Fstatfs(fd, &fs)
		if got.err != nil {
			return got
		}

		*readOnly = fs.Flags&unix.ST_RDONLY != 0
	}

	return got
}

// observeProtected calls [isolateAndProtect] and plays the workload on
// the calling thread. The workload tries to replace each node of
// paths.
func observeProtected(paths []string) protected {
	got := protected{
		nodes:  map[string]replaced{},
		mounts: map[string][]string{},
	}

	got.err = isolateAndProtect(nil)
	if got.err != nil {
		return got
	}

	for _, path := range paths {
		got.mounts[path], got.err = mountsAt(path)
		if got.err != nil {
			return got
		}

		got.nodes[path], got.err = replaceNode(path)
		if got.err != nil {
			return got
		}

		if path == ptmxPath {
			got.err = observePtmx(&got)
			if got.err != nil {
				return got
			}
		}
	}

	got.err = writeNull(&got)
	if got.err != nil {
		return got
	}

	// A workload in a user namespace of its own can create a mount
	// namespace, which holds a copy of each mount.
	got.err = unix.Unshare(unix.CLONE_NEWNS)
	if got.err != nil {
		return got
	}

	got.unlinkInCopy = unix.Unlink(paths[0])

	return got
}

// observePtmx fills the fields of got that describe /dev/ptmx.
func observePtmx(got *protected) error {
	err := unix.Lstat(ptmxPath, &got.ptmx)
	if err != nil {
		return fmt.Errorf("reading the attributes of %s: %w", ptmxPath, err)
	}

	err = unix.Lstat(muxPath, &got.mux)
	if err != nil {
		return fmt.Errorf("reading the attributes of %s: %w", muxPath, err)
	}

	var fs unix.Statfs_t

	err = unix.Statfs(ptmxPath, &fs)
	if err != nil {
		return fmt.Errorf("reading the file system of %s: %w", ptmxPath, err)
	}

	got.ptmxInDevpts = fs.Type == unix.DEVPTS_SUPER_MAGIC
	got.pty = allocate()

	return nil
}

// writeNull writes to /dev/null. It fills the fields of got that
// describe that file.
func writeNull(got *protected) error {
	null, err := unix.Open(nullPath, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening %s: %w", nullPath, err)
	}

	defer unix.Close(null) //nolint:errcheck // the result of the test does not depend on the close.

	var st unix.Stat_t

	err = unix.Fstat(null, &st)
	if err != nil {
		return fmt.Errorf("reading the type of %s: %w", nullPath, err)
	}

	got.nullDevice = st.Rdev
	_, got.nullWrite = unix.Write(null, []byte("discarded\n"))

	return nil
}

// identityMap is the content of the uid_map and gid_map files of the
// initial user namespace, which maps every ID.
const identityMap = "0 0 4294967295\n"

func TestCopyAccess(t *testing.T) {
	t.Parallel()

	owner, group, file := accessTarget(t)

	// The map holds every ID but the ID of the node.
	without := func(id uint32) string {
		return fmt.Sprintf("0 0 %d\n%d %d %d\n", id, id+1, id+1, math.MaxUint32-uint64(id)-1)
	}

	// An overflow ID that differs from each ID of the node.
	const otherOverflow = "4294967294\n"

	var before unix.Stat_t

	require.NoError(t, unix.Lstat(file(t), &before))

	tcs := map[string]struct {
		uidMap, gidMap string
		// overflowUID and overflowGID hold the content of the
		// overflowuid and overflowgid files of the kernel. An empty
		// string leaves out the file.
		overflowUID, overflowGID string
		nodeUID, nodeGID         uint32
		wantUID                  uint32
		wantGID                  uint32
		err                      bool
	}{
		"copies the owner and the group": {
			uidMap: identityMap, gidMap: identityMap,
			overflowUID: otherOverflow, overflowGID: otherOverflow,
			nodeUID: owner, nodeGID: group,
			wantUID: owner, wantGID: group,
		},
		"leaves the group when the map does not hold it": {
			uidMap: identityMap, gidMap: without(group),
			overflowUID: otherOverflow, overflowGID: otherOverflow,
			nodeUID: owner, nodeGID: group,
			wantUID: owner, wantGID: before.Gid,
		},
		"leaves the owner when the map does not hold it": {
			uidMap: without(owner), gidMap: identityMap,
			overflowUID: otherOverflow, overflowGID: otherOverflow,
			nodeUID: owner, nodeGID: group,
			wantUID: before.Uid, wantGID: group,
		},
		// A user namespace with a subordinate range of IDs maps the
		// overflow ID, which stat reports for each unmapped ID.
		"leaves the owner and the group that equal the overflow ID": {
			uidMap: identityMap, gidMap: identityMap,
			overflowUID: fmt.Sprintf("%d\n", owner), overflowGID: fmt.Sprintf("%d\n", group),
			nodeUID: owner, nodeGID: group,
			wantUID: before.Uid, wantGID: before.Gid,
		},
		"takes 65534 as the overflow ID without the files of the kernel": {
			uidMap: identityMap, gidMap: identityMap,
			nodeUID: 65534, nodeGID: 65534,
			wantUID: before.Uid, wantGID: before.Gid,
		},
		"rejects an overflow ID that is not a number": {
			uidMap: identityMap, gidMap: identityMap,
			overflowUID: "nobody\n", overflowGID: otherOverflow,
			nodeUID: owner, nodeGID: group,
			err: true,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			procRoot := t.TempDir()
			thread := filepath.Join(procRoot, "thread-self")
			require.NoError(t, os.Mkdir(thread, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(thread, "uid_map"), []byte(tc.uidMap), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(thread, "gid_map"), []byte(tc.gidMap), 0o600))

			kernel := filepath.Join(procRoot, "sys", "kernel")
			require.NoError(t, os.MkdirAll(kernel, 0o755))

			for name, content := range map[string]string{
				"overflowuid": tc.overflowUID,
				"overflowgid": tc.overflowGID,
			} {
				if content != "" {
					require.NoError(t, os.WriteFile(filepath.Join(kernel, name), []byte(content), 0o600))
				}
			}

			path := file(t)
			node := unix.Stat_t{Mode: unix.S_IFCHR | 0o640, Uid: tc.nodeUID, Gid: tc.nodeGID}

			err := jail.CopyAccess(procRoot, &node, path)
			if tc.err {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)

			var got unix.Stat_t

			require.NoError(t, unix.Lstat(path, &got))
			assert.Equal(t, uint32(0o640), got.Mode&permissionBits, "the file must take the mode of the node")
			assert.Equal(t, tc.wantUID, got.Uid, "owner")
			assert.Equal(t, tc.wantGID, got.Gid, "group")
		})
	}
}

// accessTarget returns an owner and a group that the test process can
// give to a file that it creates, and a function that creates such a
// file. The group differs from the group of a new file, and for root
// the owner differs from the owner of a new file.
//
// Root gives a file each owner and each group that its user namespace
// maps. Other users give their files only a group that they are a
// member of. AccessTarget skips the test when it does not find such a
// group, for example under `unshare -r`, whose user namespace maps
// only root.
func accessTarget(t *testing.T) (uint32, uint32, func(*testing.T) string) {
	t.Helper()

	file := func(t *testing.T) string {
		t.Helper()

		path := filepath.Join(t.TempDir(), "node")
		require.NoError(t, os.WriteFile(path, nil, 0o600))

		return path
	}

	var st unix.Stat_t

	require.NoError(t, unix.Lstat(file(t), &st))

	uids, err := jail.ReadIDMap("/proc/self/uid_map")
	require.NoError(t, err)

	gids, err := jail.ReadIDMap("/proc/self/gid_map")
	require.NoError(t, err)

	var candidates []uint32

	if os.Geteuid() == 0 {
		candidates = []uint32{1, 2, 4242, 65533}
	} else {
		groups, err := os.Getgroups()
		require.NoError(t, err)

		for _, g := range groups {
			candidates = append(candidates, uint32(g)) //nolint:gosec // group IDs fit in 32 bits.
		}
	}

	group, ok := otherID(gids, candidates, st.Gid)
	if !ok {
		t.Skipf("the test process cannot give a file a group other than %d", st.Gid)
	}

	if os.Geteuid() != 0 {
		return st.Uid, group, file
	}

	owner, ok := otherID(uids, candidates, st.Uid)
	if !ok {
		t.Skipf("the test process cannot give a file an owner other than %d", st.Uid)
	}

	return owner, group, file
}

// otherID returns the first ID of candidates that maps holds and that
// is not current.
func otherID(maps []jail.IDMapping, candidates []uint32, current uint32) (uint32, bool) {
	for _, id := range candidates {
		if id != current && jail.IDMapped(maps, uint64(id)) {
			return id, true
		}
	}

	return 0, false
}

func TestIDMapped(t *testing.T) {
	t.Parallel()

	maps := []jail.IDMapping{
		jail.NewIDMapping(0, 1000, 1),
		jail.NewIDMapping(5, 100000, 10),
	}

	tcs := map[string]struct {
		id   uint64
		want bool
	}{
		"ID of a line of one ID":    {id: 0, want: true},
		"first ID of a range":       {id: 5, want: true},
		"last ID of a range":        {id: 14, want: true},
		"ID between two lines":      {id: 3},
		"ID after a range":          {id: 15},
		"ID of the parent of a map": {id: 1000},
		"overflow ID":               {id: 65534},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, jail.IDMapped(maps, tc.id))
		})
	}

	t.Run("empty map", func(t *testing.T) {
		t.Parallel()

		assert.False(t, jail.IDMapped(nil, 0))
	})
}
