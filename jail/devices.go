//go:build linux

package jail

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The paths of the device nodes that [protectDevices] binds on
// themselves, together with [nullDevice].
const (
	zeroDevice = "/dev/zero"
	fullDevice = "/dev/full"
	ttyDevice  = "/dev/tty"
)

// ptmxDevice is the path of the pseudoterminal multiplexer node that
// posix_openpt(3) opens.
const ptmxDevice = "/dev/ptmx"

// ptsDir is the directory in which the kernel looks for the devpts
// instance of [ptmxDevice].
const ptsDir = "/dev/pts"

// The device number of the pseudoterminal multiplexer.
const (
	ptmxMajor = 5
	ptmxMinor = 2
)

// permissionBits selects the permission bits of a file mode, with the
// set-user-ID, set-group-ID, and sticky bits.
const permissionBits = 0o7777

// protectDevices makes a read-only mount point of each device node
// that a workload writes, in the mount namespace of the calling thread. The
// workload then cannot remove the node or replace it with another
// file.
//
// A file rule of an AppArmor profile that lets a workload write a path
// also lets the workload remove the path and create it again. The
// workload profile includes abstractions/base, which grants that write
// on the null, zero, and full devices. So a root workload can replace
// /dev/null with a symbolic link to a file that the profile protects.
// An unconfined process that then writes to /dev/null writes to that
// file.
//
// The kernel does not remove or rename a directory entry that is a
// mount point in the mount namespace of the caller. The call fails
// with EBUSY. So protectDevices binds each of these nodes on itself:
//
//   - [nullDevice], [zeroDevice], and [fullDevice].
//   - [ttyDevice], which a workload writes to prompt on its
//     controlling terminal when its profile grants the write.
//
// [protectPtmx] makes a mount point of [ptmxDevice].
//
// The kernel checks the directory entry and not the path of the call.
// So the workload also cannot remove a node through another mount of
// the file system that holds the node.
//
// [protectSockets] then makes the mount of /dev read-only. The kernel
// checks that flag before it looks for a mount point. So a removal or
// a rename of a node through /dev fails with EROFS.
//
// A write rule also lets a workload change the mode, the owner, and the
// group of the node. The mount shares the node with the host. So each
// mount is read-only, as [bindReadOnly] describes. A descriptor that the
// workload inherits keeps the mount through which the caller opened it.
// So [reopenDevices] opens each inherited descriptor of the null, zero,
// and full devices again through the new mount.
//
// ProtectDevices leaves each of these paths that does not name a
// character device, such as a path that does not exist or a symbolic
// link. The read-only mount of /dev keeps the workload from creating
// or replacing such a path.
//
// The calling thread must be in the mount namespace of
// [isolateTerminals]. The mounts of that namespace do not propagate to
// the namespace of the caller, and its [ptsDir] holds the devpts
// instance of the workload.
func protectDevices(procRoot string) error {
	// The paths of the bound nodes that reopenDevices opens again, by
	// their device numbers.
	reopened := map[uint64]string{}

	for _, path := range []string{nullDevice, zeroDevice, fullDevice, ttyDevice} {
		node, ok, err := charDevice(path)
		if err != nil {
			return err
		}

		if !ok {
			continue
		}

		err = bindReadOnly(path, path)
		if err != nil {
			return err
		}

		_, seen := reopened[node.Rdev]
		if path != ttyDevice && !seen {
			reopened[node.Rdev] = path
		}
	}

	err := protectPtmx(procRoot)
	if err != nil {
		return err
	}

	return reopenDevices(procRoot, reopened)
}

// reopenDevices opens the device of each descriptor that the workload
// inherits again through the path that paths holds for the device
// number of that device. It then puts the new descriptor on the number
// of the old one. Paths holds the paths of nodes on read-only mounts.
//
// A descriptor holds the mount through which a process opened it. The
// kernel checks that mount, and not the mounts of the path of the
// node, when a process changes the mode or the owner of the file of a
// descriptor. It does so for a call on the descriptor, such as
// fchmod(2), and for a call on the path of the descriptor in
// /proc/self/fd. The caller of the jail opened its descriptors through
// its own mounts, which are not read-only. The workload often inherits
// such a descriptor of /dev/null, for example as its standard input.
// Without the new open, the workload changes the mode of the node of
// the host through that descriptor. A new open through the read-only
// mount gives the descriptor that mount.
//
// The new descriptor keeps the access mode and the status flags of the
// old one, such as O_APPEND and O_PATH. It does not take the
// close-on-exec flag, because the old descriptor does not have it.
//
// [protectDevices] leaves the terminal devices out of paths. An open of
// /dev/tty opens the controlling terminal of the caller at the time of
// the open, which can differ from the terminal of the old descriptor.
// An open of /dev/ptmx allocates a new pseudoterminal.
func reopenDevices(procRoot string, paths map[uint64]string) error {
	fds, err := inheritedDescriptors(procRoot)
	if err != nil {
		return err
	}

	for _, fd := range fds {
		var st unix.Stat_t

		err = unix.Fstat(fd, &st)
		if err != nil {
			return fmt.Errorf("reading the type of descriptor %d: %w", fd, err)
		}

		if st.Mode&unix.S_IFMT != unix.S_IFCHR {
			continue
		}

		path, ok := paths[st.Rdev]
		if !ok {
			continue
		}

		err = reopen(fd, path)
		if err != nil {
			return err
		}
	}

	return nil
}

// reopen opens the file at path with the access mode and the status
// flags of fd, and it puts the new descriptor on the number fd.
func reopen(fd int, path string) error {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return fmt.Errorf("reading the status flags of descriptor %d: %w", fd, err)
	}

	// The kernel does not set up the signals of O_ASYNC in open(2).
	flags = flags&^unix.O_ASYNC | unix.O_NOCTTY | unix.O_CLOEXEC

	opened, err := unix.Open(path, flags, 0)
	if err != nil {
		return fmt.Errorf("opening %s again for descriptor %d: %w", path, fd, err)
	}

	err = unix.Dup3(opened, fd, 0)

	closeErr := unix.Close(opened)

	if err != nil {
		return fmt.Errorf("replacing descriptor %d with %s: %w", fd, path, err)
	}

	if closeErr != nil {
		return fmt.Errorf("closing a descriptor of %s: %w", path, closeErr)
	}

	return nil
}

// protectPtmx makes a read-only mount point of [ptmxDevice], so that
// the workload cannot remove, replace, or change the node.
//
// A bind of the node on itself breaks the node. For a multiplexer node
// outside a devpts instance, the kernel allocates in the instance on
// the directory pts beside the node. It finds that directory through
// the parent directory of the opened file, and a mount of one file
// does not hold that parent directory. An open of the bound node then
// fails with ENOENT.
//
// So protectPtmx binds the multiplexer node of the devpts instance on
// [ptsDir] over ptmxDevice instead. That instance is the instance of
// the workload, in which an open of ptmxDevice allocates without the
// bind as well. Some container runtimes, such as LXC, bind the same
// node there.
//
// The devpts instance sets the mode of its multiplexer node from its
// ptmxmode option, which is 000 unless the mount of the host sets it.
// So protectPtmx first gives that node the mode, the owner, and the
// group of ptmxDevice. It leaves out an owner or a group that the user
// namespace of the thread does not map. The multiplexer node of
// ptsDir opens for the same users as ptmxDevice then, and both nodes
// allocate in the same instance.
//
// ProtectPtmx binds ptmxDevice on itself in two cases. In the first
// case, ptsDir does not hold a devpts instance, so an open of
// ptmxDevice fails without the bind as well. In the second case,
// ptmxDevice is another character device than the multiplexer.
//
// ProtectPtmx leaves a ptmxDevice that is a node of a devpts instance.
// Such a path is a mount of the multiplexer node of that instance, so
// it is already a mount point. [coverPtmx] describes those mounts.
// ProtectPtmx also leaves a ptmxDevice that is not a character device,
// such as the symbolic link to pts/ptmx of a container.
func protectPtmx(procRoot string) error {
	node, ok, err := charDevice(ptmxDevice)
	if err != nil || !ok {
		return err
	}

	onDevpts, err := inDevpts(ptmxDevice)
	if err != nil || onDevpts {
		return err
	}

	source := ptmxDevice

	if node.Rdev == unix.Mkdev(ptmxMajor, ptmxMinor) {
		mux := filepath.Join(ptsDir, ptmxNode)

		ok, err = isMultiplexer(mux)
		if err != nil {
			return err
		}

		if ok {
			err = copyAccess(procRoot, &node, mux)
			if err != nil {
				return err
			}

			source = mux
		}
	}

	return bindReadOnly(source, ptmxDevice)
}

// bindReadOnly binds the file at source on target, and it makes the
// new mount read-only.
//
// The kernel refuses a change of the mode, the owner, the group, or
// the times of a file on a read-only mount. So the workload cannot
// change the attributes of the device node through the mount. The
// kernel does not apply the read-only flag of a mount to the open of a
// device node for writing. So the workload still writes to the device.
//
// BindReadOnly sets only the read-only flag. A remount with mount(2)
// replaces the other flags of the mount as well. The kernel locks some
// flags, such as nosuid, of each mount that it copies into the mount
// namespace of a new user namespace. It refuses a remount that clears
// a locked flag.
func bindReadOnly(source, target string) error {
	err := unix.Mount(source, target, "", unix.MS_BIND, "")
	if err != nil {
		return fmt.Errorf("binding %s on %s: %w", source, target, err)
	}

	err = unix.MountSetattr(unix.AT_FDCWD, target, unix.AT_SYMLINK_NOFOLLOW,
		&unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY})
	if err != nil {
		return fmt.Errorf("making the mount on %s read-only: %w", target, err)
	}

	return nil
}

// isMultiplexer reports whether the file at path is a character device
// in a devpts instance. The file with the name of [ptmxNode] in a
// devpts instance is the multiplexer node of that instance.
func isMultiplexer(path string) (bool, error) {
	_, ok, err := charDevice(path)
	if err != nil || !ok {
		return false, err
	}

	return inDevpts(path)
}

// copyAccess gives the file at path the mode, the owner, and the group
// of node. It leaves the owner or the group of the file when the user
// namespace of the calling thread does not map the owner or the group
// of node.
//
// Stat reports each owner and each group that the user namespace does
// not map as the overflow ID of the kernel. The files
// sys/kernel/overflowuid and sys/kernel/overflowgid of procRoot hold
// that ID. The overflow ID does not name the user or the group of node. A user
// namespace can still map that ID, such as a namespace with a
// subordinate range of IDs. So copyAccess also leaves the owner or the
// group of the file when the owner or the group of node equals the
// overflow ID.
func copyAccess(procRoot string, node *unix.Stat_t, path string) error {
	uids, err := readIDMap(filepath.Join(procRoot, "thread-self", "uid_map"))
	if err != nil {
		return err
	}

	gids, err := readIDMap(filepath.Join(procRoot, "thread-self", "gid_map"))
	if err != nil {
		return err
	}

	overflowUID, err := readOverflowID(filepath.Join(procRoot, "sys", "kernel", "overflowuid"))
	if err != nil {
		return err
	}

	overflowGID, err := readOverflowID(filepath.Join(procRoot, "sys", "kernel", "overflowgid"))
	if err != nil {
		return err
	}

	// An ID of -1 leaves the owner or the group as it is.
	uid, gid := -1, -1

	if node.Uid != overflowUID && idMapped(uids, uint64(node.Uid)) {
		uid = int(node.Uid)
	}

	if node.Gid != overflowGID && idMapped(gids, uint64(node.Gid)) {
		gid = int(node.Gid)
	}

	err = unix.Lchown(path, uid, gid)
	if err != nil {
		return fmt.Errorf("setting the owner of %s: %w", path, err)
	}

	err = unix.Chmod(path, node.Mode&permissionBits)
	if err != nil {
		return fmt.Errorf("setting the mode of %s: %w", path, err)
	}

	return nil
}

// defaultOverflowID is the overflow ID of the kernel unless a write to
// /proc/sys/kernel/overflowuid or /proc/sys/kernel/overflowgid changes
// it.
const defaultOverflowID = 65534

// readOverflowID reads the overflow ID from the file at path. It
// returns [defaultOverflowID] when the file does not exist.
func readOverflowID(path string) (uint32, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return defaultOverflowID, nil
	}

	if err != nil {
		return 0, fmt.Errorf("reading the overflow ID: %w", err)
	}

	id, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
	if err != nil {
		return 0, fmt.Errorf("parsing %s: %w", path, err)
	}

	return uint32(id), nil
}

// charDevice returns the attributes of the file at path, and it
// reports whether that file is a character device. It reads the
// attributes of a symbolic link and not of the target of the link. It
// reports false for a path that does not exist.
func charDevice(path string) (unix.Stat_t, bool, error) {
	var st unix.Stat_t

	err := unix.Lstat(path, &st)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return st, false, nil
	}

	if err != nil {
		return st, false, fmt.Errorf("reading the type of %s: %w", path, err)
	}

	return st, st.Mode&unix.S_IFMT == unix.S_IFCHR, nil
}

// inDevpts reports whether the file at path is in a devpts instance.
func inDevpts(path string) (bool, error) {
	var stfs unix.Statfs_t

	err := unix.Statfs(path, &stfs)
	if err != nil {
		return false, fmt.Errorf("reading the file system of %s: %w", path, err)
	}

	return stfs.Type == unix.DEVPTS_SUPER_MAGIC, nil
}

// idMapped reports whether a line of maps holds id as an ID of the
// user namespace of maps.
func idMapped(maps []idMapping, id uint64) bool {
	for _, m := range maps {
		if id >= m.inside && id-m.inside < m.count {
			return true
		}
	}

	return false
}
