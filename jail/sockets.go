//go:build linux

package jail

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// syslogDir is the directory of the path that syslog(3) sends to,
// which is /dev/log. A host that runs systemd has a symbolic link to
// the dev-log socket of journald on that path. On other hosts, the
// syslog daemon binds its socket there. The path does not exist on a
// host without a syslog daemon.
const syslogDir = "/dev"

// socketDirs returns the directories that hold the other socket paths
// on which abstractions/base grants a write. The journal directory
// holds the dev-log, socket, and stdout sockets of journald. The uuidd
// directory holds the request socket of uuidd.
//
// The abstraction names each path under /run and under /var/run.
// [openDir] leaves a path that leads through a symbolic link, such as
// the /var/run of a host that links it to /run.
func socketDirs() []string {
	return []string{
		"/run/systemd/journal",
		"/run/uuidd",
		"/var/run/systemd/journal",
		"/var/run/uuidd",
	}
}

// protectSockets keeps the workload from creating, removing,
// replacing, or changing the socket paths of the host services that it
// sends to, in the mount namespace of the calling thread.
//
// A file rule of an AppArmor profile that lets a workload send to a
// socket path also lets the workload remove the path and create it
// again. A bind of a socket creates its path. The workload profile
// includes abstractions/base, which grants that write on the syslog
// path, on three sockets of journald, and on the request socket of
// uuidd. So a root workload can remove the socket of journald and bind
// a socket of its own on the path. The workload then receives the log
// messages of each unconfined process that starts to log afterward,
// and the journal does not receive them.
//
// The kernel refuses to remove, rename, or create an entry of a
// directory through a read-only mount, and the call fails with EROFS.
// It also refuses to change the mode or the owner of an entry. A
// connect or a send to a socket does not write the file system, so the
// workload still reaches each service. So protectSockets gives the
// workload a read-only mount of each directory that holds one of the
// socket paths. Each mount shows the directory of the host. So the
// workload also finds a socket that a service creates again after
// protectSockets returns.
//
// ProtectSockets binds each directory of [socketDirs] on itself, as
// [bindDir] describes, and it makes the bind and each mount under it
// read-only.
//
// The directory of the syslog path is [syslogDir]. That directory also
// holds the device nodes and the mounts of other file systems, such as
// the devpts instance of the workload. So [protectSyslogDir] makes
// only the mount of that directory read-only, and it leaves each mount
// under the directory as it is. The read-only mount covers a syslog
// path that does not exist as well, so the workload cannot create that
// path. The workload also cannot replace the path after the syslog
// daemon of the host removes its socket and binds it again.
//
// ProtectSockets leaves each directory that does not exist. A workload
// cannot create one of the directories, because no rule of the profile
// grants a write on a directory.
//
// A working directory in a directory that protectSockets binds stays
// on the mount that the bind covers. A path relative to it does not
// lead through the bind. So protectSockets enters such a working
// directory again by its path, and the working directory is then on
// the bind.
//
// The calling thread must be in the mount namespace of
// [isolateTerminals], whose mounts do not propagate to the namespace
// of the caller. That function also gives the thread a working
// directory of its own, and it refuses a working directory that its
// path does not reach.
func protectSockets() error {
	cwd, err := unix.Getwd()
	if err != nil {
		return fmt.Errorf("reading the working directory: %w", err)
	}

	for _, dir := range socketDirs() {
		bound, err := protectSocketDir(dir)
		if err != nil {
			return err
		}

		err = enterAgain(cwd, dir, bound)
		if err != nil {
			return err
		}
	}

	bound, err := protectSyslogDir()
	if err != nil {
		return err
	}

	return enterAgain(cwd, syslogDir, bound)
}

// enterAgain enters the working directory cwd again by its path when
// bound reports a new bind on dir and cwd is dir or a directory in
// dir.
func enterAgain(cwd, dir string, bound bool) error {
	if !bound || (cwd != dir && !strings.HasPrefix(cwd, dir+"/")) {
		return nil
	}

	err := unix.Chdir(cwd)
	if err != nil {
		return fmt.Errorf("entering the working directory again: %w", err)
	}

	return nil
}

// protectSocketDir binds the directory at path on itself, and it makes
// the bind and each mount under it read-only. It leaves each path that
// [openDir] does not open. It reports whether it bound the path.
func protectSocketDir(path string) (bool, error) {
	fd, ok, err := openDir(path)
	if err != nil || !ok {
		return false, err
	}

	defer unix.Close(fd) //nolint:errcheck // the descriptor holds only a path.

	err = bindDir(fd, path, true)
	if err != nil {
		return false, err
	}

	return true, nil
}

// protectSyslogDir makes the mount of [syslogDir] read-only, and it
// leaves each mount under that directory as it is. The device nodes
// that [protectDevices] binds and the devpts instance of the workload
// are such mounts. The kernel does not apply the read-only flag of a
// mount to the open of a device node or to a send to a socket. So the
// workload still writes to each device node of the directory, and it
// still sends to a socket on the syslog path.
//
// On most hosts, syslogDir is the root of a mount, such as the
// devtmpfs mount of a host or the tmpfs mount of a container. The
// mount namespace of the calling thread holds a copy of that mount,
// and protectSyslogDir sets the read-only flag of the copy. The mount
// of the caller keeps its flags.
//
// A syslogDir that is not the root of a mount is a directory of the
// file system that holds its parent directory, as in some chroots. A
// read-only flag on the mount of that file system also covers the
// other directories of the mount. So protectSyslogDir binds such a
// directory on itself instead, as [bindDir] describes, and it makes
// only the bind of the directory read-only.
//
// ProtectSyslogDir leaves a syslogDir that [openDir] does not open. It
// reports whether it bound the directory.
func protectSyslogDir() (bool, error) {
	fd, ok, err := openDir(syslogDir)
	if err != nil || !ok {
		return false, err
	}

	defer unix.Close(fd) //nolint:errcheck // the descriptor holds only a path.

	root, err := isMountRoot(fd, syslogDir)
	if err != nil {
		return false, err
	}

	if !root {
		err = bindDir(fd, syslogDir, false)
		if err != nil {
			return false, err
		}

		return true, nil
	}

	err = unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY})
	if err != nil {
		return false, fmt.Errorf("making the mount of %s read-only: %w", syslogDir, err)
	}

	return false, nil
}

// openDir opens the directory at path as a descriptor that holds only
// the path, and it reports whether it opened the directory.
//
// OpenDir leaves a path that does not exist and a path that is not a
// directory. It also leaves a path that leads through a symbolic link.
// AppArmor matches a rule against the path of a file without its
// symbolic links. So the rules of abstractions/base do not grant a
// write on the file under a path with a link.
func openDir(path string) (int, bool, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
		return -1, false, nil
	}

	if err != nil {
		return -1, false, fmt.Errorf("opening %s: %w", path, err)
	}

	return fd, true, nil
}

// isMountRoot reports whether the directory of the descriptor fd is
// the root of its mount. Path names the directory in an error.
func isMountRoot(fd int, path string) (bool, error) {
	var stx unix.Statx_t

	err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT, 0, &stx)
	if err != nil {
		return false, fmt.Errorf("reading the mount of %s: %w", path, err)
	}

	return stx.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0, nil
}

// bindDir binds the directory of the descriptor fd on itself, with a
// copy of each mount under the directory. It makes the bind read-only.
// With deep, it also makes each of those copies read-only. Without
// deep, each copy keeps the flags of its mount. Path names the
// directory in an error.
//
// BindDir sets the read-only flag before it attaches the bind, and it
// sets only that flag, as [bindReadOnly] describes.
func bindDir(fd int, path string, deep bool) error {
	tree, err := unix.OpenTree(fd, "",
		unix.AT_EMPTY_PATH|unix.AT_RECURSIVE|unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return fmt.Errorf("copying the mounts of %s: %w", path, err)
	}

	defer unix.Close(tree) //nolint:errcheck // the kernel removes a copy that has no mount point.

	flags := uint(unix.AT_EMPTY_PATH)
	if deep {
		flags |= unix.AT_RECURSIVE
	}

	err = unix.MountSetattr(tree, "", flags, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY})
	if err != nil {
		return fmt.Errorf("making the mounts of %s read-only: %w", path, err)
	}

	err = unix.MoveMount(tree, "", fd, "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH)
	if err != nil {
		return fmt.Errorf("binding %s on itself: %w", path, err)
	}

	return nil
}
