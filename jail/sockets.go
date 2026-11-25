//go:build linux

package jail

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// syslogSocket is the path that syslog(3) sends to. A host that runs
// systemd has a symbolic link to the dev-log socket of journald there.
// On other hosts, the syslog daemon binds its socket on the path.
const syslogSocket = "/dev/log"

// socketDirs returns the directories that hold the other socket paths
// on which abstractions/base grants a write. The journal directory
// holds the dev-log, socket, and stdout sockets of journald. The uuidd
// directory holds the request socket of uuidd.
//
// The abstraction names each path under /run and under /var/run.
// [protectPath] leaves a path that leads through a symbolic link, such
// as the /var/run of a host that links it to /run.
func socketDirs() []string {
	return []string{
		"/run/systemd/journal",
		"/run/uuidd",
		"/var/run/systemd/journal",
		"/var/run/uuidd",
	}
}

// protectSockets keeps the workload from removing, replacing, or
// changing the socket paths of the host services that it sends to, in
// the mount namespace of the calling thread.
//
// A file rule of an AppArmor profile that lets a workload send to a
// socket path also lets the workload remove the path and create it
// again. A bind of a socket creates its path. The workload profile
// includes abstractions/base, which grants that write on
// [syslogSocket], on three sockets of journald, and on the request
// socket of uuidd. So a root workload can remove the socket of journald
// and bind a socket of its own on the path. The workload then receives
// the log messages of each unconfined process that starts to log
// afterward, and the journal does not receive them.
//
// ProtectSockets binds each directory of [socketDirs] on itself and
// makes the bind read-only. The kernel refuses to remove, rename, or
// create an entry of a directory through a read-only mount, and the
// call fails with EROFS. It also refuses to change the mode or the
// owner of an entry. A connect or a send to a socket does not write
// the file system, so the workload still reaches each service. The
// workload reads the directory of the host through the bind. So it
// also finds a socket that the service creates again after
// protectSockets returns.
//
// The directory of syslogSocket is /dev, which holds other mounts and
// files that a profile can let a workload write. So protectSockets
// binds only the file at syslogSocket on itself, as [protectDevices]
// does for the device nodes. The kernel does not remove or rename a
// directory entry that is a mount point in the mount namespace of the
// caller. The call fails with EBUSY. The bind is read-only as well.
//
// ProtectSockets leaves each path that does not exist. A workload can
// create a syslogSocket that does not exist. It cannot create one of
// the directories, because no rule of the profile grants a write on a
// directory.
//
// A working directory in one of the directories stays on the mount
// that the bind covers. A path relative to it does not lead through
// the bind. So protectSockets enters such a working directory again by
// its path, and the working directory is then on the bind.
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
		bound, err := protectPath(dir, true)
		if err != nil {
			return err
		}

		if bound && (cwd == dir || strings.HasPrefix(cwd, dir+"/")) {
			err = unix.Chdir(cwd)
			if err != nil {
				return fmt.Errorf("entering the working directory again: %w", err)
			}
		}
	}

	_, err = protectPath(syslogSocket, false)

	return err
}

// protectPath binds the file at path on itself, and it makes the bind
// read-only. For a directory, it binds each mount under the directory
// as well, and it makes each of those binds read-only.
//
// With dir, protectPath leaves a path that is not a directory. Without
// dir, it leaves a path that is a directory. It leaves a path that
// does not exist in both cases.
//
// ProtectPath also leaves a path that leads through a symbolic link.
// AppArmor matches a rule against the path of a file without its
// symbolic links. So the rules of abstractions/base do not grant a
// write on the file under a path with a link. When a link is the last
// part of a path that is not a directory, protectPath binds the link
// itself and not its target. An open of the path then still follows
// the link.
//
// ProtectPath sets the read-only flag before it attaches the bind, and
// it sets only that flag, as [bindReadOnly] describes. It reports
// whether it bound the path.
func protectPath(path string, dir bool) (bool, error) {
	flags := unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if dir {
		flags |= unix.O_DIRECTORY
	}

	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   uint64(flags), //nolint:gosec // the flags are positive.
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("opening %s: %w", path, err)
	}

	defer unix.Close(fd) //nolint:errcheck // the descriptor holds only a path.

	if !dir {
		var st unix.Stat_t

		err = unix.Fstat(fd, &st)
		if err != nil {
			return false, fmt.Errorf("reading the type of %s: %w", path, err)
		}

		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			return false, nil
		}
	}

	tree, err := unix.OpenTree(fd, "",
		unix.AT_EMPTY_PATH|unix.AT_RECURSIVE|unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return false, fmt.Errorf("copying the mounts of %s: %w", path, err)
	}

	defer unix.Close(tree) //nolint:errcheck // the kernel removes a copy that has no mount point.

	err = unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE,
		&unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY})
	if err != nil {
		return false, fmt.Errorf("making the mounts of %s read-only: %w", path, err)
	}

	err = unix.MoveMount(tree, "", fd, "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH)
	if err != nil {
		return false, fmt.Errorf("binding %s on itself: %w", path, err)
	}

	return true, nil
}
