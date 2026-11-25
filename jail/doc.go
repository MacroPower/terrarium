//go:build linux

// Package jail arms an AppArmor profile transition on the current
// thread and then calls execve to enter confinement. It implements
// the hidden "terrarium jail" subcommand, which trusted callers use
// to voluntarily downgrade into [terrarium.workload] before running
// untrusted code.
//
// The package builds only for Linux, because AppArmor is a feature of
// the Linux kernel.
//
// The caller must hold [runtime.LockOSThread] before calling [Exec].
// The reason differs from [privdrop]: here, the write to
// /proc/thread-self/attr/apparmor/exec is a per-thread arming that the
// kernel clears on any execve from that thread. Without the lock, the
// Go runtime may migrate the goroutine between the arming write and
// [syscall.Exec], leaving the transition on a thread that never runs
// the exec. Locking ensures the arming write and the final execve
// happen on the same OS thread.
//
// [Exec] reads and writes the attribute files of the calling thread,
// so it works on every thread of the process. The kernel refuses a
// write to the attribute files of another thread, such as the files of
// the thread group leader in /proc/self/attr.
//
// # Unix sockets
//
// [Exec] returns [ErrUnixNotMediated] on a kernel that does not check
// unix sockets against a profile. The workload profile denies a connect
// to the private socket of systemd and to the system D-Bus socket.
// Through each of those sockets, a root process can stop
// terrarium.service or start a unit that runs outside the profile.
// The profile also denies a connect to the socket of the Nix daemon,
// which trusts a root client and writes the Nix store for it. Kernels
// before Linux 6.17 load the profile and do not check the connect, so
// the profile does not confine a root workload there.
//
// Exec reads the kernel feature network_v9/af_unix in the features
// directory of the AppArmor securityfs tree, and it continues only when
// the file reads "yes". The check does not read the profile of
// [Options]. So Exec also returns the error for a profile that does not
// hold a rule on a unix socket.
//
// # Terminals
//
// [Exec] hides the pseudoterminals of other sessions from the workload.
// The workload profile lets a root process read each path in /dev/pts,
// and a read of another session's pseudoterminal takes the input that a
// user types there. A rule of the profile names a path, and it cannot
// tell the pseudoterminal of another session from one that the workload
// allocates. So Exec uses a mount namespace instead of a rule.
//
// Before Exec arms the transition, it moves the locked thread into a
// mount namespace of its own. It makes each mount of that namespace
// private and mounts a devpts instance on each mount of a whole devpts
// instance, such as /dev/pts. The workload keeps the terminal that it
// inherits as an open descriptor, and /dev/ptmx allocates its
// pseudoterminals in the instance of the workload. Some container
// runtimes, such as LXC, bind the multiplexer node /dev/pts/ptmx of an
// instance to /dev/ptmx. Exec binds the multiplexer node of the new
// instance over each such mount.
//
// A container runtime also mounts one pseudoterminal of an instance
// when it binds the console of a container to /dev/console. Exec binds
// /dev/null over each such mount, so the path leads to the null device
// for the workload.
//
// The profile denies mount and umount, so the workload cannot uncover
// the instance or the pseudoterminal of the caller.
//
// The profile also denies CAP_DAC_READ_SEARCH. Each descriptor that
// the workload inherits, such as the terminal on its standard input,
// stays on a mount of the mount namespace of the caller. The inherited
// descriptors of /dev/null, /dev/zero, and /dev/full are the
// exception, because Exec opens them again through the read-only
// mounts of the workload. With CAP_DAC_READ_SEARCH,
// open_by_handle_at(2) opens a directory of the mount of the caller,
// and a path from that directory leads to the terminals of the caller.
// CAP_DAC_OVERRIDE still lets a root workload read each file that the
// file rules of the profile allow.
//
// The mount namespace has these consequences:
//
//   - The caller needs CAP_SYS_ADMIN, and its root directory must be a
//     mount point.
//   - Exec returns [ErrInheritedDirectory] when a directory descriptor
//     stays open across execve. It returns the same error when the
//     working directory is on a devpts mount, is outside the root
//     directory, or no longer exists. It also returns the error when
//     another mount covers the working directory. A path relative to
//     such a directory can lead to the terminals of the caller.
//   - Each devpts instance takes the owner and the group of the mount
//     that it covers. It leaves out an owner or a group that the user
//     namespace of the caller does not map. Each pseudoterminal that
//     the workload allocates then takes the owner or the group of the
//     process that allocates it. Exec returns an error when the
//     instance shows another owner or group than the mount that it
//     covers. That error can occur only in a user namespace whose
//     parent is not the initial user namespace.
//   - The inherited terminal does not have a path in the /dev/pts of
//     the workload, so ttyname(3) fails for it.
//   - The workload does not see a mount or an unmount that another
//     mount namespace performs after Exec.
//   - Exec returns [ErrDevptsOutsideRoot] when the mount namespace of
//     the caller holds a mount of a whole devpts instance or of one
//     pseudoterminal outside the root directory of the caller. A caller
//     in a chroot has such a mount, such as the /dev/pts of the host.
//     The mount does not have a path from the root directory, so Exec
//     cannot mount on it. The profile grants CAP_SYS_CHROOT, so a root
//     workload can leave a chroot and open the pseudoterminals of that
//     mount.
//   - Exec returns [ErrSharedOutsideRoot] when a mount outside the root
//     directory of the caller is shared or a slave. Such a mount
//     receives the mounts of another mount namespace, so a devpts
//     instance can appear outside the root directory after Exec.
//   - The path of a mount of one pseudoterminal, such as /dev/console
//     in a container, leads to the null device for the workload. Exec
//     returns an error when the caller has such a mount and its
//     /dev/null is not the null device.
//   - Exec hides pseudoterminals only. The device nodes of other
//     terminals, such as the serial console /dev/ttyS0 and the virtual
//     console /dev/tty1, are not on a devpts mount. The workload profile
//     does not allow a read of them, because it allows reads in /dev
//     only from an allow-list.
//   - The namespace does not separate one workload from another. The
//     profile lets workloads trace each other, so a workload can open
//     the terminal of another workload through /proc/<pid>/fd.
//
// # Device nodes
//
// [Exec] keeps the workload from removing, replacing, or changing the
// device nodes that it writes. A file rule that lets a workload write a path
// also lets the workload remove the path and create it again. The
// workload profile grants that write on /dev/null, /dev/zero, and
// /dev/full through abstractions/base. So a root workload can replace
// /dev/null with a symbolic link to a file that the profile protects.
// An unconfined process that then writes to /dev/null writes to that
// file. A file rule cannot grant the write without the removal, so
// Exec uses the mount namespace of the workload instead of a rule.
//
// In that mount namespace, Exec binds /dev/null, /dev/zero, /dev/full,
// and /dev/tty on themselves. The kernel does not remove or rename a
// path that is a mount point in the mount namespace of the caller. The
// profile denies mount and umount, so the workload cannot remove a
// bind. Exec also makes the mount of /dev read-only, as the section
// Socket paths describes. The kernel checks that flag before it looks
// for a mount point. So a removal or a rename of a node in /dev fails
// with EROFS.
//
// The write rule also lets a root workload change the mode, the owner,
// and the group of the node. Each bind shares the node with the host.
// After a chmod of /dev/null to 600, users other than root on the host
// cannot open /dev/null. So each bind is read-only, and such a call of
// the workload fails with EROFS. The kernel does not apply the
// read-only flag of a mount to the open of a device node. So the
// workload still writes to each device.
//
// An open descriptor keeps the mount through which a process opened
// it. The kernel checks that mount when a process changes the mode or
// the owner of the file of the descriptor, through the descriptor or
// through its path in /proc/self/fd. The workload often inherits a
// descriptor of /dev/null, for example as its standard input, and the
// caller opened it through a mount that is not read-only. So Exec opens
// each inherited descriptor of /dev/null, /dev/zero, and /dev/full
// again through the read-only bind. The new descriptor keeps the
// number, the access mode, and the status flags of the old one.
//
// A bind of /dev/ptmx on itself breaks that node, because the kernel
// finds the devpts instance of the node through its parent directory.
// So Exec binds the multiplexer node of the devpts instance of the
// workload over /dev/ptmx, as LXC does in a container. That node first
// takes the mode, the owner, and the group of /dev/ptmx. So the users
// that open /dev/ptmx for the caller also open it for the workload.
// The user namespace of the caller might not map the owner or the
// group of /dev/ptmx, such as the user namespace that `unshare -r`
// creates. The node then keeps the owner or the group that its
// instance gives it. So a user who opens /dev/ptmx only through that
// owner or that group cannot open it in the workload. The kernel
// reports each unmapped owner and group as its overflow ID, which is
// 65534 by default. So the node also keeps the owner or the group of
// its instance when the owner or the group of /dev/ptmx is the
// overflow ID.
//
// The binds have these limits:
//
//   - Exec binds only these five paths. The read-only mount of /dev
//     keeps each other node of that mount in place. A profile that
//     grants a write on a device node of another mount, such as a node
//     outside /dev, lets the workload replace that node.
//   - Exec leaves each of the paths that is not a character device,
//     such as a path that does not exist or the symbolic link that a
//     container has on /dev/ptmx. The read-only mount of /dev keeps
//     the workload from creating or replacing such a path.
//   - Exec binds the nodes that the root directory of the caller
//     holds. A caller in a chroot can have the device nodes of another
//     file system outside its root directory. A workload that leaves
//     the chroot can replace those nodes.
//   - Exec does not open an inherited descriptor of /dev/tty or
//     /dev/ptmx again. A new open of /dev/tty opens the controlling
//     terminal at that time, and a new open of /dev/ptmx allocates a
//     new pseudoterminal. A profile that grants a write on either path
//     lets the workload change the mode and the owner of the node
//     through such a descriptor.
//   - abstractions/base also grants writes on the files that the user
//     of the workload owns in the .Private directories of eCryptfs
//     under /root and /home. Exec does not bind them, so a root
//     workload can remove or replace the files that root owns there.
//
// # Socket paths
//
// [Exec] keeps the workload from creating, removing, replacing, or
// changing the socket paths of the host services that it sends to. A
// file rule that lets a workload send to a socket path also lets the
// workload remove the path and create it again. A bind of a socket
// creates its path. The workload profile grants that write through
// abstractions/base on these paths:
//
//   - /dev/log, the path that syslog(3) sends to.
//   - The dev-log, socket, and stdout sockets of journald in
//     /run/systemd/journal.
//   - The request socket of uuidd, /run/uuidd/request.
//
// So a root workload can remove the socket of journald and bind a
// socket of its own on the path. The workload then receives the log
// messages of each unconfined process that starts to log afterward,
// and the journal does not receive them. A file rule cannot grant the
// send without the removal, so Exec uses the mount namespace of the
// workload instead of a rule.
//
// In that mount namespace, Exec gives the workload a read-only mount
// of each directory that holds one of the paths. The kernel refuses to
// remove, rename, or create an entry of a directory through a
// read-only mount. It also refuses to change the mode or the owner of
// an entry. Each such call fails with EROFS. A connect or a send to a
// socket does not write the file system, so the workload still reaches
// each service. Each mount shows the directory of the host. So the
// workload also finds a socket that a service creates again after
// Exec.
//
// Exec binds the directories /run/systemd/journal and /run/uuidd on
// themselves, with each mount under them, and it makes the binds
// read-only. A working directory in one of these directories stays on
// the mount that the bind covers. So Exec enters such a working
// directory again by its path, and a path relative to it then leads
// through the bind.
//
// The abstraction grants the same writes under /var/run. AppArmor
// matches a rule against the path of a file without its symbolic
// links. So Exec binds the same directories under /var/run only when
// no symbolic link leads to them. On a host that links /var/run to
// /run, the binds under /run cover both paths.
//
// The directory /dev also holds the device nodes and the mounts of
// other file systems, such as the devpts instance on /dev/pts and the
// tmpfs instance on /dev/shm. So Exec makes only the mount of /dev
// read-only, and each mount under /dev keeps its flags. The kernel
// does not apply the read-only flag of a mount to the open of a device
// node. So the workload still writes to each device.
//
// On most hosts, /dev is the root of a mount, such as the devtmpfs
// mount of a host or the tmpfs mount of a container. The mount
// namespace of the workload holds a copy of that mount, and Exec sets
// the read-only flag of the copy. In some chroots, /dev is a directory
// of the file system that holds its parent directory. Exec binds such
// a /dev on itself, with each mount under it, and it makes only the
// bind of /dev read-only.
//
// The read-only mount of /dev covers each path that /dev/log can hold:
//
//   - On a host that runs systemd, /dev/log is a symbolic link to the
//     dev-log socket of journald. The workload cannot remove the link
//     or change its owner.
//   - On other hosts, a syslog daemon binds its socket on /dev/log. It
//     removes the path and binds it again at each start. The workload
//     finds the new socket, and it cannot replace the path between the
//     removal and the bind.
//   - A host without a syslog daemon does not have the path. The
//     workload cannot create it.
//
// The mounts have these limits:
//
//   - Exec protects only these paths. A profile that grants a write on
//     another socket path lets the workload remove or replace that
//     path.
//   - The workload cannot create, remove, or write a regular file of
//     the mount of /dev, whatever the profile grants. It also cannot
//     create or remove another file of that mount, such as a socket or
//     a symbolic link.
//   - Exec leaves each directory that does not exist. The workload
//     cannot create one of the directories, because no rule grants a
//     write on a directory. When the host creates a directory after
//     Exec, the workload can remove or replace the sockets in it.
//   - Exec protects the paths that the root directory of the caller
//     holds. A workload that leaves a chroot can remove or replace the
//     socket paths outside it.
//   - Exec does not open inherited descriptors again for these paths.
//     Through an inherited descriptor that names a socket path or the
//     /dev/log link, such as an O_PATH descriptor, the workload can
//     change the mode and the owner of that file.
//
// Composition constraints:
//
//   - Call [Exec] before any privilege drop. Once terrarium init has
//     dropped privileges, a transition into terrarium.workload requires
//     either being unconfined or holding CAP_MAC_ADMIN; both are gone
//     post-drop, so composing terrarium init -- terrarium jail -- cmd
//     fails.
//   - Composing terrarium jail -- terrarium init -- cmd is also
//     unsupported. terrarium init needs CAP_NET_ADMIN in its
//     inheritable/ambient sets to spawn envoy, and the workload profile
//     does not grant net_admin.
package jail
