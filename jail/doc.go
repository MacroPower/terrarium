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
// the workload inherits, such as /dev/null on its standard input,
// stays on a mount of the mount namespace of the caller. With
// CAP_DAC_READ_SEARCH, open_by_handle_at(2) opens a directory of that
// mount, and a path from that directory leads to the terminals of the
// caller. CAP_DAC_OVERRIDE still lets a root workload read each file
// that the file rules of the profile allow.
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
