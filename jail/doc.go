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
