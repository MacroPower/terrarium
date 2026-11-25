# The 5.0 ABI lets AppArmor mediate unix sockets, user namespaces,
# io_uring, and POSIX message queues. The rules on the systemd, D-Bus,
# and Nix daemon sockets in this profile depend on the mediation of unix
# sockets, which Linux 6.17 and later enforce. AppArmor 5.0 and later
# ship the ABI.
# apparmor_parser does not load this profile without the ABI file, and
# `terrarium jail` does not start a workload without the profile.
# `terrarium jail` also does not start a workload on a kernel that does
# not mediate unix sockets.
abi <abi/5.0>,

include <tunables/global>

profile terrarium.workload flags=(attach_disconnected,mediate_deleted) {
  include <abstractions/base>

  # --- Capability allow-list. Intentionally omitted caps: sys_module,
  # sys_admin, net_admin, mac_admin, mac_override, sys_boot, sys_rawio,
  # bpf, checkpoint_restore, linux_immutable, sys_time, audit_control,
  # wake_alarm, block_suspend, ipc_owner, mknod, audit_read, sys_pacct.
  # AppArmor's implicit-deny handles them once any capability rule exists.
  # A deny rule below covers dac_read_search.
  #
  # Granted caps that deserve a closer look -- each is backstopped by a
  # stricter in-profile rule so the workload cannot escalate beyond its
  # peer set:
  #
  #   net_raw: lets the workload open raw sockets, packet sockets, XDP
  #   sockets, and LLC sockets. The terrarium nftables table evaluates
  #   the packets of raw sockets. The kernel transmits the frames of
  #   packet, XDP, and LLC sockets on the device without passing them
  #   through the inet hooks of that table, so the link-layer socket
  #   rules below deny those families.
  #
  #   sys_ptrace: cross-profile attach is blocked at the AppArmor layer
  #   by `ptrace peer=terrarium.workload` (see below), and the deny rules
  #   on the mem files of each process and of each thread block the
  #   path-based route to other processes' memory. Caveat: CAP_SYS_PTRACE
  #   also unlocks process_vm_readv(2) / process_vm_writev(2), which are
  #   syscall-level and not path-mediated -- same-profile siblings share
  #   an intra-profile fd/memory introspection surface. Isolate sensitive
  #   fds at the application layer.
  #
  #   syslog: grants SYSLOG_ACTION_READ_ALL / SYSLOG_ACTION_CLEAR on the
  #   kernel ring buffer. The companion `deny /proc/sys/kernel/dmesg_restrict w`
  #   stops the workload from flipping the sysctl and widening read access
  #   for unconfined neighbors. (lockdown=integrity does not mediate
  #   syslog(2), so don't rely on it for this cap.)
  #
  #   perfmon: restores userspace perf event access under
  #   perf_event_paranoid=2. `deny /proc/sys/kernel/perf_event_paranoid w`
  #   keeps the workload from lowering the sysctl, and lockdown=integrity
  #   blocks the higher-risk perf paths (raw tracepoints, kernel address
  #   leaks).
  capability chown,
  capability dac_override,
  capability fowner,
  capability fsetid,
  capability kill,
  capability setgid,
  capability setuid,
  capability setpcap,
  capability net_bind_service,
  capability net_raw,
  capability ipc_lock,
  capability sys_chroot,
  capability sys_nice,
  capability sys_ptrace,
  capability sys_resource,
  capability perfmon,
  capability sys_tty_config,
  capability lease,
  capability syslog,
  capability audit_write,

  # dac_read_search lets open_by_handle_at(2) decode a file handle on
  # the mount of any descriptor, such as the terminal that a workload
  # inherits as its standard input. That mount belongs to the mount
  # namespace of the caller of `terrarium jail`, so the decoded
  # directory leads to the /dev/pts of the caller and to the terminals
  # of other sessions. Without dac_read_search, the kernel decodes a
  # handle only for a holder of sys_admin, which this profile omits.
  # dac_override still lets root read and search every path that the
  # file rules allow. The kernel asks for dac_read_search before it asks
  # for dac_override, and the deny rule keeps AppArmor from logging a
  # denial for each of those reads.
  deny capability dac_read_search,

  # --- File baseline: broad read outside /dev, same-profile exec. Reads
  # are gated by the targeted denies below (AppArmor's deny precedence
  # ensures /var/lib/terrarium/terrarium/ca/** stays unreadable even
  # with the read rules here).
  #
  # The read rules together match every path outside /dev. Each rule
  # with a character class matches the paths that first differ from
  # /dev/ at the position of the class. A negated class also matches a
  # slash, so `/d[^e]**` matches /d/file. The rule on /d and /de
  # matches the files with those names, which no class matches.
  #
  # The Devices rules hold the allow-list for the reads in /dev. A
  # `/** r` rule with a deny rule on /dev cannot replace the read rules
  # here, because a deny rule wins over each rule of the allow-list.
  / r,
  /[^d]** r,
  /d[^e]** r,
  /de[^v]** r,
  /dev[^/]** r,
  /{d,de} r,
  /** ix,

  # --- Devices: reads from an allow-list. A disk holds the bytes of
  # every file. So a root workload that reads a block device, such as
  # /dev/vda, reads the CA key and the password hashes despite the deny
  # rules on their paths. Other devices return the input of other
  # users, such as the serial console /dev/ttyS0 and the virtual
  # console /dev/tty1. The names of the disks and of the other devices
  # differ between hosts, so deny rules cannot name each of them. The
  # profile therefore allows only the reads in /dev that a rule names.
  #
  # abstractions/base allows a read of /dev/null, /dev/zero, /dev/full,
  # /dev/random, and /dev/urandom. The rules here add these paths:
  #
  #   - Each directory. A read of a directory returns the names of its
  #     entries.
  #   - /dev/tty, which opens the controlling terminal of the workload.
  #   - /dev/ptmx and the paths in /dev/pts. `terrarium jail` mounts a
  #     devpts instance on /dev/pts, so the paths there name only the
  #     pseudoterminals that the workload allocates. An inherited
  #     pseudoterminal also has a path in /dev/pts when the workload
  #     opens it again, for example through /dev/stdin. An inherited
  #     terminal of another kind, such as the serial console, stays
  #     open, but an open of it by path, such as through /dev/stdin,
  #     fails with EACCES.
  #   - The files in /dev/shm and /dev/mqueue. Both are file systems
  #     for POSIX shared memory and POSIX message queues, and they do
  #     not hold devices.
  #   - /dev/kmsg, the kernel log, which the syslog capability lets the
  #     workload read.
  #
  # The rules name paths, so they do not cover a device node that the
  # host keeps outside /dev, such as a node in the root directory of a
  # chroot. The workload cannot create such a node or mount a devtmpfs
  # instance, because the capability allow-list omits mknod and the
  # mount rules deny each mount.
  #
  # To let the workload read another device, add a rule for the path of
  # that device.
  #
  # abstractions/base also allows a write of /dev/null, /dev/zero, and
  # /dev/full. A rule that allows a write of a path also lets the
  # workload remove the path and create it again, for example as a
  # symbolic link to a protected file. An unconfined process that then
  # writes to the device writes to that file. So `terrarium jail` makes
  # a mount point of each of the three nodes, and the kernel does not
  # remove or rename a mount point. It does the same for /dev/tty and
  # /dev/ptmx, for a profile that allows a write of them. The write
  # also lets the workload change the mode and the owner of a node, so
  # each of these mounts is read-only. `terrarium jail` also opens each
  # inherited descriptor of /dev/null, /dev/zero, and /dev/full again
  # through its mount, because a descriptor keeps the mount that it was
  # opened through. It does not open a descriptor of /dev/tty or
  # /dev/ptmx again, so a rule that allows a write of them lets the
  # workload change the mode of the node through such a descriptor.
  #
  # `terrarium jail` also makes the mount of /dev read-only, as the
  # Unix sockets rules describe. So the workload cannot remove or
  # replace another node of that mount either. A rule that allows a
  # write of a device node of another mount, such as a node outside
  # /dev, lets the workload replace that node.
  #
  # abstractions/base also allows a write of /dev/log, of the sockets of
  # journald in /run/systemd/journal, and of /run/uuidd/request. The
  # Unix sockets rules describe the mounts that `terrarium jail` puts
  # on those paths. The abstraction also allows writes of the files
  # that the user of the workload owns in the .Private directories of
  # eCryptfs. `terrarium jail` does not mount on those files, so a root
  # workload can remove or replace them.
  /dev/ r,
  /dev/**/ r,
  /dev/tty r,
  /dev/ptmx r,
  /dev/pts/* r,
  /dev/shm/** r,
  /dev/mqueue/* r,
  /dev/kmsg r,

  # --- Terrarium assets: deny writes; deny reads of secret material.
  #
  # The daemon keeps the CA key in the ca directory of its data
  # directory and the key of each leaf certificate in the certs
  # directory. The data directory is $XDG_DATA_HOME/terrarium. The
  # terrarium unit in lima/configuration.nix sets XDG_DATA_HOME to
  # /var/lib/terrarium, so the data directory is
  # /var/lib/terrarium/terrarium. When you change XDG_DATA_HOME in the
  # unit, or pass --ca-dir or --certs-dir to the daemon, change the two
  # read rules to the new directories.
  #
  # The file permissions do not protect the keys from a root workload.
  # Each key file has mode 0600. The daemon runs as root, so a root
  # workload owns the CA key and reads it. The user of Envoy owns the
  # leaf keys, and a root workload reads them with dac_override.
  deny /var/lib/terrarium/** wl,
  deny /var/lib/terrarium/terrarium/ca/** r,
  deny /var/lib/terrarium/terrarium/certs/** r,
  deny /run/terrarium/** wl,
  deny /etc/terrarium/** wl,
  deny /usr/local/share/ca-certificates/** wl,
  deny /etc/resolv.conf wl,
  deny /etc/dnsmasq-hosts wl,

  # --- Terrarium process introspection. Block env leakage and direct
  # memory access to the daemon. ASLR/layout (maps, smaps, numa_maps)
  # and kernel runtime-state surfaces (syscall, stack, wchan) are
  # readable -- they only help sophisticated exploit development,
  # which is out of scope for this profile.
  #
  # These wildcard denies intentionally match /proc/self/* too. AppArmor
  # cannot split a wildcard deny by pid (deny always wins over allow;
  # owner/@{pid} rules don't override deny), and the workload is root so
  # DAC is not a fallback. Workloads should read their own env via
  # environ(7) / libc rather than /proc/self/environ.
  #
  # The environ file and the mem file are also in the directory of each
  # thread, which /proc/<pid>/task/<tid> and /proc/thread-self name. The
  # kernel resolves the /proc/self and /proc/thread-self links before
  # AppArmor matches the path. So the rules name the directory of each
  # process and the directory of each thread.
  #
  # The kernel checks ptrace access when a process opens the environ
  # file or the mem file of another process, and the ptrace rules below
  # allow ptrace only within this profile. The kernel lets a process
  # that holds CAP_PERFMON open an environ file after a failed ptrace
  # read check, and this profile grants perfmon. So the deny rules alone
  # refuse a read of the environ file of the daemon.
  deny /proc/[0-9]*/environ r,
  deny /proc/[0-9]*/mem rw,
  deny /proc/[0-9]*/task/[0-9]*/environ r,
  deny /proc/[0-9]*/task/[0-9]*/mem rw,

  # --- Rebuild / nix-store manipulation.
  #
  # The Nix daemon runs outside this profile, and it treats a root
  # client as a trusted user. The Nix manual warns that a trusted user
  # has the access of root, because such a user can replace the content
  # of a store path that other processes run. So a root workload that
  # reaches the daemon writes the store through it, despite the deny
  # rule on /nix/store. The deny rule on the daemon socket keeps the
  # connect failing with EACCES when another rule grants `w` on the
  # path. Like the rules on the systemd and D-Bus sockets, it needs a
  # kernel that checks the connect, which is Linux 6.17 or later.
  deny /etc/nixos/** wl,
  deny /var/lib/nixos/** wl,
  deny /nix/var/nix/profiles/** wl,
  deny /nix/var/nix/gcroots/** wl,
  deny /nix/var/nix/daemon-socket/socket rw,
  deny /nix/store/** wl,
  deny /boot/** wl,

  # --- Systemd / dbus escape hatches. Through the private socket of
  # systemd or the system D-Bus socket, a root process can stop
  # terrarium.service or start a transient unit that runs outside this
  # profile. AppArmor checks a connect to a socket path against the file
  # rules, and the connect needs `w` on the path. The deny rules on the
  # sockets keep the connect failing with EACCES when another rule
  # grants `w` on the path. On a kernel before Linux 6.17, AppArmor does
  # not check the connect, and a root workload reaches both services.
  # So `terrarium jail` exits with an error on such a kernel.
  deny /etc/systemd/system/** wl,
  deny /run/systemd/system/** wl,
  deny /run/systemd/private rw,
  deny /run/systemd/notify w,
  deny /run/dbus/system_bus_socket rw,

  # --- Login / privilege paths.
  deny /etc/sudoers* wl,
  deny /etc/sudoers.d/** wl,
  deny /etc/pam.d/** wl,
  deny /etc/ssh/** wl,
  deny /root/.ssh/** wl,
  deny /etc/ld.so.preload wl,
  deny /etc/ld.so.cache wl,

  # --- Password-hash surfaces. Not DAC-enforced once the baseline
  # grants a read of every path outside /dev.
  deny /etc/shadow* r,
  deny /etc/gshadow* r,
  deny /etc/security/opasswd* r,

  # --- AppArmor policy protection.
  #
  # A process asks for another profile with a write to its attribute
  # files, which /proc/self/attr and /proc/thread-self/attr name.
  # /proc/self and /proc/thread-self are symbolic links to the
  # directory of the process and of the thread. The kernel resolves a
  # link before AppArmor matches the path, so a rule on a path through
  # /proc/self or /proc/thread-self never matches. The attr rules
  # therefore name the directory of each process and of each thread.
  #
  # The attr rules are defense in depth. No rule of this profile grants
  # a write of the attribute files, and the kernel refuses a change of
  # profile that no change_profile rule allows. The deny rules keep the
  # write failing when another rule grants `w` on those paths. A plain
  # deny rule also keeps AppArmor from logging the denial, so the attr
  # rules carry the audit qualifier. Each attempt of the workload to
  # change its profile then leaves a record in the audit log.
  deny /sys/kernel/security/apparmor/** w,
  deny /etc/apparmor.d/** wl,
  deny /etc/apparmor/** wl,
  audit deny /proc/[0-9]*/attr/** w,
  audit deny /proc/[0-9]*/task/[0-9]*/attr/** w,

  # --- Mount / kernel-path writes (cap deny is handled by the allow-list
  # omission; these are the path-side complements).
  #
  # `terrarium jail` mounts a devpts instance on each mount of a whole
  # devpts instance before it enters this profile. It binds /dev/null
  # over each mount of one pseudoterminal, such as /dev/console in a
  # container. These mounts hide the pseudoterminals of other sessions,
  # which the rule on /dev/pts lets a root workload read. The mount
  # denies and the omission of sys_admin keep these mounts in place.
  # They also keep the mounts in place that `terrarium jail` puts on
  # the device nodes that the workload writes, as the Devices rules
  # describe, and on the socket paths that the workload sends to, as
  # the Unix sockets rules describe.
  deny mount,
  deny remount,
  deny umount,
  deny pivot_root,
  deny /sys/module/** wl,
  deny /proc/sysrq-trigger w,
  deny /proc/sys/kernel/modules_disabled w,
  deny /proc/sys/kernel/kexec_load_disabled w,
  deny /proc/sys/kernel/unprivileged_userns_clone w,
  deny /proc/sys/kernel/kptr_restrict w,
  deny /proc/sys/kernel/dmesg_restrict w,
  deny /proc/sys/kernel/perf_event_paranoid w,
  deny /proc/sys/vm/** w,
  deny /sys/fs/cgroup/** w,
  # Wildcard deny matches /proc/self/oom_score_adj too. AppArmor cannot
  # split a wildcard deny by pid and DAC is not a fallback for root, so
  # the workload cannot tune its own OOM score either. The second rule
  # names the file in the directory of each thread, which
  # /proc/thread-self names.
  deny /proc/*/oom_score_adj w,
  deny /proc/*/task/*/oom_score_adj w,
  deny /dev/mem rw,
  deny /dev/kmem rw,
  deny /dev/kmsg w,
  deny /dev/kvm rw,
  deny /dev/uio* rw,
  deny /dev/vfio/** rw,

  # --- Link-layer sockets. Each of these families sends frames on an
  # Ethernet device without passing them through the inet hooks of the
  # terrarium table, so no egress policy evaluates those frames. Packet
  # sockets and XDP sockets send any frame, LLC sockets send 802.2
  # frames, and PPPoE sockets (pppox) send PPPoE session frames, each to
  # any MAC address. CAP_NET_RAW lets a process open the first three,
  # and PPPoE sockets do not need a capability. A deny rule wins over
  # every allow rule, so these families stay closed whichever network
  # families the profile allows.
  deny network packet,
  deny network xdp,
  deny network llc,
  deny network pppox,

  # --- nftables / netfilter. Ruleset mutation and enumeration require
  # CAP_NET_ADMIN (omitted from the allow-list above), so netlink
  # mediation is unnecessary here. These are the path-side backstops
  # against sysctl-style conntrack/netfilter tuning.
  #
  # The conntrack files list the connections of every process in the
  # network namespace, such as the connections of the daemon and of
  # Envoy. The file permissions do not protect them from a root
  # workload, and the read rules allow a read of every path outside
  # /dev.
  #
  # /proc/net is a symbolic link to self/net, and the kernel resolves a
  # link before AppArmor matches the path. So AppArmor matches a read
  # of /proc/net/nf_conntrack as /proc/<pid>/net/nf_conntrack, and a
  # rule on a path in /proc/net never matches. The same files are in
  # the net directory of each thread, which /proc/thread-self/net
  # names. The conntrack rules therefore name both directories.
  deny /proc/[0-9]*/net/nf_conntrack rw,
  deny /proc/[0-9]*/net/nf_conntrack_expect rw,
  deny /proc/[0-9]*/net/ip_conntrack rw,
  deny /proc/[0-9]*/net/ip_conntrack_expect rw,
  deny /proc/[0-9]*/task/[0-9]*/net/nf_conntrack rw,
  deny /proc/[0-9]*/task/[0-9]*/net/nf_conntrack_expect rw,
  deny /proc/[0-9]*/task/[0-9]*/net/ip_conntrack rw,
  deny /proc/[0-9]*/task/[0-9]*/net/ip_conntrack_expect rw,
  deny /sys/module/nf_conntrack/** w,
  deny /proc/sys/net/netfilter/** w,
  deny /proc/sys/net/ipv4/conf/**/rp_filter w,
  deny /proc/sys/net/ipv6/conf/**/rp_filter w,

  # --- Peer protections. Same-profile allowed so normal process-tree
  # patterns (bash signalling its children, a shell pipeline's SIGPIPE,
  # Go runtime's SIGURG) work. Cross-profile defaults to deny because at
  # least one rule of each type is present.
  #
  # Peer name is left as the bare short form; on NixOS-loaded profiles
  # under a namespace (:root://terrarium.workload), the bare form may
  # fail to match. Hard gate #5 is an explicit same-profile signal/ptrace
  # test inside two jailed processes. If that gate fails, switch the peer
  # qualifier to the namespaced form or use @{profile_name} -- do NOT
  # relax to an unqualified allow.
  signal (send,receive) peer=terrarium.workload,
  signal (receive),
  ptrace (trace,tracedby) peer=terrarium.workload,
  ptrace (read,readby)   peer=terrarium.workload,

  # --- Unix sockets. A socket that has a path follows the file rules. A
  # connect or a send to the path needs `w` on it, and a bind creates
  # the path. abstractions/base grants `w` on the syslog socket, on the
  # dev-log, socket, and stdout sockets of the journal, and on the
  # request socket of uuidd. So a workload can write its logs and ask
  # uuidd for UUIDs. abstractions/base also grants `w` on the files that
  # the user of the workload owns in the .Private directories of
  # eCryptfs.
  #
  # A rule that grants `w` on a socket path also lets the workload
  # remove the path and bind a socket of its own on it. An unconfined
  # process that then logs sends its messages to the workload, and the
  # journal does not receive them. A file rule cannot grant the send
  # without the removal. So `terrarium jail` binds the directories
  # /run/systemd/journal and /run/uuidd on themselves, and it makes the
  # binds read-only. It does the same for the same directories under
  # /var/run when no symbolic link leads to them. The kernel does not
  # remove, rename, or create a path in a directory on a read-only
  # mount, and it does not change the mode or the owner of a file
  # there. A connect or a send does not write the file system, so the
  # workload still reaches each socket.
  #
  # `terrarium jail` also makes the mount of /dev read-only, and it
  # leaves the flags of each mount under /dev, such as /dev/pts and
  # /dev/shm. On a host that runs systemd, /dev/log is a symbolic link
  # to the dev-log socket of the journal. On other hosts, the syslog
  # daemon binds its socket on that path. The workload cannot remove
  # or replace either of them, and it cannot create a /dev/log that
  # the host does not have. The kernel does not apply the read-only
  # flag to the open of a device node, so the workload still writes to
  # each device that a rule allows. The flag does apply to a regular
  # file. So a rule that grants `w` on a regular file of the mount of
  # /dev does not let the workload write, create, or remove that file.
  # A rule that grants `w` on a socket path outside /dev and outside
  # these directories lets the workload remove or replace that path.
  #
  # An unnamed or abstract socket does not have a path, so unix rules
  # decide it. abstractions/base lets the workload create unix sockets,
  # exchange data with a peer under this profile, and receive data from
  # an unconfined peer. The rule here adds bind and listen. Together,
  # these rules allow socketpair(2) and a server on an abstract socket
  # for the other processes of the workload.
  #
  # No rule allows a connect, a send, or an accept for a peer outside
  # this profile. So the workload cannot connect to an abstract socket
  # of a host daemon, and a process outside the profile cannot connect
  # to an abstract socket of the workload. Do not replace the rule with
  # a bare `unix,` rule, which allows every peer.
  unix (bind, listen),

  # --- User namespaces, io_uring, and POSIX message queues. Under the
  # 5.0 ABI, AppArmor denies a new user namespace, an io_uring kernel
  # polling thread, and an io_uring credential override unless a rule
  # allows them. On a kernel that mediates POSIX message queues, AppArmor
  # also denies each message queue operation unless a rule allows it.
  # Ubuntu kernels mediate message queues through the AppArmor patches
  # of Ubuntu, and Linux 7.3 does not. This profile does not restrict
  # user namespaces, io_uring, or message queues. The capability
  # allow-list also applies to a workload in a user namespace, so a
  # namespace does not give the workload a capability that the list
  # omits.
  userns,
  io_uring,
  mqueue,
}
