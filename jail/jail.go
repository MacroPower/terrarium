//go:build linux

package jail

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/internal/lookpath"
)

// Sentinel errors returned by [Exec]. Tests compare with
// [errors.Is] (via require.ErrorIs).
var (
	// ErrAppArmorUnavailable indicates the kernel's AppArmor securityfs
	// tree is not present, which means AppArmor is not enabled or not
	// loaded.
	ErrAppArmorUnavailable = errors.New("apparmor securityfs not present")

	// ErrAlreadyConfined indicates the calling process is already
	// under an AppArmor profile. Nested transitions into the workload
	// profile are refused so the confinement boundary stays at the
	// first jail call.
	ErrAlreadyConfined = errors.New("process is already confined")

	// ErrUnixNotMediated indicates that the kernel does not check unix
	// sockets against an AppArmor profile. Kernels before Linux 6.17
	// do not check them. A root workload can then connect to the
	// private socket of systemd and start a unit that runs outside
	// the profile.
	ErrUnixNotMediated = errors.New("kernel does not mediate unix sockets")

	// ErrProfileNotLoaded indicates the requested profile was not found
	// in the kernel's loaded policy set.
	ErrProfileNotLoaded = errors.New("apparmor profile not loaded")

	// ErrNoCommand indicates [Exec] was called with an empty argv.
	ErrNoCommand = errors.New("no command specified")

	// ErrInheritedDirectory indicates that the caller holds a
	// directory through which the workload can open the terminals of
	// the caller's mount namespace. The directory is an open
	// descriptor that stays open across execve, or it is the working
	// directory. The working directory gets the error when it is on a
	// devpts mount or outside the root directory, when another mount
	// covers it, or when it no longer exists.
	ErrInheritedDirectory = errors.New("inherited directory reaches the terminals of the caller")

	// ErrDevptsOutsideRoot indicates that the mount namespace of the
	// caller holds a mount of a whole devpts instance or of one
	// pseudoterminal outside the root directory of the caller. A
	// caller in a chroot has such a mount. [Exec] cannot hide the
	// pseudoterminals of that mount, and a root workload can leave a
	// chroot.
	ErrDevptsOutsideRoot = errors.New("devpts mount outside the root directory")

	// ErrSharedOutsideRoot indicates that a mount outside the root
	// directory of the caller is shared or a slave, as a mount of the
	// host is for a caller in a chroot. Such a mount receives the
	// mounts of another mount namespace, so a devpts instance can
	// appear outside the root directory after [Exec] starts the
	// workload, and a root workload can leave a chroot.
	ErrSharedOutsideRoot = errors.New("mount outside the root directory receives the mounts of another mount namespace")
)

// Options controls the AppArmor transition performed by [Exec].
type Options struct {
	// Profile is the AppArmor profile to transition into (e.g.
	// "terrarium.workload"). Must already be loaded into the kernel.
	Profile string
}

// config holds filesystem roots so tests can inject fixtures instead
// of touching the real /proc and /sys trees. Unexported because the
// public [Exec] wraps it.
type config struct {
	// The function used to write the arming command to the exec
	// attr. Tests override it to simulate short writes.
	write func(fd int, p []byte) (int, error)

	// Called to replace the current process. Tests override it to
	// observe the call without replacing the process; production
	// uses [unix.Exec].
	execve func(path string, argv, envv []string) error

	// Called before the arming write to hide the terminals of other
	// sessions from the workload. It takes procRoot. Tests override
	// it, because production moves the calling thread into a new
	// mount namespace.
	isolate func(procRoot string) error

	// Called after isolate to keep the workload from removing or
	// changing the device nodes that it writes. It takes procRoot. Tests override
	// it, because production mounts in the mount namespace of the
	// calling thread.
	protect func(procRoot string) error

	// Called after protect to keep the workload from creating,
	// removing, or changing the socket paths of the host services that
	// it sends to. Tests override it, because production mounts in the
	// mount namespace of the calling thread.
	protectSockets func() error

	procRoot     string
	apparmorRoot string
}

func defaultConfig() *config {
	return &config{
		procRoot:       "/proc",
		apparmorRoot:   "/sys/kernel/security/apparmor",
		write:          unix.Write,
		execve:         unix.Exec,
		isolate:        isolateTerminals,
		protect:        protectDevices,
		protectSockets: protectSockets,
	}
}

// Exec replaces the process with argv[0] under the profile of opts. It
// runs these steps in order:
//
//  1. It performs the AppArmor preflight checks.
//  2. It moves the current thread into a mount namespace that hides the
//     pseudoterminals of other sessions.
//  3. It makes a read-only mount point of each device node that the
//     workload writes, so that the workload cannot remove, replace, or
//     change the node. It opens each inherited descriptor of the null,
//     zero, and full devices again through the new mounts.
//  4. It gives the workload a read-only mount of /dev and of each
//     directory that holds a socket of journald or of uuidd. The
//     workload then cannot create, remove, replace, or change the
//     syslog socket path /dev/log or the socket paths in those
//     directories. The mounts under /dev keep their flags.
//  5. It arms a deferred profile transition on the thread.
//  6. It calls execve.
//
// The caller must hold [runtime.LockOSThread] before calling Exec, and
// it needs CAP_SYS_ADMIN to create the mount namespace.
//
// On success Exec does not return. On failure it returns a wrapped
// sentinel error from this package or a syscall error. The current
// thread might then be in the new mount namespace. So the caller must
// exit the process or end the goroutine without unlocking the thread.
func Exec(opts Options, argv []string) error {
	return exec(defaultConfig(), opts, argv)
}

func exec(cfg *config, opts Options, argv []string) error {
	err := checkAppArmorAvailable(cfg)
	if err != nil {
		return err
	}

	err = checkUnconfined(cfg)
	if err != nil {
		return err
	}

	err = checkUnixMediation(cfg)
	if err != nil {
		return err
	}

	loaded, err := profileLoaded(cfg, opts.Profile)
	if err != nil {
		return fmt.Errorf("checking profile %s: %w", opts.Profile, err)
	}

	if !loaded {
		return fmt.Errorf("%w: %s", ErrProfileNotLoaded, opts.Profile)
	}

	if len(argv) == 0 {
		return ErrNoCommand
	}

	bin, err := lookpath.Find(argv[0])
	if err != nil {
		return fmt.Errorf("resolving %s: %w", argv[0], err)
	}

	err = cfg.isolate(cfg.procRoot)
	if err != nil {
		return fmt.Errorf("isolating terminals: %w", err)
	}

	err = cfg.protect(cfg.procRoot)
	if err != nil {
		return fmt.Errorf("protecting device nodes: %w", err)
	}

	err = cfg.protectSockets()
	if err != nil {
		return fmt.Errorf("protecting socket paths: %w", err)
	}

	err = changeOnExec(cfg, opts.Profile)
	if err != nil {
		return fmt.Errorf("arming profile transition: %w", err)
	}

	err = cfg.execve(bin, argv, unix.Environ())
	// The execve call only returns on error; the armed transition
	// is discarded by the kernel automatically.
	return fmt.Errorf("execve %s: %w", bin, err)
}
