//go:build linux

package jail_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/jail"
)

// The directories that [jail.ProtectSockets] makes read-only.
const (
	devDir      = "/dev"
	journalDir  = "/run/systemd/journal"
	uuiddDir    = "/run/uuidd"
	varUuiddDir = "/var/run/uuidd"
)

// syslogPath is the path that syslog(3) sends to.
const syslogPath = devDir + "/log"

// ptsDir is the mount point of the devpts instance of the root
// directory, which is a mount under [devDir].
const ptsDir = devDir + "/pts"

// The socket paths of the directories that the workload sends to.
const (
	journalSocket = journalDir + "/socket"
	journalDevLog = journalDir + "/dev-log"
	journalStdout = journalDir + "/stdout"
	uuiddRequest  = uuiddDir + "/request"
)

// spareSuffix is the suffix of the regular file that the caller keeps
// beside each socket path. The workload tries to rename that file to
// the socket path.
const spareSuffix = ".spare"

// TestProtectSockets runs [jail.ProtectSockets] against real mounts
// and real sockets.
//
// The test starts itself again in a new user namespace and a new mount
// namespace, as [TestIsolateTerminals] does. The child process runs
// [protectSocketsInTestRoot], whose subtests are incompatible with
// t.Parallel().
//
//nolint:tparallel // see comment above.
func TestProtectSockets(t *testing.T) {
	t.Parallel()

	root := os.Getenv(namespaceRootEnv)
	if root == "" {
		runInNamespaces(t, "^TestProtectSockets$")

		return
	}

	protectSocketsInTestRoot(t, root)
}

// protectSocketsInTestRoot builds a root directory at root, and it
// plays the host services, the caller of the jail, and the workload
// there.
//
// The root directory holds the socket paths of a host that runs
// systemd. A datagram socket of the test listens on the socket and
// dev-log paths of [journalDir]. A stream socket listens on the stdout
// path of that directory and on [uuiddRequest]. The path [syslogPath]
// is a symbolic link to the dev-log socket, and /var/run is a symbolic
// link to /run.
//
// Its subtests run one after another, because each one changes the
// mounts and the files that the whole process shares.
func protectSocketsInTestRoot(t *testing.T, root string) {
	t.Helper()

	enterTestRoot(t, root)

	require.NoError(t, unix.Chdir("/"))
	require.NoError(t, os.MkdirAll(journalDir, 0o755))
	require.NoError(t, os.MkdirAll(uuiddDir, 0o755))
	require.NoError(t, os.Mkdir("/var", 0o755))
	require.NoError(t, os.Symlink("/run", "/var/run"))

	journal := listenOn(t, journalSocket, unix.SOCK_DGRAM)
	devLog := listenOn(t, journalDevLog, unix.SOCK_DGRAM)
	listenOn(t, journalStdout, unix.SOCK_STREAM)
	listenOn(t, uuiddRequest, unix.SOCK_STREAM)

	require.NoError(t, os.Symlink(journalDevLog, syslogPath))

	sockets := []string{journalSocket, journalDevLog, journalStdout, uuiddRequest}
	for _, path := range append([]string{syslogPath}, sockets...) {
		require.NoError(t, os.WriteFile(path+spareSuffix, nil, 0o600))
	}

	caller := allMounts(t)

	t.Run("keeps each socket path of a host that runs systemd", func(t *testing.T) {
		var got socketView

		onNewThread(func() {
			got = observeSockets(socketPlan{
				replace:  append([]string{syslogPath}, sockets...),
				datagram: []string{journalSocket, syslogPath},
				stream:   []string{journalStdout, uuiddRequest},
				create:   []string{journalDir + "/taken", uuiddDir + "/taken", journalSocket, devDir + "/taken"},
				points:   []string{journalDir, uuiddDir, devDir, syslogPath, ptsDir},
			})
		})

		require.NoError(t, got.err)

		for _, path := range sockets {
			attempt := got.replaced[path]

			require.ErrorIs(t, attempt.unlink, unix.EROFS, "the workload must not remove %s", path)
			require.ErrorIs(t, attempt.renameAway, unix.EROFS,
				"the workload must not give %s another name", path)
			require.ErrorIs(t, attempt.renameOver, unix.EROFS,
				"the workload must not put another file on %s", path)
			require.ErrorIs(t, attempt.chmod, unix.EROFS,
				"the workload must not change the mode of %s", path)
			require.ErrorIs(t, attempt.chown, unix.EROFS,
				"the workload must not change the owner of %s", path)
			require.ErrorIs(t, got.unlinkInCopy[path], unix.EROFS,
				"the workload must not remove %s in a copy of its mount namespace", path)
		}

		// The file of the link is in /dev, whose mount is read-only
		// for the workload.
		link := got.replaced[syslogPath]

		require.ErrorIs(t, link.unlink, unix.EROFS, "the workload must not remove the link")
		require.ErrorIs(t, link.renameAway, unix.EROFS, "the workload must not give the link another name")
		require.ErrorIs(t, link.renameOver, unix.EROFS, "the workload must not put another file on the link")
		require.ErrorIs(t, link.chown, unix.EROFS, "the workload must not change the owner of the link")
		require.ErrorIs(t, got.unlinkInCopy[syslogPath], unix.EROFS,
			"the workload must not remove the link in a copy of its mount namespace")
		assert.Equal(t, journalDevLog, got.link, "the workload must still find the link")

		// A bind of a socket creates its path.
		require.ErrorIs(t, got.created[journalDir+"/taken"], unix.EROFS,
			"the workload must not create a socket path in the directory of the journal")
		require.ErrorIs(t, got.created[uuiddDir+"/taken"], unix.EROFS,
			"the workload must not create a socket path in the directory of uuidd")
		require.ErrorIs(t, got.created[journalSocket], unix.EADDRINUSE,
			"the workload must not bind on the socket path of the journal")
		require.ErrorIs(t, got.created[devDir+"/taken"], unix.EROFS,
			"the workload must not create a socket path in /dev")

		for path, err := range got.sent {
			require.NoError(t, err, "the workload must still reach the socket on %s", path)
		}

		assert.Equal(t, "to "+journalSocket, receive(t, journal),
			"the journal must receive the datagram of the workload")
		assert.Equal(t, "to "+syslogPath, receive(t, devLog),
			"the syslog socket must receive the datagram that the workload sends through the link")

		// The paths under /var/run lead through a link to the same
		// directories. A bind through that link puts a second mount
		// on a directory.
		for _, point := range []string{journalDir, uuiddDir, devDir} {
			assert.Len(t, got.mounts[point], 1, "the workload must find one mount on %s", point)
			assert.True(t, got.readOnly[point], "the mount on %s must be read-only", point)
		}

		assert.Empty(t, got.mounts[syslogPath], "the syslog path must not get a mount of its own")

		// The devpts instance of the workload is a mount under /dev,
		// and the workload changes the owner of its terminals there.
		require.NotEmpty(t, got.mounts[ptsDir])
		assert.False(t, got.readOnly[ptsDir], "a mount under /dev must keep its flags")

		// The caller shares its mounts with a peer group, and the mounts
		// of the workload must not propagate to them.
		assert.Equal(t, caller, allMounts(t))

		for _, path := range append([]string{syslogPath}, sockets...) {
			var st unix.Stat_t

			require.NoError(t, unix.Lstat(path, &st), path)
		}
	})

	t.Run("moves a working directory in a directory to the read-only mount", func(t *testing.T) {
		// The threads of the process share the working directory
		// until one of them creates a mount namespace.
		require.NoError(t, unix.Chdir(journalDir))

		var (
			chmod    error
			readOnly bool
			err      error
		)

		onNewThread(func() {
			err = isolateAndProtectSockets()
			if err != nil {
				return
			}

			var socket unix.Stat_t

			err = unix.Lstat("socket", &socket)
			if err != nil {
				return
			}

			chmod = unix.Chmod("socket", socket.Mode&permissionBits)
			readOnly, err = isReadOnlyMount(".")
		})

		require.NoError(t, unix.Chdir("/"))
		require.NoError(t, err)

		require.ErrorIs(t, chmod, unix.EROFS,
			"the workload must not change the mode of a socket through a path from its working directory")
		assert.True(t, readOnly, "the working directory of the workload must be on the read-only mount")
		assert.Equal(t, caller, allMounts(t))
	})

	t.Run("moves a working directory in /dev to the read-only mount", func(t *testing.T) {
		require.NoError(t, unix.Chdir(devDir))

		var (
			created  error
			readOnly bool
			err      error
		)

		onNewThread(func() {
			err = isolateAndProtectSockets()
			if err != nil {
				return
			}

			created = bindOn("taken")
			readOnly, err = isReadOnlyMount(".")
		})

		require.NoError(t, unix.Chdir("/"))
		require.NoError(t, err)

		require.ErrorIs(t, created, unix.EROFS,
			"the workload must not create a socket path through a path from its working directory")
		assert.True(t, readOnly, "the working directory of the workload must be on the read-only mount")
		assert.Equal(t, caller, allMounts(t))
	})

	t.Run("makes each mount under a directory read-only", func(t *testing.T) {
		// A container runtime binds one socket of the host on its
		// path in the container.
		require.NoError(t, unix.Mount(journalSocket, journalSocket, "", unix.MS_BIND, ""))

		var got socketView

		onNewThread(func() {
			got = observeSockets(socketPlan{
				replace:  []string{journalSocket},
				datagram: []string{journalSocket},
				points:   []string{journalSocket},
			})
		})

		require.NoError(t, unix.Unmount(journalSocket, 0))
		require.NoError(t, got.err)

		require.ErrorIs(t, got.replaced[journalSocket].chmod, unix.EROFS,
			"the workload must not change the mode of the socket through its mount")
		require.ErrorIs(t, got.replaced[journalSocket].chown, unix.EROFS,
			"the workload must not change the owner of the socket through its mount")
		require.ErrorIs(t, got.replaced[journalSocket].unlink, unix.EROFS,
			"the workload must not remove the socket through the mount of the directory")

		// The mount of the caller is below the directory of the
		// workload, and the workload has a copy of it in that
		// directory.
		require.Len(t, got.mounts[journalSocket], 2)
		assert.Equal(t, got.mounts[journalSocket][0], got.mounts[journalSocket][1])
		assert.True(t, got.readOnly[journalSocket], "the copy of the mount must be read-only")

		require.NoError(t, got.sent[journalSocket])
		assert.Equal(t, "to "+journalSocket, receive(t, journal))
		assert.Equal(t, caller, allMounts(t))
	})

	t.Run("keeps the socket of a syslog daemon", func(t *testing.T) {
		// On a host without systemd, the syslog daemon binds its
		// socket on the path.
		require.NoError(t, os.Remove(syslogPath))

		syslog := listenOn(t, syslogPath, unix.SOCK_DGRAM)

		var got socketView

		onNewThread(func() {
			got = observeSockets(socketPlan{
				replace:  []string{syslogPath},
				datagram: []string{syslogPath},
				points:   []string{syslogPath, devDir},
			})
		})

		require.NoError(t, got.err)

		attempt := got.replaced[syslogPath]

		require.ErrorIs(t, attempt.unlink, unix.EROFS)
		require.ErrorIs(t, attempt.renameAway, unix.EROFS)
		require.ErrorIs(t, attempt.renameOver, unix.EROFS)
		require.ErrorIs(t, attempt.chmod, unix.EROFS)
		require.ErrorIs(t, attempt.chown, unix.EROFS)
		require.ErrorIs(t, got.unlinkInCopy[syslogPath], unix.EROFS)

		assert.Empty(t, got.mounts[syslogPath])
		assert.Len(t, got.mounts[devDir], 1)
		assert.True(t, got.readOnly[devDir], "the mount on /dev must be read-only")

		require.NoError(t, got.sent[syslogPath])
		assert.Equal(t, "to "+syslogPath, receive(t, syslog))
	})

	t.Run("keeps the syslog path that the daemon binds again", func(t *testing.T) {
		// A syslog daemon removes its socket path and binds it again
		// at each start. The workload runs across that start.
		var (
			daemon  = -1
			created error
			attempt replaced
			sent    error
			err     error
		)

		onNewThread(func() {
			err = isolateAndProtectSockets()
			if err != nil {
				return
			}

			err = inCallerNamespace(func() error { return unix.Unlink(syslogPath) })
			if err != nil {
				return
			}

			created = bindOn(syslogPath)

			err = inCallerNamespace(func() error {
				var err error

				daemon, err = bindSocket(syslogPath, unix.SOCK_DGRAM)

				return err
			})
			if err != nil {
				return
			}

			attempt, err = replaceSocket(syslogPath)
			if err != nil {
				return
			}

			sent = sendTo(syslogPath)
		})

		t.Cleanup(func() {
			unix.Close(daemon) //nolint:errcheck // the result of the test does not depend on the close.
		})

		require.NoError(t, err)

		require.ErrorIs(t, created, unix.EROFS,
			"the workload must not bind on the path that the daemon removed")
		require.ErrorIs(t, attempt.unlink, unix.EROFS,
			"the workload must not remove the socket that the daemon bound again")
		require.ErrorIs(t, attempt.renameAway, unix.EROFS)
		require.ErrorIs(t, attempt.renameOver, unix.EROFS)
		require.ErrorIs(t, attempt.chmod, unix.EROFS)
		require.ErrorIs(t, attempt.chown, unix.EROFS)

		require.NoError(t, sent, "the workload must find the socket that the daemon bound again")
		assert.Equal(t, "to "+syslogPath, receive(t, daemon))
	})

	t.Run("makes a mount on /dev read-only in place", func(t *testing.T) {
		// On most hosts, /dev is the root of a mount, such as the
		// devtmpfs mount of a host. The mount shares its mounts with
		// a peer group of its own. A bind joins the peer group of its
		// source, so the mount first leaves that group. The unmount
		// of the mount then leaves the mounts of the root directory.
		require.NoError(t, unix.Mount(devDir, devDir, "", unix.MS_BIND|unix.MS_REC, ""))
		require.NoError(t, unix.Mount("", devDir, "", unix.MS_REC|unix.MS_PRIVATE, ""))
		require.NoError(t, unix.Mount("", devDir, "", unix.MS_REC|unix.MS_SHARED, ""))
		require.NoError(t, unix.Chdir(devDir))

		// The daemon of the subtest before closed its socket.
		require.NoError(t, os.Remove(syslogPath))

		syslog := listenOn(t, syslogPath, unix.SOCK_DGRAM)
		mounted := allMounts(t)

		var (
			got      socketView
			relative error
		)

		onNewThread(func() {
			got = observeSockets(socketPlan{
				replace:  []string{syslogPath},
				datagram: []string{syslogPath},
				create:   []string{devDir + "/taken"},
				points:   []string{devDir, ptsDir},
			})

			relative = bindOn("taken")
		})

		// The caller keeps a mount that is not read-only.
		assert.Equal(t, mounted, allMounts(t))

		require.NoError(t, unix.Chdir("/"))
		require.NoError(t, unix.Unmount(devDir, unix.MNT_DETACH))
		require.NoError(t, got.err)

		require.ErrorIs(t, got.replaced[syslogPath].unlink, unix.EROFS)
		require.ErrorIs(t, got.replaced[syslogPath].renameAway, unix.EROFS)
		require.ErrorIs(t, got.replaced[syslogPath].renameOver, unix.EROFS)
		require.ErrorIs(t, got.replaced[syslogPath].chmod, unix.EROFS)
		require.ErrorIs(t, got.replaced[syslogPath].chown, unix.EROFS)
		require.ErrorIs(t, got.created[devDir+"/taken"], unix.EROFS)
		require.ErrorIs(t, relative, unix.EROFS,
			"the workload must not create a socket path through a path from its working directory")
		require.NoError(t, got.sent[syslogPath])
		assert.Equal(t, "to "+syslogPath, receive(t, syslog))

		assert.Len(t, got.mounts[devDir], 1, "the workload must not get a second mount on /dev")
		assert.True(t, got.readOnly[devDir], "the mount on /dev must be read-only")
		require.NotEmpty(t, got.mounts[ptsDir])
		assert.False(t, got.readOnly[ptsDir], "a mount under /dev must keep its flags")
		assert.Equal(t, caller, allMounts(t))
	})

	t.Run("keeps the device nodes that the workload writes", func(t *testing.T) {
		var (
			written error
			unlink  error
			err     error
		)

		onNewThread(func() {
			err = isolateAndProtect(nil)
			if err != nil {
				return
			}

			err = jail.ProtectSockets()
			if err != nil {
				return
			}

			// A shell opens the target of a redirect with these
			// flags.
			var null int

			null, written = unix.Open("/dev/null", unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o666)
			if written == nil {
				_, written = unix.Write(null, []byte("line\n"))

				unix.Close(null) //nolint:errcheck // the result of the test does not depend on the close.
			}

			unlink = unix.Unlink("/dev/null")
		})

		require.NoError(t, err)

		require.NoError(t, written, "the workload must still write to the null device")
		require.ErrorIs(t, unlink, unix.EROFS, "the workload must not remove the null device")
	})

	t.Run("binds a directory under /var/run when /var/run is not a link", func(t *testing.T) {
		// The host keeps /var/run as a directory of its own, and only
		// the systemd directory there is a link.
		require.NoError(t, os.Remove("/var/run"))
		require.NoError(t, os.MkdirAll(varUuiddDir, 0o755))
		require.NoError(t, os.Symlink("/run/systemd", "/var/run/systemd"))

		request := varUuiddDir + "/request"

		listenOn(t, request, unix.SOCK_STREAM)
		require.NoError(t, os.WriteFile(request+spareSuffix, nil, 0o600))

		var got socketView

		onNewThread(func() {
			got = observeSockets(socketPlan{
				replace: []string{request},
				stream:  []string{request},
				points:  []string{varUuiddDir, uuiddDir, journalDir},
			})
		})

		require.NoError(t, got.err)

		require.ErrorIs(t, got.replaced[request].unlink, unix.EROFS)
		require.ErrorIs(t, got.replaced[request].renameOver, unix.EROFS)
		require.NoError(t, got.sent[request])

		assert.Len(t, got.mounts[varUuiddDir], 1)
		assert.Len(t, got.mounts[uuiddDir], 1)
		assert.Len(t, got.mounts[journalDir], 1,
			"a path through a link must not put a second mount on the directory")
	})

	// The subtests run last, because they take the socket paths out
	// of the root directory.
	t.Run("keeps the workload from creating a syslog path that does not exist", func(t *testing.T) {
		// A host without a syslog daemon does not have the path.
		require.NoError(t, os.Remove(syslogPath))

		var got socketView

		onNewThread(func() {
			got = observeSockets(socketPlan{
				create: []string{syslogPath},
				points: []string{syslogPath, devDir},
			})
		})

		require.NoError(t, got.err)

		require.ErrorIs(t, got.created[syslogPath], unix.EROFS,
			"the workload must not bind a socket of its own on the syslog path")
		assert.Empty(t, got.mounts[syslogPath])
		assert.Len(t, got.mounts[devDir], 1)

		var st unix.Stat_t

		require.ErrorIs(t, unix.Lstat(syslogPath, &st), unix.ENOENT,
			"the root directory must still not hold the syslog path")
	})

	t.Run("leaves a directory that does not exist", func(t *testing.T) {
		require.NoError(t, os.RemoveAll(uuiddDir))

		var got socketView

		onNewThread(func() {
			got = observeSockets(socketPlan{points: []string{uuiddDir, journalDir, varUuiddDir, devDir}})
		})

		require.NoError(t, got.err)

		assert.Empty(t, got.mounts[uuiddDir])
		assert.Len(t, got.mounts[journalDir], 1, "the other directories must still get their mounts")
		assert.Len(t, got.mounts[varUuiddDir], 1, "the other directories must still get their mounts")
		assert.Len(t, got.mounts[devDir], 1, "the other directories must still get their mounts")
	})

	t.Run("leaves a path that holds a file of another type", func(t *testing.T) {
		// No rule of the profile grants a write on a directory, and
		// a file is not a directory that holds sockets.
		require.NoError(t, os.WriteFile(uuiddDir, nil, 0o600))

		var got socketView

		onNewThread(func() {
			got = observeSockets(socketPlan{points: []string{uuiddDir, journalDir}})
		})

		require.NoError(t, got.err)

		assert.Empty(t, got.mounts[uuiddDir], "a regular file on the path of a directory must not get a mount")
		assert.Len(t, got.mounts[journalDir], 1, "the other directories must still get their mounts")
	})
}

// listenOn binds a socket of the type typ on path, and it returns the
// socket. A stream socket also listens. The socket stays open until
// the test ends.
func listenOn(t *testing.T, path string, typ int) int {
	t.Helper()

	fd, err := bindSocket(path, typ)
	require.NoError(t, err)

	t.Cleanup(func() {
		unix.Close(fd) //nolint:errcheck // the result of the test does not depend on the close.
	})

	return fd
}

// bindSocket binds a socket of the type typ on path, and it returns
// the socket. A stream socket also listens.
func bindSocket(path string, typ int) (int, error) {
	fd, err := unix.Socket(unix.AF_UNIX, typ|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("creating a socket: %w", err)
	}

	err = unix.Bind(fd, &unix.SockaddrUnix{Name: path})
	if err == nil && typ == unix.SOCK_STREAM {
		err = unix.Listen(fd, 8)
	}

	if err != nil {
		unix.Close(fd) //nolint:errcheck // the socket did not bind or listen.

		return -1, fmt.Errorf("binding a socket on %s: %w", path, err)
	}

	return fd, nil
}

// inCallerNamespace runs fn on another thread than the calling one,
// and it returns the error of fn. A goroutine that [onNewThread]
// started calls it to play a process of the host.
//
// OnNewThread locks its goroutine to a thread, and that thread is the
// only one in the mount namespace of the workload. The Go runtime runs
// every other goroutine on another thread, and it does not start a
// thread from a locked one. So fn runs in the mount namespace of the
// caller of the jail.
func inCallerNamespace(fn func() error) error {
	done := make(chan error, 1)

	go func() { done <- fn() }()

	return <-done
}

// receive returns the datagram that waits on the socket fd. It fails
// the test when no datagram waits there.
func receive(t *testing.T, fd int) string {
	t.Helper()

	buf := make([]byte, 256)

	n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
	require.NoError(t, err, "the socket must hold a datagram")

	return string(buf[:n])
}

// socketPlan holds what a workload tries after
// [isolateAndProtectSockets].
type socketPlan struct {
	// replace holds the paths that the workload tries to take out of
	// their place. A regular file with [spareSuffix] is beside each
	// of them.
	replace []string
	// datagram holds the paths that the workload sends a datagram to.
	datagram []string
	// stream holds the paths that the workload connects a stream
	// socket to.
	stream []string
	// create holds the paths on which the workload binds a socket of
	// its own.
	create []string
	// points holds the mount points whose mounts the workload lists.
	points []string
}

// socketView holds what a workload observes after
// [isolateAndProtectSockets].
type socketView struct {
	// err is the first error of [observeSockets] that is not the
	// result of an attempt of the workload.
	err error
	// replaced holds the attempts to replace each path of the plan.
	replaced map[string]replaced
	// unlinkInCopy holds the error of the removal of each path of the
	// plan in a copy of the mount namespace of the workload.
	unlinkInCopy map[string]error
	// sent holds the error of the send or of the connect to each path
	// of the plan.
	sent map[string]error
	// created holds the error of the bind on each path of the plan.
	created map[string]error
	// mounts holds the mounts on each mount point of the plan, as
	// [mountsAt] returns them.
	mounts map[string][]string
	// readOnly reports whether the mount that holds each mount point
	// of the plan is read-only.
	readOnly map[string]bool
	// link is the target of [syslogPath] when that path is a symbolic
	// link.
	link string
}

// isolateAndProtectSockets calls [jail.IsolateTerminals] and
// [jail.ProtectSockets] on the calling thread, as [jail.Exec] does.
func isolateAndProtectSockets() error {
	err := jail.IsolateTerminals("/proc")
	if err != nil {
		return fmt.Errorf("isolating terminals: %w", err)
	}

	err = jail.ProtectSockets()
	if err != nil {
		return fmt.Errorf("protecting socket paths: %w", err)
	}

	return nil
}

// observeSockets calls [isolateAndProtectSockets] and plays the
// workload of plan on the calling thread.
func observeSockets(plan socketPlan) socketView {
	got := socketView{
		replaced:     map[string]replaced{},
		unlinkInCopy: map[string]error{},
		sent:         map[string]error{},
		created:      map[string]error{},
		mounts:       map[string][]string{},
		readOnly:     map[string]bool{},
	}

	got.err = isolateAndProtectSockets()
	if got.err != nil {
		return got
	}

	for _, point := range plan.points {
		got.mounts[point], got.err = mountsAt(point)
		if got.err != nil {
			return got
		}

		if len(got.mounts[point]) == 0 {
			continue
		}

		got.readOnly[point], got.err = isReadOnlyMount(point)
		if got.err != nil {
			return got
		}
	}

	for _, path := range plan.replace {
		got.replaced[path], got.err = replaceSocket(path)
		if got.err != nil {
			return got
		}
	}

	for _, path := range plan.create {
		got.created[path] = bindOn(path)
	}

	for _, path := range plan.datagram {
		got.sent[path] = sendTo(path)
	}

	for _, path := range plan.stream {
		got.sent[path] = connectTo(path)
	}

	// The path is a link only on a host that runs systemd.
	link, err := os.Readlink(syslogPath)
	if err == nil {
		got.link = link
	}

	// A workload in a user namespace of its own can create a mount
	// namespace, which holds a copy of each mount.
	got.err = unix.Unshare(unix.CLONE_NEWNS)
	if got.err != nil {
		return got
	}

	for _, path := range plan.replace {
		got.unlinkInCopy[path] = unix.Unlink(path)
	}

	return got
}

// isReadOnlyMount reports whether the mount on path is read-only. It
// reads the mount of a symbolic link and not of the target of the
// link.
func isReadOnlyMount(path string) (bool, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, fmt.Errorf("opening %s: %w", path, err)
	}

	defer unix.Close(fd) //nolint:errcheck // the result of the test does not depend on the close.

	var fs unix.Statfs_t

	err = unix.Fstatfs(fd, &fs)
	if err != nil {
		return false, fmt.Errorf("reading the mount of %s: %w", path, err)
	}

	return fs.Flags&unix.ST_RDONLY != 0, nil
}

// replaceSocket tries to take the file at path out of that path, in
// each way that the kernel has for it. It also tries to change the
// attributes of the file. A regular file with [spareSuffix] must be
// beside the path.
//
// The changes of the attributes keep the mode, the owner, and the
// group of the file. On a mount that is not read-only, they leave the
// file as it was. ReplaceSocket does not change the mode of a symbolic
// link, because the kernel changes the mode of the target of a link.
func replaceSocket(path string) (replaced, error) {
	var (
		got  replaced
		file unix.Stat_t
	)

	err := unix.Lstat(path, &file)
	if err != nil {
		return got, fmt.Errorf("reading the attributes of %s: %w", path, err)
	}

	if file.Mode&unix.S_IFMT != unix.S_IFLNK {
		got.chmod = unix.Chmod(path, file.Mode&permissionBits)
	}

	// An ID of -1 keeps the owner or the group.
	got.chown = unix.Lchown(path, -1, -1)
	got.unlink = unix.Unlink(path)
	got.renameAway = unix.Rename(path, path+".moved")
	got.renameOver = unix.Rename(path+spareSuffix, path)

	return got, nil
}

// bindOn binds a datagram socket of the workload on path, and it
// returns the error of the bind.
func bindOn(path string) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("creating a socket: %w", err)
	}

	defer unix.Close(fd) //nolint:errcheck // the result of the test does not depend on the close.

	return unix.Bind(fd, &unix.SockaddrUnix{Name: path}) //nolint:wrapcheck // the test compares the error.
}

// sendTo sends a datagram that names path to the socket on path, and
// it returns the error of the send.
func sendTo(path string) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("creating a socket: %w", err)
	}

	defer unix.Close(fd) //nolint:errcheck // the result of the test does not depend on the close.

	//nolint:wrapcheck // the test compares the error.
	return unix.Sendto(fd, []byte("to "+path), 0, &unix.SockaddrUnix{Name: path})
}

// connectTo connects a stream socket to the socket on path, and it
// returns the error of the connect.
func connectTo(path string) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("creating a socket: %w", err)
	}

	defer unix.Close(fd) //nolint:errcheck // the result of the test does not depend on the close.

	return unix.Connect(fd, &unix.SockaddrUnix{Name: path}) //nolint:wrapcheck // the test compares the error.
}
