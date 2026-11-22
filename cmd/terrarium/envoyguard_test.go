package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// envoyGuardHelperDirEnv names the variable that makes
// [TestEnvoyGuardHelper] start a guard. Its value is the directory of
// the files that the helper writes.
const envoyGuardHelperDirEnv = "TERRARIUM_TEST_ENVOY_GUARD_HELPER_DIR"

// guardPIDFile is the name of the file that holds the process ID of
// the guard process of [TestEnvoyGuardHelper].
const guardPIDFile = "guard"

// guardRemovedFile is the name of the file that
// [TestEnvoyGuardHelper] names to its guard with
// [envoyGuard.removeOnDeath]. guardKeptFile is the name of the file
// that the helper creates beside it and does not name to the guard.
const (
	guardRemovedFile = "removed"
	guardKeptFile    = "kept"
)

// TestMain runs the guard process of an [envoyGuard] when the first
// argument of the test binary is [envoyGuardCommand], as the terrarium
// binary does. [startEnvoyGuard] starts the executable of its caller,
// which is the test binary in a test. Every other run executes the
// tests.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == envoyGuardCommand {
		envoyGuardMain()
	}

	os.Exit(m.Run())
}

// TestEnvoyGuardParentDeath checks that the guard kills the processes
// of its group when the process that started it dies without a stop of
// the guard. A helper process starts the guard and the stub envoy, and
// the test kills the helper with SIGKILL.
//
// The guard must also remove the file that the helper named to it with
// [envoyGuard.removeOnDeath], and only that file.
func TestEnvoyGuardParentDeath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	_, started, _ := stubEnvoyScript(dir)

	helper := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestEnvoyGuardHelper$")

	helper.Env = append(os.Environ(), envoyGuardHelperDirEnv+"="+dir)

	require.NoError(t, helper.Start())

	requireStubStarted(t, started)

	pid := stubPID(t, started)

	// The helper writes the file before it starts the stub.
	data, err := os.ReadFile(filepath.Join(dir, guardPIDFile))
	require.NoError(t, err)

	guardPID, err := strconv.Atoi(strings.TrimSpace(string(data)))
	require.NoError(t, err)

	// Both processes have exited unless the test failed, and the
	// error is then ESRCH.
	t.Cleanup(func() {
		syscall.Kill(pid, syscall.SIGKILL)      //nolint:errcheck,gosec // see comment above.
		syscall.Kill(guardPID, syscall.SIGKILL) //nolint:errcheck,gosec // see comment above.
	})

	pgid, err := syscall.Getpgid(pid)
	require.NoError(t, err)
	assert.Equal(t, guardPID, pgid, "the stub must run in the group of the guard")
	assert.NotEqual(t, syscall.Getpgrp(), pgid, "the guard must lead a group of its own")

	removed := filepath.Join(dir, guardRemovedFile)
	kept := filepath.Join(dir, guardKeptFile)

	// The helper creates both files before it starts the stub.
	require.FileExists(t, removed, "the guard must not remove the file while the helper runs")
	require.FileExists(t, kept)

	require.NoError(t, helper.Process.Signal(syscall.SIGKILL))

	err = helper.Wait()

	var exitErr *exec.ExitError

	require.ErrorAs(t, err, &exitErr)

	assert.Eventually(t, func() bool {
		return processEnded(pid)
	}, 5*time.Second, 10*time.Millisecond, "the guard must kill the stub")

	assert.Eventually(t, func() bool {
		return processEnded(guardPID)
	}, 5*time.Second, 10*time.Millisecond, "the guard must not outlive its group")

	// The guard removes the file before it sends the signal that ends
	// it.
	assert.NoFileExists(t, removed, "the guard must remove the file that the helper named to it")
	assert.FileExists(t, kept, "the guard must remove no other file")
}

// TestEnvoyGuardHelper starts a guard and the stub envoy in the group
// of that guard, and then waits for the stub. Before it starts the
// stub, it creates the files [guardRemovedFile] and [guardKeptFile],
// and names the first one to the guard.
// [TestEnvoyGuardParentDeath] starts it in a process of its own. It
// skips in every other run of the tests.
func TestEnvoyGuardHelper(t *testing.T) {
	t.Parallel()

	dir := os.Getenv(envoyGuardHelperDirEnv)
	if dir == "" {
		t.Skip("runs only in the helper process of another test")
	}

	guard, err := startEnvoyGuard(t.Context())
	require.NoError(t, err)

	// The helper never stops the guard. Without this call, the
	// garbage collector can close the write end of the guard pipe
	// before the test kills the helper.
	defer runtime.KeepAlive(guard)

	pid := strconv.Itoa(guard.cmd.Process.Pid)
	require.NoError(t, os.WriteFile(filepath.Join(dir, guardPIDFile), []byte(pid), 0o644))

	removed := filepath.Join(dir, guardRemovedFile)

	require.NoError(t, os.WriteFile(removed, nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, guardKeptFile), nil, 0o600))
	require.NoError(t, guard.removeOnDeath(removed))

	stub, _, _ := stubEnvoyScript(dir)
	path := filepath.Join(dir, envoyCommand)
	require.NoError(t, os.WriteFile(path, []byte(stub), 0o755))

	// The stub must outlive the context of this test, which ends
	// with the helper.
	cmd := exec.CommandContext(t.Context(), path)
	cmd.SysProcAttr = guard.procAttr()

	require.NoError(t, cmd.Start())

	// The test kills this process before the stub exits.
	require.Error(t, cmd.Wait())
}

// TestEnvoyGuardStop checks that [envoyGuard.stop] kills the processes
// in the group of the guard and reaps the guard process. It also
// checks that stop does not depend on the guard process, which cannot
// act after a SIGSTOP.
//
// A stop is not the death of the proxy, so the guard process must
// leave the file of [envoyGuard.removeOnDeath] in place.
func TestEnvoyGuardStop(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		// suspended sends SIGSTOP to the guard process before the
		// stop.
		suspended bool
	}{
		"guard process runs":      {},
		"guard process suspended": {suspended: true},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			guard, err := startEnvoyGuard(t.Context())
			require.NoError(t, err)

			stopped := false

			t.Cleanup(func() {
				if !stopped {
					guard.stop(t.Context())
				}
			})

			cmd := exec.CommandContext(t.Context(), "sleep", "60")
			cmd.SysProcAttr = guard.procAttr()

			require.NoError(t, cmd.Start())

			pgid, err := syscall.Getpgid(cmd.Process.Pid)
			require.NoError(t, err)
			assert.Equal(t, guard.cmd.Process.Pid, pgid, "the process must run in the group of the guard")

			file := filepath.Join(t.TempDir(), "file")

			require.NoError(t, os.WriteFile(file, nil, 0o600))
			require.NoError(t, guard.removeOnDeath(file))

			if tc.suspended {
				require.NoError(t, guard.cmd.Process.Signal(syscall.SIGSTOP))
			}

			guard.stop(t.Context())

			stopped = true

			require.NotNil(t, guard.cmd.ProcessState, "stop must wait for the guard process")
			assert.Equal(t, syscall.SIGKILL, endingSignalOf(t, guard.cmd.ProcessState.Sys()))

			err = cmd.Wait()

			var exitErr *exec.ExitError

			require.ErrorAs(t, err, &exitErr)
			assert.Equal(t, syscall.SIGKILL, endingSignalOf(t, exitErr.Sys()))

			assert.FileExists(t, file, "a stop must leave the file in place")
		})
	}
}

// TestEnvoyGuardRemovesFiles checks that the guard process removes the
// files of [envoyGuard.removeOnDeath] when its pipe closes, as the
// pipe does when the proxy dies. The guard process must go on after a
// path that it cannot remove. It must leave each directory, the target
// of a symbolic link, and each file that the test did not name to it
// in place.
func TestEnvoyGuardRemovesFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	missing := filepath.Join(dir, "missing")
	subdir := filepath.Join(dir, "dir")
	link := filepath.Join(dir, "link")
	target := filepath.Join(dir, "target")
	file := filepath.Join(dir, "file")
	other := filepath.Join(dir, "other")

	require.NoError(t, os.Mkdir(subdir, 0o755))
	require.NoError(t, os.WriteFile(target, nil, 0o600))
	require.NoError(t, os.Symlink(target, link))
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	require.NoError(t, os.WriteFile(other, nil, 0o600))

	guard, err := startEnvoyGuard(t.Context())
	require.NoError(t, err)

	stopped := false

	t.Cleanup(func() {
		if !stopped {
			guard.stop(t.Context())
		}
	})

	for _, path := range []string{missing, subdir, link, file} {
		require.NoError(t, guard.removeOnDeath(path))
	}

	// The wait below reaps the guard process, so the cleanup must not
	// stop the guard.
	stopped = true

	require.NoError(t, guard.pipe.Close())
	requireEnvoyGuardKilled(t, guard)

	// The guard process removes the files before it sends the signal
	// that ends it.
	assert.NoFileExists(t, file)

	_, err = os.Lstat(link)
	require.ErrorIs(t, err, fs.ErrNotExist, "the guard must remove the symbolic link")

	assert.FileExists(t, target)
	assert.DirExists(t, subdir)
	assert.FileExists(t, other)
}

// requireEnvoyGuardKilled waits until the guard process of guard has
// ended, and checks that SIGKILL ended it. The guard process sends
// that signal to its group after the read of its pipe ends.
func requireEnvoyGuardKilled(t *testing.T, guard *envoyGuard) {
	t.Helper()

	waited := make(chan error, 1)

	go func() { waited <- guard.cmd.Wait() }()

	select {
	case err := <-waited:
		var exitErr *exec.ExitError

		require.ErrorAs(t, err, &exitErr)
		assert.Equal(t, syscall.SIGKILL, endingSignalOf(t, exitErr.Sys()))

	case <-time.After(5 * time.Second):
		// The error is ESRCH when the group has ended.
		syscall.Kill(-guard.cmd.Process.Pid, syscall.SIGKILL) //nolint:errcheck,gosec // see comment above.
		require.FailNow(t, "the guard must kill its group after the pipe closes")
	}
}

// TestEnvoyGuardRemoveOnDeath checks the bytes that
// [envoyGuard.removeOnDeath] writes to the guard pipe, and the paths
// that it refuses. A pipe of the test stands for the guard pipe.
func TestEnvoyGuardRemoveOnDeath(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		path string
		// want holds the bytes that the call must write to the pipe.
		want string
		err  error
	}{
		"absolute path": {
			path: "/run/terrarium/ready",
			want: "/run/terrarium/ready\x00",
		},
		"relative path with a space and a newline": {
			path: "ready file\n",
			want: "ready file\n\x00",
		},
		"empty path": {
			err: errEnvoyGuardPath,
		},
		"path with a NUL byte": {
			path: "/run/ready\x00/run/other",
			err:  errEnvoyGuardPath,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r, w, err := os.Pipe()
			require.NoError(t, err)

			t.Cleanup(func() {
				assert.NoError(t, r.Close())
			})

			guard := &envoyGuard{pipe: w}

			err = guard.removeOnDeath(tc.path)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}

			require.NoError(t, w.Close())

			got, err := io.ReadAll(r)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(got))
		})
	}
}

// TestEnvoyGuardRemoveOnDeathWriteError checks that
// [envoyGuard.removeOnDeath] returns the error of its write. The read
// end of the pipe of the test has closed, see [brokenPipe]. The death
// of the guard process closes the read end of the guard pipe too.
func TestEnvoyGuardRemoveOnDeathWriteError(t *testing.T) {
	t.Parallel()

	guard := &envoyGuard{pipe: brokenPipe(t)}

	err := guard.removeOnDeath("/run/terrarium/ready")
	require.ErrorIs(t, err, syscall.EPIPE)
	assert.Contains(t, err.Error(), "writing to the envoy guard pipe")
}

// brokenPipe returns the write end of a pipe after every process has
// closed the read end. Each write to the returned file fails with
// [syscall.EPIPE]. The file closes when the test ends.
//
// The function closes the read end, but a child process of another
// test can hold a copy of it for a moment. A child process inherits
// the open descriptors of its parent and closes them only when it
// executes its own program. A child that starts between the creation
// of the pipe and the close of the read end therefore holds a copy of
// the read end. A write to the pipe succeeds until the child closes
// the copy.
//
// brokenPipe returns only after a write of its own has failed with
// [syscall.EPIPE]. After that write, every process has closed the
// read end, and a child that starts later does not inherit it.
func brokenPipe(t *testing.T) *os.File {
	t.Helper()

	r, w, err := os.Pipe()
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, w.Close())
	})

	require.NoError(t, r.Close())

	require.Eventually(t, func() bool {
		_, err := w.Write([]byte{0})

		return errors.Is(err, syscall.EPIPE)
	}, 5*time.Second, 10*time.Millisecond, "each process must close its copy of the read end")

	return w
}

// TestReadEnvoyGuardPaths checks the paths that [readEnvoyGuardPaths]
// returns for the bytes of the guard pipe. A proxy that dies during a
// write leaves a path without its end. The guard must not remove the
// file at such a part of a path.
func TestReadEnvoyGuardPaths(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		input string
		want  []string
	}{
		"no bytes": {},
		"one path": {
			input: "/run/ready\x00",
			want:  []string{"/run/ready"},
		},
		"two paths": {
			input: "/run/ready\x00/run/accesslog.sock\x00",
			want:  []string{"/run/ready", "/run/accesslog.sock"},
		},
		"path with a space and a newline": {
			input: "ready file\n\x00",
			want:  []string{"ready file\n"},
		},
		"last path without its end": {
			input: "/run/ready\x00/run/access",
			want:  []string{"/run/ready"},
		},
		"only a path without its end": {
			input: "/run/ready",
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// The reader returns one byte for each read, as a pipe
			// can return a part of a path.
			got, err := readEnvoyGuardPaths(iotest.OneByteReader(strings.NewReader(tc.input)))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestReadEnvoyGuardPathsReadError checks that [readEnvoyGuardPaths]
// returns the error that ends its read, and the paths that it read
// before that error. The guard process removes those files and kills
// its group after an error as well.
func TestReadEnvoyGuardPathsReadError(t *testing.T) {
	t.Parallel()

	r := io.MultiReader(strings.NewReader("/run/ready\x00/run/access"), iotest.ErrReader(io.ErrClosedPipe))

	got, err := readEnvoyGuardPaths(r)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	assert.Equal(t, []string{"/run/ready"}, got)
}

// TestRemoveEnvoyGuardFiles checks that [removeEnvoyGuardFiles] calls
// its function for each path in order, also after a call that returns
// an error.
func TestRemoveEnvoyGuardFiles(t *testing.T) {
	t.Parallel()

	var got []string

	removeEnvoyGuardFiles([]string{"first", "failing", "last"}, func(path string) error {
		got = append(got, path)

		if path == "failing" {
			return fs.ErrPermission
		}

		return nil
	}, time.Minute)

	assert.Equal(t, []string{"first", "failing", "last"}, got)
}

// TestRemoveEnvoyGuardFilesWait checks that [removeEnvoyGuardFiles]
// returns after its wait when a removal does not return. The guard
// process then still kills its group.
func TestRemoveEnvoyGuardFilesWait(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})

	// The removal that the call left behind ends here.
	t.Cleanup(func() { close(release) })

	returned := make(chan struct{})

	go func() {
		defer close(returned)

		removeEnvoyGuardFiles([]string{"blocked"}, func(string) error {
			<-release

			return nil
		}, 10*time.Millisecond)
	}()

	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the call must return after its wait")
	}
}

// endingSignalOf returns the signal that ended the process with the
// wait status sys. It returns 0 for a process that exited by itself.
func endingSignalOf(t *testing.T, sys any) syscall.Signal {
	t.Helper()

	status, ok := sys.(syscall.WaitStatus)
	require.True(t, ok)

	if !status.Signaled() {
		return 0
	}

	return status.Signal()
}

// TestEnvoyGuardMainNotLeader checks that [envoyGuardMain] sends no
// signal from a process that does not lead its process group. A shell
// leads a new group and runs the guard as a second process of that
// group, with an empty stdin. A guard that sends its signal kills the
// shell as well.
func TestEnvoyGuardMainNotLeader(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	//nolint:gosec // G204: the test binary.
	cmd := exec.CommandContext(t.Context(),
		"/bin/sh", "-c", `"$0" "$1" </dev/null; echo "status=$?"`, os.Args[0], envoyGuardCommand)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	require.NoError(t, cmd.Run(), "the guard must not kill the shell")

	assert.Equal(t, "status=1\n", stdout.String())
	assert.Contains(t, stderr.String(), "does not lead its process group")
}

// TestEnvoyGuardIgnoredSignals checks that the guard process survives
// each signal of [envoyGuardIgnoredSignals] and still kills its group
// when the pipe closes. A signal sent by the name of the process
// reaches the proxy and the guard process together. A guard process
// that died from it left Envoy behind.
func TestEnvoyGuardIgnoredSignals(t *testing.T) {
	t.Parallel()

	guard, err := startEnvoyGuard(t.Context())
	require.NoError(t, err)

	stopped := false

	t.Cleanup(func() {
		if !stopped {
			guard.stop(t.Context())
		}
	})

	cmd := exec.CommandContext(t.Context(), "sleep", "60")
	cmd.SysProcAttr = guard.procAttr()

	require.NoError(t, cmd.Start())

	for _, sig := range envoyGuardIgnoredSignals {
		require.NoError(t, guard.cmd.Process.Signal(sig), "sending %v", sig)
	}

	assert.Never(t, func() bool {
		return processEnded(guard.cmd.Process.Pid) || processEnded(cmd.Process.Pid)
	}, 250*time.Millisecond, 10*time.Millisecond, "the signals must not end the guard or its group")

	// The guard process kills its group, and itself, when the read
	// of the pipe ends. The waits below reap both processes, so the
	// cleanup must not stop the guard.
	stopped = true

	require.NoError(t, guard.pipe.Close())

	waited := make(chan error, 2)

	go func() { waited <- cmd.Wait() }()
	go func() { waited <- guard.cmd.Wait() }()

	for range 2 {
		select {
		case err := <-waited:
			var exitErr *exec.ExitError

			require.ErrorAs(t, err, &exitErr)
			assert.Equal(t, syscall.SIGKILL, endingSignalOf(t, exitErr.Sys()))

		case <-time.After(5 * time.Second):
			// The error is ESRCH when the group has ended.
			syscall.Kill(-guard.cmd.Process.Pid, syscall.SIGKILL) //nolint:errcheck,gosec // see comment above.
			require.FailNow(t, "the guard must kill its group after the pipe closes")
		}
	}
}

// TestStartEnvoyGuardNotReady checks that [startEnvoyGuardProcess]
// returns an error when the guard process exits or writes other text
// before [envoyGuardReady]. A shell script stands in for the guard.
// Before it writes, it starts a `sleep` in its group and writes the
// process ID of that `sleep` to a file. The `sleep` does not hold the
// ready pipe. The call must kill the group, so the `sleep` must end,
// and the call must reap the script, so the call must return.
func TestStartEnvoyGuardNotReady(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		// output is the text that the script writes to its stdout.
		output string
		// exits makes the script exit after it writes output. Without
		// it, the script waits for the `sleep`.
		exits bool
		err   error
	}{
		"exits before ready": {
			exits: true,
			err:   io.EOF,
		},
		"exits after part of ready": {
			output: "rea",
			exits:  true,
			err:    io.ErrUnexpectedEOF,
		},
		"writes other text": {
			output: "other\n",
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			pidFile := filepath.Join(dir, "sleep")

			end := "wait"
			if tc.exits {
				end = "exit 1"
			}

			script := "#!/bin/sh\n" +
				"sleep 60 >/dev/null &\n" +
				"echo $! > '" + pidFile + "'\n" +
				"printf '%s' '" + tc.output + "'\n" +
				end + "\n"

			exe := filepath.Join(dir, "guard")
			require.NoError(t, os.WriteFile(exe, []byte(script), 0o755))

			var (
				guard *envoyGuard
				err   error
			)

			// A child that another test starts during the write of
			// the script can hold the script open for writing for a
			// moment. See [startEnvoyWhenFree].
			for pause := busyStartPause; ; pause *= 2 {
				guard, err = startEnvoyGuardProcess(t.Context(), exe)
				if !errors.Is(err, syscall.ETXTBSY) || pause > time.Second {
					break
				}

				time.Sleep(pause)
			}

			// Without a start, the script writes no file.
			require.NotErrorIs(t, err, syscall.ETXTBSY)

			data, readErr := os.ReadFile(pidFile)
			require.NoError(t, readErr)

			pid, convErr := strconv.Atoi(strings.TrimSpace(string(data)))
			require.NoError(t, convErr)

			// The error is ESRCH when the call killed the group.
			t.Cleanup(func() {
				syscall.Kill(pid, syscall.SIGKILL) //nolint:errcheck,gosec // see comment above.
			})

			require.Error(t, err)
			assert.Nil(t, guard)
			assert.Contains(t, err.Error(), "waiting for the envoy guard")

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			} else {
				assert.Contains(t, err.Error(), "unexpected output")
			}

			assert.Eventually(t, func() bool {
				return processEnded(pid)
			}, 5*time.Second, 10*time.Millisecond, "the call must kill the group of the guard")
		})
	}
}

// TestStartEnvoyGuardNoStart checks that [startEnvoyGuardProcess]
// returns an error that wraps the cause when the guard process does
// not start.
func TestStartEnvoyGuardNoStart(t *testing.T) {
	t.Parallel()

	exe := filepath.Join(t.TempDir(), "missing")

	guard, err := startEnvoyGuardProcess(t.Context(), exe)
	require.ErrorIs(t, err, fs.ErrNotExist)
	assert.Contains(t, err.Error(), "starting the envoy guard")
	assert.Nil(t, guard)
}
