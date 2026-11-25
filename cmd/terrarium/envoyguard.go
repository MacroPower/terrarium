//go:build unix

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// envoyGuardReady is the text that the guard process writes to its
// stdout after it ignores the signals of [envoyGuardIgnoredSignals].
// [startEnvoyGuard] returns only after it has read that text.
const envoyGuardReady = "ready\n"

// envoyGuardPathEnd is the byte that ends each path that
// [envoyGuard.removeOnDeath] writes to the guard pipe. A file path
// cannot hold that byte.
const envoyGuardPathEnd = 0

// envoyGuardRemoveWait is the longest time that the guard process
// waits for the removal of its files before it kills its group. The
// removal of a local file takes far less. A file system that does not
// answer, such as a network mount, can hold a removal for longer.
const envoyGuardRemoveWait = time.Second

// envoyGuardIgnoredSignals are the signals that the guard process
// ignores. Go ends or stops a process on each of them by default. A Go
// program can ignore each of them when another process sends it.
//
// The guard process runs the terrarium binary, so it has the name of
// the proxy. A signal sent by that name, such as with
// `pkill -QUIT terrarium`, reaches the proxy and the guard process
// together. When such a signal kills the proxy, a guard process that
// the signal ended or stopped leaves Envoy behind. A guard process that
// ignores the signals also leaves the proxy to stop Envoy gracefully
// after a SIGTERM or a SIGINT.
//
// A fault of the guard process itself still ends it. Go does not let a
// program ignore a SIGSEGV, a SIGBUS, a SIGFPE, or a SIGILL that its
// own code raises.
var envoyGuardIgnoredSignals = []os.Signal{
	syscall.SIGHUP,
	syscall.SIGINT,
	syscall.SIGQUIT,
	syscall.SIGILL,
	syscall.SIGTRAP,
	syscall.SIGABRT,
	syscall.SIGBUS,
	syscall.SIGFPE,
	syscall.SIGSEGV,
	syscall.SIGSYS,
	syscall.SIGTERM,
	syscall.SIGTSTP,
	syscall.SIGTTIN,
	syscall.SIGTTOU,
}

// envoyGuard is a process that kills the Envoy of a proxy when the
// proxy dies without a shutdown. Before the kill, it removes the files
// that the proxy named to it, such as the ready file. [Proxy] starts
// one on the systems whose kernel has no parent-death signal.
//
// The guard process needs the process groups and the signals of a Unix
// system. On every other system, [checkEnvoyGuard] and
// [startEnvoyGuard] return an error that wraps [errors.ErrUnsupported],
// and no guard process runs.
//
// The guard process leads a process group of its own, and the proxy
// starts Envoy in that group with [envoyGuard.procAttr]. The guard
// process reads a pipe, and the proxy holds the one write end of that
// pipe. The kernel closes that end when the proxy dies, whichever
// signal or fault ends the proxy. The read of the guard process then
// ends, and the guard process sends SIGKILL to its group. See
// [envoyGuardMain] for the process.
//
// The proxy writes to the pipe the path of each file that must not
// outlive it, see [envoyGuard.removeOnDeath]. The guard process
// removes those files after its read ends and before it sends the
// signal, because the signal kills the guard process as well.
//
// The guard process runs before Envoy starts, so a proxy that dies at
// any moment leaves no Envoy behind. The guard process ignores the
// signals of [envoyGuardIgnoredSignals], so few signals end or stop
// the proxy and the guard process together. Those signals are SIGKILL,
// SIGSTOP, and the signals of one system, such as the SIGEMT of macOS.
// Each of them leaves Envoy running without a guard, and leaves the
// files of [envoyGuard.removeOnDeath] in place. So does each of them
// sent to the guard process alone, and so does a fault of the guard
// process.
//
// Start instances with [startEnvoyGuard], and stop them with
// [envoyGuard.stop].
type envoyGuard struct {
	cmd *exec.Cmd

	// The write end of the pipe that the guard process reads. Only
	// [envoyGuard.removeOnDeath] writes to it.
	pipe *os.File
}

// checkEnvoyGuard returns an error when a guard process cannot run on
// this system. It returns nil on each Unix system. [Proxy] calls it
// before it changes a file or starts a process.
func checkEnvoyGuard() error {
	return nil
}

// startEnvoyGuard starts a guard process and returns its
// [*envoyGuard]. The process runs the executable of the caller with
// the argument [envoyGuardCommand], so that executable must run
// [envoyGuardMain] for that argument.
//
// The function returns after the guard process has written
// [envoyGuardReady], so the guard process ignores the signals of
// [envoyGuardIgnoredSignals] before the caller starts Envoy. When the
// guard process exits or writes other text first, startEnvoyGuard
// kills it and returns an error.
//
// The guard process outlives ctx. The caller must stop it with
// [envoyGuard.stop]. The caller must also keep the returned
// [*envoyGuard] reachable until then. When the garbage collector
// frees it, the finalizer of the pipe closes the write end of the
// guard pipe. The guard process then kills its group.
func startEnvoyGuard(ctx context.Context) (*envoyGuard, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("finding the terrarium executable for the envoy guard: %w", err)
	}

	return startEnvoyGuardProcess(ctx, exe)
}

// startEnvoyGuardProcess starts the executable exe with the argument
// [envoyGuardCommand] as a guard process, as [startEnvoyGuard] does
// for the executable of the caller.
func startEnvoyGuardProcess(ctx context.Context, exe string) (*envoyGuard, error) {
	// Each end of both pipes closes on exec. No other child of the
	// proxy therefore holds the write end of the guard pipe open
	// after the proxy dies.
	r, w, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("creating the pipe of the envoy guard: %w", err)
	}

	readyR, readyW, err := os.Pipe()
	if err != nil {
		closePipeEnd(ctx, r, "read end of the envoy guard pipe")
		closePipeEnd(ctx, w, "write end of the envoy guard pipe")

		return nil, fmt.Errorf("creating the ready pipe of the envoy guard: %w", err)
	}

	// The guard process ends with its group, not with ctx. Its stdout
	// is the ready pipe and it has no stderr, so it never writes to a
	// terminal from its background process group.
	//
	//nolint:gosec // G204: the executable of this process.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), exe, envoyGuardCommand)
	cmd.Stdin = r
	cmd.Stdout = readyW
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	err = cmd.Start()

	// The guard process holds its own copies of these ends.
	closePipeEnd(ctx, r, "read end of the envoy guard pipe")
	closePipeEnd(ctx, readyW, "write end of the envoy guard ready pipe")

	if err != nil {
		closePipeEnd(ctx, readyR, "read end of the envoy guard ready pipe")
		closePipeEnd(ctx, w, "write end of the envoy guard pipe")

		return nil, fmt.Errorf("starting the envoy guard %s: %w", exe, err)
	}

	guard := &envoyGuard{cmd: cmd, pipe: w}

	// The read ends with an EOF when the guard process exits before
	// it writes.
	buf := make([]byte, len(envoyGuardReady))
	_, err = io.ReadFull(readyR, buf)

	closePipeEnd(ctx, readyR, "read end of the envoy guard ready pipe")

	if err == nil && string(buf) != envoyGuardReady {
		err = fmt.Errorf("unexpected output %q", buf)
	}

	if err != nil {
		guard.stop(ctx)

		return nil, fmt.Errorf("waiting for the envoy guard %s: %w", exe, err)
	}

	return guard, nil
}

// closePipeEnd closes the pipe end f, and logs the error of the close
// with the name of the pipe end name.
func closePipeEnd(ctx context.Context, f *os.File, name string) {
	err := f.Close()
	if err != nil {
		slog.DebugContext(ctx, "closing an envoy guard pipe end",
			slog.String("pipe", name),
			slog.Any("err", err),
		)
	}
}

// procAttr returns the process attributes that start a process in the
// process group of the guard. The guard kills each process of that
// group when the calling process dies, and [envoyGuard.stop] kills
// them as well.
//
// The group exists until [envoyGuard.stop] reaps the guard process,
// even after the guard process has died. A process that starts with
// these attributes after a SIGKILL or a fault of the guard process
// therefore starts without an error and runs without a guard.
func (g *envoyGuard) procAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pgid: g.cmd.Process.Pid}
}

// removeOnDeath names the file at path to the guard process. When the
// proxy dies without a shutdown, the guard process removes that file
// before it kills its group. The guard process removes the files in
// the order of the calls, and it waits at most [envoyGuardRemoveWait]
// for all of them together. It leaves the file when its removal
// returns an error, or when it has not removed the file by the end of
// that wait, for example because the removal of an earlier file did
// not end. The guard process leaves a directory at path in place, and
// it removes a symbolic link, not the target of the link.
//
// The guard process resolves a relative path against its working
// directory, which is the working directory of the proxy at the start
// of the guard.
//
// The method returns [errEnvoyGuardPath] for an empty path and for a
// path that holds a NUL byte. That byte ends each path on the guard
// pipe. The method also returns the error of the write to the pipe,
// for example after the guard process has died. After an error, the
// guard process does not remove the file.
func (g *envoyGuard) removeOnDeath(path string) error {
	if path == "" || strings.IndexByte(path, envoyGuardPathEnd) >= 0 {
		return fmt.Errorf("%w: %q", errEnvoyGuardPath, path)
	}

	_, err := g.pipe.Write(append([]byte(path), envoyGuardPathEnd))
	if err != nil {
		return fmt.Errorf("writing to the envoy guard pipe: %w", err)
	}

	return nil
}

// stop sends SIGKILL to each process in the group of the guard, and
// waits until the guard process has exited. A caller that wants a
// graceful stop of Envoy must therefore stop Envoy first.
//
// The signal kills the guard process before the pipe closes. A stop
// therefore leaves the files of [envoyGuard.removeOnDeath] in place,
// and the caller removes them itself.
//
// The signal comes from stop itself, so stop does not depend on the
// read of the guard process. The process ID of the guard names its
// group until stop has waited for the process. The signal therefore
// never reaches a process outside the group.
func (g *envoyGuard) stop(ctx context.Context) {
	err := syscall.Kill(-g.cmd.Process.Pid, syscall.SIGKILL)
	if err != nil && !errors.Is(err, syscall.ESRCH) {
		slog.WarnContext(ctx, "killing the process group of the envoy guard", slog.Any("err", err))
	}

	// Without the signal, the closed pipe still ends the read of the
	// guard process.
	closePipeEnd(ctx, g.pipe, "write end of the envoy guard pipe")

	// The wait reports the signal that killed the guard process.
	err = g.cmd.Wait()

	var exitErr *exec.ExitError

	if err != nil && !errors.As(err, &exitErr) {
		slog.DebugContext(ctx, "waiting for the envoy guard", slog.Any("err", err))
	}
}

// envoyGuardMain is the entrypoint of the guard process of an
// [envoyGuard]. It ignores the signals of [envoyGuardIgnoredSignals],
// writes [envoyGuardReady] to stdout, and reads stdin until the read
// ends. Then it removes the files whose paths it read, and sends
// SIGKILL to each process of its own process group, which includes
// itself. It does not return.
//
// The read ends when each write end of the pipe on stdin has closed.
// The process that started the guard holds the only write end, so the
// read ends when that process closes the pipe or dies. An error also
// ends the read, because a guard that cannot read the pipe cannot
// learn that the process died.
//
// The signal also kills the guard process, so the files go first. See
// [readEnvoyGuardPaths] for the paths and [removeEnvoyGuardFiles] for
// the removal, which delays the signal by at most
// [envoyGuardRemoveWait].
//
// The process must lead its process group, as the process of
// [startEnvoyGuard] does. For every other process, envoyGuardMain
// exits with status 1 and sends no signal. The check keeps the signal
// away from the group of a shell or a script that runs the command by
// hand.
func envoyGuardMain() {
	if syscall.Getpgrp() != os.Getpid() {
		fmt.Fprintf(os.Stderr, "terrarium %s: this process does not lead its process group\n",
			envoyGuardCommand)
		os.Exit(1)
	}

	signal.Ignore(envoyGuardIgnoredSignals...)

	// The process that started the guard starts no process in the
	// group until it has read this text. A guard that cannot write
	// it therefore exits without a signal.
	_, err := os.Stdout.WriteString(envoyGuardReady)
	if err != nil {
		fmt.Fprintf(os.Stderr, "terrarium %s: writing stdout: %v\n", envoyGuardCommand, err)
		os.Exit(1)
	}

	paths, err := readEnvoyGuardPaths(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "terrarium %s: reading stdin: %v\n", envoyGuardCommand, err)
	}

	removeEnvoyGuardFiles(paths, removeFile, envoyGuardRemoveWait)

	err = syscall.Kill(0, syscall.SIGKILL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "terrarium %s: killing the process group: %v\n", envoyGuardCommand, err)
	}

	// The signal has killed this process unless the kill returned an
	// error.
	os.Exit(1)
}

// readEnvoyGuardPaths reads r until the read ends, and returns the
// paths that r held. [envoyGuardPathEnd] ends each path. The function
// drops the bytes after the last [envoyGuardPathEnd], which are the
// start of a path that the writer did not finish.
//
// The error is nil when the read ends at the end of r. After another
// error, the function still returns the paths that it read before.
func readEnvoyGuardPaths(r io.Reader) ([]string, error) {
	var paths []string

	br := bufio.NewReader(r)

	for {
		path, err := br.ReadString(envoyGuardPathEnd)
		if errors.Is(err, io.EOF) {
			return paths, nil
		}

		if err != nil {
			return paths, fmt.Errorf("reading the paths of the envoy guard: %w", err)
		}

		paths = append(paths, path[:len(path)-1])
	}
}

// removeEnvoyGuardFiles calls remove for each path of paths and
// returns after the last call. It returns earlier when the calls take
// longer than wait. A file system that does not answer therefore
// cannot keep the guard process from the kill of its group.
func removeEnvoyGuardFiles(paths []string, remove func(path string) error, wait time.Duration) {
	done := make(chan struct{})

	go func() {
		defer close(done)

		for _, path := range paths {
			err := remove(path)
			if err != nil {
				fmt.Fprintf(os.Stderr, "terrarium %s: removing %s: %v\n", envoyGuardCommand, path, err)
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(wait):
		fmt.Fprintf(os.Stderr, "terrarium %s: removing the files took longer than %s\n", envoyGuardCommand, wait)
	}
}
