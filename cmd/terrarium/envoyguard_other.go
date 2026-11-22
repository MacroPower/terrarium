//go:build !unix

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
)

// errEnvoyGuardUnsupported is the error of [checkEnvoyGuard] and
// [startEnvoyGuard] on every system that is not a Unix system. It wraps
// [errors.ErrUnsupported].
var errEnvoyGuardUnsupported = fmt.Errorf("the envoy guard does not run on %s: %w",
	runtime.GOOS, errors.ErrUnsupported)

// envoyGuard is the guard process that kills the Envoy of a proxy when
// the proxy dies without a shutdown. The guard process needs the
// process groups and the signals of a Unix system. On every other
// system, [checkEnvoyGuard] and [startEnvoyGuard] return an error, so
// no instance exists. The methods exist so that their callers compile
// for those systems.
type envoyGuard struct{}

// checkEnvoyGuard returns [errEnvoyGuardUnsupported], because a guard
// process runs only on a Unix system. [Proxy] calls it before it
// changes a file or starts a process, so a proxy on this system returns
// the error before that work.
func checkEnvoyGuard() error {
	return errEnvoyGuardUnsupported
}

// startEnvoyGuard returns [errEnvoyGuardUnsupported] and does not
// start a process. [checkEnvoyGuard] returns the same error first, so
// [Proxy] never calls startEnvoyGuard on this system.
func startEnvoyGuard(_ context.Context) (*envoyGuard, error) {
	return nil, errEnvoyGuardUnsupported
}

// procAttr returns nil, which leaves the process attributes of a
// command at their defaults.
func (*envoyGuard) procAttr() *syscall.SysProcAttr {
	return nil
}

// removeOnDeath returns [errEnvoyGuardUnsupported]. The file at path
// stays when the proxy dies.
func (*envoyGuard) removeOnDeath(_ string) error {
	return errEnvoyGuardUnsupported
}

// stop returns at once, because no guard process runs.
func (*envoyGuard) stop(_ context.Context) {}

// envoyGuardMain writes [errEnvoyGuardUnsupported] to stderr and exits
// with status 1. It does not return.
func envoyGuardMain() {
	fmt.Fprintf(os.Stderr, "terrarium %s: %v\n", envoyGuardCommand, errEnvoyGuardUnsupported)
	os.Exit(1)
}
