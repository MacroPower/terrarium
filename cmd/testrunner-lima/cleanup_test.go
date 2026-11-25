package main

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeVMName is the VM name of each driver that [newFakeVM] returns.
const fakeVMName = "fake"

// fakeCommand is one limactl command that a driver created for a
// [fakeVM].
type fakeCommand struct {
	// deadline is the deadline of the context of the command.
	deadline time.Time

	// ctxErr is the error of the context of the command at the time
	// that the driver created the command. A command with an error
	// here does not start.
	ctxErr error

	// args holds the arguments of limactl, with a space between them.
	args string
}

// fakeVM stands in for limactl and the Lima VM. It records each
// limactl command of its driver, and it answers each command with the
// line "active". [driver.restartDaemon] reads that line as the state
// of the terrarium unit.
//
// Create instances with [newFakeVM].
type fakeVM struct {
	commands []fakeCommand
	mu       sync.Mutex
}

// newFakeVM creates a new [fakeVM] and a driver that runs its limactl
// commands against it.
func newFakeVM() (*fakeVM, *driver) {
	vm := &fakeVM{}

	return vm, &driver{vmName: fakeVMName, ip: "192.0.2.1", command: vm.command}
}

func (vm *fakeVM) command(ctx context.Context, args ...string) *exec.Cmd {
	deadline, _ := ctx.Deadline()

	vm.mu.Lock()
	defer vm.mu.Unlock()

	vm.commands = append(vm.commands, fakeCommand{
		deadline: deadline,
		ctxErr:   ctx.Err(),
		args:     strings.Join(args, " "),
	})

	return exec.CommandContext(ctx, "echo", "active")
}

// recorded returns the commands that the driver created so far.
func (vm *fakeVM) recorded() []fakeCommand {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	return append([]fakeCommand(nil), vm.commands...)
}

// find returns the command that ran args in the VM.
func (vm *fakeVM) find(t *testing.T, args string) fakeCommand {
	t.Helper()

	want := "shell " + fakeVMName + " -- " + args

	for _, cmd := range vm.recorded() {
		if cmd.args == want {
			return cmd
		}
	}

	require.Failf(t, "command not found", "the driver did not run %q", args)

	return fakeCommand{}
}

//nolint:tparallel // the subtest must end before the checks.
func TestOnCleanupContextOutlivesTest(t *testing.T) {
	t.Parallel()

	var (
		ran        bool
		ended      time.Time
		deadline   time.Time
		testErr    error
		cleanupErr error
	)

	t.Run("case", func(t *testing.T) { //nolint:paralleltest // the subtest must end before the checks.
		testCtx := t.Context()

		onCleanup(t, func(ctx context.Context) {
			ran = true
			testErr = testCtx.Err()
			cleanupErr = ctx.Err()
			deadline, _ = ctx.Deadline()
		})

		ended = time.Now()
	})

	require.True(t, ran, "the cleanup function did not run")
	require.ErrorIs(t, testErr, context.Canceled, "the context of the test is canceled before its cleanup")
	require.NoError(t, cleanupErr, "the context of the cleanup function")
	assert.False(t, deadline.Before(ended.Add(cleanupTimeout)),
		"the cleanup function gets the whole of cleanupTimeout after the test ended")
}

//nolint:tparallel // the subtest must end before the checks.
func TestRemoveContainerOnCleanup(t *testing.T) {
	t.Parallel()

	vm, d := newFakeVM()

	t.Run("case", func(t *testing.T) { //nolint:paralleltest // the subtest must end before the checks.
		d.removeContainerOnCleanup(t, "bridge-svc")

		assert.Empty(t, vm.recorded(), "the container must stay until the test ends")
	})

	cmd := vm.find(t, "sudo nerdctl rm -f bridge-svc")
	require.NoError(t, cmd.ctxErr, "the context of the removal")
}

func TestBridgeVerifyHooksRemoveContainer(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// container is the container that the verify hook starts.
		container string
	}{
		"vm-container-bridge-external": {
			container: "bridge-svc",
		},
		"vm-container-bridge-external-beside-fqdn": {
			container: "bridge-svc",
		},
		"vm-container-bridge-external-fqdn": {
			container: "bridge-svc-fqdn",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			i := slices.IndexFunc(vmTests, func(c vmTest) bool { return c.name == name })
			require.NotEqual(t, -1, i, "vmTests has no case %q", name)

			verify := vmTests[i].verify
			require.NotNil(t, verify, "the case %q has no verify hook", name)

			vm, d := newFakeVM()

			var (
				ended    time.Time
				endCount int
			)

			t.Run("case", func(t *testing.T) { //nolint:paralleltest // the subtest must end before the checks.
				// The hook flushes the routes of the network after it
				// registers the removal of its container. The first
				// flush ends the test, as a failure of a later step
				// does. SkipNow ends the test with runtime.Goexit, as
				// FailNow does, but it does not fail the parent test.
				d.command = func(ctx context.Context, args ...string) *exec.Cmd {
					if ended.IsZero() && strings.Contains(strings.Join(args, " "), "ip route flush") {
						endCount = len(vm.recorded())
						ended = time.Now()

						t.SkipNow()
					}

					return vm.command(ctx, args...)
				}

				// runVMTest cancels the context of the hook when it
				// returns, which is before the cleanup functions run.
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				verify(ctx, t, d)
			})

			require.False(t, ended.IsZero(), "the verify hook did not flush the routes")

			cmds := vm.recorded()[endCount:]
			want := "shell " + fakeVMName + " -- sudo nerdctl rm -f " + tc.container

			require.Len(t, cmds, 1, "the cleanup functions run one command after the case ended")
			assert.Equal(t, want, cmds[0].args)
			require.NoError(t, cmds[0].ctxErr, "the context of the removal")
			assert.False(t, cmds[0].deadline.Before(ended.Add(cleanupTimeout)),
				"the removal gets the whole of cleanupTimeout after the case ended")
		})
	}
}

// caseStep names a hook of a VM case.
type caseStep int

const (
	// stepNone names no hook.
	stepNone caseStep = iota

	// stepSetup names the setup hook.
	stepSetup

	// stepVerify names the verify hook.
	stepVerify
)

func TestRunVMTestTeardown(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// end is the hook that ends the test. With stepNone, every
		// hook returns.
		end caseStep
	}{
		"every hook returns": {
			end: stepNone,
		},
		"setup hook ends the test": {
			end: stepSetup,
		},
		"verify hook ends the test": {
			end: stepVerify,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			vm, d := newFakeVM()

			var (
				ran        bool
				ended      time.Time
				deadline   time.Time
				caseCtxErr func() error
				caseErr    error
				setupCount int
				endCount   int
			)

			t.Run("case", func(t *testing.T) { //nolint:paralleltest // the subtest must end before the checks.
				// endIn records the end of the hook step, and it ends
				// the test when tc.end names that hook. SkipNow ends
				// the test as FailNow does, with runtime.Goexit, but
				// it does not fail the parent test.
				endIn := func(step caseStep) {
					endCount = len(vm.recorded())
					ended = time.Now()

					if tc.end == step {
						t.SkipNow()
					}
				}

				runVMTest(t, d, vmTest{
					name: "case",
					// The container service and the remote service make
					// runVMTest register the cleanup functions that stop
					// the containers and remove the remote host.
					containerServices: []serviceSpec{nginxService("target-c", defaultNginxConf)},
					services:          []serviceSpec{remoteNginxService("target-r", defaultNginxConf)},
					setup: func(ctx context.Context, _ *driver) error {
						caseCtxErr = ctx.Err
						setupCount = len(vm.recorded())

						endIn(stepSetup)

						return nil
					},
					verify: func(context.Context, *testing.T, *driver) {
						endIn(stepVerify)
					},
					teardown: func(ctx context.Context, d *driver) error {
						ran = true
						caseErr = caseCtxErr()
						deadline, _ = ctx.Deadline()

						_, err := d.shell(ctx, "teardown")

						return err
					},
				})
			})

			require.True(t, ran, "the teardown hook did not run")
			require.ErrorIs(t, caseErr, context.Canceled, "the teardown hook runs after the case ended")
			assert.False(t, deadline.Before(ended.Add(cleanupTimeout)),
				"the teardown hook gets the whole of cleanupTimeout after the case ended")

			cmds := vm.recorded()

			if tc.end != stepSetup {
				require.Greater(t, endCount, setupCount, "the daemon restarts between the hooks")
			}

			require.Greater(t, len(cmds), endCount, "the cleanup functions run commands")

			// The verify hook of the case registers no cleanup function,
			// so the teardown hook runs before every other cleanup
			// function. The logs and the services of the case are still
			// there for it.
			assert.Equal(t, vm.find(t, "teardown"), cmds[endCount])

			// Each cleanup function of runVMTest runs after the case
			// ended, also those that only some cases register.
			for _, args := range []string{
				"sudo systemctl reload dnsmasq",
				"sudo pkill -KILL nginx",
				"sudo sh -c nerdctl rm -f $(nerdctl ps -aq) 2>/dev/null || true",
				"sudo sh " + remoteHostScriptPath + " down",
			} {
				want := "shell " + fakeVMName + " -- " + args
				assert.True(t, slices.ContainsFunc(cmds[endCount:], func(cmd fakeCommand) bool {
					return cmd.args == want
				}), "the cleanup functions did not run %q after the case ended", args)
			}

			for _, cmd := range cmds[endCount:] {
				require.NoError(t, cmd.ctxErr, "the context of the cleanup command %q", cmd.args)
				assert.False(t, cmd.deadline.Before(ended.Add(cleanupTimeout)),
					"the cleanup command %q gets the whole of cleanupTimeout after the case ended", cmd.args)
			}
		})
	}
}
