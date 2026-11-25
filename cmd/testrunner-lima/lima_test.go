package main

import (
	"context"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// setupTimeout limits the build+copy+discover phase of [setupVM].
	setupTimeout = 2 * time.Minute

	// perTestTimeout limits each individual test case.
	perTestTimeout = 1 * time.Minute

	// resetTimeout limits the post-suite VM reset operation.
	resetTimeout = 1 * time.Minute
)

func TestVM(t *testing.T) { //nolint:paralleltest // sequential: shared VM, shared daemon
	// Tests run sequentially against a single shared VM: each test
	// writes its own config, restarts the daemon, and runs assertions.
	// Parallel execution would cause config and daemon conflicts.
	d := setupVM(t)

	// Post-suite cleanup resets the VM to a known-good state so that
	// subsequent lima:rebuild runs succeed without manual intervention.
	t.Cleanup(func() {
		//nolint:usetesting // Cleanup must outlive expired test context.
		ctx, cancel := context.WithTimeout(context.Background(), resetTimeout)
		defer cancel()

		resetVM(ctx, d)
	})

	for i := range vmTests { //nolint:paralleltest // sequential: shared VM
		tc := vmTests[i]
		t.Run(tc.name, func(t *testing.T) {
			runVMTest(t, d, tc)
		})
	}
}

// setupVM prepares the Lima VM that the LIMA_VM environment variable
// names, or the VM terrarium without the variable, and returns its
// driver. It builds the testrunner for linux, copies it into the VM
// with the test CA, and finds the address of the VM. [TestVM] calls
// it, so the other tests of the package run without a VM.
func setupVM(t *testing.T) *driver {
	t.Helper()

	vmName := os.Getenv("LIMA_VM")
	if vmName == "" {
		vmName = "terrarium"
	}

	ctx, cancel := context.WithTimeout(t.Context(), setupTimeout)
	defer cancel()

	d := newDriver(vmName)

	// Build and deploy testrunner.
	t.Log("Building testrunner for linux...")

	binPath, err := buildTestrunner(ctx)
	require.NoError(t, err, "building testrunner")

	t.Log("Copying testrunner to VM...")

	err = d.copyFile(ctx, binPath, "/usr/local/bin/testrunner")

	rmErr := os.Remove(binPath)
	if rmErr != nil {
		slog.DebugContext(ctx, "removing temp binary", slog.String("error", rmErr.Error()))
	}

	require.NoError(t, err, "copying testrunner to VM")

	_, err = d.shell(ctx, "sudo", "chmod", "+x", "/usr/local/bin/testrunner")
	require.NoError(t, err, "chmod testrunner")

	// Install test CA cert and key for nginx cert signing.
	err = d.writeTestCACert(ctx)
	require.NoError(t, err, "writing test CA cert")

	err = d.writeFile(ctx, "/tmp/test-ca-key.pem", testCAKey)
	require.NoError(t, err, "writing test CA key")

	// Discover VM IP.
	d.ip, err = d.vmIP(ctx)
	require.NoError(t, err, "discovering VM IP")

	t.Logf("VM IP: %s", d.ip)

	return d
}

// resetVM restores the VM to a clean state after the full test suite.
// This ensures lima:rebuild works without manual intervention: the
// stale mutable config is removed (so the NixOS default is seeded on
// next daemon start), nftables tables are reloaded, and the daemon is
// restarted with the default config.
func resetVM(ctx context.Context, d *driver) {
	d.stopAllServices(ctx)
	d.stopContainerServices(ctx)
	d.cleanupDNS(ctx)

	// Remove the test-written mutable config so the seed script
	// copies the NixOS-managed default on next daemon start.
	_, err := d.shell(ctx, "sudo", "rm", "-f", "/var/lib/terrarium/config.yaml")
	if err != nil {
		slog.WarnContext(ctx, "removing mutable config", slog.String("error", err.Error()))
	}

	// Reload nftables to restore guard and boot-time tables.
	_, err = d.shell(ctx, "sudo", "systemctl", "reload", "nftables")
	if err != nil {
		slog.WarnContext(ctx, "reloading nftables", slog.String("error", err.Error()))
	}

	// Restart the daemon with the default config so it is in a
	// known-good state for lima:rebuild.
	_, err = d.shell(ctx, "sudo", "rm", "-rf", "/var/lib/terrarium/terrarium")
	if err != nil {
		slog.WarnContext(ctx, "removing generated configs", slog.String("error", err.Error()))
	}

	_, err = d.shell(ctx, "sudo", "systemctl", "restart", "terrarium")
	if err != nil {
		slog.WarnContext(ctx, "restarting terrarium", slog.String("error", err.Error()))
	}
}

// runVMTest runs the lifecycle of tc against the VM of d. It
// registers each cleanup function before the step that the function
// undoes. So the function also runs when that step, or a later step,
// ends the test.
func runVMTest(t *testing.T, d *driver, tc vmTest) {
	t.Helper()

	hasContainers := len(tc.containerServices) > 0 || len(tc.containerAssertions) > 0

	// Per-test timeout for the main flow (service setup, config
	// write, daemon restart, assertions, verify hook). The deferred
	// cancel runs before the cleanup functions of the test, so each
	// of them gets a context of its own from onCleanup.
	ctx, cancel := context.WithTimeout(t.Context(), perTestTimeout)
	defer cancel()

	// Kill any stale services from a previous test before starting
	// new ones. Cleanup runs between tests but a bind failure race
	// can leave a previous test's nginx occupying ports that the
	// current test needs with a different config.
	d.stopAllServices(ctx)

	// Start container services first (they need time to start).
	if hasContainers {
		onCleanup(t, d.stopContainerServices)
	}

	for _, svc := range tc.containerServices {
		err := d.startContainerService(ctx, svc)
		require.NoError(t, err, "starting container service %s", svc.hostname)
	}

	// Build the remote host before its services start. The cleanup
	// removes it after the cleanup of the services stops them.
	if hasRemoteService(tc.services) {
		onCleanup(t, d.stopRemoteHost)

		err := d.startRemoteHost(ctx)
		require.NoError(t, err, "starting the remote host")
	}

	// Set up merged DNS entries for both VM and container services.
	onCleanup(t, d.cleanupDNS)

	err := d.setupContainerDNS(ctx, tc.services, tc.containerServices)
	require.NoError(t, err, "setting up DNS")

	onCleanup(t, d.stopAllServices)

	for _, svc := range tc.services {
		err := d.startService(ctx, svc)
		require.NoError(t, err, "starting service %s", svc.hostname)
	}

	// Collect logs on failure. The cleanup functions run last
	// registered first, so this one runs before the services stop.
	onCleanup(t, func(cleanupCtx context.Context) {
		if t.Failed() {
			t.Log(d.tailLogs(cleanupCtx))
		}
	})

	// Write config and restart daemon.
	err = d.writeConfig(ctx, tc.config)
	require.NoError(t, err, "writing config")

	// Register the teardown hook before the setup hook runs, so that
	// it also runs when the setup hook or a later step ends the test.
	// It runs before the other cleanup functions of runVMTest, so
	// before the log collection and before the services stop. The
	// cleanup functions that the verify hook registers run before it.
	if tc.teardown != nil {
		onCleanup(t, func(cleanupCtx context.Context) {
			err := tc.teardown(cleanupCtx, d)
			assert.NoError(t, err, "custom teardown")
		})
	}

	// Run custom setup if provided.
	if tc.setup != nil {
		err = tc.setup(ctx, d)
		require.NoError(t, err, "custom setup")
	}

	err = d.restartDaemon(ctx)
	require.NoError(t, err, "restarting daemon")

	// Merge container assertions into the VM assertion spec so they
	// run through the testrunner as UID 1000. Container assertions
	// cannot use bridge-networked containers or direct VM commands
	// because Linux NAT REDIRECT does not re-route traffic destined
	// for bridge subnet IPs (br_netfilter limitation).
	merged := tc
	merged.assertions = append(merged.assertions, tc.containerAssertions...)

	// Run all assertions via testrunner subprocess.
	runVMAssertions(ctx, t, d, merged)

	// Run custom verify if provided.
	if tc.verify != nil {
		tc.verify(ctx, t, d)
	}
}

func runVMAssertions(ctx context.Context, t *testing.T, d *driver, tc vmTest) {
	t.Helper()

	if len(tc.assertions) == 0 && len(tc.rootAssertions) == 0 {
		return
	}

	spec := daemonSpec{
		DaemonMode:     true,
		Assertions:     tc.assertions,
		RootAssertions: tc.rootAssertions,
		Debug:          os.Getenv("TERRARIUM_DEBUG") == "1",
	}

	err := d.writeSpec(ctx, spec)
	require.NoError(t, err, "writing spec")

	exitCode, output, err := d.runTestrunner(ctx)
	require.NoError(t, err, "running testrunner")

	t.Log(output)

	switch exitCode {
	case 0:
		// All assertions passed.
	case 1:
		t.Error("testrunner assertion failures")
	default:
		t.Fatalf("testrunner infrastructure error (exit %d)", exitCode)
	}
}
