package main

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	_ "embed"
)

const (
	// The path of [remoteHostScript] in the VM.
	remoteHostScriptPath = "/tmp/remote-host.sh"

	// The network namespace that [remoteHostScript] builds. The driver
	// runs each remote service in it.
	remoteHostNamespace = "tremote"

	// The first address of [remoteHostNamespace]. The name of each
	// service of [remoteNginxService] resolves to it.
	remoteHostAddress = "10.213.0.2"

	// The second address of [remoteHostNamespace]. The name of each
	// service of [remoteNginxServiceOnSecondAddress] resolves to it.
	remoteHostSecondAddress = "10.213.0.3"
)

// The shell script that builds and removes the network namespace of
// the remote services. Its header comment describes the network.
//
//go:embed remote_host.sh
var remoteHostScript string

// hasRemoteService reports whether services holds a remote service.
func hasRemoteService(services []serviceSpec) bool {
	return slices.ContainsFunc(services, serviceSpec.remote)
}

// startRemoteHost builds the network namespace of the remote services.
// See [remoteHostScript].
func (d *driver) startRemoteHost(ctx context.Context) error {
	err := d.writeFile(ctx, remoteHostScriptPath, remoteHostScript)
	if err != nil {
		return fmt.Errorf("writing %s: %w", remoteHostScriptPath, err)
	}

	_, err = d.shell(ctx, "sudo", "sh", remoteHostScriptPath, "up")
	if err != nil {
		return fmt.Errorf("building the remote host: %w", err)
	}

	return nil
}

// stopRemoteHost stops each process of the network namespace of the
// remote services and removes the network.
func (d *driver) stopRemoteHost(ctx context.Context) {
	_, err := d.shell(ctx, "sudo", "sh", remoteHostScriptPath, "down")
	if err != nil {
		slog.DebugContext(ctx, "removing the remote host", slog.String("error", err.Error()))
	}
}
