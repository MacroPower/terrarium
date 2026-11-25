// Terrarium manages egress network policy for containers and VMs.
// It generates nftables firewall rules and Envoy proxy configs from
// Cilium-compatible YAML policy, and can run as either a per-container
// init wrapper or a VM-wide daemon.
package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/charmbracelet/fang"
	"github.com/spf13/cobra"
	"go.jacobcolvin.com/x/log"
	"go.jacobcolvin.com/x/version"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/envoybin"
)

// envoyGuardCommand is the first argument of the terrarium process
// that runs [envoyGuardMain] in place of the command tree.
const envoyGuardCommand = "envoy-guard"

func main() {
	platformDispatch(os.Args)

	os.Exit(run(context.Background(), newRootCmd()))
}

// run executes root and returns the exit code of terrarium. It prints
// the error of the command to the error output of root, except for an
// [*ExitError], whose code it returns without output.
func run(ctx context.Context, root *cobra.Command) int {
	err := fang.Execute(ctx, root,
		fang.WithErrorHandler(errorHandler),
		fang.WithoutCompletions(),
		fang.WithoutManpage(),
		fang.WithVersion(version.GetVersion()),
	)

	return exitCode(err)
}

// newRootCmd builds the terrarium command tree. The root command holds
// the flags that every command accepts: --config and the logging flags.
// The envoy commands accept --config and do not read it, because they
// load no policy. Each subcommand registers the other [config.User]
// flags that it accepts, so the help of a command lists only those
// flags.
func newRootCmd() *cobra.Command {
	usr := config.NewUser()
	logCfg := log.NewConfig()

	rootCmd := &cobra.Command{
		Use:   "terrarium",
		Short: "Terrarium container operations",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			handler, err := logCfg.NewHandler(os.Stderr)
			if err != nil {
				return err
			}

			slog.SetDefault(slog.New(handler))

			return nil
		},
	}

	usr.RegisterFlags(rootCmd.PersistentFlags(), usr.Flags.ConfigPath)
	logCfg.RegisterFlags(rootCmd.PersistentFlags())

	err := usr.RegisterCompletions(rootCmd)
	if err != nil {
		slog.Error("registering completions",
			slog.Any("err", err),
		)
	}

	err = logCfg.RegisterCompletions(rootCmd)
	if err != nil {
		slog.Error("registering completions",
			slog.Any("err", err),
		)
	}

	// The envoy commands install the build that the proxy runs.
	envoyInst := envoybin.NewInstaller(config.EnvoyDirDefault())

	rootCmd.AddCommand(
		generateCmd(usr),
		envoyCmd(envoyInst),
		proxyCmd(usr, envoyInst),
		statsCmd(usr),
		mcpCmd(usr),
	)

	rootCmd.AddCommand(platformCommands(usr)...)

	return rootCmd
}

// generateCmd builds the `terrarium generate` subcommand, which writes
// the Envoy bootstrap, its roots file, and the MITM certificates for a
// policy. The command does not write firewall rules.
//
// `terrarium init` and `terrarium daemon` generate the bootstrap
// again on every start, so they do not load the bootstrap of this
// command. They keep the CA that the command created in the CA
// directory. See [Generate].
//
// The user that runs the command owns each key file that it writes,
// and no other user can read those files. `terrarium init` and
// `terrarium daemon` replace the leaf keys with keys that the user of
// their Envoy owns.
func generateCmd(usr *config.User) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate the Envoy bootstrap, its roots file, and the MITM certificates",
		Long: "Generate the Envoy bootstrap, its roots file, and the MITM certificates.\n\n" +
			"The command writes the Envoy bootstrap for the policy of the " +
			"--config file to the --envoy-config path.\n\n" +
			"For a policy with L7 rules, the command also writes the roots " +
			"file next to the bootstrap, for example envoy-roots.pem for " +
			"envoy.yaml. Envoy verifies the certificates of upstream " +
			"servers against the roots file.\n\n" +
			"For each domain that has L7 rules on a port other than 80, " +
			"the command also writes a MITM leaf certificate to the " +
			"--certs-dir directory. The CA in the --ca-dir directory signs " +
			"the leaf certificates, and the command creates that CA when " +
			"the directory does not hold a CA that it can reuse.\n\n" +
			"The command does not write firewall rules. `terrarium init` " +
			"and `terrarium daemon` apply the firewall rules through " +
			"nftables when they start.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := Generate(cmd.Context(), usr, false)
			return err
		},
	}

	usr.RegisterFlags(cmd.Flags(),
		usr.Flags.CADir,
		usr.Flags.CertsDir,
		usr.Flags.EnvoyConfigPath,
	)

	return cmd
}
