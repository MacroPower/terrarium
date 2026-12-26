// Ci runs the CI gates and the release pipeline of the terrarium repository.
// Most quality gates are Taskfile targets that call local tools from the
// devbox PATH, such as go, golangci-lint, and prettier. These functions run
// the same tasks inside the project's devbox environment through the devbox
// toolchain, so CI runs the same commands that developers run locally. A
// local run skips the container for speed, and CI keeps it for
// reproducibility.
//
// Other functions compose a shared toolchain directly, because its tools are
// not on the devbox PATH. The release pipeline in build.go and publish.go
// runs the goreleaser toolchain, which also installs cosign and syft, and the
// image toolchain, which publishes and signs the container images.
// LintActions runs the zizmor toolchain, and Security runs the security
// toolchain, which wraps Trivy. LintRenovate runs a pinned
// renovate-config-validator in a Node container, because devbox and the
// shared toolchains do not provide the validator.
package ci

import (
	"context"
	"errors"
	"fmt"

	"dagger.io/dagger/core"

	"dagger/ci/internal/dagger/clients/devbox"
	"dagger/ci/internal/dagger/clients/goreleaser"
	"dagger/ci/internal/dagger/clients/image"
	"dagger/ci/internal/dagger/clients/security"
	"dagger/ci/internal/dagger/clients/zizmor"
)

const (
	goreleaserVersion = "v2.20.7" // renovate: datasource=github-releases depName=goreleaser/goreleaser
	envoyVersion      = "v1.40.2" // renovate: datasource=github-releases depName=envoyproxy/envoy

	defaultRegistry = "ghcr.io/macropower/terrarium"

	terrariumCloneURL = "https://github.com/macropower/terrarium.git"

	// renovateConfig is the Renovate configuration file validated by
	// [Ci.LintRenovate], relative to the source root.
	renovateConfig = ".github/renovate.json5"

	// renovateImage is the Docker Official Node image. The containers
	// repository mirrors it, because the upstream registries limit the pull
	// rate.
	renovateImage = "ghcr.io/macropower/mirror/node:26-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e" // renovate: datasource=docker depName=ghcr.io/macropower/mirror/node

	renovateVersion = "45.54.6" // renovate: datasource=npm depName=renovate

	// zizmorConfig is the zizmor configuration file used by [Ci.LintActions],
	// relative to the source root.
	zizmorConfig = ".github/zizmor.yaml"

	// cacheNamespace prefixes this module's cache volumes.
	cacheNamespace = "go.jacobcolvin.com/terrarium/ci"

	// devboxHome is the home directory of the devbox image's non-root user,
	// under which the Go and golangci-lint caches are mounted.
	devboxHome = "/home/devbox"
	// devboxUser owns the mounted caches so the containerized tasks can
	// write to them.
	devboxUser = "devbox"
)

// scanExclude lists the source paths that [Ci.Security] and
// [Ci.SecuritySourceSarif] leave out of the Trivy scan. The Dagger modules in
// ci only drive CI and never ship, and their Go SDK dependencies move with
// `task dagger:update` rather than with the vulnerability database.
var scanExclude = []string{"ci"}

// Ci provides CI functions for the terrarium repository. Create instances with
// [New].
type Ci struct {
	// Project source directory.
	Source *core.Directory
	// Container image registry address (e.g. "ghcr.io/macropower/terrarium").
	Registry string
	// Directory containing only go.mod and go.sum, synced independently of
	// [Ci.Source] so that its content hash changes only when dependency files
	// change.
	GoMod *core.Directory // +private
	// Devbox toolchain instance the task-based checks run inside.
	Devbox *devbox.Devbox // +private
	// Goreleaser toolchain used to build and validate the project. It also
	// installs cosign and syft for GoReleaser (see build.go).
	Goreleaser *goreleaser.Goreleaser // +private
	// Image toolchain used to describe, publish, and sign the container
	// images (see build.go and publish.go).
	Image *image.Image // +private
	// Scanner is the security toolchain (Trivy) backing [Ci.Security]. Named
	// Scanner rather than Security to avoid colliding with that method.
	Scanner *security.Security // +private
	// Zizmor is the zizmor toolchain backing [Ci.LintActions].
	Zizmor *zizmor.Zizmor // +private
}

// New creates a new [Ci] module with the given project source directory.
func New(
	// Project source directory.
	// +defaultPath="/"
	// +ignore=[".git", ".claude", ".worktrees", ".workmux", ".devbox", ".task", ".test", ".tmp", "dist"]
	source *core.Directory,
	// Go module files (go.mod and go.sum only). Synced separately from
	// source so that the go mod download layer is cached independently
	// of source code changes.
	// +defaultPath="/"
	// +ignore=["*", "!go.mod", "!go.sum"]
	goMod *core.Directory,
	// Container image registry address.
	// +optional
	registry string,
) *Ci {
	if registry == "" {
		registry = defaultRegistry
	}
	return &Ci{
		Source:   source,
		GoMod:    goMod,
		Registry: registry,
		Devbox: devbox.New(devbox.DevboxOpts{
			Source:         source,
			CacheNamespace: cacheNamespace,
		}),
		Goreleaser: goreleaser.New(goreleaser.GoreleaserOpts{
			Source:    source,
			Version:   goreleaserVersion,
			RemoteURL: terrariumCloneURL,
		}),
		Image: image.New(),
		Scanner: security.New(security.SecurityOpts{
			Source:         source.Filter(core.DirectoryFilterOpts{Exclude: scanExclude}),
			CacheNamespace: cacheNamespace + ":security",
		}),
		Zizmor: zizmor.New(zizmor.ZizmorOpts{
			Source:     source,
			ConfigPath: zizmorConfig,
		}),
	}
}

// env returns the devbox environment container with the project source
// overlaid and the Go module, Go checksum database, Go build, and
// golangci-lint caches mounted. [Ci.task] queues a Taskfile target on it. The
// caches persist across runs, so the containerized tasks reuse work the way
// the local toolchain does.
//
// Go keeps its checksum database state in pkg/sumdb beside the module cache,
// in a directory that the devbox user cannot create. The mount gives Go a
// directory that it can write when it verifies a checksum that go.sum lacks.
func (m *Ci) env() *core.Container {
	owner := core.ContainerWithMountedCacheOpts{Owner: devboxUser}
	return m.Devbox.WithSource().
		WithMountedCache(devboxHome+"/go/pkg/mod", core.NewCacheVolume(cacheNamespace+":gomod"), owner).
		WithEnvVariable("GOMODCACHE", devboxHome+"/go/pkg/mod").
		WithMountedCache(devboxHome+"/go/pkg/sumdb", core.NewCacheVolume(cacheNamespace+":gosumdb"), owner).
		WithMountedCache(devboxHome+"/.cache/go-build", core.NewCacheVolume(cacheNamespace+":gobuild"), owner).
		WithEnvVariable("GOCACHE", devboxHome+"/.cache/go-build").
		WithMountedCache(devboxHome+"/.cache/golangci-lint", core.NewCacheVolume(cacheNamespace+":golangci-lint"), owner)
}

// task returns the devbox environment with `devbox run -- task <target>`
// queued as its next exec. Every task-based function calls it, directly or
// through [Ci.runTask], so they all run their targets the same way.
func (m *Ci) task(target string) *core.Container {
	return m.env().WithExec([]string{"devbox", "run", "--", "task", target})
}

// runTask runs a Taskfile target inside the devbox environment, failing if it
// exits non-zero.
func (m *Ci) runTask(ctx context.Context, target string) error {
	_, err := m.task(target).Sync(ctx)
	return err
}

// checkError runs a check of another module and returns the failure of the
// check as an error. It returns nil when the check passes.
func checkError(ctx context.Context, check *core.Check) error {
	failure, err := check.Error(ctx)
	if err != nil {
		return fmt.Errorf("run check: %w", err)
	}
	if failure == nil {
		return nil
	}
	message, err := failure.Message(ctx)
	if err != nil {
		return fmt.Errorf("read check failure: %w", err)
	}
	return errors.New(message)
}

// Lint runs the lint gate (golangci-lint, go mod tidy check, vendorHash
// check, cross-build of the root module, prettier) inside the devbox
// environment. It mirrors `task lint`.
//
// +check
func (m *Ci) Lint(ctx context.Context) error {
	return m.runTask(ctx, "lint")
}

// Test runs the unit tests with the race detector inside the devbox
// environment, mirroring `task go:test`.
//
// +check
func (m *Ci) Test(ctx context.Context) error {
	return m.runTask(ctx, "go:test")
}

// TestIntegration runs the integration tests with the race detector inside the
// devbox environment, mirroring `task go:test:integration`.
//
// +check
func (m *Ci) TestIntegration(ctx context.Context) error {
	return m.runTask(ctx, "go:test:integration")
}

// TestCoverage runs all tests with coverage profiling inside the devbox
// environment (mirroring `task go:test:cover`) and returns the coverage profile
// file.
func (m *Ci) TestCoverage() *core.File {
	return m.task("go:test:cover").File(".test/coverage.txt")
}

// LintReleaser validates the GoReleaser configuration. Delegates to the
// shared [Goreleaser] toolchain, which mounts the source over a minimal git
// repo (the terrarium remote URL is configured at construction) because the
// goreleaser config references a git remote for homebrew/nix repository
// resolution.
//
// +check
func (m *Ci) LintReleaser(ctx context.Context) error {
	return checkError(ctx, m.Goreleaser.Check())
}

// LintActions lints the GitHub Actions workflows for security issues by
// composing the zizmor toolchain directly. zizmor is not on the devbox PATH, so
// this gate does not run through devbox. It pins .github/zizmor.yaml as the
// config path rather than relying on zizmor's auto-discovery.
//
// +check
func (m *Ci) LintActions(ctx context.Context) error {
	return checkError(ctx, m.Zizmor.Lint())
}

// Security scans source dependencies for known vulnerabilities by composing the
// security toolchain (Trivy) directly. The scan covers the project source
// without the Dagger modules in ci (see [scanExclude]).
//
// +check
func (m *Ci) Security(ctx context.Context) error {
	return m.Scanner.ScanSource(ctx)
}

// SecuritySourceSarif scans source dependencies for known vulnerabilities and
// returns the results as a SARIF file for upload to GitHub Code Scanning. Unlike
// [Ci.Security], it does not gate on findings: SARIF capture must produce the
// file even when vulnerabilities are present, so they can be published to the
// Security tab. It scans the same source as the gate.
func (m *Ci) SecuritySourceSarif() *core.File {
	return m.Scanner.ScanSourceSarif()
}

// LintRenovate validates the Renovate configuration with
// renovate-config-validator, installed at a pinned version in a Node container
// so the check is self-contained and Renovate can bump its own validator
// version. It is the one check that composes neither devbox nor a shared
// toolchain.
//
// +check
func (m *Ci) LintRenovate(ctx context.Context) error {
	_, err := core.NewContainer().
		From(renovateImage).
		WithMountedCache("/root/.npm", core.NewCacheVolume(cacheNamespace+":npm")).
		WithExec([]string{"npm", "install", "-g", "renovate@" + renovateVersion}).
		WithMountedFile("/src/"+renovateConfig, m.Source.File(renovateConfig)).
		WithWorkdir("/src").
		WithExec([]string{"renovate-config-validator", "--strict", "--no-global", renovateConfig}).
		Sync(ctx)
	return err
}

// Binary compiles the terrarium binary for the given platform.
func (m *Ci) Binary(
	// Target build platform.
	// +optional
	platform core.Platform,
) *core.File {
	return m.goBinary("terrarium", platform)
}

// TestRunner compiles the testrunner binary for the given platform.
// Used by e2e tests to run assertions inside terrarium containers.
func (m *Ci) TestRunner(
	// Target build platform.
	// +optional
	platform core.Platform,
) *core.File {
	return m.goBinary("testrunner", platform)
}

// goBinary cross-compiles ./cmd/<name> for the given platform on the goreleaser
// toolchain's Go build base. Terrarium is CGO-free, so CGO_ENABLED=0 produces a
// static binary. The go module and build caches are keyed on this module's
// cache namespace and persist across runs. GoMod is mounted before source so
// the module download layer caches independently of source changes.
func (m *Ci) goBinary(name string, platform core.Platform) *core.File {
	ctr := m.Goreleaser.GoreleaserBase().
		WithMountedCache("/go/pkg/mod", core.NewCacheVolume(cacheNamespace+":gomod")).
		WithEnvVariable("GOMODCACHE", "/go/pkg/mod").
		WithMountedCache("/root/.cache/go-build", core.NewCacheVolume(cacheNamespace+":gobuild")).
		WithEnvVariable("GOCACHE", "/root/.cache/go-build").
		WithWorkdir("/src").
		WithMountedDirectory("/src", m.GoMod).
		WithExec([]string{"go", "mod", "download"}).
		WithMountedDirectory("/src", m.Source).
		WithEnvVariable("CGO_ENABLED", "0")

	if platform != "" {
		goos, goarch := splitPlatform(string(platform))
		ctr = ctr.
			WithEnvVariable("GOOS", goos).
			WithEnvVariable("GOARCH", goarch)
	}

	return ctr.
		WithExec([]string{
			"go", "build", "-trimpath", "-ldflags", "-s -w",
			"-o", "/out/" + name, "./cmd/" + name,
		}).
		File("/out/" + name)
}

// splitPlatform splits a "goos/goarch[/variant]" platform string into its goos
// and goarch components, dropping any variant suffix.
func splitPlatform(platform string) (goos, goarch string) {
	for i := 0; i < len(platform); i++ {
		if platform[i] == '/' {
			goos = platform[:i]
			rest := platform[i+1:]
			goarch = rest
			for j := 0; j < len(rest); j++ {
				if rest[j] == '/' {
					goarch = rest[:j]
					break
				}
			}
			return goos, goarch
		}
	}
	return platform, ""
}
