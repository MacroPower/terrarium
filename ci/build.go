package ci

import (
	"context"
	"time"

	"dagger.io/dagger/core"

	"dagger/ci/internal/dagger/clients/goreleaser"
	"dagger/ci/internal/dagger/clients/image"
)

const (
	// debianImage is the runtime base of [VariantDebian]. The containers
	// repository mirrors it, because the upstream registries limit the pull
	// rate.
	debianImage = "ghcr.io/macropower/mirror/debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979" // renovate: datasource=docker depName=ghcr.io/macropower/mirror/debian

	// projectURL is the project URL stamped into the OCI metadata of the
	// images.
	projectURL = "https://github.com/macropower/terrarium"
)

// Variant identifies a container image variant. Each variant uses a different
// base image and set of pre-installed dependencies. See [VariantScratch] and
// [VariantDebian] for the available variants.
type Variant string

const (
	// VariantScratch builds an empty container with only the terrarium
	// binary. This is the default variant and produces the smallest image.
	VariantScratch Variant = "scratch"

	// VariantDebian builds a debian:13-slim container with ca-certificates
	// and the Envoy proxy pre-installed.
	VariantDebian Variant = "debian"
)

// allVariants lists every supported image variant in publishing order.
var allVariants = []Variant{VariantScratch, VariantDebian}

// variantSet groups multi-arch platform containers for a single image
// variant. Used internally by [buildAllImages] to keep variant metadata
// associated with its containers through the publish pipeline.
type variantSet struct {
	variant    Variant
	containers []*core.Container
}

// Build runs GoReleaser in snapshot mode, producing binaries for all
// platforms. Returns the dist/ directory. Source archives are skipped in
// snapshot mode since they are only needed for releases.
func (m *Ci) Build(ctx context.Context) (*core.Directory, error) {
	ctr, err := m.releaserBase(ctx)
	if err != nil {
		return nil, err
	}
	return ctr.
		WithExec([]string{
			"goreleaser", "release", "--snapshot", "--clean",
			"--skip=docker,homebrew,nix,sign,sbom",
			"--parallelism=0",
		}).
		Directory("/src/dist"), nil
}

// BuildImages builds multi-arch runtime container images from a GoReleaser
// dist directory. If no dist is provided, a snapshot build is run. When
// variant is empty, all variants are built and returned as a flat slice.
func (m *Ci) BuildImages(
	ctx context.Context,
	// Version label for OCI metadata.
	// +default="snapshot"
	version string,
	// Pre-built GoReleaser dist directory. If not provided, runs a snapshot build.
	// +optional
	dist *core.Directory,
	// Image variant to build. One of "scratch", "debian".
	// When empty, all variants are built.
	// +optional
	variant string,
) ([]*core.Container, error) {
	if dist == nil {
		var err error
		dist, err = m.Build(ctx)
		if err != nil {
			return nil, err
		}
	}

	if variant != "" {
		return m.runtimeImages(dist, version, Variant(variant)), nil
	}

	var all []*core.Container
	for _, s := range m.buildAllImages(dist, version) {
		all = append(all, s.containers...)
	}
	return all, nil
}

// buildAllImages builds multi-arch containers for every supported variant,
// returning them grouped so callers can apply variant-specific tags. The
// variants share one created timestamp.
func (m *Ci) buildAllImages(dist *core.Directory, version string) []variantSet {
	sets := make([]variantSet, len(allVariants))
	created := time.Now().UTC().Format(time.RFC3339)

	for i, v := range allVariants {
		sets[i] = variantSet{variant: v, containers: m.buildVariantImages(dist, version, v, created)}
	}

	return sets
}

// runtimeImages builds a multi-arch set of runtime container images for a
// single variant from a pre-built GoReleaser dist/ directory.
func (m *Ci) runtimeImages(dist *core.Directory, version string, variant Variant) []*core.Container {
	return m.buildVariantImages(dist, version, variant, time.Now().UTC().Format(time.RFC3339))
}

// buildVariantImages constructs multi-arch containers for a single variant,
// sharing the created timestamp across all platforms for consistency.
func (m *Ci) buildVariantImages(dist *core.Directory, version string, variant Variant, created string) []*core.Container {
	platforms := []core.Platform{"linux/amd64", "linux/arm64"}
	containers := make([]*core.Container, len(platforms))

	for i, platform := range platforms {
		// Map platform to GoReleaser dist binary path.
		dir := "terrarium_linux_amd64_v1"
		if platform == "linux/arm64" {
			dir = "terrarium_linux_arm64_v8.0"
		}

		ctr := runtimeBase(platform, variant).
			WithFile("/usr/local/bin/terrarium", dist.File(dir+"/terrarium")).
			WithEntrypoint([]string{"terrarium"})
		containers[i] = m.Image.WithMetadata(ctr, image.ImageWithMetadataOpts{
			Title:       "terrarium",
			Description: "Secure container environment with Envoy egress gateway",
			Source:      projectURL,
			URL:         projectURL,
			Version:     version,
			Created:     created,
			Licenses:    "Apache-2.0",
		})
	}

	return containers
}

// runtimeBase returns a base container for the given platform and variant.
// Dispatches to variant-specific helpers for base image and dependency
// installation.
func runtimeBase(platform core.Platform, variant Variant) *core.Container {
	switch variant {
	case VariantDebian:
		return runtimeBaseDebian(platform)
	default:
		return runtimeBaseScratch(platform)
	}
}

// runtimeBaseScratch returns an empty container for the given platform.
// The resulting image contains only the terrarium binary added by the caller.
func runtimeBaseScratch(platform core.Platform) *core.Container {
	return core.NewContainer(core.ContainerOpts{Platform: platform})
}

// runtimeBaseDebian returns a debian:13-slim container with ca-certificates
// and the Envoy proxy binary pre-installed.
func runtimeBaseDebian(platform core.Platform) *core.Container {
	return core.NewContainer(core.ContainerOpts{Platform: platform}).
		From(debianImage).
		WithExec([]string{"sh", "-c",
			"apt-get update && apt-get install -y ca-certificates curl && rm -rf /var/lib/apt/lists/*"}).
		WithExec([]string{"sh", "-c",
			"useradd -u 1000 -m -s /bin/sh dev && " +
				"useradd -u 1001 -M -s /usr/sbin/nologin envoy"}).
		WithFile("/usr/local/bin/envoy", envoyBinary(platform))
}

// envoyBinary extracts the Envoy proxy binary from the official multi-arch
// container image for the given platform.
func envoyBinary(platform core.Platform) *core.File {
	return core.NewContainer(core.ContainerOpts{Platform: platform}).
		From("envoyproxy/envoy:" + envoyVersion).
		File("/usr/local/bin/envoy")
}

// releaserBase builds the full release toolset: the shared GoReleaser base
// (the Go build base plus the goreleaser binary, from the [Goreleaser]
// toolchain) extended with cosign, syft, a nix-hash shim, project source, and
// a bootstrapped git repo -- everything goreleaser release needs for signing
// and SBOMs. Config-only validation goes through the [Goreleaser] toolchain
// directly -- see [Ci.LintReleaser].
func (m *Ci) releaserBase(_ context.Context) (*core.Container, error) {
	// WithCosign/WithSyft take and return a container, so they are applied as
	// statements rather than chained.
	ctr := m.Goreleaser.GoreleaserBase()
	ctr = m.Goreleaser.WithCosign(ctr)
	ctr = m.Goreleaser.WithSyft(ctr)
	ctr = ctr.
		WithNewFile("/usr/local/bin/nix-hash", `#!/bin/sh
# nix-hash shim -- supports: nix-hash --type sha256 --flat --sri <file>
file=""
for arg in "$@"; do
  case "$arg" in --*) ;; *) file="$arg" ;; esac
done
printf 'sha256-%s\n' "$(openssl dgst -sha256 -binary "$file" | base64 -w0)"
`,
			core.ContainerWithNewFileOpts{Permissions: 0o755}).
		// Env vars used by GoReleaser ldflags and templates.
		WithEnvVariable("HOSTNAME", "dagger").
		WithEnvVariable("USER", "dagger").
		// Mount source after all tools so that source changes only invalidate
		// layers from here onward, preserving the tool installation layers above.
		WithMountedDirectory("/src", m.Source)
	return m.Goreleaser.EnsureGitRepo(ctr, goreleaser.GoreleaserEnsureGitRepoOpts{RemoteURL: terrariumCloneURL}), nil
}
