# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Terrarium is a secure container environment that uses Envoy as an L7 egress gateway.

It is designed to closely align with CiliumNetworkPolicy semantics.

## Build & Test Commands

```bash
task format    # Format and tidy code, run generators, update the Lima vendorHash and the go.sum of the Dagger modules
task lint      # golangci-lint, go mod tidy check, Lima vendorHash check, Dagger module go.sum check, cross-build of the root module, prettier
task test      # Run all tests (unit + integration)
task check     # Local gate: lint + test (tools on the devbox PATH, no Dagger)
task check:all # Everything CI runs (adds security + GitHub config + releaser, via Dagger)
```

Devbox provides all required tools on PATH automatically.

CI runs these same tasks inside the devbox environment via the `ci` Dagger
toolchain (`dagger call ci <task>`), so local and CI execute identical commands.
The `ci` module composes the shared toolchains from github.com/MacroPower/x
(devbox, goreleaser, security, zizmor), pinned in `ci/dagger.json` and the root
`dagger.json`; the `dagger` CLI must be on PATH and match the pinned
`engineVersion`.

The `validate` workflow also runs the tests of `cmd/terrarium` on a macOS
runner, without Dagger or devbox. On macOS, `terrarium proxy` starts a guard
process that kills Envoy when the proxy dies. The Linux jobs do not run the
guard on the macOS kernel.

The `actions/setup-go` step of the macOS job installs the Go version of
`go.work` on the runner. The runner does not have `envoy` on PATH, so the tests
that start a real Envoy skip there. `TestValidateWorkflowTestsOnMacOS` in
`cmd/terrarium` reads the job, so change the job and the test together. The job
runs this command:

```bash
go test -race -count=1 ./cmd/terrarium
```

The `cmd/envoymanifest` tool maintains the Envoy pin in `envoybin/manifest.go`.
Run its commands from the root of the repository. They need internet access.

```bash
go run ./cmd/envoymanifest update                  # Write the hashes of the pinned Envoy version into envoybin/manifest.go
go run ./cmd/envoymanifest verify [platform [dir]] # Check the provenance of the pinned Envoy build for the host, and keep the build in dir
```

Run `update` after every change to `Version` in `envoybin/manifest.go`, so that
the version and the hashes change in one commit. Renovate runs `update` when it
bumps the pin.

The verify jobs of the `envoy` workflow check the pinned builds, on one runner
for each platform of the manifest. Each job has these steps:

- The provenance step runs `verify`, which reads documents of the publishers
  and of the GitHub API.
- The load step runs `TestPinnedEnvoyLoadsProxyBootstraps` in `cmd/terrarium`.
- The compare step runs `TestProgramSizeMatchesEnvoy` in `internal/re2`.
- The release step runs `TestEnvoyPinsUseRE2Release` in `internal/re2`, which
  reads the source of Envoy on GitHub.

An outage of a service that the provenance step or the release step reads fails
that step. The paths that a change touches therefore select the steps that run,
as the following table shows. A change that touches the paths of more than one
row runs the steps of each of those rows.

| Paths that the change touches                                                                                       | Steps of each verify job              |
| ------------------------------------------------------------------------------------------------------------------- | ------------------------------------- |
| `envoybin` or `.github/workflows/envoy.yaml`                                                                        | Every step                            |
| `cmd/envoymanifest`, `go.work`, or `go.work.sum`                                                                    | Every step except the release step    |
| `ci/main.go`, `internal/re2/release.go`, or `internal/re2/release_test.go`                                          | Every step except the provenance step |
| `cmd/terrarium`, `go.mod`, `go.sum`, or a package of the repository that `cmd/terrarium` imports, except `envoybin` | The load step and the compare step    |
| None of those paths                                                                                                 | No verify job runs                    |

The `changes` job of the workflow holds the lists of paths, and
`TestWorkflowFindsChanges` in `envoybin` runs the script of that job. Change the
lists and the test together.

The `terrarium` command generates the bootstraps, and the go command builds it
from `cmd/terrarium` and from each package that `cmd/terrarium` imports. A
change to one of those packages can therefore change the bootstraps. For
example, `accesslog` decides whether a bootstrap holds the access loggers.

`TestWorkflowFindsChanges` finds the packages of the repository that
`cmd/terrarium` imports with `go list -deps ./cmd/terrarium`, for each platform
of the manifest. It fails when the `changes` job does not start the verify jobs
for a change to one of those packages. Add the directory of the package to the
last list of the job then.

The go command caches the result of a test, and it does not track the files
that `go list` reads. `TestWorkflowFindsChanges` therefore opens the directory
of each of those packages, `go.work`, and the `go.mod` of each module of the
workspace. A change to one of them drops the cached result of the tests of
`envoybin`. `TestWorkflowFindsChangesReadsCommandPackages` fails when
`TestWorkflowFindsChanges` does not open one of them.

`verify` moves the build that it checked into its `dir` argument, which is the
directory of the load step. Each job therefore downloads its build one time.
Jobs that skip the provenance step restore the Go caches from the cache of
GitHub Actions. They also restore the build when that cache has the key of the
pin. After a miss, the load step downloads the build, so an outage of the
publisher fails the job. Jobs that run the provenance step do not restore a
cache.

`TestPinnedEnvoyLoadsProxyBootstraps` runs the pinned build with
`--mode validate` on proxy bootstraps that together name every Envoy extension
type and every format command of a proxy bootstrap. One bootstrap names the
resolver of the `--resolver` flag. The others leave the resolver out, so Envoy
also loads the default DNS resolver of its platform. Another bootstrap holds
regular expressions whose RE2 programs have the largest size that validation
accepts. The test skips unless `TERRARIUM_TEST_ENVOY_DIR` names a directory for
the managed build, and it downloads the build when the directory does not hold
it.

`TestProgramSizeMatchesEnvoy` reads the same variable. The test compares
`internal/re2` with the pinned build for a fixed set of patterns and for random
patterns from a fixed seed. It fails when the build reports another RE2 program
size for a pattern that `internal/re2` accepts. It also fails when the build
accepts a pattern that `internal/re2` does not parse, or reports another RE2
message for it. The test also checks that the build rejects the patterns that
RE2 does not compile within its memory budget. Without the variable, the test
compares with the `envoy` on PATH, and it skips when PATH does not hold `envoy`.

`TestProgramSizeMatchesEnvoy` passes a change to RE2 that alters only other
patterns, and it runs only the build of `envoybin`. So the release step runs
`TestEnvoyPinsUseRE2Release`, which reads the `re2` entry of `MODULE.bazel` in
the source of the Envoy version of each pin:

- `Version` in `envoybin/manifest.go` pins the Envoy build that proxy mode runs.
- `envoyVersion` in `ci/main.go` pins the Envoy image that container mode runs.

The test fails when an entry names another release of RE2 than `re2.Release`.
It skips unless `TERRARIUM_TEST_ENVOY_SOURCE` names the URL of the Envoy source,
which the workflow sets to `https://raw.githubusercontent.com/envoyproxy/envoy`.

Renovate merges the bump of each pin only after every check of the pull request
passed. When `TestEnvoyPinsUseRE2Release` fails for a bump, port the changes of
RE2 between the two releases to `internal/re2`. Then set `re2.Release` to the
new release in the pull request of the bump.

```bash
TERRARIUM_TEST_ENVOY_DIR="$(mktemp -d)" go test -count=1 -run '^TestPinnedEnvoyLoadsProxyBootstraps$' ./cmd/terrarium
TERRARIUM_TEST_ENVOY_DIR="$(mktemp -d)" go test -count=1 -run '^TestProgramSizeMatchesEnvoy$' ./internal/re2
TERRARIUM_TEST_ENVOY_SOURCE=https://raw.githubusercontent.com/envoyproxy/envoy go test -count=1 -run '^TestEnvoyPinsUseRE2Release$' ./internal/re2
```

`task test` runs `TestProxyCoverageBootstraps`, which loads the same bootstraps
with the `envoy` on PATH. It fails when the generator names an extension type
or a format command, such as `%CEL(`, that no bootstrap of
`proxyCoverageBootstraps` names. The test finds both in the Go source of
`envoy` and `cmd/terrarium`. When you add an Envoy extension or a format command
to the generator, add a policy that uses it to that function. Add an extension
type to `containerOnlyExtensionTypes` instead when only container mode names it.

The `cmd/vendorhash` tool maintains the `vendorHash` in `lima/flake.nix`, which
is the hash of the vendor tree of the root Go module. Run its commands from the
root of the repository. They need each dependency of the root module in the
module cache, or internet access to download it.

```bash
go run ./cmd/vendorhash check  # Fail when the vendorHash in lima/flake.nix is not the hash of the vendor tree
go run ./cmd/vendorhash update # Write the hash of the vendor tree into lima/flake.nix
```

`task lint` runs `check`, and `task format` runs `update`. The vendor tree
changes with the dependencies in the root `go.mod` and with the packages that
the root module imports. Run `task format` after each of these changes, so that
the change and the hash land in one commit. Renovate runs `update` when it
changes a dependency in the root `go.mod`.

The `cmd/modsum` tool maintains `go.sum` in the Dagger modules in `ci` and
`ci/tests`. Those modules are outside the workspace of `go.work`, so `task lint`
does not run `go mod tidy -diff` there. Do not run `go mod tidy` in them. Dagger
generates part of their packages, git ignores the generated files, and `go mod
tidy` removes the requirements of the packages that it cannot find. Run the
commands of the tool from the root of the repository.

```bash
go run ./cmd/modsum check  # Fail when go.sum in ci or ci/tests does not match the requirements of go.mod
go run ./cmd/modsum update # Write the hashes that go.mod requires into go.sum in ci and ci/tests
```

`task lint` runs `check`, and `task format` runs `update`. Run `task format`
after each change to a requirement in `ci/go.mod` or `ci/tests/go.mod`, so that
the requirement and its hashes land in one commit. `update` runs `go mod
download`, so it needs each dependency of the two modules in the module cache,
or internet access to download it. Renovate runs `update` when it changes a
dependency in one of the two `go.mod` files.

The `go:cross-build` task builds every package of the root module for each
system of `CROSS_GOOS` in `.taskfiles/go/Taskfile.yaml`. `task lint` runs it,
because golangci-lint and the tests compile only the files of the host system.
The releases hold builds for Linux and macOS only, and `terrarium proxy` returns
an error on a system that is not a Unix system.

```bash
task go:cross-build # Build the root module for each system of CROSS_GOOS, with CGO_ENABLED=0
```

`CROSS_GOOS` holds one system for each class of system that the build
constraints of the root module tell apart.

- `linux` stands for Linux.
- `darwin` stands for macOS.
- `freebsd` stands for FreeBSD and OpenBSD.
- `windows` stands for Windows.

Without cgo, the terrarium command builds for each system on a different set of
architectures.

- linux, darwin, freebsd, openbsd, and windows build on amd64 and on arm64.
  `modernc.org/libc` and `modernc.org/sqlite` do not support several other
  architectures of these systems, such as `linux/mips64le`, `linux/ppc64`,
  `freebsd/arm`, and `openbsd/386`.
- android builds only on arm64.
- aix, dragonfly, illumos, ios, js, netbsd, plan9, solaris, and wasip1 do not
  build.

`crossBuildUnsupported` in `internal/crossbuild/crossbuild_test.go` lists the
systems that the command does not build for on amd64 or on arm64, with the
reason for each. `TestCrossBuildCoversEachPlatform` in that package compares the
platforms that `go tool dist list` prints, without the platforms of
`crossBuildUnsupported`. It fails when a build constraint tells apart two of
those platforms and `CROSS_GOOS` holds a system for only one of them. Add a
system for the other platform to `CROSS_GOOS` then. The test compares the files
of every package of the root module without the test files. The task compiles
the same files.

The task builds only for the architecture of the host. So it fails on a host
whose architecture a system of `CROSS_GOOS` does not support, such as an amd64
host when `CROSS_GOOS` holds `android`. The test also fails when a file of the
root module has a build constraint that names an architecture, such as a file
named `sum_amd64.go`. No value of `CROSS_GOOS` fixes that failure. Keep such
code out of the root module, or extend the task and the test to build for each
architecture.

When code names a system call that some systems do not have, put the code in a
file with a build constraint, such as `//go:build unix`. Add a file with the
inverse constraint that declares the same names, as
`cmd/terrarium/envoyguard_other.go` does for `cmd/terrarium/envoyguard.go`. The
task does not compile the test files, and the test files of `cmd/terrarium` do
not compile for Windows.

When a whole package works only on one system, give every file of the package
the constraint instead. For example, each file of `privdrop` has
`//go:build linux`, and so does each of its test files. The go command leaves
such a package out of the build for each system that the constraint excludes.
Import the package only from a file that has the same constraint.

The tests of the task have the package `internal/crossbuild` to themselves. They
walk the directories of the root module. So the go command runs them again
after a change to any file in those directories, such as `README.md`. In a
package of their own, such a change does not run the slower tests of another
package again. Keep other tests out of that package.

## Architecture

Three security modes drive the design: unrestricted (nil/empty egress rules), blocked (deny-all via `egress: [{}]`), and filtered (rules with FQDN/CIDR/L7 matchers).

The data flow is: YAML config -> `config` (parse, validate, normalize, resolve) -> `firewall` (nftables rules) + `envoy` (bootstrap config) + `certs` (MITM CA/leaf for L7-restricted rules). The `dnsproxy` package handles FQDN resolution and updates nftables IP sets in real-time with per-element TTLs.

- **cmd/terrarium**: CLI with `generate` (config + certs + Envoy bootstrap), `init` (firewall + DNS proxy + Envoy + privilege drop + exec), and `mcp` (MCP server for the stats event store) commands. Uses cobra + charmbracelet/fang for arg parsing.
- **cmd/envoymanifest**: Maintains the Envoy pin of `envoybin`, which is `Version` and the SHA-256 hashes in `envoybin/manifest.go`. `update` downloads every build of the pinned version and replaces the hashes in that file. `verify` checks the hashes, the publisher's signature or build attestation, and the version commit of the build for the host platform. With a directory argument, it moves the checked build to the path at which an `envoybin` installer for that directory keeps the build. It is a separate module in `go.work`, so its OpenPGP dependency (`github.com/ProtonMail/go-crypto`) stays out of the root `go.mod`.
- **cmd/vendorhash**: Maintains the `vendorHash` of the Lima flake in `lima/flake.nix`. `check` creates the vendor tree of the root module with `go mod vendor` and computes the hash that Nix computes for the tree. It fails when the flake holds another hash. `update` writes that hash into the flake. The tool computes the hash in Go, so it does not need Nix.
- **cmd/modsum**: Maintains `go.sum` in the Dagger modules in `ci` and `ci/tests`, where `go mod tidy` cannot run. `check` reads `go.mod` and `go.sum` and fails when `go.sum` does not hold the two hashes of a required module version, or holds the hash of another version of a required module. `update` removes the hashes of those other versions and adds the missing hashes with `go mod download`.
- **config**: Policy engine. Parses Cilium-compatible YAML, validates, normalizes (lowercase FQDNs, uppercase protocols), and resolves into firewall/envoy-ready structures. Extensive typed errors with per-rule context.
- **internal/re2**: Ports the parser, the simplifier, the compiler, and the flattening of the RE2 release that `re2.Release` names, which the pinned Envoy uses, for the Latin-1 mode of Envoy. `config` uses it to reject each pattern of an HTTP rule that RE2 does not parse or does not compile within its memory budget. That budget counts the no-op instructions that RE2 removes before it reports the size. `config` also rejects each pattern whose program holds more instructions than `config.MaxRegexProgramSize`, the limit that the bootstrap sets in Envoy. `re2.NewAutomaton` builds an automaton that reads the bytes of a text as RE2 does, and `config` compares two automatons to prove that no request matches two HTTP rules with a mismatch action. The `envoy` workflow runs `TestProgramSizeMatchesEnvoy`, which compares the sizes and the syntax errors of fixed and random patterns with the pinned build. It also runs `TestEnvoyPinsUseRE2Release`, which fails when the Envoy version of a pin builds with another RE2 release than `re2.Release`.
- **firewall**: nftables rule generation via google/nftables netlink backend. Per-rule chain isolation for OR semantics across egress rules. FQDN IP sets with TTLs.
- **envoy**: Models a subset of the Envoy v3 API and builds the listeners and the clusters of the bootstrap config. On TLS listeners, a filter chain matcher selects the filter chain of each connection by its SNI, and the default filter chain rejects each connection that the matcher gives no chain. HTTP connection managers match each request against the virtual hosts by its Host header and against the routes by its path, method, and headers. On TLS listeners, an HTTP RBAC filter checks the `:authority` header on the MITM chain of each wildcard rule. On plain HTTP listeners, the filter runs only when a rule without L7 restrictions has a wildcard domain and no rule allows every domain of the port. Its policy matches each such wildcard domain at the label depth of its pattern and holds one regular expression for each other domain of the connection manager.
- **envoybin**: Installs the pinned Envoy binary for the host into the XDG data directory and checks its SHA-256 against a compiled-in manifest. Backs `terrarium envoy install` and the Envoy that `terrarium proxy` runs by default.
- **dnsproxy**: DNS proxy using miekg/dns that resolves FQDNs and updates firewall IP sets dynamically.
- **dnstest**: Shared test helpers that start a mock DNS server (`StartServer(t, ip)`) or a DNS proxy (`StartProxy(t, cfg, upstream)`) on a free loopback port. `Listen(t)` binds one port for UDP and TCP.
- **certs**: MITM certificate generation (CA + leaf) for L7-restricted TLS rules. Container mode and VM mode install the CA certificate in the system CA bundle with `InstallToBundle`. `ExportRoots` writes a copy of that bundle without the CA, and `Generate` names the copy in the bootstrap as the roots that verify upstream servers. Envoy therefore rejects an upstream server certificate that the CA signed.
- **mcpserver**: Model Context Protocol (MCP) server on `github.com/modelcontextprotocol/go-sdk` that backs `terrarium mcp`. Its tools (`list_instances`, `summarize_events`, `top_events`, `list_events`, `get_health`, `get_policy`, `list_policies`) read the stats event store through `eventstore.Reader`, which each tool call opens read-only. No tool writes, takes SQL, or takes a file path. The server limits the rows of each result and truncates long strings. `get_policy` returns one policy snapshot as the stored YAML and as rule lists that hold each rule with its index. Clients can therefore pair the `rule_index` of an event with its rule. Event fields hold values that the sandboxed workload chooses, so the tools return them only as JSON field values.

## Code Style

### Go Conventions

- Document all exported items with doc comments.
- Package documentation in `doc.go` files.
- Wrap errors with `fmt.Errorf("context: %w", err)`, or `fmt.Errorf("%w: %w", ErrSentinel, err)`.
- Avoid using "failed" or "error" in library error messages.
- Use global error variables for common errors.
- Use constructors with functional options.
- Accept interfaces, return concrete types.
- Prefer consistency over performance, avoid "fast paths" that could lead to unpredictable behavior.

### Documentation

- Use `[Name]` syntax for Go doc links. Use `[*Name]` for pointer types.
- Constructors should always begin: `// NewThing creates a new [Thing].`
- Types with constructors should always note: `// Create instances with [NewThing].`
- Interfaces should note: `// See [Thing] for an implementation.`
- Interfaces should have sensible names: `type Builder interface { Build() Thing } // Builder builds [Thing]s.`
- Functional option types should have a list linking to all functions of that type.
- Functional options should always have a link to their type.
- Package docs should explain concepts and usage patterns; **do not enumerate exports**.

### Testing

- Use `github.com/stretchr/testify/assert` and `require`.
- Table-driven tests with `map[string]struct{}` format.
- Field names: prefer `want` for expected output, `err` for expected errors.
- For inputs, use clear contextual names (e.g., `before`/`after` for diffs, `line`/`col` for positions).
- Always use `t.Parallel()` in all tests.
- Create test packages (`package foo_test`) testing public API.
- Use `require.ErrorIs` for sentinel error checking.
- Use `require.ErrorAs` for error type extraction.
