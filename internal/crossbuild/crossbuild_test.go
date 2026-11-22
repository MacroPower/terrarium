package crossbuild_test

import (
	"bytes"
	"go/build"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The go command caches the result of a test. It drops the result when
// a file or a directory that the test read inside its own module
// changes. For each directory that a test opens, the go command hashes
// the size and the modification time of each entry. These tests walk
// the directories of the root module. So a change to a file in one of
// those directories, such as README.md, drops their result.
//
// The tests have a package of their own, so such a change runs only
// these tests again. The go command keeps the cached result of each
// other package, such as the slow tests of cmd/terrarium. The package is
// in the root module, because the go command tracks only the files that
// a test reads inside its own module. The directory of the root module
// holds every file of the repository.

// Paths that the tests of the cross-build task read. Each path is
// relative to the directory of this package.
const (
	crossBuildRepoRoot     = "../.."
	crossBuildRootTaskfile = "../../Taskfile.yaml"
	crossBuildGoTaskfile   = "../../.taskfiles/go/Taskfile.yaml"
)

var (
	// crossBuildUnsupported holds each GOOS value of `go tool dist list`
	// for which a build of the terrarium command without cgo fails on
	// amd64, on arm64, or on both. The cross-build task builds for the
	// architecture of its host, and the hosts of CI and of development
	// have one of those two architectures. No value of CROSS_GOOS can stand
	// for the systems of the list, so [crossBuildGaps] skips their
	// platforms.
	//
	// A system that builds on amd64 and on arm64 stays out of the list,
	// even when its build fails on another architecture. For example,
	// openbsd stays out of the list. But modernc.org/libc has no files for
	// openbsd/arm, and the code of modernc.org/sqlite for openbsd/386 does
	// not compile.
	//
	// The reasons for the systems of the list differ by system.
	//
	//   - aix, dragonfly, js, plan9, solaris, and wasip1: modernc.org/libc,
	//     which modernc.org/sqlite imports, has no files for them.
	//   - illumos: the code of modernc.org/sqlite for it does not compile.
	//   - netbsd: modernc.org/libc has no files for netbsd/386 and
	//     netbsd/arm64, and the code of modernc.org/sqlite for netbsd/amd64
	//     and netbsd/arm does not compile.
	//   - android and ios: the go command links a program for ios, and for
	//     android on every architecture but arm64, only with cgo. The task
	//     builds for the architecture of the host, so android in
	//     CROSS_GOOS fails the task on every host that is not arm64.
	crossBuildUnsupported = []string{
		"aix",
		"android",
		"dragonfly",
		"illumos",
		"ios",
		"js",
		"netbsd",
		"plan9",
		"solaris",
		"wasip1",
	}

	// crossGOOSPattern matches the line of the Go Taskfile that sets
	// CROSS_GOOS. Its first group holds the value of the variable.
	crossGOOSPattern = regexp.MustCompile(`(?m)^ {2}CROSS_GOOS: (.*)$`)
)

// crossBuildSystems returns the GOOS values of CROSS_GOOS in the Go
// Taskfile. The cross-build task builds the terrarium command for each
// value.
func crossBuildSystems(t *testing.T) []string {
	t.Helper()

	tasks, err := os.ReadFile(filepath.FromSlash(crossBuildGoTaskfile))
	require.NoError(t, err)

	match := crossGOOSPattern.FindSubmatch(tasks)
	require.NotNil(t, match, "the Go Taskfile does not set CROSS_GOOS")

	return strings.Fields(string(match[1]))
}

// goPlatforms returns each platform that the go command builds for. A
// platform is a GOOS value and a GOARCH value with a slash between them,
// such as linux/arm64.
func goPlatforms(t *testing.T) []string {
	t.Helper()

	out, err := exec.CommandContext(t.Context(), "go", "tool", "dist", "list").Output()
	require.NoError(t, err)

	return strings.Fields(string(out))
}

// moduleSource is one Go file of a module. path is relative to the root
// of the module, and src holds the content of the file.
type moduleSource struct {
	path string
	src  []byte
}

// moduleSources returns the Go files of the module in root that are not
// test files. A package pattern of the go command does not match the
// testdata directory, the vendor directory, or a directory whose name
// starts with a period or an underscore. The function skips each of
// those directories. It also skips each directory below root that holds
// a go.mod file, because that directory holds another module.
func moduleSources(t *testing.T, root string) []moduleSource {
	t.Helper()

	var sources []moduleSource

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		name := entry.Name()

		if !entry.IsDir() {
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}

			rel, err := filepath.Rel(root, path)
			require.NoError(t, err)

			src, err := os.ReadFile(path)
			require.NoError(t, err)

			sources = append(sources, moduleSource{path: rel, src: src})

			return nil
		}

		if path == root {
			return nil
		}

		if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			return fs.SkipDir
		}

		_, err = os.Stat(filepath.Join(path, "go.mod"))
		if err == nil {
			return fs.SkipDir
		}

		require.ErrorIs(t, err, fs.ErrNotExist)

		return nil
	})
	require.NoError(t, err)

	return sources
}

// platformFiles returns the paths of the files of sources that the go
// command builds for platform without cgo, with a newline between the
// paths.
func platformFiles(t *testing.T, sources []moduleSource, platform string) string {
	t.Helper()

	goos, goarch, ok := strings.Cut(platform, "/")
	require.True(t, ok, "the platform %q does not hold a slash", platform)

	ctx := build.Default
	ctx.GOOS = goos
	ctx.GOARCH = goarch
	ctx.CgoEnabled = false

	var built []string

	for _, source := range sources {
		// The test matches each file against every platform, so the
		// build context reads the content from memory.
		ctx.OpenFile = func(string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(source.src)), nil
		}

		match, err := ctx.MatchFile(filepath.Dir(source.path), filepath.Base(source.path))
		require.NoError(t, err)

		if match {
			built = append(built, source.path)
		}
	}

	return strings.Join(built, "\n")
}

// crossBuildGaps returns each platform of platforms that no build of the
// cross-build task stands for. The function reads the files of the
// module in root with [moduleSources]. For each GOOS value of systems,
// it takes the set of files that the go command matches for that system
// on the architecture arch. That set stands in for the files that the
// build of the task compiles. A build stands for each platform that
// matches the same set of files, because no build constraint of the
// module tells those platforms apart.
//
// The stand-in holds the files of every package of the module. The task
// compiles only the packages that the terrarium command imports on each
// system. It does not compile the files of the other packages, such as
// dnsproxy/transparent_other.go on windows.
//
// The function skips each platform whose GOOS value is in
// [crossBuildUnsupported], because the command does not build for it.
func crossBuildGaps(t *testing.T, root string, systems []string, arch string, platforms []string) []string {
	t.Helper()

	sources := moduleSources(t, root)
	built := make(map[string]bool, len(systems))

	for _, goos := range systems {
		built[platformFiles(t, sources, goos+"/"+arch)] = true
	}

	var gaps []string

	for _, platform := range platforms {
		goos, _, _ := strings.Cut(platform, "/")
		if slices.Contains(crossBuildUnsupported, goos) {
			continue
		}

		if !built[platformFiles(t, sources, platform)] {
			gaps = append(gaps, platform)
		}
	}

	return gaps
}

// TestLintRunsCrossBuild checks that the lint task runs the cross-build
// task. It also checks that the cross-build task builds the terrarium
// command without cgo for each system of CROSS_GOOS.
func TestLintRunsCrossBuild(t *testing.T) {
	t.Parallel()

	// The lines of a task after its name, which can include empty
	// lines.
	const body = `(?:(?: {4}.*)?\n)*`

	tasks, err := os.ReadFile(filepath.FromSlash(crossBuildGoTaskfile))
	require.NoError(t, err)

	// The command sets CGO_ENABLED, because the env key of a task does
	// not replace a variable that the shell exports.
	assert.Regexp(t,
		`(?m)^ {2}cross-build:\n`+body+` {6}- for: \{ var: CROSS_GOOS \}\n`+
			` {8}cmd: CGO_ENABLED=0 GOOS=\{\{\.ITEM\}\} go build -o /dev/null \./cmd/terrarium\n`,
		string(tasks),
	)

	root, err := os.ReadFile(filepath.FromSlash(crossBuildRootTaskfile))
	require.NoError(t, err)

	// Prettier moves a list that does not fit on the line of its key to
	// the next line.
	assert.Regexp(t, `(?m)^ {2}lint:\n(?: {4}.*\n)* {4}deps:\s+\[[^\]]*\bgo:cross-build\b[^\]]*\]\n`, string(root))
}

// TestCrossBuildCoversEachPlatform checks that CROSS_GOOS holds a system
// for each set of files of the root module that the go command matches
// for one of its platforms. The test fails when a build constraint tells
// apart two platforms and CROSS_GOOS holds a system for only one of
// them. The task then never builds the command with the files of the
// other platform.
//
// The task compiles only the packages that the command imports on each
// system. A file of another package, such as
// dnsproxy/transparent_other.go on windows, counts toward the set of
// files of its platforms. But the task does not compile it.
//
// The test does not compare the platforms of the systems in
// [crossBuildUnsupported], because the command does not build for them.
//
// The task builds for the architecture of the machine that runs it, and
// the test uses the architecture of its own machine for those builds.
// The test therefore also fails when a build constraint names an
// architecture, because the task then builds for one architecture only.
func TestCrossBuildCoversEachPlatform(t *testing.T) {
	t.Parallel()

	gaps := crossBuildGaps(t,
		filepath.FromSlash(crossBuildRepoRoot), crossBuildSystems(t), runtime.GOARCH, goPlatforms(t))

	assert.Empty(t, gaps,
		"no system of CROSS_GOOS in %s builds the same files of the root module as these platforms",
		crossBuildGoTaskfile)
}

func TestCrossBuildGaps(t *testing.T) {
	t.Parallel()

	var (
		// The architecture of the cross-build in each case.
		arch = "arm64"

		platforms = []string{
			"android/arm64",
			"darwin/arm64",
			"freebsd/amd64",
			"ios/arm64",
			"linux/amd64",
			"linux/arm64",
			"openbsd/amd64",
			"plan9/amd64",
			"windows/amd64",
		}

		// The platforms of platforms whose systems are not in
		// crossBuildUnsupported.
		supported = []string{
			"darwin/arm64",
			"freebsd/amd64",
			"linux/amd64",
			"linux/arm64",
			"openbsd/amd64",
			"windows/amd64",
		}

		// The build constraints of these files tell apart Linux, macOS,
		// the other Unix systems, and the systems that are not Unix
		// systems.
		module = map[string]string{
			"go.mod":          "module example.test\n",
			"main.go":         "package main\n",
			"guard.go":        "//go:build unix\n\npackage main\n",
			"guard_other.go":  "//go:build !unix\n\npackage main\n",
			"proxy_linux.go":  "package main\n",
			"proxy_other.go":  "//go:build !linux\n\npackage main\n",
			"trust_darwin.go": "package main\n",
			"trust_other.go":  "//go:build !darwin\n\npackage main\n",
		}

		eachClass = []string{"linux", "darwin", "freebsd", "windows"}
	)

	tcs := map[string]struct {
		files   map[string]string
		systems []string
		want    []string
	}{
		"one system for each class": {
			systems: eachClass,
		},
		"no system for the other unix systems": {
			systems: []string{"linux", "darwin", "windows"},
			want:    []string{"freebsd/amd64", "openbsd/amd64"},
		},
		"no system that is not a unix system": {
			systems: []string{"linux", "darwin", "freebsd"},
			want:    []string{"windows/amd64"},
		},
		"no system": {
			want: supported,
		},
		"file for one architecture": {
			files:   map[string]string{"sum_amd64.go": "package main\n"},
			systems: eachClass,
			want:    []string{"freebsd/amd64", "linux/amd64", "openbsd/amd64", "windows/amd64"},
		},
		"file in a nested package": {
			files:   map[string]string{"sub/dir/open_openbsd.go": "package dir\n"},
			systems: eachClass,
			want:    []string{"openbsd/amd64"},
		},
		"file for windows and a file for every other system": {
			files: map[string]string{
				"name_windows.go": "package main\n",
				"name_other.go":   "//go:build !windows\n\npackage main\n",
			},
			systems: eachClass,
		},
		"files for systems that the command does not build for": {
			files: map[string]string{
				"open_android.go": "package main\n",
				"open_ios.go":     "package main\n",
				"open_plan9.go":   "package main\n",
			},
			systems: eachClass,
		},
		"test file for one system": {
			files:   map[string]string{"guard_openbsd_test.go": "package main\n"},
			systems: eachClass,
		},
		"file of another module": {
			files: map[string]string{
				"tool/go.mod":          "module example.test/tool\n",
				"tool/main_openbsd.go": "package main\n",
			},
			systems: eachClass,
		},
		"file in a directory that the go command skips": {
			files: map[string]string{
				"testdata/open_openbsd.go": "package testdata\n",
				"vendor/open_openbsd.go":   "package vendor\n",
				".cache/open_openbsd.go":   "package cache\n",
				"_old/open_openbsd.go":     "package old\n",
			},
			systems: eachClass,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			files := maps.Clone(module)
			maps.Copy(files, tc.files)

			root := t.TempDir()

			for file, src := range files {
				path := filepath.Join(root, filepath.FromSlash(file))

				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
				require.NoError(t, os.WriteFile(path, []byte(src), 0o644))
			}

			assert.Equal(t, tc.want, crossBuildGaps(t, root, tc.systems, arch, platforms))
		})
	}
}
