package re2_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/envoybin"
	"go.jacobcolvin.com/terrarium/internal/re2"
)

// envoySourceEnv names the environment variable that makes
// [TestEnvoyPinsUseRE2Release] read the source of Envoy. Its value is a
// URL under which the path of each release tag of Envoy holds the files
// of that release, such as
// https://raw.githubusercontent.com/envoyproxy/envoy.
//
// The envoy workflow in .github/workflows sets the variable and runs
// the test by its name. The tests of the envoybin package check the
// workflow against the two names, so change the workflow together with
// a name.
const envoySourceEnv = "TERRARIUM_TEST_ENVOY_SOURCE"

// ciEnvoySource is the path of the file of the ci module that pins the
// Envoy image of container mode. The path is relative to the directory
// of this package.
const ciEnvoySource = "../../ci/main.go"

var (
	// The errors of [re2Release].
	errRE2Deps     = errors.New("MODULE.bazel must hold one bazel_dep of re2 with a version")
	errRE2Override = errors.New("MODULE.bazel overrides the re2 module")

	// ciEnvoyVersion matches the constant of [ciEnvoySource] that holds
	// the Envoy version of the image.
	ciEnvoyVersion = regexp.MustCompile(`(?m)^\s*envoyVersion\s*=\s*"([^"]+)"`)

	// The parts of a MODULE.bazel file that [re2Release] reads. A call
	// of a MODULE.bazel file does not hold a parenthesis in its
	// arguments.
	starlarkComment = regexp.MustCompile(`(?m)^\s*#.*$`)
	starlarkCall    = regexp.MustCompile(`(\w+)\(([^()]*)\)`)
	nameArg         = regexp.MustCompile(`\bname\s*=\s*"([^"]*)"`)
	moduleNameArg   = regexp.MustCompile(`\bmodule_name\s*=\s*"([^"]*)"`)
	versionArg      = regexp.MustCompile(`\bversion\s*=\s*"([^"]*)"`)

	// registrySuffix matches the suffix that the Bazel Central Registry
	// adds to the version of a module when it changes its own files for
	// the same release, such as ".bcr.1".
	registrySuffix = regexp.MustCompile(`\.bcr\.\d+$`)
)

// argValue returns the value of the argument that arg matches in args,
// or an empty string when args does not hold the argument.
func argValue(arg *regexp.Regexp, args string) string {
	m := arg.FindStringSubmatch(args)
	if m == nil {
		return ""
	}

	return m[1]
}

// re2Release returns the release of RE2 that a MODULE.bazel file names
// in its bazel_dep of re2, without the suffix of the Bazel Central
// Registry. It returns [errRE2Override] when the file overrides the
// module, because an override can replace or patch the source of the
// release.
func re2Release(src string) (string, error) {
	src = starlarkComment.ReplaceAllString(src, "")

	var versions []string

	for _, call := range starlarkCall.FindAllStringSubmatch(src, -1) {
		fn, args := call[1], call[2]

		switch {
		case fn == "bazel_dep" && argValue(nameArg, args) == "re2":
			versions = append(versions, argValue(versionArg, args))
		case strings.HasSuffix(fn, "_override") && argValue(moduleNameArg, args) == "re2":
			return "", fmt.Errorf("%w: %s", errRE2Override, fn)
		}
	}

	if len(versions) != 1 || versions[0] == "" {
		return "", fmt.Errorf("%w: found %q", errRE2Deps, versions)
	}

	return registrySuffix.ReplaceAllString(versions[0], ""), nil
}

// envoyPins returns the Envoy version of each pin of the repository by
// the mode that runs it. Version in envoybin/manifest.go pins the build
// that proxy mode runs. envoyVersion in ci/main.go pins the image that
// container mode runs.
func envoyPins(t *testing.T) map[string]string {
	t.Helper()

	src, err := os.ReadFile(filepath.FromSlash(ciEnvoySource))
	require.NoError(t, err)

	m := ciEnvoyVersion.FindSubmatch(src)
	require.NotNil(t, m, "%s does not hold envoyVersion", ciEnvoySource)

	return map[string]string{
		"proxy mode":     envoybin.Version,
		"container mode": string(m[1]),
	}
}

// readEnvoySource returns the file at the path file in the source of the
// Envoy version, from the URL source of [envoySourceEnv].
func readEnvoySource(t *testing.T, source, version, file string) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	url := strings.TrimSuffix(source, "/") + "/" + version + "/" + file

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	require.NoError(t, err)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer func() {
		assert.NoError(t, resp.Body.Close())
	}()

	require.Equal(t, http.StatusOK, resp.StatusCode, "GET %s", url)

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	require.NoError(t, err)

	return string(data)
}

// TestEnvoyPinsUseRE2Release checks that the Envoy version of each pin
// of the repository builds with the release of RE2 that [re2.Release]
// names. It reads the re2 entry of MODULE.bazel in the source of each
// version. [TestProgramSizeMatchesEnvoy] runs only the build that
// envoybin pins, and it compares only a fixed set of patterns. A change
// to RE2 that alters only other patterns passes it, but it fails this
// test. The test skips unless [envoySourceEnv] is set.
func TestEnvoyPinsUseRE2Release(t *testing.T) {
	t.Parallel()

	pins := envoyPins(t)

	source := os.Getenv(envoySourceEnv)
	if source == "" {
		t.Skip(envoySourceEnv + " is not set")
	}

	for mode, version := range pins {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()

			release, err := re2Release(readEnvoySource(t, source, version, "MODULE.bazel"))
			require.NoError(t, err, "Envoy %s", version)

			assert.Equal(t, re2.Release, release,
				"Envoy %s builds with RE2 %s. Port the changes of RE2 after %s to internal/re2, then set re2.Release.",
				version, release, re2.Release)
		})
	}
}

// TestRE2Release checks how [re2Release] reads a MODULE.bazel file.
func TestRE2Release(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		src  string
		want string
		err  error
	}{
		"entries of Envoy 1.40.2": {
			src: `bazel_dep(name = "ragel", version = "7.0.4-211228-d4577c9.envoy")
bazel_dep(name = "re2", version = "2025-11-05.bcr.1")
bazel_dep(name = "rules_apple", version = "5.1.0")
`,
			want: "2025-11-05",
		},
		"release of RE2": {
			src:  `bazel_dep(name = "re2", version = "2025-11-05")`,
			want: "2025-11-05",
		},
		"arguments on lines of their own": {
			src: `bazel_dep(
    name = "re2",
    version = "2024-07-02",
    repo_name = "com_googlesource_code_re2",
)`,
			want: "2024-07-02",
		},
		"comment": {
			src: `# bazel_dep(name = "re2", version = "2024-07-02")
bazel_dep(name = "re2", version = "2025-11-05")`,
			want: "2025-11-05",
		},
		"module with re2 in its name": {
			src: `bazel_dep(name = "re2", version = "2025-11-05")
bazel_dep(name = "re2_python", version = "2024-07-02")`,
			want: "2025-11-05",
		},
		"no entry": {
			src: `bazel_dep(name = "abseil-cpp", version = "20250814.1")`,
			err: errRE2Deps,
		},
		"two entries": {
			src: `bazel_dep(name = "re2", version = "2025-11-05")
bazel_dep(name = "re2", version = "2024-07-02")`,
			err: errRE2Deps,
		},
		"no version": {
			src: `bazel_dep(name = "re2")`,
			err: errRE2Deps,
		},
		"override": {
			src: `bazel_dep(name = "re2", version = "2025-11-05")
single_version_override(
    module_name = "re2",
    patches = ["//bazel:re2.patch"],
)`,
			err: errRE2Override,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := re2Release(tt.src)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
