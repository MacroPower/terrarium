package re2_test

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/envoybin"
	"go.jacobcolvin.com/terrarium/internal/re2"
)

// pinnedEnvoyDirEnv names the environment variable that makes
// [TestProgramSizeMatchesEnvoy] compare with the managed Envoy build
// for the host. Its value is the directory that holds the managed
// builds of the test. The test installs the pinned build there when the
// directory does not hold it.
//
// The envoy workflow in .github/workflows sets the variable and runs
// the test by its name. The tests of the envoybin package check the
// workflow against the two names, so change the workflow together with
// a name.
const pinnedEnvoyDirEnv = "TERRARIUM_TEST_ENVOY_DIR"

// The pieces of the random patterns of TestProgramSizeMatchesEnvoy.
// They do not hold a quote or a raw line feed, so each pattern stays on
// one line of the log of Envoy.
var (
	randomAtoms = []string{
		"a", "b", "k", "s", "K", "\u00e9", "\u00ff", ".", "(?s:.)", "[a-z]", "[^a]", `[^\n]`, `\d`, `\w`, `\W`,
		`\s`, `\pL`, `\PS`, `\pP`, "[[:alpha:]]", "[[:^punct:]]", "(?i:a)", "(?i:k)", "(?i:\u00e9)", "(?i:[a-z])",
		"(?i:[k-s])", "^", "$", `\b`, `\B`, `\A`, `\z`, "(?m:^)", "(?m:$)", `\xff`, `[\x00-\xff]`, "[\u00e0-\u00ff]",
		`\Qa.b\E`, "", "[ab]", "[Aa]", "[Kk]", "[a]", "(?i:[1])", "1", `\x{e9}`, `\351`, `\C`, `[\pL\d]`,
		`(?i:\P{Lu})`, "ab", "abc", `\PS`, `\PS`,
	}
	randomQuantifiers = []string{
		"", "", "", "*", "+", "?", "*?", "+?", "??", "{2}", "{3}", "{0}", "{0,2}", "{1,3}", "{2,}", "{3,5}",
		"{4,}?", "{0,3}?",
	}
	randomGroups = []string{"(", "(?:", "(?i:", "(?s:", "(?U:", "(?m:", "(?-s:", "(?P<n>"}
)

// randomPattern returns a random pattern of nested groups,
// alternations, and repetitions.
func randomPattern(rnd *rand.Rand, depth int) string {
	pick := func(s []string) string { return s[rnd.IntN(len(s))] }

	r := rnd.Float64()
	if depth <= 0 || r < 0.3 {
		atom := pick(randomAtoms)

		q := pick(randomQuantifiers)
		if q != "" && atom != "" {
			atom = "(?:" + atom + ")"
		}

		return atom + q
	}

	n := 2 + rnd.IntN(3)
	parts := make([]string, n)

	for i := range parts {
		parts[i] = randomPattern(rnd, depth-1)
	}

	sep := ""
	if r < 0.65 {
		sep = "|"
	}

	return pick(randomGroups) + strings.Join(parts, sep) + ")" + pick(randomQuantifiers)
}

// testEnvoy returns the path of the Envoy that the test compares with.
// That Envoy is the managed build for the host when [pinnedEnvoyDirEnv]
// names a directory, and the envoy on PATH otherwise. The test skips
// when the variable is empty and PATH does not hold envoy.
func testEnvoy(t *testing.T) string {
	t.Helper()

	dir := os.Getenv(pinnedEnvoyDirEnv)
	if dir != "" {
		path, err := envoybin.NewInstaller(dir).Install(t.Context())
		require.NoError(t, err)

		return path
	}

	path, err := exec.LookPath("envoy")
	if err != nil {
		t.Skip("envoy is not on PATH")
	}

	return path
}

// envoyValidate runs the Envoy at the path envoy with a bootstrap that
// matches a header against each pattern. It returns the output and the
// error of the run. The bootstrap sets the warning threshold of the
// program size to zero, so Envoy logs the size of each pattern.
func envoyValidate(t *testing.T, envoy string, patterns []string) (string, error) {
	t.Helper()

	routes := make([]any, len(patterns))
	for i, p := range patterns {
		routes[i] = map[string]any{
			"match": map[string]any{
				"prefix": "/",
				"headers": []any{map[string]any{
					"name":         "x-" + strconv.Itoa(i),
					"string_match": map[string]any{"safe_regex": map[string]any{"regex": p}},
				}},
			},
			"direct_response": map[string]any{"status": 200},
		}
	}

	bootstrap := map[string]any{
		"layered_runtime": map[string]any{"layers": []any{map[string]any{
			"name": "static",
			"static_layer": map[string]any{
				"re2.max_program_size.error_level": 4000000000,
				"re2.max_program_size.warn_level":  0,
			},
		}}},
		"static_resources": map[string]any{"listeners": []any{map[string]any{
			"name":    "listener",
			"address": map[string]any{"socket_address": map[string]any{"address": "127.0.0.1", "port_value": 10000}},
			"filter_chains": []any{map[string]any{"filters": []any{map[string]any{
				"name": "envoy.filters.network.http_connection_manager",
				"typed_config": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.filters.network." +
						"http_connection_manager.v3.HttpConnectionManager",
					"stat_prefix": "re2",
					"route_config": map[string]any{"virtual_hosts": []any{map[string]any{
						"name": "all", "domains": []any{"*"}, "routes": routes,
					}}},
					"http_filters": []any{map[string]any{
						"name": "envoy.filters.http.router",
						"typed_config": map[string]any{
							"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
						},
					}},
				},
			}}}},
		}}},
	}

	data, err := json.Marshal(bootstrap)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "envoy.json")
	require.NoError(t, os.WriteFile(path, data, 0o644))

	out, err := exec.CommandContext(t.Context(), envoy, "--mode", "validate", "-c", path, "--log-level", "warn").
		CombinedOutput()

	return string(out), err
}

// envoySizes returns the RE2 program size that the Envoy at the path
// envoy reports for each pattern, see [envoyValidate].
func envoySizes(t *testing.T, envoy string, patterns []string) map[string]int {
	t.Helper()

	out, err := envoyValidate(t, envoy, patterns)
	require.NoError(t, err, out)

	sizes := make(map[string]int)
	logged := regexp.MustCompile(`regex '(.*)' RE2 program size of (\d+) > max program size of 0 set for the warn`)

	for _, m := range logged.FindAllStringSubmatch(out, -1) {
		size, err := strconv.Atoi(m[2])
		require.NoError(t, err)

		sizes[m[1]] = size
	}

	return sizes
}

// TestProgramSizeMatchesEnvoy compares ProgramSize with an Envoy for
// the patterns of [sizeTests] and [syntaxTests] and for random
// patterns. It fails when the Envoy reports another size for a pattern
// that ProgramSize accepts. It also fails when the Envoy starts with a
// pattern that ProgramSize rejects with [re2.ErrSyntax], or reports
// another message for it. The test also checks that the Envoy rejects
// each pattern of [tooLargeTests]. The Envoy is the one of
// [testEnvoy]. The test fails when an Envoy release changes the size,
// the result, or the message that RE2 gives for one of these patterns.
func TestProgramSizeMatchesEnvoy(t *testing.T) {
	t.Parallel()

	envoy := testEnvoy(t)

	want := make(map[string]int)
	seen := make(map[string]bool)

	var patterns, rejected []string

	// The add function returns whether ProgramSize accepts p. It
	// returns false for an empty pattern and for a pattern that it
	// has seen.
	add := func(p string) bool {
		if seen[p] || p == "" {
			return false
		}

		seen[p] = true

		size, err := re2.ProgramSize(p)
		if err != nil {
			require.ErrorIs(t, err, re2.ErrSyntax, p)

			rejected = append(rejected, p)

			return false
		}

		want[p] = size
		patterns = append(patterns, p)

		return true
	}

	for _, tt := range sizeTests() {
		require.True(t, add(tt.pattern), tt.pattern)
	}

	for _, tt := range syntaxTests() {
		assert.Equal(t, tt.err == "", add(tt.pattern), tt.pattern)
	}

	rnd := rand.New(rand.NewPCG(1, 2))

	for added := 0; added < 400; {
		if add(randomPattern(rnd, 1+rnd.IntN(5))) {
			added++
		}
	}

	got := envoySizes(t, envoy, patterns)

	for _, p := range patterns {
		assert.Equal(t, want[p], got[p], "pattern %q", p)
	}

	// Envoy stops at the first pattern that RE2 rejects, so each
	// rejected pattern needs a run of its own. The line that Envoy logs
	// for the error ends with the message of RE2.
	for _, p := range rejected {
		_, err := re2.ProgramSize(p)
		msg := strings.TrimPrefix(err.Error(), re2.ErrSyntax.Error()+": ")

		out, err := envoyValidate(t, envoy, []string{p})
		require.Error(t, err, "pattern %q", p)
		assert.Contains(t, out, "': "+msg+"\n", "pattern %q", p)
	}

	for name, pattern := range tooLargeTests() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, err := envoyValidate(t, envoy, []string{pattern})
			require.Error(t, err)
			assert.Contains(t, out, "pattern too large - compile failed")
		})
	}
}
