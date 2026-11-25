package envoybin_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/envoybin"
)

// The tests of the envoy workflow are in this package for two reasons. The
// workflow guards the pin of this package, and this package is in the
// module at the root of the repository. The go command caches the result
// of a test. It drops the result only when a file that the test read
// inside its own module changes. A test in a module below the root
// therefore keeps its cached result after a change to the workflow.

// Path of the envoy workflow, and the names of its jobs and steps that the
// tests read. The path is relative to the directory of this package.
const (
	workflowPath = "../.github/workflows/envoy.yaml"

	jobChanges = "changes"
	jobVerify  = "verify"
	jobResult  = "result"

	stepDiff    = "Find changes that the verify jobs check"
	stepSetupGo = "Set up Go"
	stepCache   = "Cache the pinned Envoy build"
	stepVerify  = "Verify the pinned Envoy build"
	stepLoad    = "Load the proxy bootstraps with the pinned Envoy build"
	stepCompare = "Compare the RE2 program sizes with the pinned Envoy build"
	stepRelease = "Check the RE2 release of the pinned Envoy versions"
	stepResult  = "Check the results of the other jobs"
)

// The conditions of the envoy workflow that read the provenance output of
// the changes job. Each condition compares the output with "false", which
// is the only value that turns the provenance step off. A verify job
// therefore runs the step when the changes job did not set the output.
const (
	// provenanceRuns is true in a verify job that runs the provenance
	// step.
	provenanceRuns = "${{ needs.changes.outputs.provenance != 'false' }}"
	// provenanceSkipped is true in a verify job that skips the provenance
	// step.
	provenanceSkipped = "${{ needs.changes.outputs.provenance == 'false' }}"
)

// releaseRuns is the condition of the release step of the envoy workflow.
// It compares the release output of the changes job with "false", which is
// the only value that turns the step off. A verify job therefore runs the
// step when the changes job did not set the output.
const releaseRuns = "${{ needs.changes.outputs.release != 'false' }}"

// pinnedEnvoyDir is the directory of the runner that holds the pinned
// build of a verify job. A directory of the runner keeps the build out of
// the checkout.
const pinnedEnvoyDir = "${{ runner.temp }}/envoy"

// The test that the load step of the envoy workflow runs, and the
// variable that turns the test on. The test is in the terrarium command,
// and loadTestPath is the path of its file. The path is relative to the
// directory of this package.
const (
	loadTestPath = "../cmd/terrarium/proxy_bootstrap_test.go"
	loadTestName = "TestPinnedEnvoyLoadsProxyBootstraps"
	loadTestEnv  = "TERRARIUM_TEST_ENVOY_DIR"
)

// The test that the compare step of the envoy workflow runs. The test is
// in the internal/re2 package, and compareTestPath is the path of its
// file. The path is relative to the directory of this package. The test
// reads the variable of the load test.
const (
	compareTestPath = "../internal/re2/envoy_test.go"
	compareTestName = "TestProgramSizeMatchesEnvoy"
)

// The test that the release step of the envoy workflow runs, its file,
// and the environment variable that names the URL of the Envoy source
// for the test. The path is relative to the directory of this package.
const (
	releaseTestPath   = "../internal/re2/release_test.go"
	releaseTestName   = "TestEnvoyPinsUseRE2Release"
	releaseTestEnv    = "TERRARIUM_TEST_ENVOY_SOURCE"
	releaseTestSource = "https://raw.githubusercontent.com/envoyproxy/envoy"
)

// workflow holds the fields of a GitHub Actions workflow that the tests
// read.
type workflow struct {
	On   map[string]map[string]any `yaml:"on"`
	Jobs map[string]workflowJob    `yaml:"jobs"`
}

// workflowJob is one job of a [workflow].
type workflowJob struct {
	Outputs  map[string]string `yaml:"outputs"`
	Name     string            `yaml:"name"`
	If       string            `yaml:"if"`
	Needs    []string          `yaml:"needs"`
	Steps    []workflowStep    `yaml:"steps"`
	Strategy workflowStrategy  `yaml:"strategy"`
}

// workflowStrategy is the strategy of a [workflowJob].
type workflowStrategy struct {
	Matrix workflowMatrix `yaml:"matrix"`
}

// workflowMatrix is the matrix of a [workflowStrategy]. GitHub runs the
// job one time for each entry of Include, with the values of that entry.
type workflowMatrix struct {
	Include []map[string]string `yaml:"include"`
}

// workflowStep is one step of a [workflowJob].
type workflowStep struct {
	Env  map[string]string `yaml:"env"`
	With map[string]any    `yaml:"with"`
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	If   string            `yaml:"if"`
}

// readEnvoyWorkflow parses the envoy workflow of the repository.
func readEnvoyWorkflow(t *testing.T) workflow {
	t.Helper()

	data, err := os.ReadFile(filepath.FromSlash(workflowPath))
	require.NoError(t, err)

	var wf workflow

	require.NoError(t, yaml.Unmarshal(data, &wf))

	return wf
}

// step returns the step of the job that has the given name.
func (j workflowJob) step(t *testing.T, name string) workflowStep {
	t.Helper()

	for _, s := range j.Steps {
		if s.Name == name {
			return s
		}
	}

	require.FailNow(t, "the job has no step with the name "+name)

	return workflowStep{}
}

// scriptEnv returns a process environment that holds PATH, a home
// directory under dir, and the given variables. It keeps the settings of
// the user and of the host away from git.
func scriptEnv(dir string, vars map[string]string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_CONFIG_SYSTEM=" + os.DevNull,
		"GIT_AUTHOR_NAME=test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	}

	for k, v := range vars {
		env = append(env, k+"="+v)
	}

	return env
}

// runStep runs the script of a workflow step in dir with the given
// variables, the way that GitHub runs a step on a Linux runner. It returns
// the output of the script and the error of the shell.
func runStep(t *testing.T, step workflowStep, dir string, vars map[string]string) (string, error) {
	t.Helper()

	require.NotEmpty(t, step.Run, "the step %q runs no script", step.Name)

	cmd := exec.CommandContext(t.Context(), "bash", "-e", "-c", step.Run)
	cmd.Dir = dir
	cmd.Env = scriptEnv(dir, vars)

	out, err := cmd.CombinedOutput()

	return string(out), err
}

// git runs a git command in the repository at dir and returns its output
// without the final newline.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	cmd.Env = scriptEnv(dir, nil)

	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %s: %s", strings.Join(args, " "), out)

	return strings.TrimSpace(string(out))
}

// gitCommit changes each of the paths in the repository at dir and records
// the changes in one commit. The paths are relative to dir.
func gitCommit(t *testing.T, dir string, paths ...string) {
	t.Helper()

	for _, p := range paths {
		file := filepath.Join(dir, filepath.FromSlash(p))

		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))

		f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		require.NoError(t, err)

		_, err = f.WriteString("change\n")
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}

	git(t, dir, "add", "--all")
	git(t, dir, "commit", "--quiet", "--message", "change "+strings.Join(paths, " "))
}

// TestWorkflowReportsOneResult checks the parts of the envoy workflow that
// make its result job fit for a required status check. The workflow must
// start for every pull request, and the result job must run whatever the
// other jobs did.
func TestWorkflowReportsOneResult(t *testing.T) {
	t.Parallel()

	wf := readEnvoyWorkflow(t)

	// GitHub skips a workflow whose trigger has a filter that does not
	// match. A required check of that workflow then never reports, and
	// the pull request stays blocked.
	require.Contains(t, wf.On, "pull_request")
	assert.Empty(t, wf.On["pull_request"])
	require.Contains(t, wf.On, "push")
	assert.Equal(t, map[string]any{"branches": []any{"main"}}, wf.On["push"])

	changes := wf.Jobs[jobChanges]

	assert.Empty(t, changes.If)
	assert.Empty(t, changes.Needs)
	assert.Equal(t, map[string]string{
		"verify":     "${{ steps.diff.outputs.verify }}",
		"provenance": "${{ steps.diff.outputs.provenance }}",
		"release":    "${{ steps.diff.outputs.release }}",
	}, changes.Outputs)

	// The diff step reads the commit before a push, so the checkout must
	// fetch the history.
	require.NotEmpty(t, changes.Steps)
	assert.EqualValues(t, 0, changes.Steps[0].With["fetch-depth"])

	diff := changes.step(t, stepDiff)

	assert.Equal(t, "diff", diff.ID)
	assert.Equal(t, map[string]string{
		"EVENT_NAME": "${{ github.event_name }}",
		"BEFORE":     "${{ github.event.before }}",
	}, diff.Env)

	verify := wf.Jobs[jobVerify]

	assert.Equal(t, []string{jobChanges}, verify.Needs)
	assert.Equal(t, "${{ needs.changes.outputs.verify == 'true' }}", verify.If)

	result := wf.Jobs[jobResult]

	// A branch rule names a required check by the name of its job, so the
	// name must not depend on the run. Without the always() condition,
	// GitHub skips the job after a verify job fails, and a skipped job
	// satisfies a required check.
	assert.Equal(t, "envoy-pin", result.Name)
	assert.Equal(t, "${{ always() }}", result.If)
	assert.ElementsMatch(t, []string{jobChanges, jobVerify}, result.Needs)
	assert.Equal(t, map[string]string{
		"CHANGES_RESULT": "${{ needs.changes.result }}",
		"VERIFY_NEEDED":  "${{ needs.changes.outputs.verify }}",
		"VERIFY_RESULT":  "${{ needs.verify.result }}",
	}, result.step(t, stepResult).Env)
}

// TestWorkflowCoversManifestPlatforms checks that the envoy workflow has
// one verify job for each platform of [envoybin.DefaultManifest]. A
// platform without a job gets no provenance check.
func TestWorkflowCoversManifestPlatforms(t *testing.T) {
	t.Parallel()

	verify := readEnvoyWorkflow(t).Jobs[jobVerify]

	// The verify command fails when the runner is not the platform of
	// its matrix entry.
	step := verify.step(t, stepVerify)

	assert.Equal(t, `go run ./cmd/envoymanifest verify "$PLATFORM" "$ENVOY_DIR"`, step.Run)
	assert.Equal(t, "${{ matrix.platform }}", step.Env["PLATFORM"])

	var jobs []string

	for _, entry := range verify.Strategy.Matrix.Include {
		jobs = append(jobs, entry["platform"])
	}

	var want []string

	for p := range envoybin.DefaultManifest().Builds {
		want = append(want, p.String())
	}

	assert.ElementsMatch(t, want, jobs)
}

// TestWorkflowLoadsProxyBootstraps checks that each verify job of the
// envoy workflow runs the test that loads the proxy bootstraps with the
// pinned Envoy build. That test skips without its variable, and the go
// command passes when a pattern matches no test. A step with a stale name
// therefore passes and checks nothing. This test compares the names of
// the step with the names in the file of the test.
func TestWorkflowLoadsProxyBootstraps(t *testing.T) {
	t.Parallel()

	verify := readEnvoyWorkflow(t).Jobs[jobVerify]

	step := verify.step(t, stepLoad)

	// The -count flag turns off the test cache, and the pattern matches
	// exactly one test.
	assert.Equal(t, "go test -count=1 -run '^"+loadTestName+"$' ./cmd/terrarium", step.Run)

	// The test installs the build into the directory of the variable.
	assert.Equal(t, map[string]string{loadTestEnv: pinnedEnvoyDir}, step.Env)

	// The verify command keeps the build that it checked in the same
	// directory. The test then runs that build and downloads nothing, so
	// a job downloads its build one time.
	assert.Equal(t, pinnedEnvoyDir, verify.step(t, stepVerify).Env["ENVOY_DIR"])

	// The step must run a build only after the provenance checks of that
	// build passed. A restored build must be in the directory before the
	// test looks for it.
	names := make([]string, 0, len(verify.Steps))

	for _, s := range verify.Steps {
		names = append(names, s.Name)
	}

	assert.Less(t, slices.Index(names, stepVerify), slices.Index(names, stepLoad))
	assert.Less(t, slices.Index(names, stepCache), slices.Index(names, stepLoad))

	src, err := os.ReadFile(filepath.FromSlash(loadTestPath))
	require.NoError(t, err)

	assert.Contains(t, string(src), "\nfunc "+loadTestName+"(t *testing.T) {\n")
	assert.Contains(t, string(src), "\nconst pinnedEnvoyDirEnv = \""+loadTestEnv+"\"\n")
}

// TestWorkflowComparesProgramSizes checks that each verify job of the
// envoy workflow runs the test that compares the RE2 program sizes of
// the internal/re2 package with the pinned Envoy build. That test uses
// the envoy on PATH without its variable, and it skips when PATH does
// not hold envoy. This test compares the names of the step with the
// names in the file of the test. A step with a stale name then fails it.
func TestWorkflowComparesProgramSizes(t *testing.T) {
	t.Parallel()

	verify := readEnvoyWorkflow(t).Jobs[jobVerify]

	step := verify.step(t, stepCompare)

	assert.Equal(t, "go test -count=1 -run '^"+compareTestName+"$' ./internal/re2", step.Run)

	// The test installs the build into the directory of the load step, so
	// it finds the build that the load step installed.
	assert.Equal(t, map[string]string{loadTestEnv: pinnedEnvoyDir}, step.Env)

	// The step must run a build only after the provenance checks of that
	// build passed, and after the load step installed it.
	names := make([]string, 0, len(verify.Steps))

	for _, s := range verify.Steps {
		names = append(names, s.Name)
	}

	assert.Less(t, slices.Index(names, stepVerify), slices.Index(names, stepCompare))
	assert.Less(t, slices.Index(names, stepLoad), slices.Index(names, stepCompare))

	src, err := os.ReadFile(filepath.FromSlash(compareTestPath))
	require.NoError(t, err)

	assert.Contains(t, string(src), "\nfunc "+compareTestName+"(t *testing.T) {\n")
	assert.Contains(t, string(src), "\nconst pinnedEnvoyDirEnv = \""+loadTestEnv+"\"\n")
}

// TestWorkflowChecksRE2Release checks that the verify jobs of the envoy
// workflow run the test of the RE2 release. That test compares the release
// of RE2 that each Envoy pin builds with and the release that the
// internal/re2 package ports. It skips without its variable, and the go
// command passes when a pattern does not match any test. A step with a
// stale name therefore passes and checks nothing. This test compares the
// names of the step with the names in the file of the test.
//
// The test of the RE2 release reads the source of Envoy on GitHub, so an
// outage of GitHub fails it. The step must therefore run only when the
// release output of the changes job allows it.
func TestWorkflowChecksRE2Release(t *testing.T) {
	t.Parallel()

	step := readEnvoyWorkflow(t).Jobs[jobVerify].step(t, stepRelease)

	assert.Equal(t, "go test -count=1 -run '^"+releaseTestName+"$' ./internal/re2", step.Run)
	assert.Equal(t, map[string]string{releaseTestEnv: releaseTestSource}, step.Env)
	assert.Equal(t, releaseRuns, step.If)

	src, err := os.ReadFile(filepath.FromSlash(releaseTestPath))
	require.NoError(t, err)

	assert.Contains(t, string(src), "\nfunc "+releaseTestName+"(t *testing.T) {\n")
	assert.Contains(t, string(src), "\nconst envoySourceEnv = \""+releaseTestEnv+"\"\n")
}

// TestWorkflowChecksProvenanceForPinChanges checks the steps of a verify
// job that read the provenance output of the changes job. The provenance
// step reads documents of the publishers and of the GitHub API, so an
// outage of one of those services fails it. A change that leaves the pin
// as it is must therefore skip that step, and it must still run the load
// step.
func TestWorkflowChecksProvenanceForPinChanges(t *testing.T) {
	t.Parallel()

	wf := readEnvoyWorkflow(t)
	verify := wf.Jobs[jobVerify]

	assert.Equal(t, provenanceRuns, verify.step(t, stepVerify).If)

	// A job that runs the provenance step must not run object code that
	// an earlier run compiled. Only the other jobs therefore restore the
	// caches of Go.
	setup := verify.step(t, stepSetupGo)

	assert.True(t, strings.HasPrefix(setup.Uses, "actions/setup-go@"), setup.Uses)
	assert.Equal(t, provenanceSkipped, setup.With["cache"])

	// A job that skips the provenance step restores the build, so it
	// does not need the publisher. A job that runs the step must check
	// the download of its own run, so it checks only whether the cache
	// has the key.
	cache := verify.step(t, stepCache)

	assert.True(t, strings.HasPrefix(cache.Uses, "actions/cache@"), cache.Uses)
	assert.Equal(t, pinnedEnvoyDir, cache.With["path"])
	assert.Equal(t, provenanceRuns, cache.With["lookup-only"])

	// The key must change with the platform and with the pin. Without
	// the restore-keys input, the action never restores the directory of
	// another pin.
	key, ok := cache.With["key"].(string)
	require.True(t, ok)

	assert.Contains(t, key, "${{ matrix.platform }}")
	assert.Contains(t, key, "hashFiles('envoybin/manifest.go')")
	assert.NotContains(t, cache.With, "restore-keys")
	assert.FileExists(t, "manifest.go")

	// The provenance step and the release step are the only steps with a
	// condition, so every verify job runs the load step.
	for _, s := range verify.Steps {
		if s.Name != stepVerify && s.Name != stepRelease {
			assert.Empty(t, s.If, "step %q", s.Name)
		}
	}

	// The two steps with a condition on their cache are the only steps of
	// the workflow that restore the state of an earlier run.
	for name, job := range wf.Jobs {
		for _, s := range job.Steps {
			if name == jobVerify && (s.Name == stepSetupGo || s.Name == stepCache) {
				continue
			}

			assert.NotContains(t, s.Uses, "cache", "step %q of job %q", s.Name, name)
			assert.NotContains(t, s.Uses, "actions/setup-go@", "step %q of job %q", s.Name, name)
		}
	}
}

// TestWorkflowFindsChanges runs the diff step of the envoy workflow in a
// repository that holds one change. The verify output of the step decides
// whether the verify jobs run. The provenance output decides whether they
// run the provenance step, and the release output decides whether they run
// the release step. A change to the pin of envoybin or to the workflow must
// run every step. A change to the code that checks the pin must run the
// provenance step. A change to a pin or to the release that internal/re2
// ports must run the release step.
//
// The verify jobs load the bootstraps that the terrarium command generates,
// and they compare internal/re2 with the pinned builds. A change to the
// command or to a package of the repository that the command imports must
// therefore start the verify jobs. One of those packages is internal/re2.
// Such a change must skip the provenance step and the release step, which
// fail during an outage of a service that they read.
func TestWorkflowFindsChanges(t *testing.T) {
	t.Parallel()

	const (
		eventPullRequest = "pull_request"
		eventPush        = "push"
		eventManual      = "workflow_dispatch"

		readme    = "README.md"
		manifest  = "envoybin/manifest.go"
		generator = "envoy/route.go"

		// testHelper and limaFlake are files that the terrarium command
		// is not built from.
		testHelper = "dnstest/dnstest.go"
		limaFlake  = "lima/flake.nix"
	)

	// The outputs that the step writes for each kind of change.
	const (
		// wantAll starts the verify jobs with every step.
		wantAll = "verify=true\nprovenance=true\nrelease=true\n"
		// wantProvenance starts the verify jobs without the release step.
		wantProvenance = "verify=true\nprovenance=true\nrelease=false\n"
		// wantRelease starts the verify jobs without the provenance step.
		wantRelease = "verify=true\nprovenance=false\nrelease=true\n"
		// wantLoad starts the verify jobs without the provenance step and
		// without the release step.
		wantLoad = "verify=true\nprovenance=false\nrelease=false\n"
		// wantNone does not start the verify jobs.
		wantNone = "verify=false\nprovenance=false\nrelease=false\n"
	)

	type changeTest struct {
		// event is the name of the event that starts the workflow.
		event string
		// before replaces the commit before a push when it is not empty.
		before string
		// want holds the lines that the step writes to its output file.
		want string
		// commits holds the paths that each commit of the change touches.
		commits [][]string
		// base holds the paths that the base branch of a pull request
		// touches after the change forks from it.
		base []string
	}

	tests := map[string]changeTest{
		"pull request changes the manifest": {
			event:   eventPullRequest,
			commits: [][]string{{manifest}},
			want:    wantAll,
		},
		"pull request changes the manifest in an earlier commit": {
			event:   eventPullRequest,
			commits: [][]string{{manifest}, {readme}},
			want:    wantAll,
		},
		"pull request changes the installer": {
			event:   eventPullRequest,
			commits: [][]string{{"envoybin/envoybin.go"}},
			want:    wantAll,
		},
		"pull request changes the manifest tool": {
			event:   eventPullRequest,
			commits: [][]string{{"cmd/envoymanifest/verify.go"}},
			want:    wantProvenance,
		},
		"pull request changes the Go version": {
			event:   eventPullRequest,
			commits: [][]string{{"go.work"}},
			want:    wantProvenance,
		},
		"pull request changes the workspace sums": {
			event:   eventPullRequest,
			commits: [][]string{{"go.work.sum"}},
			want:    wantProvenance,
		},
		"pull request changes the workflow": {
			event:   eventPullRequest,
			commits: [][]string{{".github/workflows/envoy.yaml"}},
			want:    wantAll,
		},
		"pull request changes the manifest and the bootstrap generator": {
			event:   eventPullRequest,
			commits: [][]string{{generator}, {manifest}},
			want:    wantAll,
		},
		"pull request changes the bootstrap generator": {
			event:   eventPullRequest,
			commits: [][]string{{generator}},
			want:    wantLoad,
		},
		"pull request changes the bootstrap generator and other files": {
			event:   eventPullRequest,
			commits: [][]string{{readme}, {generator, testHelper}},
			want:    wantLoad,
		},
		"pull request changes the proxy command": {
			event:   eventPullRequest,
			commits: [][]string{{"cmd/terrarium/proxy.go"}},
			want:    wantLoad,
		},
		"pull request changes the tests of the proxy bootstraps": {
			event:   eventPullRequest,
			commits: [][]string{{"cmd/terrarium/proxy_bootstrap_test.go"}},
			want:    wantLoad,
		},
		"pull request changes the RE2 port": {
			event:   eventPullRequest,
			commits: [][]string{{"internal/re2/compile.go"}},
			want:    wantLoad,
		},
		"pull request changes the RE2 release of the port": {
			event:   eventPullRequest,
			commits: [][]string{{"internal/re2/release.go"}},
			want:    wantRelease,
		},
		"pull request changes the test of the RE2 release": {
			event:   eventPullRequest,
			commits: [][]string{{"internal/re2/release_test.go"}},
			want:    wantRelease,
		},
		"pull request changes the Envoy image of container mode": {
			event:   eventPullRequest,
			commits: [][]string{{"ci/main.go"}},
			want:    wantRelease,
		},
		"pull request changes the manifest tool and the Envoy image of container mode": {
			event:   eventPullRequest,
			commits: [][]string{{"cmd/envoymanifest/verify.go"}, {"ci/main.go"}},
			want:    wantAll,
		},
		"pull request changes the CI module beside the Envoy image": {
			event:   eventPullRequest,
			commits: [][]string{{"ci/go.mod"}},
			want:    wantNone,
		},
		"pull request changes the module requirements": {
			event:   eventPullRequest,
			commits: [][]string{{"go.mod"}},
			want:    wantLoad,
		},
		"pull request changes the module sums": {
			event:   eventPullRequest,
			commits: [][]string{{"go.sum"}},
			want:    wantLoad,
		},
		"pull request changes other files": {
			event:   eventPullRequest,
			commits: [][]string{{readme}, {testHelper, ".github/workflows/validate.yaml"}},
			want:    wantNone,
		},
		"base branch changes the manifest after the fork": {
			event:   eventPullRequest,
			commits: [][]string{{readme}},
			base:    []string{manifest},
			want:    wantNone,
		},
		// The run for the push to the base branch checks the pin of the
		// base branch.
		"base branch changes the manifest after the fork of a change to the bootstrap generator": {
			event:   eventPullRequest,
			commits: [][]string{{generator}},
			base:    []string{manifest},
			want:    wantLoad,
		},
		"push changes the manifest": {
			event:   eventPush,
			commits: [][]string{{manifest}},
			want:    wantAll,
		},
		"push changes the manifest in an earlier commit": {
			event:   eventPush,
			commits: [][]string{{manifest}, {readme}},
			want:    wantAll,
		},
		"push changes the bootstrap generator": {
			event:   eventPush,
			commits: [][]string{{generator}, {readme}},
			want:    wantLoad,
		},
		"push changes other files": {
			event:   eventPush,
			commits: [][]string{{readme}, {limaFlake}},
			want:    wantNone,
		},
		"push creates the branch": {
			event:   eventPush,
			before:  strings.Repeat("0", 40),
			commits: [][]string{{readme}},
			want:    wantAll,
		},
		"push replaces a commit that the history does not hold": {
			event:   eventPush,
			before:  strings.Repeat("1", 40),
			commits: [][]string{{readme}},
			want:    wantAll,
		},
		"manual run": {
			event:   eventManual,
			commits: [][]string{{readme}},
			want:    wantAll,
		},
	}

	// The terrarium command generates the proxy bootstraps, and the go
	// command builds it from each package that it imports. A change to
	// such a package can therefore change the bootstraps, so it must start
	// the verify jobs. Among those packages, only envoybin holds the pin,
	// so a change to it runs every step. None of them holds the code that
	// checks the pin.
	for _, dir := range commandPackageDirs(t) {
		want := wantLoad
		if dir == "envoybin" {
			want = wantAll
		}

		tests["pull request changes the package in "+dir] = changeTest{
			event:   eventPullRequest,
			commits: [][]string{{dir + "/change.go"}},
			want:    want,
		}
	}

	step := readEnvoyWorkflow(t).Jobs[jobChanges].step(t, stepDiff)

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()

			git(t, dir, "init", "--quiet", "--initial-branch", "main")
			gitCommit(t, dir, "LICENSE")

			vars := map[string]string{
				"EVENT_NAME":    tt.event,
				"GITHUB_OUTPUT": filepath.Join(t.TempDir(), "output"),
			}

			if tt.event == eventPush {
				vars["BEFORE"] = git(t, dir, "rev-parse", "HEAD")
			}

			if tt.before != "" {
				vars["BEFORE"] = tt.before
			}

			if tt.event == eventPullRequest {
				git(t, dir, "switch", "--quiet", "--create", "change")
			}

			for _, paths := range tt.commits {
				gitCommit(t, dir, paths...)
			}

			// GitHub checks out the merge of the pull request into its
			// base branch. The base branch is the first parent.
			if tt.event == eventPullRequest {
				git(t, dir, "switch", "--quiet", "main")

				if len(tt.base) > 0 {
					gitCommit(t, dir, tt.base...)
				}

				git(t, dir, "merge", "--quiet", "--no-ff", "--message", "merge", "change")
			}

			out, err := runStep(t, step, dir, vars)
			require.NoError(t, err, out)

			got, err := os.ReadFile(vars["GITHUB_OUTPUT"])
			require.NoError(t, err)

			assert.Equal(t, tt.want, string(got))
		})
	}
}

// commandPackageDirs returns the directory of each package of the
// repository that the go command builds the terrarium command from. Those
// packages are the command and each package of the repository that it
// imports, directly or through another package. The directories are
// relative to the root of the repository, with forward slashes.
//
// A build constraint can give the command another import on another
// platform. The function therefore lists the packages for each platform
// of [envoybin.DefaultManifest], because the envoy workflow has one verify
// job for each of those platforms.
//
// The go command reuses the cached result of a test until a file changes
// that the process of the test opened. It does not track the files that
// `go list` reads, because `go list` runs in a process of its own. The
// function therefore opens the files that decide its result:
//
//   - The directory of each package of the result. The Go files of those
//     directories hold the imports and the build constraints of the
//     packages. For a directory, the go command compares the name, the
//     size, and the modification time of each entry.
//   - The go.work file, and the go.mod file of each module of the
//     workspace. Those files decide which import paths name a package of
//     the repository.
//
// [TestWorkflowFindsChangesReadsCommandPackages] checks that
// [TestWorkflowFindsChanges] opens them.
func commandPackageDirs(t *testing.T) []string {
	t.Helper()

	root := repositoryRoot(t)

	var dirs []string

	for p := range envoybin.DefaultManifest().Builds {
		// The go command lists the packages of the platform that the
		// two variables name.
		for _, dir := range goList(t, root, []string{"GOOS=" + p.OS, "GOARCH=" + p.Arch},
			"-deps", "-f", "{{if .Module}}{{if .Module.Main}}{{.Dir}}{{end}}{{end}}",
			"./cmd/terrarium") {
			rel, err := filepath.Rel(root, dir)
			require.NoError(t, err)

			rel = filepath.ToSlash(rel)
			if !slices.Contains(dirs, rel) {
				dirs = append(dirs, rel)
			}
		}
	}

	// The list must hold the command and the packages that generate the
	// bootstraps and their certificates.
	require.Contains(t, dirs, "cmd/terrarium")
	require.Contains(t, dirs, "envoy")
	require.Contains(t, dirs, "certs")

	for _, dir := range dirs {
		_, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
		require.NoError(t, err)
	}

	files := append(goList(t, root, nil, "-m", "-f", "{{.GoMod}}"), filepath.Join(root, "go.work"))

	for _, file := range files {
		_, err := os.ReadFile(file)
		require.NoError(t, err)
	}

	return dirs
}

// repositoryRoot returns the absolute path of the root of the repository,
// which is the parent of the directory of this package.
func repositoryRoot(t *testing.T) string {
	t.Helper()

	root, err := filepath.Abs("..")
	require.NoError(t, err)

	return root
}

// goList runs `go list` with the given arguments in dir, and it adds the
// variables of env to the environment of the command. It returns the lines
// of the output that are not empty.
func goList(t *testing.T, dir string, env []string, args ...string) []string {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "go", append([]string{"list"}, args...)...)
	cmd.Dir = dir

	cmd.Env = append(os.Environ(), env...)

	out, err := cmd.Output()
	require.NoError(t, err, "go list %s with %s", strings.Join(args, " "), strings.Join(env, " "))

	var lines []string

	for line := range strings.Lines(string(out)) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}

	return lines
}

// TestWorkflowFindsChangesReadsCommandPackages checks that
// [TestWorkflowFindsChanges] opens the files that decide the result of
// [commandPackageDirs]. Without those files in its test log, the go
// command reuses a cached pass of the test after the terrarium command
// imports another package of the repository. CI does not keep a test
// cache, so the test then fails first in CI.
//
// The go command passes the -test.testlogfile flag to a test binary. The
// binary then writes one line to that file for each file and directory
// that it opens. The go command builds the key of the cached result from
// those lines. This test runs [TestWorkflowFindsChanges] with the flag in
// a process of its own, and it reads the lines.
func TestWorkflowFindsChangesReadsCommandPackages(t *testing.T) {
	t.Parallel()

	log := filepath.Join(t.TempDir(), "testlog")

	// The second element of the pattern matches only an empty name, so
	// the process runs the test without its subtests.
	cmd := exec.CommandContext(t.Context(), os.Args[0],
		"-test.run=^TestWorkflowFindsChanges$/^$", "-test.testlogfile="+log)

	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))

	data, err := os.ReadFile(log)
	require.NoError(t, err)

	lines := strings.Split(string(data), "\n")
	root := repositoryRoot(t)

	var paths []string

	for _, dir := range commandPackageDirs(t) {
		paths = append(paths, filepath.Join(root, filepath.FromSlash(dir)))
	}

	paths = append(paths, goList(t, root, nil, "-m", "-f", "{{.GoMod}}")...)
	paths = append(paths, filepath.Join(root, "go.work"))

	var missing []string

	for _, path := range paths {
		if slices.Contains(lines, "open "+path) {
			continue
		}

		rel, err := filepath.Rel(root, path)
		require.NoError(t, err)

		missing = append(missing, filepath.ToSlash(rel))
	}

	assert.Empty(t, missing, "the test log does not hold these paths of the repository")
}

// TestWorkflowResult runs the step of the result job of the envoy workflow
// with the results that GitHub can report for the other jobs. The step
// must fail for every combination in which a verify job did not pass for
// a change to a file that the verify jobs check.
func TestWorkflowResult(t *testing.T) {
	t.Parallel()

	// The results that GitHub reports for a job.
	const (
		success  = "success"
		failure  = "failure"
		canceled = "cancelled" //nolint:misspell // GitHub spells the result with two l's.
		skipped  = "skipped"
	)

	tests := map[string]struct {
		// changes is the result of the changes job.
		changes string
		// needed is the verify output of the changes job.
		needed string
		// verify is the result of the verify jobs.
		verify string
		// pass says whether the step succeeds.
		pass bool
	}{
		"verify needed and every verify job passed": {
			changes: success, needed: "true", verify: success, pass: true,
		},
		"verify not needed and no verify job ran": {
			changes: success, needed: "false", verify: skipped, pass: true,
		},
		"verify needed and a verify job failed": {
			changes: success, needed: "true", verify: failure,
		},
		"verify needed and a verify job was canceled": {
			changes: success, needed: "true", verify: canceled,
		},
		"verify needed and no verify job ran": {
			changes: success, needed: "true", verify: skipped,
		},
		"changes job set no output": {
			changes: success, needed: "", verify: skipped,
		},
		"changes job failed": {
			changes: failure, needed: "", verify: skipped,
		},
		"changes job was canceled": {
			changes: canceled, needed: "", verify: skipped,
		},
		"changes job was skipped": {
			changes: skipped, needed: "", verify: skipped,
		},
		"changes job was canceled after it set the output": {
			changes: canceled, needed: "false", verify: skipped,
		},
		"no result": {
			changes: "", needed: "", verify: "",
		},
	}

	step := readEnvoyWorkflow(t).Jobs[jobResult].step(t, stepResult)

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, err := runStep(t, step, t.TempDir(), map[string]string{
				"CHANGES_RESULT": tt.changes,
				"VERIFY_NEEDED":  tt.needed,
				"VERIFY_RESULT":  tt.verify,
			})

			if tt.pass {
				require.NoError(t, err, out)
				assert.NotContains(t, out, "::error::")

				return
			}

			var exitErr *exec.ExitError

			require.ErrorAs(t, err, &exitErr, out)
			assert.Equal(t, 1, exitErr.ExitCode(), out)
			assert.Contains(t, out, "::error::")
		})
	}
}
