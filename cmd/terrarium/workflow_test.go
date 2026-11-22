package main

import (
	"go/build"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of the validate workflow are in this package for two
// reasons. The macOS job of the workflow runs the tests of this package,
// and this package is in the module at the root of the repository. The
// go command caches the result of a test. It drops the result only when
// a file that the test read inside its own module changes.

// Path of the validate workflow, and the names of its job and step that
// run the tests of this package on macOS. The path is relative to the
// directory of this package.
const (
	validateWorkflowPath = "../../.github/workflows/validate.yaml"

	jobTestMacOS  = "test-macos"
	stepTestMacOS = "Test the terrarium command"
)

// firstARM64MacOSVersion is the first version of macOS whose macos-N
// runner label names a machine with an arm64 CPU.
const firstARM64MacOSVersion = 14

var (
	// testFuncPattern matches the declaration of a test function in a Go
	// source file. Its first group holds the name of the function.
	testFuncPattern = regexp.MustCompile(`(?m)^func (Test\w+)\(`)

	// macOSRunnerPattern matches the macos-N label and the macos-N-xlarge
	// label of a GitHub-hosted macOS runner. Its first group holds N, the
	// version of macOS.
	macOSRunnerPattern = regexp.MustCompile(`^macos-(\d+)(?:-xlarge)?$`)
)

// workflow holds the fields of a GitHub Actions workflow that the tests
// read. On holds the value of the on key, which names one event, holds
// a list of events, or maps each event to its filters.
type workflow struct {
	On   any                    `yaml:"on"`
	Jobs map[string]workflowJob `yaml:"jobs"`
}

// workflowJob is one job of a [workflow]. RunsOn holds the value of the
// runs-on key. The key names one runner label, holds a list of labels,
// or maps the group and the labels of a runner. If, ContinueOnError,
// and RunsOn are nil when the job does not set their keys.
type workflowJob struct {
	If              any            `yaml:"if"`
	ContinueOnError any            `yaml:"continue-on-error"`
	RunsOn          any            `yaml:"runs-on"`
	Steps           []workflowStep `yaml:"steps"`
}

// workflowStep is one step of a [workflowJob]. If and ContinueOnError
// are nil when the step does not set their keys.
type workflowStep struct {
	If              any    `yaml:"if"`
	ContinueOnError any    `yaml:"continue-on-error"`
	Name            string `yaml:"name"`
	Run             string `yaml:"run"`
}

// triggers returns the events that start the workflow, each with its
// filters. An event that the on key names without a mapping does not
// have filters, so its value is nil.
func (wf workflow) triggers() map[string]any {
	switch on := wf.On.(type) {
	case string:
		return map[string]any{on: nil}

	case []any:
		events := make(map[string]any, len(on))
		for _, event := range on {
			if name, ok := event.(string); ok {
				events[name] = nil
			}
		}

		return events

	case map[string]any:
		return on

	default:
		return nil
	}
}

// parseWorkflow parses the GitHub Actions workflow in data.
func parseWorkflow(t *testing.T, data []byte) workflow {
	t.Helper()

	var wf workflow

	require.NoError(t, yaml.Unmarshal(data, &wf))

	return wf
}

// readValidateWorkflow parses the validate workflow of the repository.
func readValidateWorkflow(t *testing.T) workflow {
	t.Helper()

	data, err := os.ReadFile(filepath.FromSlash(validateWorkflowPath))
	require.NoError(t, err)

	return parseWorkflow(t, data)
}

// arm64MacOSRunner reports whether runsOn holds a label that names one
// version of macOS on a GitHub-hosted runner with an arm64 CPU. From
// macos-14 on, the macos-N label and the macos-N-xlarge label name such
// a runner. The macos-N-large and macos-N-intel labels name a runner
// with an x86-64 CPU. Before macos-14, the macos-N label also named an
// x86-64 runner.
//
// Renovate raises N in the label of a job in a pull request, so the
// function accepts each later version. The function rejects the
// macos-latest label, because GitHub moves that label to the next
// version of macOS without a pull request.
func arm64MacOSRunner(runsOn any) bool {
	label, ok := runsOn.(string)
	if !ok {
		return false
	}

	m := macOSRunnerPattern.FindStringSubmatch(label)
	if m == nil {
		return false
	}

	version, err := strconv.Atoi(m[1])

	return err == nil && version >= firstARM64MacOSVersion
}

// macOSJobContext returns the build context of the command of the macOS
// job. [TestValidateWorkflowTestsOnMacOS] checks that the runner of the
// job has an arm64 CPU. The runner also has the C compiler of Xcode, so
// the go command builds with cgo there. The -race flag of the command
// adds the race build tag.
func macOSJobContext() build.Context {
	ctx := build.Default
	ctx.GOOS = "darwin"
	ctx.GOARCH = "arm64"
	ctx.CgoEnabled = true
	ctx.ToolTags = append(slices.Clip(ctx.ToolTags), "race")

	return ctx
}

// macOSJobTests returns the names of the test functions that the test
// files in dir declare. It reads only the files that the command of the
// macOS job builds.
func macOSJobTests(t *testing.T, dir string) []string {
	t.Helper()

	ctx := macOSJobContext()

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)

	var tests []string

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, "_test.go") {
			continue
		}

		match, err := ctx.MatchFile(dir, name)
		require.NoError(t, err)

		if !match {
			continue
		}

		src, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)

		for _, m := range testFuncPattern.FindAllStringSubmatch(string(src), -1) {
			tests = append(tests, m[1])
		}
	}

	return tests
}

// TestValidateWorkflowTestsOnMacOS checks that the validate workflow
// runs the tests of this package on a macOS runner for every pull
// request. It also checks that a failed test fails the job. On macOS,
// [Proxy] starts an [envoyGuard], and the tests on Linux do not run the
// guard on the macOS kernel.
func TestValidateWorkflowTestsOnMacOS(t *testing.T) {
	t.Parallel()

	wf := readValidateWorkflow(t)

	// GitHub skips a workflow whose trigger has a filter that does not
	// match, and the job then does not report a result.
	events := wf.triggers()
	require.Contains(t, events, "pull_request")
	assert.Empty(t, events["pull_request"])

	job, ok := wf.Jobs[jobTestMacOS]
	require.True(t, ok, "the workflow has no job with the ID %s", jobTestMacOS)

	// The build context of macOSJobContext holds the CPU architecture
	// of this runner.
	assert.True(t, arm64MacOSRunner(job.RunsOn),
		"the runs-on value %v does not name one version of macOS on a runner with an arm64 CPU", job.RunsOn)

	// A condition can skip the job, and GitHub reports a job that
	// continues on an error as passed.
	assert.Nil(t, job.If)
	assert.Nil(t, job.ContinueOnError)

	i := slices.IndexFunc(job.Steps, func(s workflowStep) bool {
		return s.Name == stepTestMacOS
	})
	require.GreaterOrEqual(t, i, 0, "the job has no step with the name %s", stepTestMacOS)

	step := job.Steps[i]

	// The command does not have a -run pattern, so it runs each test
	// of the package that builds on the runner. The -race flag turns on
	// the race detector, and the -count flag turns off the test cache.
	// The build context of macOSJobContext holds the build tag of the
	// -race flag.
	assert.Equal(t, "go test -race -count=1 ./cmd/terrarium", step.Run)
	assert.Nil(t, step.If)
	assert.Nil(t, step.ContinueOnError)
}

// TestWorkflowTriggers checks that a [workflow] reads the events of
// each form of the on key.
func TestWorkflowTriggers(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		want map[string]any
		on   string
	}{
		"one event": {
			on:   "on: pull_request\n",
			want: map[string]any{"pull_request": nil},
		},
		"list of events": {
			on:   "on: [push, pull_request]\n",
			want: map[string]any{"push": nil, "pull_request": nil},
		},
		"events with filters": {
			on: "on:\n  pull_request:\n  push:\n    branches: [main]\n",
			want: map[string]any{
				"pull_request": nil,
				"push":         map[string]any{"branches": []any{"main"}},
			},
		},
		"schedule": {
			on: "on:\n  pull_request:\n  schedule:\n    - cron: \"0 0 * * 1\"\n",
			want: map[string]any{
				"pull_request": nil,
				"schedule":     []any{map[string]any{"cron": "0 0 * * 1"}},
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			wf := parseWorkflow(t, []byte(tc.on))
			assert.Equal(t, tc.want, wf.triggers())
		})
	}
}

// TestWorkflowRunsOn checks that a [workflow] reads each form of the
// runs-on key of a job.
func TestWorkflowRunsOn(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		want any
		jobs string
	}{
		"label": {
			jobs: "jobs:\n  test:\n    runs-on: macos-15\n",
			want: "macos-15",
		},
		"list of labels": {
			jobs: "jobs:\n  test:\n    runs-on: [self-hosted, macos]\n",
			want: []any{"self-hosted", "macos"},
		},
		"group": {
			jobs: "jobs:\n  test:\n    runs-on:\n      group: mac\n      labels: [arm64]\n",
			want: map[string]any{"group": "mac", "labels": []any{"arm64"}},
		},
		"reusable workflow": {
			jobs: "jobs:\n  test:\n    uses: ./.github/workflows/test.yaml\n",
			want: nil,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			wf := parseWorkflow(t, []byte(tc.jobs))
			require.Contains(t, wf.Jobs, "test")
			assert.Equal(t, tc.want, wf.Jobs["test"].RunsOn)
		})
	}
}

// TestARM64MacOSRunner checks the runs-on values that arm64MacOSRunner
// accepts. Each label that names one version of macOS on a GitHub-hosted
// runner with an arm64 CPU passes, and every other value fails.
func TestARM64MacOSRunner(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		runsOn any
		want   bool
	}{
		"macos-15":         {runsOn: "macos-15", want: true},
		"macos-26":         {runsOn: "macos-26", want: true},
		"macos-26-xlarge":  {runsOn: "macos-26-xlarge", want: true},
		"macos-14":         {runsOn: "macos-14", want: true},
		"macos-13":         {runsOn: "macos-13", want: false},
		"macos-15-intel":   {runsOn: "macos-15-intel", want: false},
		"macos-26-intel":   {runsOn: "macos-26-intel", want: false},
		"macos-15-large":   {runsOn: "macos-15-large", want: false},
		"macos-latest":     {runsOn: "macos-latest", want: false},
		"linux":            {runsOn: "ubuntu-24.04-arm", want: false},
		"list of labels":   {runsOn: []any{"macos-15"}, want: false},
		"no runs-on value": {runsOn: nil, want: false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, arm64MacOSRunner(tc.runsOn))
		})
	}
}

// TestMacOSJobRunsGuardTests checks that the macOS job of the validate
// workflow runs the tests of the Envoy guard. The command of the job
// runs each test of this package whose file builds for darwin on arm64
// with cgo and the race detector. A build constraint that takes such a
// file out of that build also takes its tests out of the job, and the
// job still passes.
func TestMacOSJobRunsGuardTests(t *testing.T) {
	t.Parallel()

	// One test kills the process that started a guard, and the other
	// kills a proxy that started Envoy in the group of its guard.
	want := []string{"TestEnvoyGuardParentDeath", "TestProxyEnvoyParentDeath"}

	tests := macOSJobTests(t, ".")

	for _, name := range want {
		assert.True(t, slices.Contains(tests, name), "no file that the macOS job builds declares %s", name)
	}
}

// TestMacOSJobTests checks that macOSJobTests reads the build
// constraints of a test file the way the command of the macOS job
// builds the file.
func TestMacOSJobTests(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		file   string
		header string
		want   bool
	}{
		"no constraint":    {file: "a_test.go", want: true},
		"darwin file name": {file: "a_darwin_test.go", want: true},
		"linux file name":  {file: "a_linux_test.go", want: false},
		"amd64 file name":  {file: "a_amd64_test.go", want: false},
		"not linux":        {file: "a_test.go", header: "//go:build !linux", want: true},
		"linux":            {file: "a_test.go", header: "//go:build linux", want: false},
		"arm64":            {file: "a_test.go", header: "//go:build arm64", want: true},
		"race":             {file: "a_test.go", header: "//go:build race", want: true},
		"not race":         {file: "a_test.go", header: "//go:build !race", want: false},
		"cgo":              {file: "a_test.go", header: "//go:build cgo", want: true},
		"not cgo":          {file: "a_test.go", header: "//go:build !cgo", want: false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			src := tc.header + "\n\npackage main\n\nfunc TestCase(t *testing.T) {}\n"
			require.NoError(t, os.WriteFile(filepath.Join(dir, tc.file), []byte(src), 0o644))

			got := macOSJobTests(t, dir)
			if tc.want {
				assert.Equal(t, []string{"TestCase"}, got)
			} else {
				assert.Empty(t, got)
			}
		})
	}
}
