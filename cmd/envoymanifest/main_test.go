package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.jacobcolvin.com/terrarium/envoybin"
)

func TestRunRejectsArguments(t *testing.T) {
	t.Parallel()

	// No platform has this name, so the host is always a different
	// platform.
	const otherPlatform = "testos-testarch"

	keep := filepath.Join(t.TempDir(), "envoy")

	tests := map[string]struct {
		err  error
		msg  string
		args []string
	}{
		"no command": {
			err: ErrUsage,
		},
		"unknown command": {
			args: []string{"install"},
			err:  ErrUsage,
		},
		"update with two files": {
			args: []string{cmdUpdate, "a.go", "b.go"},
			err:  ErrUsage,
		},
		"verify with two directories": {
			args: []string{cmdVerify, otherPlatform, "a", "b"},
			err:  ErrUsage,
		},
		"verify for a platform that is not the host": {
			args: []string{cmdVerify, otherPlatform},
			err:  ErrHost,
			msg:  "want " + otherPlatform + ", host is " + envoybin.HostPlatform().String(),
		},
		// The command checks the platform before it creates the directory.
		"verify with a directory for a platform that is not the host": {
			args: []string{cmdVerify, otherPlatform, keep},
			err:  ErrHost,
			msg:  "want " + otherPlatform + ", host is " + envoybin.HostPlatform().String(),
		},
		// The shell passes an empty argument for an unset variable. A
		// command that accepts it passes and does not keep a build.
		"verify with an empty directory": {
			args: []string{cmdVerify, otherPlatform, ""},
			err:  ErrEmptyDir,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			err := run(t.Context(), tc.args, &out)
			require.ErrorIs(t, err, tc.err)
			require.ErrorContains(t, err, tc.msg)
			assert.Empty(t, out.String())
			assert.NoDirExists(t, keep)
		})
	}
}

// TestRunUpdateSource checks which source file the update command reads.
// Neither file exists, so the command stops before the first download.
func TestRunUpdateSource(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "missing.go")

	tests := map[string]struct {
		// want is the path of the source file in the error.
		want string
		args []string
	}{
		"file argument": {
			args: []string{cmdUpdate, missing},
			want: missing,
		},
		// The test runs in the directory of this package, which has no
		// file at the default path.
		"default path": {
			args: []string{cmdUpdate},
			want: manifestSource,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			err := run(t.Context(), tc.args, &out)
			require.ErrorIs(t, err, ErrManifestSource)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.ErrorContains(t, err, tc.want)
			assert.Empty(t, out.String())
		})
	}
}

// TestNames pins the names of the commands and the default path of the
// source file. The envoy workflow, the Renovate configuration, and the
// tests of the envoybin package hold these values as literals. A change
// to one of the values fails this test, so the change must also update
// those files and this test.
func TestNames(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "update", cmdUpdate)
	assert.Equal(t, "verify", cmdVerify)
	assert.Equal(t, "envoybin/manifest.go", manifestSource)
}

func TestGithubToken(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		env  map[string]string
		want string
	}{
		"no variable": {},
		"GH_TOKEN": {
			env:  map[string]string{"GH_TOKEN": "gh"},
			want: "gh",
		},
		"GITHUB_TOKEN": {
			env:  map[string]string{"GITHUB_TOKEN": "github"},
			want: "github",
		},
		"GH_TOKEN takes precedence": {
			env:  map[string]string{"GH_TOKEN": "gh", "GITHUB_TOKEN": "github"},
			want: "gh",
		},
		"empty GH_TOKEN": {
			env:  map[string]string{"GH_TOKEN": "", "GITHUB_TOKEN": "github"},
			want: "github",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := githubToken(func(key string) string { return tc.env[key] })
			assert.Equal(t, tc.want, got)
		})
	}
}
