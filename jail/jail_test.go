//go:build linux

package jail_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/jail"
)

// fixture lays out a minimal /proc and /sys/kernel/security/apparmor
// tree inside t.TempDir() and returns a [*jail.Config] pointing at it.
// Options control what the fixture pre-populates.
type fixtureOpts struct {
	// omitAppArmorRoot skips creating the securityfs apparmor tree,
	// triggering ErrAppArmorUnavailable.
	omitAppArmorRoot bool
	// currentLabel is the content of the current attribute of the
	// calling thread, /proc/thread-self/attr/apparmor/current. Empty
	// means no file written.
	currentLabel string
	// leaderLabel is the content of the current attribute of the
	// thread group leader, /proc/self/attr/apparmor/current. The
	// fixture puts an empty exec attribute next to it. Empty means that
	// the fixture has no /proc/self tree.
	leaderLabel string
	// sharedAttrDir puts the attribute files in the attr directory
	// itself, as a kernel without the attr/apparmor subdirectory has
	// them.
	sharedAttrDir bool
	// profileNames populates policy/profiles/<id>/name entries.
	profileNames []string
	// flatProfiles populates the flat "profiles" fallback file. One
	// entry per line. Used when profileNames is empty.
	flatProfiles []string
	// omitProfilesDir skips creating policy/profiles entirely (forces
	// the flat-list fallback in [profileLoaded]).
	omitProfilesDir bool
	// unixFeature is the content of the kernel feature file
	// features/network_v9/af_unix. Empty means "yes\n", which a kernel
	// that mediates unix sockets prints.
	unixFeature string
	// omitUnixFeature skips creating the kernel feature file, as on a
	// kernel before Linux 6.17.
	omitUnixFeature bool
	// attrWriteFn overrides the write() call on the exec attr. Nil
	// means a default stub that records the payload and returns full
	// length.
	attrWriteFn func(fd int, p []byte) (int, error)
	// execveFn overrides execve. Nil means a stub that records args
	// and returns ENOEXEC.
	execveFn func(path string, argv, envv []string) error
}

type fixture struct {
	cfg         *jail.Config
	execPayload []byte
	// procRoot is the fake /proc tree of the fixture.
	procRoot string
	// apparmorRoot is the fake AppArmor securityfs tree of the fixture.
	apparmorRoot string
	// binPath is an executable file inside the fixture's tempdir
	// that tests can pass to exec() without relying on the host PATH.
	binPath string
	// threadAttrDir holds the attribute files of the calling thread.
	threadAttrDir string
	// leaderAttrDir holds the attribute files of the thread group
	// leader. It is empty unless [fixtureOpts.leaderLabel] is set.
	leaderAttrDir string
	execveCalls   int
}

func newFixture(t *testing.T, opts fixtureOpts) *fixture {
	t.Helper()

	dir := t.TempDir()
	procRoot := filepath.Join(dir, "proc")
	apparmorRoot := filepath.Join(dir, "sys", "kernel", "security", "apparmor")

	binPath := filepath.Join(dir, "fake-bin")
	require.NoError(t, os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755))

	// attrDir returns the directory of the attribute files under the
	// given entry of the proc root.
	attrDir := func(entry string) string {
		if opts.sharedAttrDir {
			return filepath.Join(procRoot, entry, "attr")
		}

		return filepath.Join(procRoot, entry, "attr", "apparmor")
	}

	// The attribute directory of the calling thread is always present,
	// so that tests can write current/exec attr files.
	threadAttrDir := attrDir("thread-self")
	require.NoError(t, os.MkdirAll(threadAttrDir, 0o755))

	if opts.currentLabel != "" {
		require.NoError(t, os.WriteFile(
			filepath.Join(threadAttrDir, "current"),
			[]byte(opts.currentLabel), 0o644))
	}

	// Pre-create a writable exec attr file so changeOnExec can open
	// it for writing.
	execAttr := filepath.Join(threadAttrDir, "exec")
	require.NoError(t, os.WriteFile(execAttr, nil, 0o644))

	var leaderAttrDir string

	if opts.leaderLabel != "" {
		leaderAttrDir = attrDir("self")
		require.NoError(t, os.MkdirAll(leaderAttrDir, 0o755))
		require.NoError(t, os.WriteFile(
			filepath.Join(leaderAttrDir, "current"),
			[]byte(opts.leaderLabel), 0o644))
		require.NoError(t, os.WriteFile(
			filepath.Join(leaderAttrDir, "exec"), nil, 0o644))
	}

	if !opts.omitAppArmorRoot {
		require.NoError(t, os.MkdirAll(apparmorRoot, 0o755))

		if !opts.omitUnixFeature {
			writeUnixFeature(t, apparmorRoot, opts.unixFeature)
		}

		if !opts.omitProfilesDir && len(opts.profileNames) > 0 {
			profilesDir := filepath.Join(apparmorRoot, "policy", "profiles")
			require.NoError(t, os.MkdirAll(profilesDir, 0o755))

			for i, name := range opts.profileNames {
				entry := filepath.Join(profilesDir, "p"+strconv.Itoa(i))
				require.NoError(t, os.MkdirAll(entry, 0o755))
				require.NoError(t, os.WriteFile(
					filepath.Join(entry, "name"),
					[]byte(name+"\n"), 0o644))
			}
		}

		if len(opts.flatProfiles) > 0 {
			content := strings.Join(opts.flatProfiles, "\n") + "\n"

			require.NoError(t, os.WriteFile(
				filepath.Join(apparmorRoot, "profiles"),
				[]byte(content), 0o644))
		}
	}

	f := &fixture{}

	cfg := jail.NewConfig(procRoot, apparmorRoot)

	// Default write stub records the payload and returns full length.
	if opts.attrWriteFn == nil {
		cfg.SetWrite(func(_ int, p []byte) (int, error) {
			f.execPayload = append(f.execPayload, p...)
			return len(p), nil
		})
	} else {
		cfg.SetWrite(opts.attrWriteFn)
	}

	// Default execve stub records the call and returns ENOEXEC so
	// Exec can return cleanly after arming.
	if opts.execveFn == nil {
		cfg.SetExecve(func(_ string, _, _ []string) error {
			f.execveCalls++

			return unix.ENOEXEC
		})
	} else {
		cfg.SetExecve(opts.execveFn)
	}

	f.cfg = cfg
	f.binPath = binPath
	f.procRoot = procRoot
	f.apparmorRoot = apparmorRoot
	f.threadAttrDir = threadAttrDir
	f.leaderAttrDir = leaderAttrDir

	return f
}

// writeUnixFeature writes content to the kernel feature file
// features/network_v9/af_unix under apparmorRoot. For an empty content,
// it writes "yes\n".
func writeUnixFeature(t *testing.T, apparmorRoot, content string) {
	t.Helper()

	if content == "" {
		content = "yes\n"
	}

	featureDir := filepath.Join(apparmorRoot, "features", "network_v9")
	require.NoError(t, os.MkdirAll(featureDir, 0o755))
	require.NoError(t, os.WriteFile(
		filepath.Join(featureDir, "af_unix"),
		[]byte(content), 0o644))
}

// onThreadOtherThanLeader runs fn on an OS thread that is not the
// thread group leader, and returns after fn has returned.
func onThreadOtherThanLeader(fn func()) {
	done := make(chan struct{})

	go func() {
		defer close(done)

		runtime.LockOSThread()

		if unix.Gettid() == unix.Getpid() {
			// This goroutine holds the leader thread until the nested
			// call returns, so the goroutine of that call runs on
			// another thread.
			defer runtime.UnlockOSThread()

			onThreadOtherThanLeader(fn)

			return
		}

		// The goroutine returns with the thread locked, so the Go
		// runtime ends the thread. A transition that fn armed on the
		// thread ends with it.
		fn()
	}()

	<-done
}

func TestExecPreflight(t *testing.T) {
	t.Parallel()

	t.Run("ErrAppArmorUnavailable", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{omitAppArmorRoot: true})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.ErrorIs(t, err, jail.ErrAppArmorUnavailable)
		assert.Equal(t, 0, f.execveCalls, "execve must not run when preflight fails")
	})

	// Labels that represent a confined caller. "unconfined (complain)"
	// is intentionally absent: its parsed label is still "unconfined",
	// so re-entry is allowed.
	alreadyConfinedLabels := map[string]string{
		"enforce mode":       "terrarium.workload (enforce)\n",
		"namespaced enforce": ":root://terrarium.workload (enforce)\n",
	}

	for name, label := range alreadyConfinedLabels {
		t.Run("ErrAlreadyConfined/"+name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, fixtureOpts{
				currentLabel: label,
				profileNames: []string{"terrarium.workload"},
			})

			err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

			require.ErrorIs(t, err, jail.ErrAlreadyConfined)
			assert.Equal(t, 0, f.execveCalls)
		})
	}

	// Labels that parse to "unconfined" — re-entry must succeed past
	// the checkUnconfined gate.
	unconfinedLabels := map[string]string{
		"bare-no-newline":   "unconfined",
		"bare-with-newline": "unconfined\n",
		"complain-mode":     "unconfined (complain)\n",
	}

	for name, label := range unconfinedLabels {
		t.Run("unconfined-accepted/"+name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, fixtureOpts{
				currentLabel: label,
				profileNames: []string{"terrarium.workload"},
			})

			err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

			// Preflight passes; only the execve stub errors out.
			require.NotErrorIs(t, err, jail.ErrAlreadyConfined)
			assert.Equal(t, 1, f.execveCalls)
		})
	}

	// A kernel before Linux 6.17 loads the profile and does not check
	// a connect to a unix socket. The kernel feature file is then
	// absent. The other cases hold what a kernel can print in the file
	// when it does not mediate unix sockets.
	unmediated := map[string]struct {
		opts fixtureOpts
		want string
	}{
		"feature-absent": {
			opts: fixtureOpts{omitUnixFeature: true},
			want: "kernel does not mediate unix sockets: " +
				"apparmor feature network_v9/af_unix not present (Linux 6.17 and later have it)",
		},
		"feature-off": {
			opts: fixtureOpts{unixFeature: "no\n"},
			want: `kernel does not mediate unix sockets: apparmor feature network_v9/af_unix reads "no"`,
		},
		"feature-empty": {
			opts: fixtureOpts{unixFeature: "\n"},
			want: `kernel does not mediate unix sockets: apparmor feature network_v9/af_unix reads ""`,
		},
	}

	for name, tc := range unmediated {
		t.Run("ErrUnixNotMediated/"+name, func(t *testing.T) {
			t.Parallel()

			tc.opts.currentLabel = "unconfined\n"
			tc.opts.profileNames = []string{"terrarium.workload"}

			f := newFixture(t, tc.opts)

			err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

			require.ErrorIs(t, err, jail.ErrUnixNotMediated)
			require.EqualError(t, err, tc.want)
			assert.Empty(t, f.execPayload, "the transition must not be armed when preflight fails")
			assert.Equal(t, 0, f.execveCalls, "execve must not run when preflight fails")
		})
	}

	t.Run("unix-feature-unreadable", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel:    "unconfined\n",
			profileNames:    []string{"terrarium.workload"},
			omitUnixFeature: true,
		})

		// A directory in the place of the feature file makes the read
		// fail with another error than ENOENT.
		feature := filepath.Join(f.apparmorRoot, "features", "network_v9", "af_unix")
		require.NoError(t, os.MkdirAll(feature, 0o755))

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.ErrorContains(t, err, "reading "+feature)
		require.NotErrorIs(t, err, jail.ErrUnixNotMediated)
		assert.Equal(t, 0, f.execveCalls, "execve must not run when preflight fails")
	})

	// The caller of a nested jail is under the profile, and the error
	// for it must not depend on the kernel feature.
	t.Run("ErrAlreadyConfined/before-unix-mediation", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel:    "terrarium.workload (enforce)\n",
			profileNames:    []string{"terrarium.workload"},
			omitUnixFeature: true,
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.ErrorIs(t, err, jail.ErrAlreadyConfined)
	})

	// A kernel before Linux 6.17 with AppArmor tools before 5.0 does
	// not load the profile either. The kernel is the requirement that
	// takes more work to meet, so its error comes first.
	t.Run("ErrUnixNotMediated/before-profile-lookup", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel:    "unconfined\n",
			omitUnixFeature: true,
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.ErrorIs(t, err, jail.ErrUnixNotMediated)
		require.NotErrorIs(t, err, jail.ErrProfileNotLoaded)
	})

	t.Run("ErrProfileNotLoaded/profiles-dir-absent", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel:    "unconfined\n",
			omitProfilesDir: true,
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.ErrorIs(t, err, jail.ErrProfileNotLoaded)
		assert.Equal(t, 0, f.execveCalls)
	})

	t.Run("ErrProfileNotLoaded/flat-list-absent", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel:    "unconfined\n",
			omitProfilesDir: true,
			flatProfiles:    []string{"other.profile (enforce)"},
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.ErrorIs(t, err, jail.ErrProfileNotLoaded)
	})

	t.Run("ErrProfileNotLoaded/namespaced-dir-absent", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel: "unconfined\n",
			profileNames: []string{"other.workload"},
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.ErrorIs(t, err, jail.ErrProfileNotLoaded)
	})

	t.Run("namespaced-match/profiles-dir", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel: "unconfined\n",
			profileNames: []string{":root://terrarium.workload"},
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		// Preflight + arming both succeed; only the execve stub errors.
		require.ErrorContains(t, err, "execve")
		assert.Equal(t, 1, f.execveCalls)
	})

	t.Run("ErrNoCommand", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel: "unconfined\n",
			profileNames: []string{"terrarium.workload"},
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, nil)

		require.ErrorIs(t, err, jail.ErrNoCommand)
		assert.Equal(t, 0, f.execveCalls)
	})

	t.Run("short-write-on-exec-attr", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel: "unconfined\n",
			profileNames: []string{"terrarium.workload"},
			attrWriteFn: func(_ int, p []byte) (int, error) {
				return len(p) - 1, nil
			},
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.Error(t, err)
		assert.Contains(t, err.Error(), "short write")
		assert.Equal(t, 0, f.execveCalls, "execve must not run after short write")
	})

	t.Run("arming-payload-shape", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel: "unconfined\n",
			profileNames: []string{"terrarium.workload"},
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})
		require.ErrorIs(t, err, unix.ENOEXEC)

		assert.Equal(t, "exec terrarium.workload", string(f.execPayload),
			"arming payload must use the 'exec' verb for deferred transitions")
	})

	t.Run("isolates-terminals-before-arming", func(t *testing.T) {
		t.Parallel()

		var calls []string

		f := newFixture(t, fixtureOpts{
			currentLabel: "unconfined\n",
			profileNames: []string{"terrarium.workload"},
			attrWriteFn: func(_ int, p []byte) (int, error) {
				calls = append(calls, "arm")

				return len(p), nil
			},
			execveFn: func(_ string, _, _ []string) error {
				calls = append(calls, "execve")

				return unix.ENOEXEC
			},
		})

		f.cfg.SetIsolate(func(procRoot string) error {
			calls = append(calls, "isolate "+procRoot)

			return nil
		})

		f.cfg.SetProtect(func(procRoot string) error {
			calls = append(calls, "protect "+procRoot)

			return nil
		})

		f.cfg.SetProtectSockets(func() error {
			calls = append(calls, "protect sockets")

			return nil
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})
		require.ErrorIs(t, err, unix.ENOEXEC)

		// The workload must not run before the mount namespace hides
		// the terminals, and the profile denies the mount afterward.
		// The device nodes become mount points in that mount
		// namespace, and the directories of the socket paths get
		// read-only mounts there. So their protection follows the
		// isolation.
		assert.Equal(t,
			[]string{"isolate " + f.procRoot, "protect " + f.procRoot, "protect sockets", "arm", "execve"},
			calls)
	})

	t.Run("isolation-error-stops-before-arming", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel: "unconfined\n",
			profileNames: []string{"terrarium.workload"},
		})

		errIsolate := errors.New("isolate")

		f.cfg.SetIsolate(func(string) error { return errIsolate })

		protected, protectedSockets := false, false

		f.cfg.SetProtect(func(string) error {
			protected = true

			return nil
		})

		f.cfg.SetProtectSockets(func() error {
			protectedSockets = true

			return nil
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.ErrorIs(t, err, errIsolate)
		require.ErrorContains(t, err, "isolating terminals")
		assert.False(t, protected, "the device nodes must not get mounts outside the mount namespace of the workload")
		assert.False(t, protectedSockets,
			"the socket paths must not get mounts outside the mount namespace of the workload")
		assert.Empty(t, f.execPayload, "the transition must not be armed without the isolation")
		assert.Equal(t, 0, f.execveCalls, "execve must not run without the isolation")
	})

	t.Run("protection-error-stops-before-arming", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel: "unconfined\n",
			profileNames: []string{"terrarium.workload"},
		})

		errProtect := errors.New("protect")

		f.cfg.SetProtect(func(string) error { return errProtect })

		protectedSockets := false

		f.cfg.SetProtectSockets(func() error {
			protectedSockets = true

			return nil
		})

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.ErrorIs(t, err, errProtect)
		require.ErrorContains(t, err, "protecting device nodes")
		assert.False(t, protectedSockets, "the socket paths must not get mounts after an error")
		assert.Empty(t, f.execPayload, "the transition must not be armed without the protection")
		assert.Equal(t, 0, f.execveCalls, "execve must not run without the protection")
	})

	t.Run("socket-protection-error-stops-before-arming", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel: "unconfined\n",
			profileNames: []string{"terrarium.workload"},
		})

		errProtect := errors.New("protect sockets")

		f.cfg.SetProtectSockets(func() error { return errProtect })

		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})

		require.ErrorIs(t, err, errProtect)
		require.ErrorContains(t, err, "protecting socket paths")
		assert.Empty(t, f.execPayload, "the transition must not be armed without the protection")
		assert.Equal(t, 0, f.execveCalls, "execve must not run without the protection")
	})

	// A preflight error leaves the calling thread in its mount
	// namespace.
	preflightErrors := map[string]struct {
		err   error
		opts  fixtureOpts
		empty bool
	}{
		"profile-not-loaded": {
			opts: fixtureOpts{currentLabel: "unconfined\n", omitProfilesDir: true},
			err:  jail.ErrProfileNotLoaded,
		},
		"already-confined": {
			opts: fixtureOpts{
				currentLabel: "terrarium.workload (enforce)\n",
				profileNames: []string{"terrarium.workload"},
			},
			err: jail.ErrAlreadyConfined,
		},
		"no-command": {
			opts: fixtureOpts{
				currentLabel: "unconfined\n",
				profileNames: []string{"terrarium.workload"},
			},
			empty: true,
			err:   jail.ErrNoCommand,
		},
		"unix-not-mediated": {
			opts: fixtureOpts{
				currentLabel:    "unconfined\n",
				profileNames:    []string{"terrarium.workload"},
				omitUnixFeature: true,
			},
			err: jail.ErrUnixNotMediated,
		},
	}

	for name, tc := range preflightErrors {
		t.Run("no-isolation-after-preflight-error/"+name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, tc.opts)

			isolated := false

			f.cfg.SetIsolate(func(string) error {
				isolated = true

				return nil
			})

			protected := false

			f.cfg.SetProtect(func(string) error {
				protected = true

				return nil
			})

			f.cfg.SetProtectSockets(func() error {
				protected = true

				return nil
			})

			argv := []string{f.binPath}
			if tc.empty {
				argv = nil
			}

			err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, argv)

			require.ErrorIs(t, err, tc.err)
			assert.False(t, isolated)
			assert.False(t, protected)
		})
	}

	t.Run("ErrNoCommand-single-empty-arg", func(t *testing.T) {
		t.Parallel()

		f := newFixture(t, fixtureOpts{
			currentLabel: "unconfined\n",
			profileNames: []string{"terrarium.workload"},
		})

		// argv == [""] is a valid length-1 slice but argv[0] is empty,
		// which [lookPath] rejects with a distinct error.
		err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{""})

		require.Error(t, err)
		assert.Equal(t, 0, f.execveCalls)
	})
}

// TestExecUsesAttrFilesOfCallingThread gives the thread group leader
// the label of a confined process. A launcher that reads the files of
// the leader refuses to run, and a launcher that writes them leaves
// the calling thread unarmed.
func TestExecUsesAttrFilesOfCallingThread(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		sharedAttrDir bool
	}{
		"apparmor attr directory": {},
		"shared attr directory":   {sharedAttrDir: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, fixtureOpts{
				currentLabel:  "unconfined\n",
				leaderLabel:   "terrarium.workload (enforce)\n",
				profileNames:  []string{"terrarium.workload"},
				sharedAttrDir: tc.sharedAttrDir,
				attrWriteFn:   unix.Write,
			})

			err := jail.InternalExec(f.cfg, jail.Options{Profile: "terrarium.workload"}, []string{f.binPath})
			require.ErrorIs(t, err, unix.ENOEXEC)
			assert.Equal(t, 1, f.execveCalls)

			armed, err := os.ReadFile(filepath.Join(f.threadAttrDir, "exec"))
			require.NoError(t, err)
			assert.Equal(t, "exec terrarium.workload", string(armed))

			leader, err := os.ReadFile(filepath.Join(f.leaderAttrDir, "exec"))
			require.NoError(t, err)
			assert.Empty(t, leader)
		})
	}
}

// TestChangeOnExecOnThreadOtherThanLeader writes an arming command to
// the real /proc on a thread that is not the thread group leader. The
// command has no profile name, so the kernel does not arm a
// transition.
//
// The kernel checks first that the attribute file belongs to the
// writing thread. It fails the write with EACCES when the file belongs
// to another thread. It then passes the command to AppArmor, which
// rejects a command without a profile name with EINVAL. A kernel that
// has AppArmor disabled also fails the write with EINVAL.
func TestChangeOnExecOnThreadOtherThanLeader(t *testing.T) {
	t.Parallel()

	var openErr, closeErr, armErr error

	onThreadOtherThanLeader(func() {
		// Without the AppArmor-specific file, another security module
		// reads the command, and its answer differs. A profile that
		// confines the test process can also deny the open.
		fd, err := unix.Open("/proc/thread-self/attr/apparmor/exec", unix.O_WRONLY, 0)
		if err != nil {
			openErr = err

			return
		}

		closeErr = unix.Close(fd)
		armErr = jail.ChangeOnExec(jail.DefaultConfig(), "")
	})

	if openErr != nil {
		t.Skipf("cannot open the AppArmor exec attribute of the thread: %v", openErr)
	}

	require.NoError(t, closeErr)
	require.ErrorIs(t, armErr, unix.EINVAL)
}

func TestCurrentProfileParsing(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		label string
		want  string
	}{
		"unconfined-with-newline":     {"unconfined\n", "unconfined"},
		"unconfined-no-newline":       {"unconfined", "unconfined"},
		"unconfined-complain":         {"unconfined (complain)\n", "unconfined"},
		"workload-enforce":            {"terrarium.workload (enforce)\n", "terrarium.workload"},
		"namespaced-workload-enforce": {":root://terrarium.workload (enforce)", ":root://terrarium.workload"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, fixtureOpts{currentLabel: tc.label})

			got, err := jail.CurrentProfile(f.cfg)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestProfileLoaded(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		fixture fixtureOpts
		query   string
		want    bool
	}{
		"short-match-in-profiles-dir": {
			fixture: fixtureOpts{profileNames: []string{"terrarium.workload"}},
			query:   "terrarium.workload",
			want:    true,
		},
		"namespaced-match-in-profiles-dir": {
			fixture: fixtureOpts{profileNames: []string{":root://terrarium.workload"}},
			query:   "terrarium.workload",
			want:    true,
		},
		"short-match-via-flat-fallback": {
			fixture: fixtureOpts{
				omitProfilesDir: true,
				flatProfiles:    []string{"terrarium.workload (enforce)"},
			},
			query: "terrarium.workload",
			want:  true,
		},
		"namespaced-match-via-flat-fallback": {
			fixture: fixtureOpts{
				omitProfilesDir: true,
				flatProfiles:    []string{":root://terrarium.workload (enforce)"},
			},
			query: "terrarium.workload",
			want:  true,
		},
		"absent-in-both": {
			fixture: fixtureOpts{
				omitProfilesDir: true,
				flatProfiles:    []string{"other.profile (enforce)"},
			},
			query: "terrarium.workload",
			want:  false,
		},
		"flat-absent": {
			fixture: fixtureOpts{omitProfilesDir: true},
			query:   "terrarium.workload",
			want:    false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, fixtureOpts{
				currentLabel:    "unconfined\n",
				profileNames:    tc.fixture.profileNames,
				flatProfiles:    tc.fixture.flatProfiles,
				omitProfilesDir: tc.fixture.omitProfilesDir,
			})

			got, err := jail.ProfileLoaded(f.cfg, tc.query)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestDefaultConfigIsolatesTerminals verifies that [jail.Exec] calls
// [jail.IsolateTerminals], which the fixtures of the other tests
// replace.
func TestDefaultConfigIsolatesTerminals(t *testing.T) {
	t.Parallel()

	assert.Equal(t,
		reflect.ValueOf(jail.IsolateTerminals).Pointer(),
		reflect.ValueOf(jail.DefaultIsolate()).Pointer())
}

// TestDefaultConfigProtectsDevices verifies that [jail.Exec] calls
// [jail.ProtectDevices], which the fixtures of the other tests
// replace.
func TestDefaultConfigProtectsDevices(t *testing.T) {
	t.Parallel()

	assert.Equal(t,
		reflect.ValueOf(jail.ProtectDevices).Pointer(),
		reflect.ValueOf(jail.DefaultProtect()).Pointer())
}

// TestDefaultConfigProtectsSockets verifies that [jail.Exec] calls
// [jail.ProtectSockets], which the fixtures of the other tests
// replace.
func TestDefaultConfigProtectsSockets(t *testing.T) {
	t.Parallel()

	assert.Equal(t,
		reflect.ValueOf(jail.ProtectSockets).Pointer(),
		reflect.ValueOf(jail.DefaultProtectSockets()).Pointer())
}

// TestSentinelErrorsDistinct verifies each exported sentinel is a
// distinct error value so callers can discriminate with [errors.Is].
func TestSentinelErrorsDistinct(t *testing.T) {
	t.Parallel()

	sentinels := []error{
		jail.ErrAppArmorUnavailable,
		jail.ErrAlreadyConfined,
		jail.ErrProfileNotLoaded,
		jail.ErrNoCommand,
		jail.ErrInheritedDirectory,
		jail.ErrUnixNotMediated,
		jail.ErrDevptsOutsideRoot,
		jail.ErrSharedOutsideRoot,
	}

	for i, a := range sentinels {
		for j, b := range sentinels {
			if i == j {
				continue
			}

			assert.NotErrorIs(t, a, b,
				"sentinels %d and %d must not match via errors.Is", i, j)
		}
	}
}
