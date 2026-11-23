package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// stubUnit is the unit that has a main PID in the stub systemctl
	// of [stubJailCommands].
	stubUnit = "terrarium"

	// stubMainPID is the main PID of [stubUnit].
	stubMainPID = "4242"
)

// stubJailCommands puts a stub systemctl and a stub terrarium first on
// PATH.
//
// The stub systemctl answers `show --value -p MainPID <unit>`. It
// prints [stubMainPID] for [stubUnit] and 0 for every other unit, as
// systemctl does for a unit without a main process.
//
// The stub terrarium runs the command after `jail --` without an
// AppArmor profile, so the command fails only when the test host
// refuses it.
func stubJailCommands(t *testing.T) {
	t.Helper()

	binDir := t.TempDir()

	systemctl := "#!/bin/sh\n" +
		"[ \"$1 $2 $3 $4\" = 'show --value -p MainPID' ] || exit 64\n" +
		"if [ \"$5\" = '" + stubUnit + "' ]; then echo " + stubMainPID + "; else echo 0; fi\n"
	terrarium := "#!/bin/sh\n" +
		"[ \"$1 $2\" = 'jail --' ] || exit 64\n" +
		"shift 2\n" +
		"exec \"$@\"\n"

	require.NoError(t, os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctl), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "terrarium"), []byte(terrarium), 0o755))

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestAssertJailPathDenied runs the assertion with the stub commands
// of [stubJailCommands]. The stub terrarium does not confine the
// script, so the assertion must fail for each file that the test host
// lets the script open.
//
// The test sets PATH, which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestAssertJailPathDenied(t *testing.T) {
	stubJailCommands(t)

	// The directory of the main PID holds a file and a directory. A
	// process can open the directory for reading, and each read of it
	// fails. /proc/<pid>/mem acts the same way where a profile allows
	// the read, so the directory stands for that file.
	root := t.TempDir()
	pidDir := filepath.Join(root, stubMainPID)

	require.NoError(t, os.MkdirAll(filepath.Join(pidDir, "mem"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pidDir, "environ"), []byte("KEY=value\x00"), 0o644))

	tokenDir := filepath.Join(root, "mainpid:"+stubUnit)

	const opened = "expected nonzero exit, got 0"

	tests := map[string]struct {
		file    string
		op      string
		want    string
		detail  string
		creates string
	}{
		"read opens a file of the main PID": {
			file:   filepath.Join(tokenDir, "environ"),
			op:     opRead,
			want:   statusFail,
			detail: opened,
		},
		"read opens a file whose reads fail": {
			file:   filepath.Join(tokenDir, "mem"),
			op:     opRead,
			want:   statusFail,
			detail: opened,
		},
		"read cannot open a file of the main PID": {
			file:   filepath.Join(tokenDir, "missing"),
			op:     opRead,
			want:   statusPass,
			detail: "exit ",
		},
		"write opens a file of the main PID": {
			file:    filepath.Join(tokenDir, "created"),
			op:      opWrite,
			want:    statusFail,
			detail:  opened,
			creates: filepath.Join(pidDir, "created"),
		},
		"write cannot open a file of the main PID": {
			file:   filepath.Join(tokenDir, "missing", "created"),
			op:     opWrite,
			want:   statusPass,
			detail: "exit ",
		},
		"read opens a file whose path holds no token": {
			file:   filepath.Join(pidDir, "environ"),
			op:     opRead,
			want:   statusFail,
			detail: opened,
		},
		"unit without a main PID": {
			file:   filepath.Join(root, "mainpid:stopped", "environ"),
			op:     opRead,
			want:   statusFail,
			detail: "unit stopped has no MainPID",
		},
		"unknown op": {
			file:   filepath.Join(tokenDir, "environ"),
			op:     "append",
			want:   statusFail,
			detail: `unknown op "append"`,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := assertJailPathDenied(t.Context(), assertion{
				Type: "jail_path_denied", File: tc.file, Op: tc.op, Desc: name,
			})

			assert.Equal(t, tc.want, got.Status, got.Detail)
			assert.Equal(t, name, got.Desc)
			assert.Contains(t, got.Detail, tc.detail)

			if tc.creates != "" {
				assert.FileExists(t, tc.creates)
			}
		})
	}
}

func TestUnixConnectDenied(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		out  string
		path string
		want string
	}{
		"permission error without the descriptor": {
			out: `2026/11/23 06:19:36 socat[1369] E connect(, AF=1 "/run/systemd/private", 22): Permission denied` +
				"\n",
			path: "/run/systemd/private",
			want: `E connect(, AF=1 "/run/systemd/private", 22): Permission denied`,
		},
		"permission error with the descriptor": {
			out: `2026/11/23 06:19:36 socat[1384] E connect(5, AF=1 "/run/dbus/system_bus_socket", 29): ` +
				"Permission denied\n",
			path: "/run/dbus/system_bus_socket",
			want: `E connect(5, AF=1 "/run/dbus/system_bus_socket", 29): Permission denied`,
		},
		"no listener": {
			out: `2026/11/23 06:19:36 socat[1369] E connect(, AF=1 "/run/systemd/private", 22): Connection refused` +
				"\n",
			path: "/run/systemd/private",
		},
		"permission error for another path": {
			out: `2026/11/23 06:19:36 socat[1369] E connect(, AF=1 "/run/systemd/private.sock", 27): ` +
				"Permission denied\n",
			path: "/run/systemd/private",
		},
		"path with a pattern character": {
			out: `2026/11/23 06:19:36 socat[1369] E connect(, AF=1 "/run/systemd/private", 22): Permission denied` +
				"\n",
			path: "/run/systemd/priv.te",
		},
		"connect succeeds": {
			path: "/run/systemd/private",
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, unixConnectDenied(tc.out, tc.path))
		})
	}
}
