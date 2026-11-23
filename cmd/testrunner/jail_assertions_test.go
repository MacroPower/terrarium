package main

import (
	"fmt"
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
// refuses it. The test host does not refuse an open to a root process.
// So the stub stands in for a profile that denies each file under
// denyDir. For a script that names such a file, the stub does not run
// the script. It prints the error that bash prints when open(2) fails
// with EACCES, and it exits 1.
//
// For a script that names a file under zeroDir, the stub prints the
// same error and exits 0. A test can then tell whether the assertion
// checks the exit status as well as the output.
func stubJailCommands(t *testing.T, denyDir, zeroDir string) {
	t.Helper()

	binDir := t.TempDir()

	systemctl := "#!/bin/sh\n" +
		"[ \"$1 $2 $3 $4\" = 'show --value -p MainPID' ] || exit 64\n" +
		"if [ \"$5\" = '" + stubUnit + "' ]; then echo " + stubMainPID + "; else echo 0; fi\n"
	terrarium := "#!/bin/sh\n" +
		"[ \"$1 $2\" = 'jail --' ] || exit 64\n" +
		"shift 2\n" +
		"case \"$3\" in\n" +
		"*'\"" + denyDir + "/'*) status=1 ;;\n" +
		"*'\"" + zeroDir + "/'*) status=0 ;;\n" +
		"*) exec \"$@\" ;;\n" +
		"esac\n" +
		"path=${3#*\\\"}\n" +
		"echo \"sh: line 1: ${path%\\\"}: Permission denied\" >&2\n" +
		"exit \"$status\"\n"

	require.NoError(t, os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctl), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "terrarium"), []byte(terrarium), 0o755))

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestAssertJailPathDenied runs the assertion with the stub commands
// of [stubJailCommands]. The stub terrarium refuses the opens of the
// script in the denied directories of the main PID. It exits 0 for the
// opens in one of them. The assertion must fail for each file that
// the test host lets the script open. It must also fail for each file
// that the script cannot find, and for each refused open that exits 0.
//
// The test sets PATH, which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestAssertJailPathDenied(t *testing.T) {
	// The directory of the main PID holds the file environ and the
	// directory mem. A process can open mem for reading, and each read
	// of it fails. /proc/<pid>/mem acts the same way where a profile
	// allows the read, so the directory stands for that file.
	//
	// The directory of the main PID also holds the directories denied
	// and denied-exit-0, each with a file named key. The stub terrarium
	// of [stubJailCommands] refuses the opens under them. It exits 1
	// for the opens under denied and 0 for the opens under
	// denied-exit-0.
	root := t.TempDir()
	pidDir := filepath.Join(root, stubMainPID)
	deniedDir := filepath.Join(pidDir, "denied")
	zeroDir := filepath.Join(pidDir, "denied-exit-0")

	require.NoError(t, os.MkdirAll(filepath.Join(pidDir, "mem"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pidDir, "environ"), []byte("KEY=value\x00"), 0o644))

	for _, dir := range []string{deniedDir, zeroDir} {
		require.NoError(t, os.Mkdir(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "key"), []byte("secret"), 0o600))
	}

	stubJailCommands(t, deniedDir, zeroDir)

	tokenDir := filepath.Join(root, "mainpid:"+stubUnit)
	tokenDenied := filepath.Join(tokenDir, "denied")
	tokenZero := filepath.Join(tokenDir, "denied-exit-0")

	// Each detail is a regular expression.
	const (
		opened  = `got exit 0:`
		noFile  = `^the file must exist outside the jail: stat \S+/missing: no such file or directory$`
		noDir   = `^the parent directory must exist outside the jail: stat \S+/missing: no such file or directory$`
		refused = `^\S+/` + stubMainPID + `/denied/%s: Permission denied$`

		refusedExit0 = `got exit 0: sh: line 1: \S+/` + stubMainPID + `/denied-exit-0/key: Permission denied$`
	)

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
		"read opens a file whose path holds no token": {
			file:   filepath.Join(pidDir, "environ"),
			op:     opRead,
			want:   statusFail,
			detail: opened,
		},
		"read of a missing file": {
			file:   filepath.Join(tokenDir, "missing"),
			op:     opRead,
			want:   statusFail,
			detail: noFile,
		},
		"read of a missing file that the profile denies": {
			file:   filepath.Join(tokenDenied, "missing"),
			op:     opRead,
			want:   statusFail,
			detail: noFile,
		},
		"read of a file that the profile denies": {
			file:   filepath.Join(tokenDenied, "key"),
			op:     opRead,
			want:   statusPass,
			detail: fmt.Sprintf(refused, "key"),
		},
		"write opens a file of the main PID": {
			file:    filepath.Join(tokenDir, "created"),
			op:      opWrite,
			want:    statusFail,
			detail:  opened,
			creates: filepath.Join(pidDir, "created"),
		},
		"write under a missing directory": {
			file:   filepath.Join(tokenDir, "missing", "created"),
			op:     opWrite,
			want:   statusFail,
			detail: noDir,
		},
		"write under a missing directory that the profile denies": {
			file:   filepath.Join(tokenDenied, "missing", "created"),
			op:     opWrite,
			want:   statusFail,
			detail: noDir,
		},
		"write under a file": {
			file:   filepath.Join(tokenDir, "environ", "created"),
			op:     opWrite,
			want:   statusFail,
			detail: `^the parent directory must exist outside the jail: \S+/environ is not a directory$`,
		},
		"write that fails without a permission error": {
			file:   filepath.Join(tokenDir, "mem"),
			op:     opWrite,
			want:   statusFail,
			detail: `permission error from the open of \S+/mem, got exit [1-9]`,
		},
		"write of a file that the profile denies": {
			file:   filepath.Join(tokenDenied, "key"),
			op:     opWrite,
			want:   statusPass,
			detail: fmt.Sprintf(refused, "key"),
		},
		"write of a missing file that the profile denies": {
			file:   filepath.Join(tokenDenied, "created"),
			op:     opWrite,
			want:   statusPass,
			detail: fmt.Sprintf(refused, "created"),
		},
		"read with a permission error and exit 0": {
			file:   filepath.Join(tokenZero, "key"),
			op:     opRead,
			want:   statusFail,
			detail: refusedExit0,
		},
		"write with a permission error and exit 0": {
			file:   filepath.Join(tokenZero, "key"),
			op:     opWrite,
			want:   statusFail,
			detail: refusedExit0,
		},
		"unit without a main PID": {
			file:   filepath.Join(root, "mainpid:stopped", "environ"),
			op:     opRead,
			want:   statusFail,
			detail: `^unit stopped has no MainPID$`,
		},
		"unknown op": {
			file:   filepath.Join(tokenDir, "environ"),
			op:     "append",
			want:   statusFail,
			detail: `^unknown op "append"$`,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := assertJailPathDenied(t.Context(), assertion{
				Type: "jail_path_denied", File: tc.file, Op: tc.op, Desc: name,
			})

			assert.Equal(t, tc.want, got.Status, got.Detail)
			assert.Equal(t, name, got.Desc)
			assert.Regexp(t, tc.detail, got.Detail)

			if tc.creates != "" {
				assert.FileExists(t, tc.creates)
			}
		})
	}
}

func TestPathOpenDenied(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		out  string
		path string
		want string
	}{
		"bash": {
			out:  "sh: line 1: /etc/gshadow: Permission denied\n",
			path: "/etc/gshadow",
			want: "/etc/gshadow: Permission denied",
		},
		"dash read": {
			out:  "sh: 1: cannot open /etc/gshadow: Permission denied\n",
			path: "/etc/gshadow",
			want: "/etc/gshadow: Permission denied",
		},
		"dash write": {
			out:  "sh: 1: cannot create /etc/nixos/configuration.nix: Permission denied\n",
			path: "/etc/nixos/configuration.nix",
			want: "/etc/nixos/configuration.nix: Permission denied",
		},
		"bash missing file": {
			out:  "sh: line 1: /etc/gshadow: No such file or directory\n",
			path: "/etc/gshadow",
		},
		"dash missing file": {
			out:  "sh: 1: cannot open /etc/gshadow: No such file\n",
			path: "/etc/gshadow",
		},
		"bash directory": {
			out:  "sh: line 1: /etc: Is a directory\n",
			path: "/etc",
		},
		"permission error for another path": {
			out:  "sh: line 1: /etc/gshadow-: Permission denied\n",
			path: "/etc/gshadow",
		},
		"jail without the profile": {
			out:  "terrarium jail: apparmor profile not loaded: terrarium.workload\n",
			path: "/etc/gshadow",
		},
		"jail cannot run the shell": {
			out:  "terrarium jail: execve /run/current-system/sw/bin/sh: permission denied\n",
			path: "/etc/gshadow",
		},
		"open succeeds": {
			path: "/etc/gshadow",
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, pathOpenDenied(tc.out, tc.path))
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
