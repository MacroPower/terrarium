//go:build linux

package eventstore_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/eventstore"
)

// readOnlyFSHelperDirEnv names the variable that makes
// [TestReadOnlyFileSystemHelper] run. Its value is an empty directory
// where the helper mounts its file system.
const readOnlyFSHelperDirEnv = "TERRARIUM_TEST_READ_ONLY_FS_HELPER_DIR"

// noMountMessage opens the skip message of
// [TestReadOnlyFileSystemHelper] when its process cannot mount a file
// system.
const noMountMessage = "cannot mount a file system"

// A store that closes cleanly with no reader open removes the `-wal`
// file. A reader cannot create the file again on a read-only file
// system, for example through a read-only bind mount of the directory
// into a container. The reader then reads the database file alone.
//
// A helper process mounts the file system in a mount namespace of its
// own. The mount therefore does not need a privilege, and it ends with
// the helper.
func TestOpenReadOnly_ReadOnlyFileSystem(t *testing.T) {
	t.Parallel()

	helper := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestReadOnlyFileSystemHelper$", "-test.v")

	helper.Env = append(os.Environ(), readOnlyFSHelperDirEnv+"="+t.TempDir())

	// The helper runs as root of a user namespace of its own, so it
	// can mount a file system in its mount namespace. The mount does
	// not reach the mount namespace of the test, because another user
	// namespace owns that one.
	helper.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Geteuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getegid(), Size: 1}},
	}

	var out strings.Builder

	helper.Stdout = &out
	helper.Stderr = &out

	err := helper.Start()
	if err != nil {
		t.Skipf("cannot start a process in a user namespace: %v", err)
	}

	err = helper.Wait()

	if strings.Contains(out.String(), noMountMessage) {
		t.Skipf("the helper skipped:\n%s", out.String())
	}

	require.NoError(t, err, "the helper failed:\n%s", out.String())

	// A helper that does not run the test also exits with status 0.
	assert.Contains(t, out.String(), "--- PASS: TestReadOnlyFileSystemHelper")
}

// TestReadOnlyFileSystemHelper reads stores through a read-only mount
// of their file system. It writes each store through a second mount of
// that file system, as a daemon outside the container does.
// [TestOpenReadOnly_ReadOnlyFileSystem] starts it in a process of its
// own, in a user namespace and a mount namespace of that process. It
// skips in every other run of the tests.
func TestReadOnlyFileSystemHelper(t *testing.T) {
	t.Parallel()

	dir := os.Getenv(readOnlyFSHelperDirEnv)
	if dir == "" {
		t.Skip("runs only in the helper process of another test")
	}

	writable := filepath.Join(dir, "writable")
	readOnly := filepath.Join(dir, "read-only")

	require.NoError(t, os.Mkdir(writable, 0o755))
	require.NoError(t, os.Mkdir(readOnly, 0o755))

	err := syscall.Mount("tmpfs", writable, "tmpfs", 0, "")
	if err != nil {
		t.Skipf("%s: %v", noMountMessage, err)
	}

	require.NoError(t, syscall.Mount(writable, readOnly, "", syscall.MS_BIND, ""))
	require.NoError(t, syscall.Mount("", readOnly, "", syscall.MS_REMOUNT|syscall.MS_BIND|syscall.MS_RDONLY, ""))

	// The helper runs as root, which also cannot create a file on a
	// read-only file system.
	require.ErrorIs(t, os.WriteFile(filepath.Join(readOnly, "file"), nil, 0o600), syscall.EROFS)

	t.Run("store that closed", func(t *testing.T) {
		t.Parallel()

		closedStore(t, filepath.Join(writable, "closed.db"))

		path := filepath.Join(readOnly, "closed.db")

		want, err := os.ReadFile(path)
		require.NoError(t, err)

		db, err := eventstore.OpenReadOnly(t.Context(), path)
		require.NoError(t, err)

		for range 2 {
			assert.Equal(t, 1, countInstances(t, db))
		}

		_, err = db.ExecContext(t.Context(), `DELETE FROM instances`)
		require.ErrorContains(t, err, "attempt to write a readonly database")

		require.NoError(t, db.Close())

		reader, err := eventstore.OpenReader(t.Context(), path)
		require.NoError(t, err)

		instances, err := reader.Instances(t.Context())
		require.NoError(t, err)
		assert.Len(t, instances, 1)

		require.NoError(t, reader.Close())

		assertNoWALFiles(t, path)

		got, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, want, got, "the reader changed the database file")
	})

	// A store that opens after the reader writes to the `-wal` file.
	// The next query of the reader must read that file, also when the
	// query before it read the database file alone.
	t.Run("store that opens after the reader", func(t *testing.T) {
		t.Parallel()

		closedStore(t, filepath.Join(writable, "opened.db"))

		db, err := eventstore.OpenReadOnly(t.Context(), filepath.Join(readOnly, "opened.db"))
		require.NoError(t, err)

		assert.Equal(t, 1, countInstances(t, db))

		store, err := eventstore.Open(t.Context(), filepath.Join(writable, "opened.db"))
		require.NoError(t, err)

		// The instance row of the open store is a frame of the `-wal`
		// file.
		assert.Equal(t, 2, countInstances(t, db))

		require.NoError(t, db.Close())
		require.NoError(t, store.Close())

		assertNoWALFiles(t, filepath.Join(writable, "opened.db"))
	})

	// SQLite reads a `-wal` file through its `-shm` file. It reports a
	// `-shm` file that it cannot create with the same error as a `-wal`
	// file that it cannot create. This `-wal` file holds commits that
	// the database file lacks, so the reader must return an error. The
	// error names the `-shm` file.
	t.Run("store that stopped and lost its -shm file", func(t *testing.T) {
		t.Parallel()

		want := stoppedStore(t, filepath.Join(writable, "stopped.db"))
		require.NoError(t, os.Remove(filepath.Join(writable, "stopped.db-shm")))

		path := filepath.Join(readOnly, "stopped.db")

		db, err := eventstore.OpenReadOnly(t.Context(), path)
		require.ErrorIs(t, err, eventstore.ErrMissingSHM)
		require.ErrorContains(t, err, "stopped.db-shm")
		assert.Nil(t, db)

		reader, err := eventstore.OpenReader(t.Context(), path)
		require.ErrorIs(t, err, eventstore.ErrMissingSHM)
		assert.Nil(t, reader)

		assertFilesEqual(t, want, path)
		assert.NoFileExists(t, path+"-shm")
	})

	// A store that opens creates the `-wal` file before the `-shm`
	// file. A reader cannot create the `-shm` file on a read-only file
	// system. An empty `-wal` file does not hold a frame, so the reader
	// reads the database file alone.
	t.Run("empty -wal file without a -shm file", func(t *testing.T) {
		t.Parallel()

		closedStore(t, filepath.Join(writable, "empty.db"))
		require.NoError(t, os.WriteFile(filepath.Join(writable, "empty.db-wal"), nil, 0o600))

		path := filepath.Join(readOnly, "empty.db")

		database, err := os.ReadFile(path)
		require.NoError(t, err)

		want := map[string][]byte{"": database, "-wal": {}}

		db, err := eventstore.OpenReadOnly(t.Context(), path)
		require.NoError(t, err)

		for range 2 {
			assert.Equal(t, 1, countInstances(t, db))
		}

		_, err = db.ExecContext(t.Context(), `DELETE FROM instances`)
		require.ErrorContains(t, err, "attempt to write a readonly database")

		require.NoError(t, db.Close())

		reader, err := eventstore.OpenReader(t.Context(), path)
		require.NoError(t, err)

		instances, err := reader.Instances(t.Context())
		require.NoError(t, err)
		assert.Len(t, instances, 1)

		require.NoError(t, reader.Close())

		assertFilesEqual(t, want, path)
		assert.NoFileExists(t, path+"-shm")
	})

	// A store of another process can open between the read of a reader
	// that fails and the check of the `-wal` file that follows. The
	// `-wal` file then holds the instance row of that store as a frame,
	// which the database file lacks. The reader must connect again and
	// read the frame.
	t.Run("store that opens during the connect", func(t *testing.T) {
		t.Parallel()

		tcs := map[string]struct {
			// emptyWAL reports whether the database has an empty `-wal`
			// file, without a `-shm` file, when the reader connects.
			emptyWAL bool
		}{
			"no -wal file":                        {emptyWAL: false},
			"empty -wal file without a -shm file": {emptyWAL: true},
		}

		for name, tc := range tcs {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				file := "connect.db"
				if tc.emptyWAL {
					file = "connect-empty.db"
				}

				closedStore(t, filepath.Join(writable, file))

				if tc.emptyWAL {
					require.NoError(t, os.WriteFile(filepath.Join(writable, file+"-wal"), nil, 0o600))
				}

				var store *eventstore.Store

				t.Cleanup(func() {
					if store != nil {
						assert.NoError(t, store.Close())
					}
				})

				// The first query of db connects in the goroutine of the
				// test, so the hook runs there too.
				db, err := eventstore.OpenReadOnlyWithExecHook(filepath.Join(readOnly, file), func() {
					if store != nil {
						return
					}

					var err error

					store, err = eventstore.Open(t.Context(), filepath.Join(writable, file))
					require.NoError(t, err)
				})
				require.NoError(t, err)

				assert.Equal(t, 2, countInstances(t, db))
				require.NotNil(t, store)

				require.NoError(t, db.Close())
			})
		}
	})
}

// A reader that lacks the permission to create files in the directory
// cannot create the `-shm` file, so its first read fails. An entry at
// the name of the `-wal` file that is not a regular file is not a
// `-wal` file that SQLite wrote. A FIFO reports a size of zero, and so
// does an empty directory on some file systems. The reader returns the
// error of SQLite for such an entry, whatever size the file system
// reports, and does not read the database file alone. The `-shm` file
// is missing, but [eventstore.ErrMissingSHM] names only a `-wal` file
// that is a regular file, so the error does not wrap it.
func TestOpenReadOnly_FIFOWALInDirectoryItCannotWrite(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a directory")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "stats.db")
	closedStore(t, path)

	require.NoError(t, syscall.Mkfifo(path+"-wal", 0o600))

	setDirMode(t, dir, 0o555)

	db, err := eventstore.OpenReadOnly(t.Context(), path)
	require.ErrorContains(t, err, "unable to open database file")
	require.NotErrorIs(t, err, eventstore.ErrMissingSHM)
	assert.Nil(t, db)

	assert.NoFileExists(t, path+"-shm")
}
