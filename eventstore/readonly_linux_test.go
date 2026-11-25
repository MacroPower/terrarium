//go:build linux

package eventstore_test

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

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

// shmOpenLockByte is the offset of the byte of a `-shm` file that each
// connection of SQLite locks for as long as it has the file open. The
// source of SQLite names the byte UNIX_SHM_DMS.
const shmOpenLockByte = 128

// resetSHM puts the `-shm` file of the database at path into the state
// in which a store leaves the file in the middle of its open. The
// first connection to a database truncates the file to three bytes
// and keeps a shared lock on one of its bytes. The connection rebuilds
// the index of the `-wal` file in the `-shm` file only later, under
// another lock.
//
// The returned function releases the lock, as the close of that
// connection does. A test calls it after a connection of its own
// opened the `-shm` file, or leaves the lock in place until its end.
func resetSHM(t *testing.T, path string) func() {
	t.Helper()

	require.NoError(t, os.Truncate(path+"-shm", 3))

	shm, err := os.Open(path + "-shm")
	require.NoError(t, err)

	// The close of a file drops each lock that the process holds on
	// that file through SQLite. This cleanup therefore runs after the
	// cleanups that close the connections of the test, which the test
	// registers later.
	t.Cleanup(func() { assert.NoError(t, shm.Close()) })

	// SQLite reads its own locks as free, because the locks of fcntl
	// belong to the process. A lock of the open file description
	// conflicts with them as the lock of another process does.
	lock := func(typ int16) error {
		return unix.FcntlFlock(shm.Fd(), unix.F_OFD_SETLK, &unix.Flock_t{
			Type:   typ,
			Whence: 0,
			Start:  shmOpenLockByte,
			Len:    1,
		})
	}

	require.NoError(t, lock(unix.F_RDLCK))

	return func() { require.NoError(t, lock(unix.F_UNLCK)) }
}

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

	// A reader opens the `-shm` file of a read-only file system only
	// for reads, so it cannot rebuild the index of the `-wal` file in
	// that file. A store that opens resets the `-shm` file and rebuilds
	// the index a moment later. The first read of a reader fails
	// between those two steps. The reader must connect again and read
	// the frames of the store.
	t.Run("store in the middle of its open", func(t *testing.T) {
		t.Parallel()

		stoppedStore(t, filepath.Join(writable, "reset.db"))

		unlock := resetSHM(t, filepath.Join(writable, "reset.db"))

		var store *eventstore.Store

		t.Cleanup(func() {
			if store != nil {
				assert.NoError(t, store.Close())
			}
		})

		// The first query of db connects in the goroutine of the test,
		// so the hook runs there too.
		db, err := eventstore.OpenReadOnlyWithExecHook(filepath.Join(readOnly, "reset.db"), func() {
			if store != nil {
				return
			}

			var err error

			store, err = eventstore.Open(t.Context(), filepath.Join(writable, "reset.db"))
			require.NoError(t, err)

			unlock()
		})
		require.NoError(t, err)

		// The stopped store and the open store each hold one instance.
		assert.Equal(t, 2, countInstances(t, db))
		require.NotNil(t, store)

		require.NoError(t, db.Close())
	})

	// The reader keeps its connection for the next query. A store that
	// opens between two queries resets the `-shm` file under that
	// connection. The connection cannot rebuild the index, so its read
	// fails between the two steps of the store. The reader must
	// connect again and read the frames of the store. Each case of
	// [betweenQueriesCases] runs the queries in another way.
	t.Run("store in the middle of its open between two queries", func(t *testing.T) {
		t.Parallel()

		for name, mode := range betweenQueriesCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				file := "pooled-" + strings.ReplaceAll(name, " ", "-") + ".db"

				stoppedStore(t, filepath.Join(writable, file))

				assertStoreOpensBetweenQueries(t, filepath.Join(readOnly, file), mode, func() func() {
					return resetSHM(t, filepath.Join(writable, file))
				}, func() *eventstore.Store {
					store, err := eventstore.Open(t.Context(), filepath.Join(writable, file))
					require.NoError(t, err)

					return store
				})
			})
		}
	})

	// A connection that holds the `-shm` file open and never rebuilds
	// its index leaves the reader without an index. The reader connects
	// again for the busy timeout of a connection and then returns an
	// error that names the `-shm` file.
	t.Run("-shm file that no connection rebuilds", func(t *testing.T) {
		t.Parallel()

		want := stoppedStore(t, filepath.Join(writable, "invalid.db"))
		resetSHM(t, filepath.Join(writable, "invalid.db"))

		path := filepath.Join(readOnly, "invalid.db")

		db, err := eventstore.OpenReadOnly(t.Context(), path)
		require.ErrorIs(t, err, eventstore.ErrInvalidSHM)
		require.ErrorContains(t, err, "invalid.db-shm")
		assert.Nil(t, db)

		assertFilesEqual(t, want, path)
	})

	// The reader stops between two connections when the context of the
	// query ends.
	t.Run("context that ends before a connection rebuilds the -shm file", func(t *testing.T) {
		t.Parallel()

		stoppedStore(t, filepath.Join(writable, "canceled.db"))
		resetSHM(t, filepath.Join(writable, "canceled.db"))

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		db, err := eventstore.OpenReadOnlyWithExecHook(filepath.Join(readOnly, "canceled.db"), cancel)
		require.NoError(t, err)

		err = db.PingContext(ctx)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorContains(t, err, "attempt to write a readonly database")

		require.NoError(t, db.Close())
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

// A store that opens resets the `-shm` file and rebuilds the index of
// the `-wal` file in it a moment later. A reader that can open the
// `-shm` file only for reads cannot rebuild the index, so its first
// read fails between those two steps. The reader must connect again
// and read the frames of the store.
func TestOpenReadOnly_StoreInMiddleOfOpen(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a file")
	}

	path := filepath.Join(t.TempDir(), "stats.db")
	stoppedStore(t, path)

	unlock := resetSHM(t, path)

	require.NoError(t, os.Chmod(path+"-shm", 0o400))

	var store *eventstore.Store

	t.Cleanup(func() {
		if store != nil {
			assert.NoError(t, store.Close())
		}
	})

	// The first query of db connects in the goroutine of the test, so
	// the hook runs there too.
	db, err := eventstore.OpenReadOnlyWithExecHook(path, func() {
		if store != nil {
			return
		}

		// The store of the daemon can write the file.
		require.NoError(t, os.Chmod(path+"-shm", 0o600))

		var err error

		store, err = eventstore.Open(t.Context(), path)
		require.NoError(t, err)

		unlock()
	})
	require.NoError(t, err)

	// The stopped store and the open store each hold one instance.
	assert.Equal(t, 2, countInstances(t, db))
	require.NotNil(t, store)

	require.NoError(t, db.Close())
}

// A reader that closes beside an empty `-wal` file opens a cleanup
// connection, which removes the `-wal` and `-shm` files when no other
// connection is open. A store in the middle of its open leaves such a
// `-wal` file and a `-shm` file that it reset but did not rebuild yet.
// The cleanup connection can open that `-shm` file only for reads, so
// it cannot rebuild the file, and its first read fails. The store
// holds the database open, so the close must keep both files and
// must not return an error.
func TestReader_CloseBesideStoreInMiddleOfOpen(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a file")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "stats.db")
	closedStore(t, path)

	// The reader cannot create the `-wal` file, so it reads the
	// database file alone.
	setDirMode(t, dir, 0o555)

	reader, err := eventstore.OpenReader(t.Context(), path)
	require.NoError(t, err)

	instances, err := reader.Instances(t.Context())
	require.NoError(t, err)
	assert.Len(t, instances, 1)

	// The store of the daemon can write the directory.
	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, os.WriteFile(path+"-wal", nil, 0o600))
	require.NoError(t, os.WriteFile(path+"-shm", nil, 0o600))
	require.NoError(t, os.Chmod(dir, 0o555))

	resetSHM(t, path)

	require.NoError(t, os.Chmod(path+"-shm", 0o400))

	require.NoError(t, reader.Close())

	assert.FileExists(t, path+"-wal")
	assert.FileExists(t, path+"-shm")
}

// queryMode selects the method of [*sql.DB] or [*sql.Stmt] through
// which [assertStoreOpensBetweenQueries] runs its queries. Each mode
// reaches another method of the connection or the prepared statement
// of the driver.
type queryMode int

const (
	// QueryDB runs each query with [*sql.DB.QueryRowContext].
	queryDB queryMode = iota

	// QueryStmt runs each query with [*sql.Stmt.QueryRowContext] on
	// one prepared statement.
	queryStmt

	// ExecDB runs each query with [*sql.DB.ExecContext].
	execDB

	// ExecStmt runs each query with [*sql.Stmt.ExecContext] on one
	// prepared statement.
	execStmt
)

// betweenQueriesCases names the cases of
// [assertStoreOpensBetweenQueries].
var betweenQueriesCases = map[string]queryMode{
	"query":              queryDB,
	"prepared statement": queryStmt,
	"exec":               execDB,
	"prepared exec":      execStmt,
}

// A reader that can open the `-shm` file only for reads keeps its
// connection for the next query. A store that opens between two
// queries resets the `-shm` file under that connection. The connection
// cannot rebuild the index, so its read fails between the two steps of
// the store. The reader must connect again and read the frames of the
// store. Each case of [betweenQueriesCases] runs the queries in another
// way.
func TestOpenReadOnly_StoreInMiddleOfOpenBetweenQueries(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a file")
	}

	for name, mode := range betweenQueriesCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "stats.db")
			stoppedStore(t, path)

			require.NoError(t, os.Chmod(path+"-shm", 0o400))

			assertStoreOpensBetweenQueries(t, path, mode, func() func() {
				// The store of the daemon can write the file.
				require.NoError(t, os.Chmod(path+"-shm", 0o600))

				unlock := resetSHM(t, path)

				require.NoError(t, os.Chmod(path+"-shm", 0o400))

				return unlock
			}, func() *eventstore.Store {
				require.NoError(t, os.Chmod(path+"-shm", 0o600))

				store, err := eventstore.Open(t.Context(), path)
				require.NoError(t, err)

				return store
			})
		})
	}
}

// assertStoreOpensBetweenQueries reads the stopped store at path with
// a reader that keeps its connection between two queries. The reader
// runs both queries through the method that mode selects. Before the
// second query, reset puts the `-shm` file into the state in which a
// store leaves the file in the middle of its open. It returns the
// function that releases the lock of [resetSHM]. A connection of the reader whose first read fails calls
// open, which opens a store on the database, after it closes. The
// second query must then succeed, and the reader must then read the
// instances of the stopped store and of the open store.
func assertStoreOpensBetweenQueries(
	t *testing.T,
	path string,
	mode queryMode,
	reset func() func(),
	open func() *eventstore.Store,
) {
	t.Helper()

	var (
		store  *eventstore.Store
		unlock func()
	)

	// The queries of db connect in the goroutine of the test, so the
	// hook runs there too.
	db, err := eventstore.OpenReadOnlyWithExecHook(path, func() {
		if store != nil || unlock == nil {
			return
		}

		store = open()

		// The store closes before the cleanup of resetSHM drops the
		// locks of the store on the `-shm` file.
		t.Cleanup(func() { assert.NoError(t, store.Close()) })

		unlock()
	})
	require.NoError(t, err)

	const query = `SELECT COUNT(*) FROM instances`

	var stmt *sql.Stmt

	if mode == queryStmt || mode == execStmt {
		stmt, err = db.PrepareContext(t.Context(), query)
		require.NoError(t, err)
	}

	// Run runs the query. A mode that reads rows checks that the query
	// counts want instances.
	run := func(want int) {
		var n int

		switch mode {
		case queryDB:
			assert.Equal(t, want, countInstances(t, db))
		case queryStmt:
			require.NoError(t, stmt.QueryRowContext(t.Context()).Scan(&n))
			assert.Equal(t, want, n)

		case execDB:
			_, err := db.ExecContext(t.Context(), query)
			require.NoError(t, err)

		case execStmt:
			_, err := stmt.ExecContext(t.Context())
			require.NoError(t, err)
		}
	}

	// The connection of the first query stays open for the second one.
	run(1)

	unlock = reset()

	// The stopped store and the open store each hold one instance.
	run(2)

	require.NotNil(t, store)
	assert.Equal(t, 2, countInstances(t, db))

	if stmt != nil {
		require.NoError(t, stmt.Close())
	}

	require.NoError(t, db.Close())
}
