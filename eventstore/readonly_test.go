package eventstore_test

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/eventstore"
)

// stoppedStore writes to path the files of a store that stopped
// without a clean close. It returns the content of each file under the
// suffix of the file. The files are a copy of the files of an open
// store, so the `-wal` file holds frames that no checkpoint copied to
// the database file.
func stoppedStore(t *testing.T, path string) map[string][]byte {
	t.Helper()

	live := filepath.Join(t.TempDir(), "live.db")

	store, err := eventstore.Open(t.Context(), live)
	require.NoError(t, err)

	t.Cleanup(func() { assert.NoError(t, store.Close()) })

	files := map[string][]byte{}

	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(live + suffix)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path+suffix, data, 0o600))

		files[suffix] = data
	}

	require.NotEmpty(t, files["-wal"])

	return files
}

// assertFilesEqual asserts that the database file at path and its
// `-wal` file hold the content in want. The map want holds the content
// of each file under the suffix of the file.
func assertFilesEqual(t *testing.T, want map[string][]byte, path string) {
	t.Helper()

	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(path + suffix)
		require.NoError(t, err)
		assert.Equal(t, want[suffix], data, "the reader changed the file %q", filepath.Base(path)+suffix)
	}
}

// assertNoWALFiles asserts that the database file at path has no
// `-wal` file and no `-shm` file.
func assertNoWALFiles(t *testing.T, path string) {
	t.Helper()

	assert.NoFileExists(t, path+"-wal")
	assert.NoFileExists(t, path+"-shm")
}

// A store that closes cleanly removes the `-wal` and `-shm` files. The
// next query of a reader that opened before the close creates both
// files again.
func TestOpenReadOnly_StoreClosesDuringRead(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")

	store, err := eventstore.Open(t.Context(), path)
	require.NoError(t, err)

	db, err := eventstore.OpenReadOnly(t.Context(), path)
	require.NoError(t, err)

	// The reader keeps no connection between its queries, so the store
	// is the last connection when it closes.
	db.SetMaxIdleConns(0)

	require.NoError(t, store.Close())
	assertNoWALFiles(t, path)

	want, err := os.ReadFile(path)
	require.NoError(t, err)

	assert.Equal(t, 1, countInstances(t, db))
	assert.FileExists(t, path+"-wal")

	require.NoError(t, db.Close())

	assertNoWALFiles(t, path)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, got, "the reader changed the database file")
}

// A store that opens after the reader and then stops without a clean
// close leaves a `-wal` file with frames. The reader is then the last
// connection to close the database.
func TestOpenReadOnly_StoreStopsDuringRead(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")
	closedStore(t, path)

	db, err := eventstore.OpenReadOnly(t.Context(), path)
	require.NoError(t, err)

	// The reader keeps no connection between its queries, so no
	// connection is open when the files change.
	db.SetMaxIdleConns(0)

	want := stoppedStore(t, path)

	assert.Equal(t, 1, countInstances(t, db))

	_, err = db.ExecContext(t.Context(), `DELETE FROM instances`)
	require.ErrorContains(t, err, "attempt to write a readonly database")

	require.NoError(t, db.Close())

	assertFilesEqual(t, want, path)
}

func TestOpenReadOnly_OverlappingReadersRemoveWALFiles(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		// firstClosesFirst reports whether the reader that opened
		// first also closes first.
		firstClosesFirst bool
	}{
		"first reader closes first": {firstClosesFirst: true},
		"first reader closes last":  {firstClosesFirst: false},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "stats.db")
			closedStore(t, path)

			want, err := os.ReadFile(path)
			require.NoError(t, err)

			first, err := eventstore.OpenReadOnly(t.Context(), path)
			require.NoError(t, err)

			second, err := eventstore.OpenReadOnly(t.Context(), path)
			require.NoError(t, err)

			assert.Equal(t, 1, countInstances(t, first))
			assert.Equal(t, 1, countInstances(t, second))

			if !tc.firstClosesFirst {
				first, second = second, first
			}

			// The reader that stays open still reads, and its
			// connection keeps both files.
			require.NoError(t, first.Close())
			assert.Equal(t, 1, countInstances(t, second))
			assert.FileExists(t, path+"-wal")

			require.NoError(t, second.Close())

			assertNoWALFiles(t, path)

			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, want, got, "the readers changed the database file")
		})
	}
}

// The close of a [*sql.DB] closes only its idle connections before the
// cleanup. The connection of an open [*sql.Rows] closes later for
// reads only, so both files stay.
func TestOpenReadOnly_OpenRowsKeepWALFiles(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")
	closedStore(t, path)

	db, err := eventstore.OpenReadOnly(t.Context(), path)
	require.NoError(t, err)

	rows, err := db.QueryContext(t.Context(), `SELECT id FROM instances`)
	require.NoError(t, err)

	require.NoError(t, db.Close())
	require.NoError(t, rows.Close())

	assert.FileExists(t, path+"-wal")
	assert.FileExists(t, path+"-shm")

	// The next reader that closes with no value open removes both files.
	reader, err := eventstore.OpenReadOnly(t.Context(), path)
	require.NoError(t, err)

	assert.Equal(t, 1, countInstances(t, reader))
	require.NoError(t, reader.Close())

	assertNoWALFiles(t, path)
}

func TestOpenReadOnly_ConcurrentReadersRemoveWALFiles(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")
	closedStore(t, path)

	want, err := os.ReadFile(path)
	require.NoError(t, err)

	const readers = 8

	var (
		wg   sync.WaitGroup
		errs [readers]error
	)

	for i := range readers {
		wg.Go(func() {
			for range 5 {
				db, err := eventstore.OpenReadOnly(t.Context(), path)
				if err != nil {
					errs[i] = errors.Join(errs[i], err)

					continue
				}

				var n int

				err = db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM instances`).Scan(&n)
				errs[i] = errors.Join(errs[i], err, db.Close())
			}
		})
	}

	wg.Wait()

	for i := range readers {
		require.NoError(t, errs[i])
	}

	assertNoWALFiles(t, path)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, got, "the readers changed the database file")
}

// A store can write its first frame between the check of the `-wal`
// file that the close of a reader runs first and the write lock of the
// cleanup. RemoveWALIfEmpty starts after that check.
func TestRemoveWALIfEmpty_KeepsWALWithFrames(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")
	want := stoppedStore(t, path)

	require.NoError(t, eventstore.RemoveWALIfEmpty(path))

	assertFilesEqual(t, want, path)
	assert.FileExists(t, path+"-shm")
}

func TestRemoveWALIfEmpty_RemovesEmptyWAL(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")
	closedStore(t, path)

	want, err := os.ReadFile(path)
	require.NoError(t, err)

	// The call creates both files and removes them.
	require.NoError(t, eventstore.RemoveWALIfEmpty(path))

	assertNoWALFiles(t, path)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, got, "the cleanup changed the database file")
}

// A connection that holds the write lock is in the middle of a write,
// so the cleanup leaves the files to that connection.
func TestRemoveWALIfEmpty_KeepsFilesOfWriter(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")
	closedStore(t, path)

	raw, err := sql.Open("sqlite", "file://"+(&url.URL{Path: path}).EscapedPath())
	require.NoError(t, err)

	t.Cleanup(func() { assert.NoError(t, raw.Close()) })

	conn, err := raw.Conn(t.Context())
	require.NoError(t, err)

	_, err = conn.ExecContext(t.Context(), `BEGIN IMMEDIATE`)
	require.NoError(t, err)

	require.NoError(t, eventstore.RemoveWALIfEmpty(path))

	assert.FileExists(t, path+"-wal")
	assert.FileExists(t, path+"-shm")

	// The writer still holds its lock and commits its write.
	_, err = conn.ExecContext(t.Context(), `INSERT INTO instances (id, started_at, mode) VALUES ('x', 1, 'proxy')`)
	require.NoError(t, err)

	_, err = conn.ExecContext(t.Context(), `COMMIT`)
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	db := openReadOnly(t, path)

	assert.Equal(t, 2, countInstances(t, db))
}

// A cleanup that starts while another cleanup holds the exclusive lock
// of the database file cannot run its first read. It keeps the files
// for the other cleanup and does not return an error.
func TestRemoveWALIfEmpty_KeepsFilesDuringOtherCleanup(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")
	closedStore(t, path)

	want, err := os.ReadFile(path)
	require.NoError(t, err)

	first, err := eventstore.OpenWALCleaner(path)
	require.NoError(t, err)

	locked, err := first.LockEmptyWAL()
	require.NoError(t, err)
	require.True(t, locked)

	require.NoError(t, eventstore.RemoveWALIfEmpty(path))

	assert.FileExists(t, path+"-wal")
	assert.FileExists(t, path+"-shm")

	require.NoError(t, first.Close())

	assertNoWALFiles(t, path)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, got, "the cleanups changed the database file")
}

// The cleanup holds the exclusive lock of the database file from its
// check of the `-wal` file until its close has removed both files. A
// store cannot write a frame in between, so that close does not find a
// frame to checkpoint.
func TestWALCleaner_LocksDatabaseUntilClose(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")
	closedStore(t, path)

	want, err := os.ReadFile(path)
	require.NoError(t, err)

	cleaner, err := eventstore.OpenWALCleaner(path)
	require.NoError(t, err)

	locked, err := cleaner.LockEmptyWAL()
	require.NoError(t, err)
	require.True(t, locked)

	// The connection has no busy timeout, so it does not wait for the
	// lock of the cleanup.
	other, err := sql.Open("sqlite", "file://"+(&url.URL{Path: path}).EscapedPath())
	require.NoError(t, err)

	_, err = other.ExecContext(t.Context(), `INSERT INTO instances (id, started_at, mode) VALUES ('x', 1, 'proxy')`)
	require.ErrorContains(t, err, "database is locked")

	var n int

	err = other.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM instances`).Scan(&n)
	require.ErrorContains(t, err, "database is locked")

	require.NoError(t, other.Close())

	assert.FileExists(t, path+"-wal")
	assert.FileExists(t, path+"-shm")

	require.NoError(t, cleaner.Close())

	assertNoWALFiles(t, path)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, got, "the cleanup changed the database file")
}

// The close of the cleanup connection removes the files only after
// LockEmptyWAL returned true. Every other close keeps each file as it
// is, also when the connection closes last and holds the lock.
func TestWALCleaner_LockEmptyWAL(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		// frames reports whether the `-wal` file holds frames.
		frames bool
		// reader reports whether a reader holds a connection.
		reader bool
		// readOnly reports whether the caller cannot write the
		// database file.
		readOnly bool
		want     bool
	}{
		"empty write-ahead log":       {want: true},
		"write-ahead log with frames": {frames: true},
		"open reader":                 {reader: true},
		"read-only database file":     {readOnly: true},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if tc.readOnly && os.Geteuid() == 0 {
				t.Skip("root ignores the mode of a file")
			}

			path := filepath.Join(t.TempDir(), "stats.db")
			closedStore(t, path)

			var files map[string][]byte

			if tc.frames {
				files = stoppedStore(t, path)
			}

			if tc.readOnly {
				require.NoError(t, os.Chmod(path, 0o444))
			}

			var reader *sql.DB

			if tc.reader {
				reader = openReadOnly(t, path)
				assert.Equal(t, 1, countInstances(t, reader))
			}

			cleaner, err := eventstore.OpenWALCleaner(path)
			require.NoError(t, err)

			got, err := cleaner.LockEmptyWAL()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)

			require.NoError(t, cleaner.Close())

			switch {
			case tc.want:
				assertNoWALFiles(t, path)
			case tc.frames:
				assertFilesEqual(t, files, path)
				assert.FileExists(t, path+"-shm")

			case tc.reader:
				assert.FileExists(t, path+"-wal")
				assert.FileExists(t, path+"-shm")
				assert.Equal(t, 1, countInstances(t, reader))

			case tc.readOnly:
				// The first read of the cleanup created both files.
				assert.FileExists(t, path+"-wal")
				assert.FileExists(t, path+"-shm")
			}
		})
	}
}

// A store can commit and stop between the open of the cleanup
// connection and its lock. The cleanup then finds the frames of that
// store under its lock and keeps them. It holds the lock until its
// close, which keeps every file.
func TestWALCleaner_StoreWritesBeforeLock(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")
	closedStore(t, path)

	cleaner, err := eventstore.OpenWALCleaner(path)
	require.NoError(t, err)

	want := stoppedStore(t, path)

	locked, err := cleaner.LockEmptyWAL()
	require.NoError(t, err)
	assert.False(t, locked)

	// The connection has no busy timeout, so it does not wait for the
	// lock of the cleanup.
	other, err := sql.Open("sqlite", "file://"+(&url.URL{Path: path}).EscapedPath())
	require.NoError(t, err)

	var n int

	err = other.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM instances`).Scan(&n)
	require.ErrorContains(t, err, "database is locked")

	require.NoError(t, other.Close())

	require.NoError(t, cleaner.Close())

	assertFilesEqual(t, want, path)
	assert.FileExists(t, path+"-shm")

	// The frames hold the instance row of the store that stopped.
	db := openReadOnly(t, path)

	assert.Equal(t, 1, countInstances(t, db))
}

func TestOpenWALCleaner_MissingFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")

	_, err := eventstore.OpenWALCleaner(path)
	require.ErrorContains(t, err, "unable to open database file")

	assert.NoFileExists(t, path)
}

// A reader that runs as another user can keep the `-wal` and `-shm`
// files, which that user owns. SQLite then opens them for reads only
// for the owner of the database file, so its cleanup cannot take the
// write lock. The same holds for a database file that the caller
// cannot write. The close keeps the files and reports no error.
func TestOpenReadOnly_KeepsFilesItCannotWrite(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a file")
	}

	tcs := map[string]struct {
		// readOnly lists the suffixes of the files that the caller
		// cannot write.
		readOnly []string
	}{
		"write-ahead log files": {readOnly: []string{"-wal", "-shm"}},
		"database file":         {readOnly: []string{""}},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "stats.db")
			closedStore(t, path)

			// A connection for reads only creates both files and keeps
			// them.
			raw, err := sql.Open("sqlite", "file://"+(&url.URL{Path: path}).EscapedPath()+"?mode=ro")
			require.NoError(t, err)

			_, err = raw.ExecContext(t.Context(), `SELECT COUNT(*) FROM instances`)
			require.NoError(t, err)
			require.NoError(t, raw.Close())

			for _, suffix := range tc.readOnly {
				require.NoError(t, os.Chmod(path+suffix, 0o444))
			}

			want, err := os.ReadFile(path)
			require.NoError(t, err)

			for range 2 {
				db, err := eventstore.OpenReadOnly(t.Context(), path)
				require.NoError(t, err)

				assert.Equal(t, 1, countInstances(t, db))
				require.NoError(t, db.Close())

				assert.FileExists(t, path+"-wal")
				assert.FileExists(t, path+"-shm")
			}

			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, want, got, "the reader changed the database file")
		})
	}
}

// setDirMode sets the mode of dir. The end of the test gives the
// caller its write access back, so that the test can remove the
// directory.
func setDirMode(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()

	require.NoError(t, os.Chmod(dir, mode))

	t.Cleanup(func() { assert.NoError(t, os.Chmod(dir, 0o755)) })
}

// A store that closes cleanly with no reader open removes the `-wal`
// file. A reader that lacks the permission to create files in the
// directory cannot create the `-wal` file again. The reader then reads
// the database file alone and does not create a file.
func TestOpenReadOnly_DirectoryItCannotWrite(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a directory")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "stats.db")
	closedStore(t, path)

	want, err := os.ReadFile(path)
	require.NoError(t, err)

	setDirMode(t, dir, 0o555)

	db, err := eventstore.OpenReadOnly(t.Context(), path)
	require.NoError(t, err)

	for range 2 {
		assert.Equal(t, 1, countInstances(t, db))
	}

	_, err = db.ExecContext(t.Context(), `DELETE FROM instances`)
	require.ErrorContains(t, err, "attempt to write a readonly database")

	require.NoError(t, db.Close())

	assertNoWALFiles(t, path)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, got, "the reader changed the database file")
}

// A store that opens after the reader writes to the `-wal` file. The
// next query of the reader must read that file, also when the query
// before it read the database file alone.
func TestOpenReadOnly_StoreOpensInDirectoryItCannotWrite(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a directory")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "stats.db")
	closedStore(t, path)

	setDirMode(t, dir, 0o555)

	db, err := eventstore.OpenReadOnly(t.Context(), path)
	require.NoError(t, err)

	assert.Equal(t, 1, countInstances(t, db))

	setDirMode(t, dir, 0o755)

	store, err := eventstore.Open(t.Context(), path)
	require.NoError(t, err)

	setDirMode(t, dir, 0o555)

	// The instance row of the open store is a frame of the `-wal` file.
	assert.Equal(t, 2, countInstances(t, db))

	require.NoError(t, db.Close())

	setDirMode(t, dir, 0o755)

	require.NoError(t, store.Close())

	assertNoWALFiles(t, path)
}

func TestOpenReader_DirectoryItCannotWrite(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a directory")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "stats.db")
	closedStore(t, path)

	setDirMode(t, dir, 0o555)

	reader, err := eventstore.OpenReader(t.Context(), path)
	require.NoError(t, err)

	instances, err := reader.Instances(t.Context())
	require.NoError(t, err)
	assert.Len(t, instances, 1)

	require.NoError(t, reader.Close())

	assertNoWALFiles(t, path)
}

// A store that opens creates the `-wal` file before the `-shm` file,
// so a reader can find an empty `-wal` file whose `-shm` file is
// missing. A reader that lacks the permission to create files in the
// directory cannot create the `-shm` file. An empty `-wal` file does
// not hold a frame, so the reader reads the database file alone and
// does not create a file.
func TestOpenReadOnly_EmptyWALInDirectoryItCannotWrite(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a directory")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "stats.db")
	closedStore(t, path)

	database, err := os.ReadFile(path)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(path+"-wal", nil, 0o600))

	want := map[string][]byte{"": database, "-wal": {}}

	setDirMode(t, dir, 0o555)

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
}

// SQLite reads the frames of a `-wal` file through its `-shm` file. A
// reader that lacks the permission to create files in the directory
// cannot create a missing `-shm` file. This `-wal` file holds commits
// that the database file lacks, so the reader does not read the
// database file alone. Its error names the `-shm` file.
func TestOpenReadOnly_MissingSHMInDirectoryItCannotWrite(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a directory")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "stats.db")

	want := stoppedStore(t, path)
	require.NoError(t, os.Remove(path+"-shm"))

	setDirMode(t, dir, 0o555)

	db, err := eventstore.OpenReadOnly(t.Context(), path)
	require.ErrorIs(t, err, eventstore.ErrMissingSHM)
	require.ErrorContains(t, err, "stats.db-shm")
	assert.Nil(t, db)

	reader, err := eventstore.OpenReader(t.Context(), path)
	require.ErrorIs(t, err, eventstore.ErrMissingSHM)
	assert.Nil(t, reader)

	assertFilesEqual(t, want, path)
	assert.NoFileExists(t, path+"-shm")
}

// A store of another process can open between the read of a reader
// that fails and the check of the `-wal` file that follows. The `-wal`
// file then holds the instance row of that store as a frame, which the
// database file lacks. The reader must connect again and read the
// frame.
func TestOpenReadOnly_StoreOpensDuringConnect(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode of a directory")
	}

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

			dir := t.TempDir()
			path := filepath.Join(dir, "stats.db")
			closedStore(t, path)

			if tc.emptyWAL {
				require.NoError(t, os.WriteFile(path+"-wal", nil, 0o600))
			}

			var store *eventstore.Store

			// This cleanup runs after the cleanup of setDirMode, so the
			// store closes in a directory that it can write.
			t.Cleanup(func() {
				if store != nil {
					assert.NoError(t, store.Close())
				}
			})

			setDirMode(t, dir, 0o555)

			// The first query of db connects in the goroutine of the
			// test, so the hook runs there too.
			db, err := eventstore.OpenReadOnlyWithExecHook(path, func() {
				if store != nil {
					return
				}

				require.NoError(t, os.Chmod(dir, 0o755))

				var err error

				store, err = eventstore.Open(t.Context(), path)
				require.NoError(t, err)
				require.NoError(t, os.Chmod(dir, 0o555))
			})
			require.NoError(t, err)

			assert.Equal(t, 2, countInstances(t, db))
			require.NotNil(t, store)

			require.NoError(t, db.Close())
		})
	}
}

// A `-wal` file that the reader cannot open can hold commits that the
// database file lacks. SQLite reports such a file as SQLITE_CANTOPEN.
// It reports a `-shm` file that it can neither open nor create in the
// same way. None of these `-wal` files is an empty file, so the reader
// returns the error and does not read the database file alone. The
// error wraps [eventstore.ErrMissingSHM] only when the `-shm` file is
// missing and the `-wal` file is a regular file that the reader can
// read. In each case here, the `-shm` file exists, the reader cannot
// read the `-wal` file, or the `-wal` entry is not a regular file.
func TestOpenReadOnly_WALItCannotOpen(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		// setup writes the database file at path and its `-wal` file.
		setup func(t *testing.T, path string)
		// skipRoot holds the reason that the case skips for root, or
		// the empty string.
		skipRoot string
	}{
		"write-ahead log with frames that the caller cannot read": {
			setup: func(t *testing.T, path string) {
				t.Helper()

				stoppedStore(t, path)
				require.NoError(t, os.Chmod(path+"-wal", 0o000))
			},
			skipRoot: "root ignores the mode of a file",
		},
		"write-ahead log with frames that the caller cannot read and no -shm file": {
			setup: func(t *testing.T, path string) {
				t.Helper()

				stoppedStore(t, path)
				require.NoError(t, os.Remove(path+"-shm"))
				require.NoError(t, os.Chmod(path+"-wal", 0o000))
			},
			skipRoot: "root ignores the mode of a file",
		},
		"write-ahead log with frames and a -shm file that the caller cannot read": {
			setup: func(t *testing.T, path string) {
				t.Helper()

				stoppedStore(t, path)
				require.NoError(t, os.Chmod(path+"-shm", 0o000))
			},
			skipRoot: "root ignores the mode of a file",
		},
		"write-ahead log that is a directory": {
			setup: func(t *testing.T, path string) {
				t.Helper()

				closedStore(t, path)
				require.NoError(t, os.Mkdir(path+"-wal", 0o755))
			},
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if tc.skipRoot != "" && os.Geteuid() == 0 {
				t.Skip(tc.skipRoot)
			}

			path := filepath.Join(t.TempDir(), "stats.db")
			tc.setup(t, path)

			db, err := eventstore.OpenReadOnly(t.Context(), path)
			require.ErrorContains(t, err, "unable to open database file")
			require.NotErrorIs(t, err, eventstore.ErrMissingSHM)
			assert.Nil(t, db)
		})
	}
}
