package eventstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// readOnlyDSNQuery is the query string of each connection that
// [OpenReadOnly] opens. SQLite reads `mode=ro`, so it opens the
// database file for reads only and does not create a missing one.
// Each statement that changes a table, an index, or the schema fails
// with `attempt to write a readonly database`.
//
// The last connection to close a database checkpoints the frames of
// the `-wal` file into the database file and removes the `-wal` and
// `-shm` files. SQLite grants the lock of that step only on a file
// that is open for writes. A connection with `mode=ro` therefore
// leaves the three files as it found them, also when it closes last.
//
// A query creates the `-wal` file and the `-shm` file that are
// missing, and the connection cannot remove them for the same reason.
// [removeEmptyWAL] removes them.
const readOnlyDSNQuery = "?mode=ro&_pragma=busy_timeout(2000)"

// immutableDSNQuery is the query string of each [immutableConn].
// SQLite reads `immutable=1`, so the connection reads the database
// file alone. It does not open the `-wal` and `-shm` files, it does
// not create a file, and it does not take a lock. It therefore does
// not wait for another connection, and the query string does not set
// a busy timeout.
//
// SQLite does not check whether the database file changed between two
// reads of such a connection. A write to the file by another
// connection during a read can therefore give that read an error or a
// wrong result.
const immutableDSNQuery = "?mode=ro&immutable=1"

// firstReadQuery is the read that each connection of
// [readOnlyDSNQuery] and the connection of each [walCleaner] run
// first. On a database in the write-ahead log mode, the first read of
// a connection opens the `-wal` and `-shm` files and creates the ones
// that are missing. The connection then holds its lock on the database
// file until it closes, so the close of another connection does not
// remove the two files. A walCleaner runs the read to open the `-shm`
// file before it changes the locking mode.
const firstReadQuery = `SELECT COUNT(*) FROM sqlite_master`

// connectAttempts is the number of connections of [readOnlyDSNQuery]
// that [readOnlyConnector.Connect] opens before it returns the error
// of their first read. A [Store] that opens during an attempt changes
// the files of the database, so the next attempt can succeed. The
// number limits the attempts on files that do not change.
const connectAttempts = 3

var (
	// ErrMissingSHM is the error of [OpenReadOnly] and [OpenReader],
	// and of each query through their results, when all of these hold:
	//
	//   - The `-wal` file of the database is a regular file that is not
	//     empty, and the caller can read it.
	//   - The `-shm` file of the database is missing.
	//   - The caller cannot create the `-shm` file, because it lacks
	//     the permission to create files in the directory or because
	//     the file system is read-only.
	//
	// SQLite reads the frames of a `-wal` file only through the `-shm`
	// file. The frames can hold commits that the database file lacks,
	// so the reader does not read the database file alone. A process
	// that can create files in the directory creates the `-shm` file
	// when it opens the database, for example with [Open].
	ErrMissingSHM = errors.New("eventstore: the reader cannot create the missing -shm file of the database")

	// WalCleanupMu lets one [removeWALIfEmpty] run at a time in this
	// process. A call removes the `-wal` file only when no other
	// connection is open, so two calls that overlap each keep the
	// file for the other.
	walCleanupMu sync.Mutex

	// ErrDriverConn reports a connection of the SQLite driver that
	// does not implement [sqliteConn].
	errDriverConn = errors.New("connection lacks a driver interface")
)

// OpenReadOnly opens the SQLite event store at path for reads only.
// No writer goroutine, no schema apply, no instance row. It gives raw
// SQL access to a database written by a separate [*Store] in the
// daemon. Use [OpenReader] for the typed queries. The caller owns
// closing the returned [*sql.DB].
//
// A path that holds no file returns an error that wraps
// [io/fs.ErrNotExist], and OpenReadOnly does not create the file.
// SQLite opens the database file for reads only on each connection.
// A statement that changes a table, an index, or the schema through
// the returned [*sql.DB] therefore fails. An `ATTACH` statement still
// creates the file that it names.
//
// The connections never checkpoint the `-wal` file into the database
// file. The queries therefore leave the database file and the frames
// of its `-wal` file as they found them, whenever a [Store] opens,
// closes, or stops without a clean close.
//
// A query creates the `-wal` file and the `-shm` file that are
// missing, for example after a [Store] closed cleanly. Files that
// another user owns can stop a later [Open], so the close of the
// returned [*sql.DB] removes them:
//
//   - The close removes both files when the `-wal` file holds no
//     frame and no other connection to the database is open.
//   - The close keeps a `-wal` file that holds a frame, because the
//     frame is a write of a [Store]. That store can open both files
//     again.
//   - The close keeps both files while another connection is open.
//     When that connection belongs to another reader, the close of
//     that reader removes them.
//
// The close does not remove the files in these cases:
//
//   - The caller cannot write the database file. SQLite removes the
//     files only through a connection that can write that file.
//   - The caller cannot write the `-wal` file or the `-shm` file, for
//     example when a reader of another user created them. The close
//     cannot write those files, so it keeps both of them.
//   - The caller cannot create the missing `-shm` file. SQLite opens a
//     `-wal` file only together with its `-shm` file, so the close
//     keeps an empty `-wal` file.
//   - Readers of two processes close at the same moment. Each of them
//     can keep the files for the other. The next close of a reader
//     removes them.
//   - A [*sql.Rows], a [*sql.Tx], or a [*sql.Conn] of the returned
//     [*sql.DB] is still open. The close of the [*sql.DB] closes only
//     its idle connections before the cleanup, so the connection of
//     that value keeps both files. That connection closes later for
//     reads only, so it does not remove them either. Callers must
//     close those values before they close the [*sql.DB].
//
// The close does not checkpoint the `-wal` file either. To remove the
// files, it opens a connection of its own. That connection takes the
// exclusive lock of the database file, checks the `-wal` file under
// that lock, and keeps the lock until it closes. Its close removes
// both files only when the check found the `-wal` file empty, and it
// keeps every file in each other case. A [Store] cannot write a frame
// under that lock. A connection that opens under that lock waits for
// it under the busy timeout of the connection.
//
// The caller cannot create a missing `-wal` or `-shm` file in a
// directory where it lacks the permission to create files, or on a
// read-only file system. A read-only bind mount of the directory into
// a container is such a file system. When a query cannot create a file
// that it needs, its result depends on the `-wal` file:
//
//   - A database whose `-wal` file is missing or empty holds every
//     commit in its database file. The query reads that file alone,
//     so it reads every commit. A [Store] that closed cleanly removed
//     its `-wal` file. A [Store] that opens creates an empty `-wal`
//     file before it creates the `-shm` file.
//   - Every other `-wal` file can hold commits that the database file
//     lacks, and SQLite reads its frames only through the `-shm`
//     file. The query connects again, because a [Store] that opens
//     creates the `-shm` file before it writes its first frame. When
//     the `-shm` file is still missing and the `-wal` file is a
//     regular file that the caller can read, the query returns an
//     error that wraps [ErrMissingSHM]. OpenReadOnly runs such a
//     query, so it returns the same error.
//
// Each query that reads the database file alone uses a connection of
// its own. That connection does not take a lock and does not create a
// file. The next query looks for the `-wal` file again, so it reads the
// writes of a [Store] that opened between the two queries.
//
// A [Store] that opens and then checkpoints during such a query
// changes the database file under the query. The query can then
// return an error or a wrong result. A [*sql.Rows], a [*sql.Tx], or a
// [*sql.Conn] keeps its connection until it closes. It does not read
// the writes of a [Store] that opens before that close. A checkpoint
// of that [Store] can give its later reads an error or a wrong result.
//
// SQLite follows the symbolic links in path and keeps the `-wal` and
// `-shm` files beside their target, so the close looks for them there.
func OpenReadOnly(ctx context.Context, path string) (*sql.DB, error) {
	// SQLite reports a missing file as SQLITE_CANTOPEN, which does not
	// say that the file is missing, so the check runs first.
	_, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("opening db: %w", err)
	}

	// SQLite follows symbolic links in the path and keeps the `-wal`
	// file beside the target, so the open and the close use the
	// target. The stat runs first because EvalSymlinks resolves the
	// empty path to the current directory.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("opening db: %w", err)
	}

	connector, err := newReadOnlyConnector(resolved)
	if err != nil {
		return nil, fmt.Errorf("opening db: %w", err)
	}

	db := sql.OpenDB(connector)

	err = db.PingContext(ctx)
	if err != nil {
		closeDBIgnoringErr(db)

		return nil, fmt.Errorf("opening db: %w", err)
	}

	return db, nil
}

// readOnlyConnector opens the connections of the [*sql.DB] that
// [OpenReadOnly] returns. The close of the [*sql.DB] closes its idle
// connections and then calls [readOnlyConnector.Close], which removes
// the files that those connections created. A connection that a
// [*sql.Rows], a [*sql.Tx], or a [*sql.Conn] still holds stays open
// through that call.
//
// Create instances with [newReadOnlyConnector].
type readOnlyConnector struct {
	driver driver.Driver
	path   string
}

// newReadOnlyConnector creates a new [readOnlyConnector] for the
// database file at path. The path must hold no symbolic link.
func newReadOnlyConnector(path string) (*readOnlyConnector, error) {
	// The sql package gives out a registered driver only through a
	// handle. This handle never connects.
	handle, err := sql.Open("sqlite", fileURI(path)+readOnlyDSNQuery)
	if err != nil {
		return nil, fmt.Errorf("finding the driver: %w", err)
	}

	c := &readOnlyConnector{driver: handle.Driver(), path: path}

	err = handle.Close()
	if err != nil {
		return nil, fmt.Errorf("finding the driver: %w", err)
	}

	return c, nil
}

// Connect opens one connection for reads only. It implements
// [driver.Connector].
//
// The connection has [readOnlyDSNQuery], and Connect runs
// [firstReadQuery] on it. SQLite fails that read when it can neither
// open nor create the `-wal` file or the `-shm` file. Connect then
// closes the connection and checks the `-wal` file:
//
//   - A database whose `-wal` file is missing or empty holds every
//     commit in its database file. Connect returns an [immutableConn],
//     which reads that file alone.
//   - Every other `-wal` file can hold commits that the database file
//     lacks, so Connect does not read the database file alone. A
//     [Store] that opens creates both files and then writes its first
//     frame. The check finds that frame when the store opened after
//     the read failed, and the next read then succeeds. Connect
//     therefore opens the next connection, up to [connectAttempts]
//     connections.
//
// After the last attempt, Connect returns the error of the read. That
// error wraps [ErrMissingSHM] when the `-shm` file is missing and the
// `-wal` file is a regular file that the caller can read. Connect
// returns every other error of the first read without another attempt.
func (c *readOnlyConnector) Connect(ctx context.Context) (driver.Conn, error) {
	var readErr error

	for range connectAttempts {
		conn, err := c.open(readOnlyDSNQuery)
		if err != nil {
			return nil, err
		}

		_, readErr = conn.ExecContext(ctx, firstReadQuery, nil)
		if readErr == nil {
			return conn, nil
		}

		closeErr := conn.Close()
		if closeErr != nil || !cannotOpenWAL(readErr) {
			return nil, errors.Join(fmt.Errorf("connecting: %w", readErr), closeErr)
		}

		if c.walMissingOrEmpty() {
			conn, err = c.open(immutableDSNQuery)
			if err != nil {
				return nil, err
			}

			return immutableConn{sqliteConn: conn}, nil
		}
	}

	if isCantOpen(readErr) && c.lacksSHM() {
		return nil, fmt.Errorf("connecting: %w: %s: %w", ErrMissingSHM, c.path+"-shm", readErr)
	}

	return nil, fmt.Errorf("connecting: %w", readErr)
}

// cannotOpenWAL reports whether err says that SQLite can neither open
// nor create the `-wal` file or the `-shm` file of a database. The
// error is the result of [firstReadQuery] on a connection of
// [readOnlyDSNQuery] or on the connection of a [walCleaner].
//
// SQLite reports a missing `-wal` file that it cannot create as
// SQLITE_READONLY_DIRECTORY when the caller lacks the permission to
// create files in the directory. It reports each of these files as
// SQLITE_CANTOPEN:
//
//   - A missing `-wal` file that it cannot create for another reason,
//     for example on a read-only file system.
//   - A `-wal` file that it cannot open.
//   - A `-shm` file that it can neither open nor create.
func cannotOpenWAL(err error) bool {
	return isReadOnlyDirectory(err) || isCantOpen(err)
}

// walMissingOrEmpty reports whether the `-wal` file of the database is
// missing or empty. The database file then holds every commit. An
// empty `-wal` file is a regular file of zero bytes. SQLite writes the
// header of the file together with the first frame, so such a file
// does not hold a frame.
//
// An entry of another type at the name of the `-wal` file, such as a
// directory or a FIFO, does not count as empty. File systems report
// different sizes for an empty directory, but its type is the same on
// every file system. Connect therefore returns the same error for such
// an entry on every file system.
func (c *readOnlyConnector) walMissingOrEmpty() bool {
	// SQLite does not follow a symbolic link at the name of the `-wal`
	// file, so the check does not follow one either.
	info, err := os.Lstat(c.path + "-wal")
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}

	return info.Mode().IsRegular() && info.Size() == 0
}

// lacksSHM reports whether the `-shm` file of the database is missing
// and the `-wal` file is a regular file that the caller can read.
// SQLite creates a missing `-shm` file after it opens the `-wal` file.
// A read that fails with SQLITE_CANTOPEN on such files therefore means
// that the caller cannot create the `-shm` file.
//
// An entry of another type at the name of the `-wal` file is not a
// `-wal` file that SQLite wrote, as in
// [readOnlyConnector.walMissingOrEmpty]. An open of a FIFO for reads
// also waits until a process opens the FIFO for writes, so lacksSHM
// opens only a regular file.
func (c *readOnlyConnector) lacksSHM() bool {
	// SQLite does not follow a symbolic link at the name of either
	// file, so the checks do not follow one either.
	_, err := os.Lstat(c.path + "-shm")
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}

	info, err := os.Lstat(c.path + "-wal")
	if err != nil || !info.Mode().IsRegular() {
		return false
	}

	wal, err := os.Open(c.path + "-wal")
	if err != nil {
		return false
	}

	return wal.Close() == nil
}

// open opens one connection to the database. The connection has the
// given query string of the data source name.
func (c *readOnlyConnector) open(query string) (sqliteConn, error) {
	conn, err := c.driver.Open(fileURI(c.path) + query)
	if err != nil {
		return nil, fmt.Errorf("connecting: %w", err)
	}

	sc, ok := conn.(sqliteConn)
	if !ok {
		return nil, errors.Join(fmt.Errorf("connecting: %w: %T", errDriverConn, conn), conn.Close())
	}

	return sc, nil
}

// Driver returns the SQLite driver. It implements [driver.Connector].
func (c *readOnlyConnector) Driver() driver.Driver {
	return c.driver
}

// Close removes the `-wal` and `-shm` files of the database when the
// `-wal` file holds no frame. It implements [io.Closer], which the
// close of the [*sql.DB] calls after it closes its idle connections.
func (c *readOnlyConnector) Close() error {
	return removeEmptyWAL(c.path)
}

// sqliteConn holds the interfaces of a connection of the SQLite
// driver that the sql package calls.
//
// See [immutableConn] for an implementation.
type sqliteConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
}

// immutableConn is a connection of [immutableDSNQuery]. It reads a
// database whose `-wal` file is missing or empty, for a caller that
// can neither open nor create the `-wal` file or the `-shm` file.
//
// A [Store] that opens later writes to a `-wal` file, which an
// immutableConn does not read. [immutableConn.IsValid] therefore
// limits each immutableConn to one use by the sql package, which is
// one query, one [*sql.Tx], or one [*sql.Conn]. The next use starts
// with [readOnlyConnector.Connect], which looks for the `-wal` file
// again.
type immutableConn struct {
	sqliteConn
}

// IsValid returns false, so the sql package closes the connection
// after one use instead of keeping it for the next one. It implements
// [driver.Validator].
func (immutableConn) IsValid() bool {
	return false
}

// removeEmptyWAL removes the `-wal` and `-shm` files of the database
// file at path when the `-wal` file holds no frame and no other
// connection to the database is open. A connection of
// [readOnlyDSNQuery] leaves such files when it creates them.
//
// It returns without a connection to the database when the `-wal` file
// is missing or holds a frame. A `-wal` file with a frame belongs to a
// [Store], which can open the file again. The `-wal` file of an open
// [Store] holds the frame of its instance row. A reader that closes
// beside an open [Store] therefore does not lock the database.
func removeEmptyWAL(path string) error {
	empty, err := walIsEmpty(path)
	if err != nil || !empty {
		return err
	}

	walCleanupMu.Lock()
	defer walCleanupMu.Unlock()

	return removeWALIfEmpty(path)
}

// walIsEmpty reports whether the `-wal` file of the database file at
// path exists and holds no frame. SQLite writes the header of the file
// together with the first frame. A file of zero bytes therefore holds
// no frame.
func walIsEmpty(path string) (bool, error) {
	info, err := os.Stat(path + "-wal")

	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("checking the write-ahead log: %w", err)
	}

	return info.Size() == 0, nil
}

// removeWALIfEmpty removes the `-wal` and `-shm` files of the database
// file at path when the `-wal` file holds no frame and no other
// connection to the database is open. A reader must not change the
// database file, so removeWALIfEmpty does not checkpoint a frame of
// the `-wal` file into that file.
//
// SQLite removes the files when the last connection to the database
// closes, provided that the connection can write the database file.
// That close first checkpoints each frame of the `-wal` file. For that
// reason, removeWALIfEmpty opens a [walCleaner], whose close does
// neither by default. The close removes the files only after
// [walCleaner.lockEmptyWAL] locked the database file and found the
// `-wal` file empty under that lock.
//
// The walCleaner keeps every file as it is in each other case that
// [walCleaner.lockEmptyWAL] lists, and removeWALIfEmpty then does not
// return an error.
func removeWALIfEmpty(path string) error {
	cleaner, err := openWALCleaner(path)
	if err != nil {
		return fmt.Errorf("opening the cleanup connection: %w", err)
	}

	_, err = cleaner.lockEmptyWAL()

	return errors.Join(err, cleaner.Close())
}
