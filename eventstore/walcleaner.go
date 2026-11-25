package eventstore

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	"modernc.org/libc"

	sqlite3 "modernc.org/sqlite/lib"
)

// walCleanerURIQuery is the query string of the connection of each
// [walCleaner]. SQLite reads `mode=rw`, so it opens an existing file
// for reads and writes and does not create a missing one. SQLite opens
// a file that the caller cannot write for reads only, and that
// connection does not remove a file.
//
// The query string does not set a busy timeout. Another connection
// holds a lock only while it is open, and SQLite removes the `-wal`
// and `-shm` files only when no other connection is open. A
// walCleaner therefore keeps the files instead of waiting for a lock.
const walCleanerURIQuery = "?mode=rw"

// walCleanerOpenFlags holds the flags of the connection of each
// [walCleaner]. The SQLite driver sets the same flags, except for the
// flag that creates a missing file.
const walCleanerOpenFlags = sqlite3.SQLITE_OPEN_READWRITE | sqlite3.SQLITE_OPEN_URI | sqlite3.SQLITE_OPEN_FULLMUTEX

// pointerSize is the number of bytes of a pointer of the C API of
// SQLite.
const pointerSize = bits.UintSize / 8

// walCleaner is a connection to a database that can remove the `-wal`
// and `-shm` files of the database and that never checkpoints a
// frame.
//
// The last connection to close a database checkpoints the frames of
// the `-wal` file into the database file and removes the `-wal` and
// `-shm` files. A reader must not checkpoint, because a checkpoint
// changes the database file. Each walCleaner therefore sets the
// SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE option of SQLite. With that option,
// the close of a connection does not checkpoint and does not remove a
// file.
//
// [walCleaner.lockEmptyWAL] clears the option only when the connection
// holds the exclusive lock of the database file and the `-wal` file
// does not hold a frame. After it clears the option, the connection
// keeps that lock until SQLite has removed both files in
// [walCleaner.Close]. Other connections cannot
// read or write the database under that lock. A [Store] therefore
// cannot add a frame between the check of the `-wal` file and its
// removal.
//
// The SQLite driver of the sql package cannot set that option. A
// walCleaner therefore calls the C API of SQLite in
// [modernc.org/sqlite/lib] itself.
//
// Create instances with [openWALCleaner].
type walCleaner struct {
	tls *libc.TLS

	// Path is the path of the database file.
	path string

	// Db is the `sqlite3*` handle of the connection. It is zero when
	// SQLite did not allocate a handle.
	db uintptr
}

// openWALCleaner creates a new [walCleaner] for the database file at
// path. It returns an error for a missing database file.
func openWALCleaner(path string) (*walCleaner, error) {
	c := &walCleaner{tls: libc.NewTLS(), path: path}

	err := c.open()
	if err != nil {
		return nil, errors.Join(err, c.Close())
	}

	return c, nil
}

// open opens the connection and sets the option that stops the
// checkpoint in its close. It stores a handle that SQLite allocated
// also when it returns an error, so the caller must call
// [walCleaner.Close] in both cases.
func (c *walCleaner) open() error {
	name, err := libc.CString(fileURI(c.path) + walCleanerURIQuery)
	if err != nil {
		return fmt.Errorf("allocating the name of the database: %w", err)
	}

	defer libc.Xfree(c.tls, name)

	handle := c.tls.Alloc(pointerSize)
	defer c.tls.Free(pointerSize)

	rc := sqlite3.Xsqlite3_open_v2(c.tls, name, handle, walCleanerOpenFlags, 0)

	c.db = readPointer(handle)

	if rc != sqlite3.SQLITE_OK {
		return c.resultError(rc)
	}

	// The low byte of an extended result code is the primary code, so
	// the checks of the primary code read both.
	sqlite3.Xsqlite3_extended_result_codes(c.tls, c.db, 1)

	return c.setNoCheckpointOnClose(true)
}

// readPointer returns the pointer that the memory of the C library
// holds at the address p. The transpiled C API of SQLite addresses
// that memory with integers.
func readPointer(p uintptr) uintptr {
	data := libc.GoBytes(p, pointerSize)

	if pointerSize == 4 {
		return uintptr(binary.NativeEndian.Uint32(data))
	}

	return uintptr(binary.NativeEndian.Uint64(data))
}

// setNoCheckpointOnClose sets the SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE
// option of the connection to on.
func (c *walCleaner) setNoCheckpointOnClose(on bool) error {
	// SQLite reads two arguments for this option. The first is the int
	// value of the option. The second is a pointer to the int that
	// receives the value that results, and SQLite skips a null one.
	const size = 16

	args := c.tls.Alloc(size)
	defer c.tls.Free(size)

	var value int32

	if on {
		value = 1
	}

	rc := sqlite3.Xsqlite3_db_config(
		c.tls, c.db, sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, libc.VaList(args, value, uintptr(0)),
	)

	return c.resultError(rc)
}

// exec runs the statements in query and drops their rows.
func (c *walCleaner) exec(query string) error {
	statements, err := libc.CString(query)
	if err != nil {
		return fmt.Errorf("allocating the statement: %w", err)
	}

	defer libc.Xfree(c.tls, statements)

	return c.resultError(sqlite3.Xsqlite3_exec(c.tls, c.db, statements, 0, 0, 0))
}

// resultError returns the error of the result code rc of the last call
// on the connection. It returns nil for SQLITE_OK.
func (c *walCleaner) resultError(rc int32) error {
	if rc == sqlite3.SQLITE_OK {
		return nil
	}

	msg := libc.GoString(sqlite3.Xsqlite3_errstr(c.tls, rc))

	if c.db != 0 {
		detail := libc.GoString(sqlite3.Xsqlite3_errmsg(c.tls, c.db))
		if detail != msg {
			msg += ": " + detail
		}
	}

	return &walCleanerError{code: int(rc), msg: msg}
}

// lockEmptyWAL takes the exclusive lock of the database file and
// checks that the `-wal` file does not hold a frame. It reports
// whether both steps succeeded. After true, [walCleaner.Close]
// removes the `-wal` and `-shm` files. After false, the close keeps
// both files and the frames of the `-wal` file as they are.
//
// SQLite grants the exclusive lock only when no other connection to
// the database is open. The connection keeps the lock until it
// closes, also when lockEmptyWAL returns false after it took the lock.
// A connection that opens in between waits for the lock under its
// busy timeout.
//
// In each of these cases, lockEmptyWAL returns false without an error:
//
//   - Another connection to the database is open, or holds a lock.
//   - SQLite can neither open nor create the `-wal` file or the `-shm`
//     file.
//   - The caller cannot write the database file, the `-wal` file, or
//     the `-shm` file.
//   - The caller can open the `-shm` file only for reads. A [Store] in
//     the middle of its open has reset that file but not yet rebuilt
//     it, as [isReadOnlyRecovery] describes.
//   - The `-wal` file holds a frame.
func (c *walCleaner) lockEmptyWAL() (bool, error) {
	// The first read of a connection opens the `-wal` and `-shm` files
	// and creates the ones that are missing. It must run before the
	// change of the locking mode. A connection that runs its first
	// read in the exclusive locking mode keeps the content of the
	// `-shm` file in its own memory. Its close then leaves the `-shm`
	// file in place.
	err := c.exec(firstReadQuery)

	switch {
	case cannotOpenWAL(err) || isBusy(err) || isReadOnlyRecovery(err):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("reading the database: %w", err)
	}

	// In the exclusive locking mode, the next write transaction takes
	// the exclusive lock of the database file. The connection keeps
	// that lock when the transaction ends.
	err = c.exec(`PRAGMA locking_mode = EXCLUSIVE`)
	if err != nil {
		return false, fmt.Errorf("setting the locking mode: %w", err)
	}

	// The connection never commits. Its close ends the transaction.
	err = c.exec(`BEGIN IMMEDIATE`)

	// SQLite reports a `-wal` or `-shm` file that the caller cannot
	// write as SQLITE_READONLY.
	switch {
	case isBusy(err) || isReadOnly(err):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("locking the database: %w", err)
	}

	// On a database file that the caller cannot write, the statement
	// starts a read transaction and does not return an error. That
	// transaction does not hold the exclusive lock.
	if sqlite3.Xsqlite3_txn_state(c.tls, c.db, 0) != sqlite3.SQLITE_TXN_WRITE {
		return false, nil
	}

	empty, err := walIsEmpty(c.path)
	if err != nil || !empty {
		return false, err
	}

	err = c.setNoCheckpointOnClose(false)
	if err != nil {
		return false, fmt.Errorf("allowing the removal of the write-ahead log: %w", err)
	}

	return true, nil
}

// Close closes the connection, which ends its open transaction and
// releases its locks. It removes the `-wal` and `-shm` files of the
// database when [walCleaner.lockEmptyWAL] returned true. It keeps both
// files and does not checkpoint in every other case.
func (c *walCleaner) Close() error {
	// SQLite does nothing for a zero handle.
	rc := sqlite3.Xsqlite3_close_v2(c.tls, c.db)

	// The close freed the handle, so the error holds only the text of
	// the result code.
	c.db = 0
	err := c.resultError(rc)

	c.tls.Close()

	if err != nil {
		return fmt.Errorf("closing the cleanup connection: %w", err)
	}

	return nil
}

// walCleanerError is the error of a call of the C API of SQLite on a
// [walCleaner]. [resultCode] reads its result code.
type walCleanerError struct {
	msg string

	// Code is the extended result code of the call.
	code int
}

// Error returns the message of SQLite with the result code.
func (e *walCleanerError) Error() string {
	return fmt.Sprintf("%s (%d)", e.msg, e.code)
}
