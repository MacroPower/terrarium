package eventstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"path/filepath"
	"time"
)

// RemoveWALIfEmpty exposes removeWALIfEmpty for eventstore_test. It
// skips the check of the `-wal` file that removeEmptyWAL runs first,
// so a test can call it on a `-wal` file that holds frames.
func RemoveWALIfEmpty(path string) error {
	return removeWALIfEmpty(path)
}

// WALCleaner exposes walCleaner for eventstore_test, so that a test
// can run its steps one at a time.
type WALCleaner = walCleaner

// OpenWALCleaner exposes openWALCleaner for eventstore_test.
func OpenWALCleaner(path string) (*WALCleaner, error) {
	return openWALCleaner(path)
}

// LockEmptyWAL exposes [walCleaner.lockEmptyWAL] for eventstore_test.
func (c *walCleaner) LockEmptyWAL() (bool, error) {
	return c.lockEmptyWAL()
}

// OpenReadOnlyWithExecHook opens the database file at path for reads
// only, as [OpenReadOnly] does. It does not open a connection before
// the first query. Each connection on which a statement of ExecContext
// failed calls afterFailedExec after it closes. The first read of a
// connection is such a statement, and the connector closes the
// connection before it checks the files of the database. A test
// changes those files in that call, as a [Store] of another process
// does in the middle of a connect.
//
// The connections of one process to a database share one handle of
// its `-shm` file. The call runs after the close, so a [Store] that
// opens in the call does not share the handle of a connection that
// opened the file only for reads.
func OpenReadOnlyWithExecHook(path string, afterFailedExec func()) (*sql.DB, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("opening db: %w", err)
	}

	connector, err := newReadOnlyConnector(resolved)
	if err != nil {
		return nil, fmt.Errorf("opening db: %w", err)
	}

	connector.driver = execHookDriver{Driver: connector.driver, afterFailedExec: afterFailedExec}

	return sql.OpenDB(connector), nil
}

// execHookDriver opens each connection of the SQLite driver as an
// [execHookConn].
type execHookDriver struct {
	driver.Driver

	afterFailedExec func()
}

// Open opens one connection. It implements [driver.Driver].
func (d execHookDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.Driver.Open(name)
	if err != nil {
		return nil, err //nolint:wrapcheck // The hook passes the error of the driver on.
	}

	sc, ok := conn.(sqliteConn)
	if !ok {
		return conn, nil
	}

	return &execHookConn{sqliteConn: sc, afterFailedExec: d.afterFailedExec}, nil
}

// execHookConn is a connection of the SQLite driver that calls
// afterFailedExec after its close when a statement of ExecContext
// failed on it. The sql package and the connector use one connection
// from one goroutine at a time.
type execHookConn struct {
	sqliteConn

	afterFailedExec func()

	// failed reports whether a statement of ExecContext failed.
	failed bool
}

// ExecContext runs one statement. It implements
// [driver.ExecerContext].
func (c *execHookConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	res, err := c.sqliteConn.ExecContext(ctx, query, args)
	if err != nil {
		c.failed = true
	}

	return res, err //nolint:wrapcheck // The hook passes the error of the driver on.
}

// Close closes the connection. It implements [driver.Conn].
func (c *execHookConn) Close() error {
	err := c.sqliteConn.Close()

	if c.failed {
		c.afterFailedExec()
	}

	return err //nolint:wrapcheck // The hook passes the error of the driver on.
}

// OpenWithoutWriter opens a store as [Open] does, but it does not
// start the writer goroutine. Each heartbeat that the test records
// therefore stays pending, and the test runs a step of the writer
// itself, such as [Store.DrainHeartbeats]. [Store.Close] waits for the
// writer, so the test must call [Store.StartWriter] before Close.
func OpenWithoutWriter(ctx context.Context, path string, opts ...Option) (*Store, error) {
	return open(ctx, path, opts...)
}

// StartWriter starts the writer goroutine of a store that
// [OpenWithoutWriter] opened.
func (s *Store) StartWriter() {
	go s.run()
}

// DrainHeartbeats exposes drainHeartbeats for eventstore_test. The
// writer goroutine must not run during the call, because the two
// share the heartbeat channel and the database connection.
func (s *Store) DrainHeartbeats(last *Heartbeat) {
	s.drainHeartbeats(last)
}

// SetCounters sets the last write and the drop count of the store to
// the values that the writer and [Store.Emit] reach after a commit and
// after dropped events. A zero lastWrite stands for a store without a
// commit.
func (s *Store) SetCounters(lastWrite time.Time, drops int64) {
	s.lastWriteUnix.Store(unixMicroOrZero(lastWrite))
	s.dropCount.Store(drops)
}
