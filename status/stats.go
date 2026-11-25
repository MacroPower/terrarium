package status

import (
	"context"
	"errors"
	"fmt"
	"os"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/eventstore"
)

// collectStats reads a high-level summary of the SQLite event store
// when stats is enabled. Failures land on [StatsSection.Err] so the
// renderer can still produce useful output.
//
// The heartbeat of the summary is the heartbeat of the instance of
// [eventstore.Reader.DefaultFirewallInstanceID], and
// [StatsSection.Instance] holds the ID of that instance. It is an
// init or daemon run that is still running, or the latest init or
// daemon run when each of them stopped. A `terrarium proxy` run can
// write to the same store, and its heartbeat does not describe the
// daemon. The `terrarium stats` commands read the same instance by
// default, except when they read a proxy run. In a store that holds
// only proxy runs, the summary does not hold a heartbeat, because a
// proxy has no firewall, no firewall log, and no DNS cache to report
// on.
func collectStats(ctx context.Context, cfg *config.Config) StatsSection {
	if cfg == nil || !cfg.StatsEnabled() {
		return StatsSection{}
	}

	dbPath := cfg.StatsPath(config.StatsDBDefault())

	s := StatsSection{
		DBPath:  dbPath,
		Enabled: true,
	}

	info, err := os.Stat(dbPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
		// DB has not been created yet; that is fine.
		return s
	case err != nil:
		s.Err = fmt.Errorf("stat: %w", err)
		return s

	default:
		s.DBSizeBytes = info.Size()
	}

	r, err := eventstore.OpenReader(ctx, dbPath)
	if err != nil {
		s.Err = fmt.Errorf("opening db: %w", err)
		return s
	}

	defer r.Close() //nolint:errcheck // read-only.

	// The ID is empty when the store holds no init or daemon run,
	// and the empty ID selects no heartbeat.
	instanceID, _, err := r.DefaultFirewallInstanceID(ctx)
	if err != nil {
		s.Err = fmt.Errorf("resolving instance: %w", err)
		return s
	}

	s.Instance = instanceID

	h, err := r.Health(ctx, instanceID)
	if err != nil {
		s.Err = fmt.Errorf("reading health: %w", err)
		return s
	}

	s.Events24h = h.Events24h
	s.LastEvent = h.LastEvent

	if h.HasHeartbeat {
		s.HeartbeatRecordedAt = h.Heartbeat.RecordedAt
		s.NFLogKernelDrops = h.Heartbeat.NFLogKernelDrops
		s.NFLogParseErrors = h.Heartbeat.NFLogParseErrors
		s.NFLogLastEvent = h.Heartbeat.NFLogLastEvent
		s.DNSCacheSize = h.Heartbeat.DNSCacheSize
		s.DNSCacheEvictions = h.Heartbeat.DNSCacheEvictions
		s.EventStoreDropCount = h.Heartbeat.EventStoreDropCount
		s.EventStoreLastWrite = h.Heartbeat.EventStoreLastWrite
	}

	s.FirewallNullDomain1h = h.FirewallNullDomain1h
	s.FirewallEvents1h = h.FirewallEvents1h

	if h.FirewallEvents1h > 0 {
		s.FirewallNullDomainRate1h = float64(h.FirewallNullDomain1h) / float64(h.FirewallEvents1h)
	}

	return s
}
