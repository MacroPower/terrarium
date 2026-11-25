package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/eventstore"
)

// seedDB writes events to a fresh SQLite event store and returns the
// db path. The store is closed before returning so the caller can
// open it read-only.
func seedDB(t *testing.T, events []eventstore.Event) string {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "stats.db")

	store, err := eventstore.Open(t.Context(), path,
		eventstore.WithBatchSize(1),
		eventstore.WithBatchInterval(10*time.Millisecond))
	require.NoError(t, err)

	for i := range events {
		store.Emit(events[i])
	}

	require.Eventually(t, func() bool {
		db, err := eventstore.OpenReadOnly(t.Context(), path)
		if err != nil {
			return false
		}

		defer db.Close() //nolint:errcheck // read-only handle in polling closure.

		var n int

		err = db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM events`).Scan(&n)
		if err != nil {
			return false
		}

		return n == len(events)
	}, 2*time.Second, 20*time.Millisecond)

	require.NoError(t, store.Close())

	return path
}

func TestStatsTopDenied(t *testing.T) {
	t.Parallel()

	now := time.Now()

	dbPath := seedDB(t, []eventstore.Event{
		{
			Time:     now,
			Source:   eventstore.SourceDNS,
			Decision: eventstore.DecisionDeny,
			Domain:   "evil.example",
			Reason:   eventstore.ReasonBlockedMode,
		},
		{
			Time:     now,
			Source:   eventstore.SourceDNS,
			Decision: eventstore.DecisionDeny,
			Domain:   "evil.example",
			Reason:   eventstore.ReasonBlockedMode,
		},
		{
			Time:     now,
			Source:   eventstore.SourceDNS,
			Decision: eventstore.DecisionDeny,
			Domain:   "rare.example",
			Reason:   eventstore.ReasonBlockedMode,
		},
		{Time: now, Source: eventstore.SourceDNS, Decision: eventstore.DecisionAllow, Domain: "ok.example"},
	})

	usr := config.NewUser()
	cmd := statsCmd(usr)

	buf := &bytes.Buffer{}
	cmd.SetOut(buf)

	cmd.SetArgs([]string{
		"top",
		"--db", dbPath,
		"--denied",
		"--format", "json",
		"--limit", "10",
	})

	require.NoError(t, cmd.ExecuteContext(t.Context()))

	var rows []map[string]any

	require.NoError(t, json.Unmarshal(buf.Bytes(), &rows))
	require.GreaterOrEqual(t, len(rows), 1)

	// First row is evil.example with count 2.
	assert.Equal(t, "evil.example", rows[0]["bucket"])
	assert.EqualValues(t, 2, rows[0]["count"])
}

func TestStatsTopAllowed(t *testing.T) {
	t.Parallel()

	now := time.Now()

	dbPath := seedDB(t, []eventstore.Event{
		{Time: now, Source: eventstore.SourceDNS, Decision: eventstore.DecisionAllow, Domain: "popular.example"},
		{Time: now, Source: eventstore.SourceDNS, Decision: eventstore.DecisionAllow, Domain: "popular.example"},
		{Time: now, Source: eventstore.SourceDNS, Decision: eventstore.DecisionAllow, Domain: "popular.example"},
		{Time: now, Source: eventstore.SourceDNS, Decision: eventstore.DecisionAllow, Domain: "lesspopular.example"},
		{Time: now, Source: eventstore.SourceDNS, Decision: eventstore.DecisionDeny, Domain: "blocked.example"},
	})

	usr := config.NewUser()
	cmd := statsCmd(usr)

	buf := &bytes.Buffer{}
	cmd.SetOut(buf)

	cmd.SetArgs([]string{
		"top",
		"--db", dbPath,
		"--allowed",
		"--format", "json",
	})

	require.NoError(t, cmd.ExecuteContext(t.Context()))

	var rows []map[string]any

	require.NoError(t, json.Unmarshal(buf.Bytes(), &rows))
	require.GreaterOrEqual(t, len(rows), 2)
	assert.Equal(t, "popular.example", rows[0]["bucket"])
	assert.EqualValues(t, 3, rows[0]["count"])
}

// TestStatsList lists a firewall event that holds a destination
// address and the rule index 0, and a DNS event that holds neither.
func TestStatsList(t *testing.T) {
	t.Parallel()

	now := time.Now().Truncate(time.Second)
	stamp := now.UTC().Format(time.RFC3339)

	dbPath := seedDB(t, []eventstore.Event{
		{
			Time:     now,
			Source:   eventstore.SourceDNS,
			Decision: eventstore.DecisionAllow,
			Domain:   "list.example",
			Protocol: eventstore.ProtocolDNS,
		},
		{
			Time:         now,
			Source:       eventstore.SourceFirewall,
			Decision:     eventstore.DecisionAllow,
			DstIP:        netip.MustParseAddr("192.0.2.7"),
			Port:         443,
			Protocol:     eventstore.ProtocolTCP,
			Reason:       "rule=0",
			RuleIndex:    0,
			HasRuleIndex: true,
		},
	})

	run := func(t *testing.T, format string) string {
		t.Helper()

		cmd := statsCmd(config.NewUser())

		buf := &bytes.Buffer{}
		cmd.SetOut(buf)
		cmd.SetArgs([]string{"list", "--db", dbPath, "--format", format, "--limit", "10"})

		require.NoError(t, cmd.ExecuteContext(t.Context()))

		return buf.String()
	}

	t.Run("json", func(t *testing.T) {
		t.Parallel()

		var rows []map[string]any

		require.NoError(t, json.Unmarshal([]byte(run(t, "json")), &rows))
		require.Len(t, rows, 2)

		// The latest row is first.
		assert.Equal(t, "firewall", rows[0]["source"])
		assert.Equal(t, "192.0.2.7", rows[0]["dst_ip"])
		assert.InDelta(t, 0, rows[0]["rule_index"], 0)

		assert.Equal(t, "dns", rows[1]["source"])
		assert.Equal(t, "allow", rows[1]["decision"])
		assert.Equal(t, "list.example", rows[1]["domain"])
		assert.Empty(t, rows[1]["dst_ip"])
		assert.Contains(t, rows[1], "dst_ip")

		index, ok := rows[1]["rule_index"]
		assert.True(t, ok, "the row must hold the rule_index key")
		assert.Nil(t, index)
	})

	t.Run("csv", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t,
			"time,source,decision,domain,dst_ip,port,protocol,method,path,status,flags,reason,rule_index\n"+
				stamp+",firewall,allow,,192.0.2.7,443,tcp,,,0,,rule=0,0\n"+
				stamp+",dns,allow,list.example,,0,dns,,,0,,,\n",
			run(t, "csv"))
	})

	t.Run("table", func(t *testing.T) {
		t.Parallel()

		lines := strings.Split(strings.TrimRight(run(t, "table"), "\n"), "\n")
		require.Len(t, lines, 3)

		assert.Equal(t, []string{
			"TIME", "SOURCE", "DECISION", "DOMAIN", "DST_IP", "PORT",
			"PROTOCOL", "METHOD", "PATH", "STATUS", "FLAGS", "REASON", "RULE_INDEX",
		}, strings.Fields(lines[0]))
		assert.Contains(t, lines[1], "192.0.2.7")
		assert.NotContains(t, lines[2], "192.0.2.7")
	})
}

func TestStatsListReadsLatestRun(t *testing.T) {
	t.Parallel()

	now := time.Now()
	path := filepath.Join(t.TempDir(), "stats.db")

	// The first store stays open, so its run does not record an end,
	// and neither does a process that stops without closing the
	// store.
	unended, err := eventstore.Open(t.Context(), path,
		eventstore.WithBatchSize(1),
		eventstore.WithBatchInterval(10*time.Millisecond))
	require.NoError(t, err)

	t.Cleanup(func() { assert.NoError(t, unended.Close()) })

	unended.Emit(eventstore.Event{
		Time:     now,
		Source:   eventstore.SourceDNS,
		Decision: eventstore.DecisionAllow,
		Domain:   "unended.example",
	})

	require.Eventually(t, func() bool {
		r, err := eventstore.OpenReader(t.Context(), path)
		if err != nil {
			return false
		}

		defer r.Close() //nolint:errcheck // read-only handle in polling closure.

		page, err := r.Events(t.Context(), eventstore.EventsQuery{Limit: 1})

		return err == nil && len(page.Events) == 1
	}, 2*time.Second, 20*time.Millisecond)

	// The run did not record a heartbeat, so a reader measures from
	// its start. After a start of one hour ago, the reader takes the
	// run for one that stopped.
	raw, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(2000)")
	require.NoError(t, err)

	_, err = raw.ExecContext(t.Context(), `UPDATE instances SET started_at = ? WHERE id = ?`,
		now.Add(-time.Hour).UnixMicro(), unended.InstanceID())
	require.NoError(t, err)
	require.NoError(t, raw.Close())

	later, err := eventstore.Open(t.Context(), path)
	require.NoError(t, err)

	later.Emit(eventstore.Event{
		Time:     now,
		Source:   eventstore.SourceDNS,
		Decision: eventstore.DecisionAllow,
		Domain:   "later.example",
	})

	require.NoError(t, later.Close())

	cmd := statsCmd(config.NewUser())

	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"list", "--db", path, "--format", "json"})

	require.NoError(t, cmd.ExecuteContext(t.Context()))

	var rows []map[string]any

	require.NoError(t, json.Unmarshal(buf.Bytes(), &rows))
	require.Len(t, rows, 1)
	assert.Equal(t, "later.example", rows[0]["domain"])
}

// TestStatsDefaultInstance checks the run that each `terrarium stats`
// command reads without --instance.
func TestStatsDefaultInstance(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		// modes lists the modes of the runs, with the earliest start
		// first.
		modes []eventstore.Mode
		// ended lists the indexes in modes of the runs that ended.
		// Every other run is running.
		ended []int
		// want is the index in modes of the run that the commands
		// read.
		want int
	}{
		"proxy after daemon": {
			modes: []eventstore.Mode{eventstore.ModeDaemon, eventstore.ModeProxy},
			want:  0,
		},
		"proxy after init": {
			modes: []eventstore.Mode{eventstore.ModeInit, eventstore.ModeProxy},
			want:  0,
		},
		"daemon after proxy": {
			modes: []eventstore.Mode{eventstore.ModeProxy, eventstore.ModeDaemon},
			want:  1,
		},
		"latest daemon between proxies": {
			modes: []eventstore.Mode{
				eventstore.ModeDaemon, eventstore.ModeProxy,
				eventstore.ModeDaemon, eventstore.ModeProxy,
			},
			want: 2,
		},
		// The store holds no init or daemon run.
		"latest proxy": {
			modes: []eventstore.Mode{eventstore.ModeProxy, eventstore.ModeProxy},
			want:  1,
		},
		"earlier proxy after the later proxy ended": {
			modes: []eventstore.Mode{eventstore.ModeProxy, eventstore.ModeProxy},
			ended: []int{1},
			want:  0,
		},
		"earlier daemon after the later daemon ended": {
			modes: []eventstore.Mode{eventstore.ModeDaemon, eventstore.ModeDaemon},
			ended: []int{1},
			want:  0,
		},
		"proxy after the daemon ended": {
			modes: []eventstore.Mode{eventstore.ModeDaemon, eventstore.ModeProxy},
			ended: []int{0},
			want:  1,
		},
		"latest daemon after every run ended": {
			modes: []eventstore.Mode{
				eventstore.ModeDaemon, eventstore.ModeDaemon, eventstore.ModeProxy,
			},
			ended: []int{0, 1, 2},
			want:  1,
		},
	}

	// domainOf returns the domain of the one event that run i
	// records.
	domainOf := func(i int) string {
		return fmt.Sprintf("run-%d.example", i)
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			now := time.Now()
			path := filepath.Join(t.TempDir(), "stats.db")

			for i, mode := range tc.modes {
				store, err := eventstore.Open(t.Context(), path,
					eventstore.WithBatchSize(1),
					eventstore.WithBatchInterval(10*time.Millisecond),
					eventstore.WithMode(mode))
				require.NoError(t, err)

				t.Cleanup(func() { assert.NoError(t, store.Close()) })

				store.Emit(eventstore.Event{
					Time:     now,
					Source:   eventstore.SourceDNS,
					Decision: eventstore.DecisionDeny,
					Domain:   domainOf(i),
				})

				// The close of a store writes its event.
				if slices.Contains(tc.ended, i) {
					require.NoError(t, store.Close())
				}
			}

			require.Eventually(t, func() bool {
				r, err := eventstore.OpenReader(t.Context(), path)
				if err != nil {
					return false
				}

				defer r.Close() //nolint:errcheck // read-only handle in polling closure.

				page, err := r.Events(t.Context(), eventstore.EventsQuery{Limit: len(tc.modes)})

				return err == nil && len(page.Events) == len(tc.modes)
			}, 5*time.Second, 20*time.Millisecond)

			// run executes one `terrarium stats` command and returns
			// the rows of its JSON output.
			run := func(t *testing.T, args ...string) []map[string]any {
				t.Helper()

				cmd := statsCmd(config.NewUser())

				buf := &bytes.Buffer{}
				cmd.SetOut(buf)
				cmd.SetArgs(append(args, "--db", path, "--format", "json"))

				require.NoError(t, cmd.ExecuteContext(t.Context()))

				var rows []map[string]any

				require.NoError(t, json.Unmarshal(buf.Bytes(), &rows))

				return rows
			}

			want := domainOf(tc.want)

			list := run(t, "list")
			require.Len(t, list, 1)
			assert.Equal(t, want, list[0]["domain"])

			top := run(t, "top")
			require.Len(t, top, 1)
			assert.Equal(t, want, top[0]["bucket"])

			// The summary counts the one event of the default run.
			summary := run(t)
			require.Len(t, summary, 1)
			assert.InDelta(t, 1, summary[0]["count"], 0)
		})
	}
}

func TestStatsTopCSV(t *testing.T) {
	t.Parallel()

	now := time.Now()

	dbPath := seedDB(t, []eventstore.Event{
		{
			Time:     now,
			Source:   eventstore.SourceDNS,
			Decision: eventstore.DecisionDeny,
			Domain:   "csv.example",
			Reason:   eventstore.ReasonBlockedMode,
		},
	})

	usr := config.NewUser()
	cmd := statsCmd(usr)

	buf := &bytes.Buffer{}
	cmd.SetOut(buf)

	cmd.SetArgs([]string{
		"top",
		"--db", dbPath,
		"--denied",
		"--format", "csv",
	})

	require.NoError(t, cmd.ExecuteContext(t.Context()))

	out := buf.String()
	assert.Contains(t, out, "domain,count\n")
	assert.Contains(t, out, "csv.example,1\n")
}

func TestStatsSummary(t *testing.T) {
	t.Parallel()

	early := time.Date(2020, 1, 1, 12, 0, 0, 0, time.UTC)
	late := time.Date(2020, 1, 3, 12, 0, 0, 0, time.UTC)

	dbPath := seedDB(t, []eventstore.Event{
		{Time: early, Source: eventstore.SourceDNS, Decision: eventstore.DecisionAllow, Domain: "ok.example"},
		{Time: early, Source: eventstore.SourceDNS, Decision: eventstore.DecisionDeny, Domain: "blocked.example"},
		{Time: late, Source: eventstore.SourceDNS, Decision: eventstore.DecisionDeny, Domain: "blocked.example"},
		{Time: early, Source: eventstore.SourceEnvoy, Decision: eventstore.DecisionAllow, Domain: "ok.example"},
		{Time: late, Source: eventstore.SourceEnvoy, Decision: eventstore.DecisionAllow, Domain: "ok.example"},
		{Time: late, Source: eventstore.SourceFirewall, Decision: eventstore.DecisionDeny, Domain: "blocked.example"},
	})

	type row struct {
		Source   eventstore.Source   `json:"source"`
		Decision eventstore.Decision `json:"decision"`
		Count    int64               `json:"count"`
	}

	// Every case passes --since, because the events are older than
	// the default window.
	since := []string{"--since", "2020-01-01T00:00:00Z"}

	tcs := map[string]struct {
		args []string
		want []row
	}{
		"all events": {
			want: []row{
				{Source: eventstore.SourceDNS, Decision: eventstore.DecisionAllow, Count: 1},
				{Source: eventstore.SourceDNS, Decision: eventstore.DecisionDeny, Count: 2},
				{Source: eventstore.SourceEnvoy, Decision: eventstore.DecisionAllow, Count: 2},
				{Source: eventstore.SourceFirewall, Decision: eventstore.DecisionDeny, Count: 1},
			},
		},
		"until bounds the window": {
			args: []string{"--until", "2020-01-02T00:00:00Z"},
			want: []row{
				{Source: eventstore.SourceDNS, Decision: eventstore.DecisionAllow, Count: 1},
				{Source: eventstore.SourceDNS, Decision: eventstore.DecisionDeny, Count: 1},
				{Source: eventstore.SourceEnvoy, Decision: eventstore.DecisionAllow, Count: 1},
			},
		},
		"until includes its own time": {
			args: []string{"--until", "2020-01-03T12:00:00Z", "--source", "firewall"},
			want: []row{
				{Source: eventstore.SourceFirewall, Decision: eventstore.DecisionDeny, Count: 1},
			},
		},
		"source selects one source": {
			args: []string{"--source", "dns"},
			want: []row{
				{Source: eventstore.SourceDNS, Decision: eventstore.DecisionAllow, Count: 1},
				{Source: eventstore.SourceDNS, Decision: eventstore.DecisionDeny, Count: 2},
			},
		},
		"source and until": {
			args: []string{"--source", "dns", "--until", "2020-01-02T00:00:00Z"},
			want: []row{
				{Source: eventstore.SourceDNS, Decision: eventstore.DecisionAllow, Count: 1},
				{Source: eventstore.SourceDNS, Decision: eventstore.DecisionDeny, Count: 1},
			},
		},
		"no event matches": {
			args: []string{"--source", "firewall", "--until", "2020-01-02T00:00:00Z"},
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cmd := statsCmd(config.NewUser())

			buf := &bytes.Buffer{}
			cmd.SetOut(buf)

			args := []string{"--db", dbPath, "--format", "json"}
			args = append(args, since...)
			cmd.SetArgs(append(args, tc.args...))

			require.NoError(t, cmd.ExecuteContext(t.Context()))

			var got []row

			require.NoError(t, json.Unmarshal(buf.Bytes(), &got))
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestStatsLimitFlag checks which stats commands take --limit. The
// summary prints every pair of a source and a decision, so it rejects
// the flag.
func TestStatsLimitFlag(t *testing.T) {
	t.Parallel()

	now := time.Now()

	dbPath := seedDB(t, []eventstore.Event{
		{Time: now, Source: eventstore.SourceDNS, Decision: eventstore.DecisionDeny, Domain: "blocked.example"},
	})

	// Each name is a command line. The words after the first word
	// are the arguments of the stats command.
	tcs := map[string]struct {
		err string
	}{
		"stats --limit 1":      {err: "unknown flag: --limit"},
		"stats top --limit 1":  {},
		"stats list --limit 1": {},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cmd := statsCmd(config.NewUser())
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs(append(strings.Fields(name)[1:], "--db", dbPath))

			err := cmd.ExecuteContext(t.Context())
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestStatsMissingDB(t *testing.T) {
	t.Parallel()

	// Each name is a command line. The words after the first word
	// are the arguments of the stats command.
	tcs := map[string]struct{}{
		"stats":      {},
		"stats top":  {},
		"stats list": {},
	}

	for name := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbPath := filepath.Join(t.TempDir(), "stats.db")

			cmd := statsCmd(config.NewUser())
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs(append(strings.Fields(name)[1:], "--db", dbPath))

			err := cmd.ExecuteContext(t.Context())
			require.ErrorContains(t, err, "opening stats db")
			require.ErrorIs(t, err, fs.ErrNotExist)
			require.ErrorContains(t, err, dbPath)
			require.ErrorContains(t, err, "stats.enabled: true")

			assert.NoFileExists(t, dbPath)
		})
	}
}

func TestResolveSince(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	tests := map[string]struct {
		input string
		want  time.Time
		err   bool
	}{
		"empty": {
			input: "",
			want:  time.Time{},
		},
		"24h ago": {
			input: "24h",
			want:  now.Add(-24 * time.Hour),
		},
		"30m ago": {
			input: "30m",
			want:  now.Add(-30 * time.Minute),
		},
		"rfc3339": {
			input: "2025-12-30T00:00:00Z",
			want:  time.Date(2025, 12, 30, 0, 0, 0, 0, time.UTC),
		},
		"invalid": {
			input: "tomorrow",
			err:   true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := resolveSince(tt.input, now)
			if tt.err {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
