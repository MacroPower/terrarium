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

// onlyInstanceID returns the ID of the one instance of the event
// store at path.
func onlyInstanceID(t *testing.T, path string) string {
	t.Helper()

	r, err := eventstore.OpenReader(t.Context(), path)
	require.NoError(t, err)

	defer r.Close() //nolint:errcheck // read-only.

	instances, err := r.Instances(t.Context())
	require.NoError(t, err)
	require.Len(t, instances, 1)

	return instances[0].ID
}

// instanceOf returns the instance that the row of a JSON output
// names.
func instanceOf(row map[string]any) any {
	return row["instance"]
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
	assert.Equal(t, onlyInstanceID(t, dbPath), instanceOf(rows[0]))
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

	id := onlyInstanceID(t, dbPath)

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
		assert.Equal(t, id, instanceOf(rows[0]))

		assert.Equal(t, "dns", rows[1]["source"])
		assert.Equal(t, "allow", rows[1]["decision"])
		assert.Equal(t, "list.example", rows[1]["domain"])
		assert.Empty(t, rows[1]["dst_ip"])
		assert.Contains(t, rows[1], "dst_ip")
		assert.Equal(t, id, instanceOf(rows[1]))

		index, ok := rows[1]["rule_index"]
		assert.True(t, ok, "the row must hold the rule_index key")
		assert.Nil(t, index)
	})

	t.Run("csv", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t,
			"time,source,decision,domain,dst_ip,port,protocol,method,path,status,flags,reason,rule_index,instance\n"+
				stamp+",firewall,allow,,192.0.2.7,443,tcp,,,0,,rule=0,0,"+id+"\n"+
				stamp+",dns,allow,list.example,,0,dns,,,0,,,,"+id+"\n",
			run(t, "csv"))
	})

	t.Run("table", func(t *testing.T) {
		t.Parallel()

		lines := strings.Split(strings.TrimRight(run(t, "table"), "\n"), "\n")
		require.Len(t, lines, 3)

		assert.Equal(t, []string{
			"TIME", "SOURCE", "DECISION", "DOMAIN", "DST_IP", "PORT",
			"PROTOCOL", "METHOD", "PATH", "STATUS", "FLAGS", "REASON", "RULE_INDEX",
			"INSTANCE",
		}, strings.Fields(lines[0]))
		assert.Contains(t, lines[1], "192.0.2.7")
		assert.NotContains(t, lines[2], "192.0.2.7")

		// The instance is the last cell of each row.
		for _, line := range lines[1:] {
			assert.True(t, strings.HasSuffix(line, "  "+id), "row %q", line)
		}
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
// command reads without --instance. Each row of a command names that
// run, and `terrarium stats instances` marks it.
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

			// ids lists the IDs of the runs in the order of modes.
			var ids []string

			for i, mode := range tc.modes {
				store, err := eventstore.Open(t.Context(), path,
					eventstore.WithBatchSize(1),
					eventstore.WithBatchInterval(10*time.Millisecond),
					eventstore.WithMode(mode))
				require.NoError(t, err)

				t.Cleanup(func() { assert.NoError(t, store.Close()) })

				ids = append(ids, store.InstanceID())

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
			assert.Equal(t, ids[tc.want], instanceOf(list[0]))

			top := run(t, "top")
			require.Len(t, top, 1)
			assert.Equal(t, want, top[0]["bucket"])
			assert.Equal(t, ids[tc.want], instanceOf(top[0]))

			// The summary counts the one event of the default run.
			summary := run(t)
			require.Len(t, summary, 1)
			assert.InDelta(t, 1, summary[0]["count"], 0)
			assert.Equal(t, ids[tc.want], instanceOf(summary[0]))

			// The instances command lists every run, with the latest
			// start first, and marks only the default run.
			instances := run(t, "instances")
			require.Len(t, instances, len(tc.modes))

			for i, row := range instances {
				n := len(tc.modes) - 1 - i

				assert.Equal(t, ids[n], row["id"])
				assert.Equal(t, string(tc.modes[n]), row["mode"])
				assert.Equal(t, n == tc.want, row["default"], "run %d", n)
				assert.Equal(t, slices.Contains(tc.ended, n), row["ended_at"] != "", "run %d", n)
			}

			// The ID of a row selects the events of its run.
			for i, id := range ids {
				other := run(t, "list", "--instance", id)
				require.Len(t, other, 1)
				assert.Equal(t, domainOf(i), other[0]["domain"])
				assert.Equal(t, id, instanceOf(other[0]))
			}
		})
	}
}

// TestStatsInstances checks the rows of `terrarium stats instances`
// in each format.
func TestStatsInstances(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "stats.db")

	// The daemon run ended, and the proxy run is still running.
	daemon, err := eventstore.Open(t.Context(), path,
		eventstore.WithMode(eventstore.ModeDaemon),
		eventstore.WithConfigPath("/etc/terrarium/config.yaml"))
	require.NoError(t, err)
	require.NoError(t, daemon.Close())

	proxy, err := eventstore.Open(t.Context(), path,
		eventstore.WithMode(eventstore.ModeProxy),
		eventstore.WithInstanceName("127.0.0.1-8080"))
	require.NoError(t, err)

	t.Cleanup(func() { assert.NoError(t, proxy.Close()) })

	// The store keeps the times of a run in microseconds, and the
	// command prints them in seconds.
	r, err := eventstore.OpenReader(t.Context(), path)
	require.NoError(t, err)

	stored, err := r.Instances(t.Context())
	require.NoError(t, err)
	require.NoError(t, r.Close())
	require.Len(t, stored, 2)

	stamp := func(at time.Time) string {
		return at.UTC().Format(time.RFC3339)
	}

	proxyStart := stamp(stored[0].StartedAt)
	daemonStart := stamp(stored[1].StartedAt)
	daemonEnd := stamp(stored[1].EndedAt)

	run := func(t *testing.T, args ...string) string {
		t.Helper()

		cmd := statsCmd(config.NewUser())

		buf := &bytes.Buffer{}
		cmd.SetOut(buf)
		cmd.SetArgs(append([]string{"instances", "--db", path}, args...))

		require.NoError(t, cmd.ExecuteContext(t.Context()))

		return buf.String()
	}

	type row struct {
		ID         string          `json:"id"`
		Mode       eventstore.Mode `json:"mode"`
		Name       string          `json:"name"`
		StartedAt  string          `json:"started_at"`
		EndedAt    string          `json:"ended_at"`
		ConfigPath string          `json:"config_path"`
		Default    bool            `json:"default"`
	}

	// decode returns the rows of a JSON output. It fails for a row
	// that holds a field that row does not declare.
	decode := func(t *testing.T, out string) []row {
		t.Helper()

		var rows []row

		dec := json.NewDecoder(strings.NewReader(out))
		dec.DisallowUnknownFields()
		require.NoError(t, dec.Decode(&rows))

		return rows
	}

	t.Run("json", func(t *testing.T) {
		t.Parallel()

		// The running proxy is the default run, and it has no end.
		assert.Equal(t, []row{
			{
				ID:        proxy.InstanceID(),
				Mode:      eventstore.ModeProxy,
				Name:      "127.0.0.1-8080",
				StartedAt: proxyStart,
				Default:   true,
			},
			{
				ID:         daemon.InstanceID(),
				Mode:       eventstore.ModeDaemon,
				StartedAt:  daemonStart,
				EndedAt:    daemonEnd,
				ConfigPath: "/etc/terrarium/config.yaml",
			},
		}, decode(t, run(t, "--format", "json")))
	})

	t.Run("csv", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t,
			"id,mode,name,started_at,ended_at,default,config_path\n"+
				proxy.InstanceID()+",proxy,127.0.0.1-8080,"+proxyStart+",,true,\n"+
				daemon.InstanceID()+",daemon,,"+daemonStart+","+daemonEnd+",false,/etc/terrarium/config.yaml\n",
			run(t, "--format", "csv"))
	})

	t.Run("table", func(t *testing.T) {
		t.Parallel()

		lines := strings.Split(strings.TrimRight(run(t), "\n"), "\n")
		require.Len(t, lines, 3)

		assert.Equal(t, []string{
			"ID", "MODE", "NAME", "STARTED_AT", "ENDED_AT", "DEFAULT", "CONFIG_PATH",
		}, strings.Fields(lines[0]))
		assert.Equal(t, []string{
			proxy.InstanceID(), string(eventstore.ModeProxy), "127.0.0.1-8080", proxyStart, "true",
		}, strings.Fields(lines[1]))
		assert.Equal(t, []string{
			daemon.InstanceID(), string(eventstore.ModeDaemon), daemonStart, daemonEnd, "false",
			"/etc/terrarium/config.yaml",
		}, strings.Fields(lines[2]))
	})

	t.Run("limit", func(t *testing.T) {
		t.Parallel()

		tcs := map[string]struct {
			limit string
			want  []string
		}{
			"one row":   {limit: "1", want: []string{proxy.InstanceID()}},
			"no row":    {limit: "0", want: []string{}},
			"every row": {limit: "-1", want: []string{proxy.InstanceID(), daemon.InstanceID()}},
		}

		for name, tc := range tcs {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				got := []string{}
				for _, row := range decode(t, run(t, "--format", "json", "--limit", tc.limit)) {
					got = append(got, row.ID)
				}

				assert.Equal(t, tc.want, got)
			})
		}
	})

	t.Run("empty store", func(t *testing.T) {
		t.Parallel()

		// A database file without the schema of the store does not
		// hold a run.
		empty := filepath.Join(t.TempDir(), "stats.db")

		raw, err := sql.Open("sqlite", empty)
		require.NoError(t, err)

		_, err = raw.ExecContext(t.Context(), `CREATE TABLE unrelated (id INTEGER)`)
		require.NoError(t, err)
		require.NoError(t, raw.Close())

		cmd := statsCmd(config.NewUser())

		buf := &bytes.Buffer{}
		cmd.SetOut(buf)
		cmd.SetArgs([]string{"instances", "--db", empty, "--format", "json"})

		require.NoError(t, cmd.ExecuteContext(t.Context()))
		assert.JSONEq(t, `[]`, buf.String())
	})
}

// TestStatsInstancesFlags checks that `terrarium stats instances`
// rejects the flags that select events, because it reads none.
func TestStatsInstancesFlags(t *testing.T) {
	t.Parallel()

	// Each name is a command line. The words after the first word
	// are the arguments of the stats command.
	tcs := map[string]struct {
		err string
	}{
		"stats instances --since 1h":      {err: "unknown flag: --since"},
		"stats instances --until 1h":      {err: "unknown flag: --until"},
		"stats instances --source dns":    {err: "unknown flag: --source"},
		"stats instances --instance abcd": {err: "unknown flag: --instance"},
		"stats instances --format yaml":   {err: `unsupported --format "yaml"`},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cmd := statsCmd(config.NewUser())
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs(strings.Fields(name)[1:])

			require.ErrorContains(t, cmd.ExecuteContext(t.Context()), tc.err)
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

	assert.Equal(t,
		"domain,count,instance\n"+
			"csv.example,1,"+onlyInstanceID(t, dbPath)+"\n",
		buf.String())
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

	id := onlyInstanceID(t, dbPath)

	type row struct {
		Source   eventstore.Source   `json:"source"`
		Decision eventstore.Decision `json:"decision"`
		Instance string              `json:"instance"`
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
			want: []row{},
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

			// Each row names the one run of the store.
			want := slices.Clone(tc.want)
			for i := range want {
				want[i].Instance = id
			}

			assert.Equal(t, want, got)
		})
	}

	t.Run("csv", func(t *testing.T) {
		t.Parallel()

		cmd := statsCmd(config.NewUser())

		buf := &bytes.Buffer{}
		cmd.SetOut(buf)
		cmd.SetArgs(append([]string{"--db", dbPath, "--format", "csv", "--source", "firewall"}, since...))

		require.NoError(t, cmd.ExecuteContext(t.Context()))
		assert.Equal(t,
			"source,decision,count,instance\n"+
				"firewall,deny,1,"+id+"\n",
			buf.String())
	})
}

// TestStatsEmptyJSON checks that each `terrarium stats` command
// prints an empty JSON array when it does not have a row to print.
func TestStatsEmptyJSON(t *testing.T) {
	t.Parallel()

	// The store holds one event, which the windows of the cases
	// leave out.
	dbPath := seedDB(t, []eventstore.Event{
		{Time: time.Now(), Source: eventstore.SourceDNS, Decision: eventstore.DecisionDeny, Domain: "blocked.example"},
	})

	// The one run of this store did not record an event.
	quietPath := filepath.Join(t.TempDir(), "stats.db")

	quiet, err := eventstore.Open(t.Context(), quietPath)
	require.NoError(t, err)
	require.NoError(t, quiet.Close())

	// window returns args with the flags of a time window that ends
	// before the event of dbPath.
	window := func(args ...string) []string {
		return append(args, "--since", "2020-01-01T00:00:00Z", "--until", "2020-01-02T00:00:00Z")
	}

	tcs := map[string]struct {
		db string
		// args holds the arguments of the stats command.
		args []string
	}{
		"summary of an empty window":      {db: dbPath, args: window()},
		"summary of a run without events": {db: quietPath},
		"top of an empty window":          {db: dbPath, args: window("top")},
		"top of another decision":         {db: dbPath, args: []string{"top", "--allowed"}},
		"top with a limit of zero":        {db: dbPath, args: []string{"top", "--limit", "0"}},
		"top of a run without events":     {db: quietPath, args: []string{"top"}},
		"list of an empty window":         {db: dbPath, args: window("list")},
		"list of another source": {
			db:   dbPath,
			args: []string{"list", "--source", string(eventstore.SourceEnvoy)},
		},
		"list with a limit of zero":    {db: dbPath, args: []string{"list", "--limit", "0"}},
		"list of a run without events": {db: quietPath, args: []string{"list"}},
		"instances with a limit of zero": {
			db:   dbPath,
			args: []string{"instances", "--limit", "0"},
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cmd := statsCmd(config.NewUser())

			buf := &bytes.Buffer{}
			cmd.SetOut(buf)
			cmd.SetArgs(append(tc.args, "--db", tc.db, "--format", "json"))

			require.NoError(t, cmd.ExecuteContext(t.Context()))
			assert.Equal(t, "[]\n", buf.String())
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
		"stats --limit 1":           {err: "unknown flag: --limit"},
		"stats top --limit 1":       {},
		"stats list --limit 1":      {},
		"stats instances --limit 1": {},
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
		"stats":           {},
		"stats top":       {},
		"stats list":      {},
		"stats instances": {},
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
