package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/eventstore"
	"go.jacobcolvin.com/terrarium/status"
)

// outputFormat identifies how stats results are rendered to the
// terminal.
type outputFormat string

// outputFormat values.
const (
	formatTable outputFormat = "table"
	formatJSON  outputFormat = "json"
	formatCSV   outputFormat = "csv"
)

// instanceHeader is the header of the column that names an instance
// in the output of the commands that read events.
const instanceHeader = "instance"

// parseFormat validates s as an [outputFormat]. Empty input maps to
// the table default.
func parseFormat(s string) (outputFormat, error) {
	switch outputFormat(s) {
	case "", formatTable:
		return formatTable, nil
	case formatJSON:
		return formatJSON, nil
	case formatCSV:
		return formatCSV, nil
	default:
		return "", fmt.Errorf("unsupported --format %q (expected: table, json, csv)", s)
	}
}

// parseSource validates s as an [eventstore.Source]. Empty input
// maps to the empty source (no filter).
func parseSource(s string) (eventstore.Source, error) {
	switch eventstore.Source(s) {
	case "":
		return "", nil
	case eventstore.SourceDNS:
		return eventstore.SourceDNS, nil
	case eventstore.SourceEnvoy:
		return eventstore.SourceEnvoy, nil
	case eventstore.SourceFirewall:
		return eventstore.SourceFirewall, nil
	default:
		return "", fmt.Errorf("unsupported --source %q (expected: dns, envoy, firewall)", s)
	}
}

// statsFlags holds the flags of the `terrarium stats` commands.
// [statsFlags.register] attaches the flags that every command takes.
// [statsFlags.registerEvents] attaches the flags that select events,
// and [statsFlags.registerLimit] attaches --limit.
type statsFlags struct {
	since    string
	until    string
	source   string
	instance string
	format   string
	dbPath   string
	limit    int
}

// register attaches to cmd the flags that every `terrarium stats`
// command takes.
func (f *statsFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.format, "format", "table",
		"output format: table, json, csv")
	cmd.Flags().StringVar(&f.dbPath, "db", "",
		"path to stats db (default: $XDG_DATA_HOME/terrarium/stats.db)")
}

// registerEvents attaches to cmd the flags that select the events of
// a command. Only the commands that read events take them, so
// `terrarium stats instances` does not.
func (f *statsFlags) registerEvents(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.since, "since", "24h",
		"start of the time window (Go duration ago, e.g. 1h, 24h, or RFC3339)")
	cmd.Flags().StringVar(&f.until, "until", "",
		"end of the time window (RFC3339; defaults to now)")
	cmd.Flags().StringVar(&f.source, "source", "",
		"filter by event source (dns, envoy, firewall)")
	cmd.Flags().StringVar(&f.instance, "instance", "",
		"filter by instance id, which `terrarium stats instances` lists (defaults to a run that "+
			"is still running, or to the latest run when each run stopped, with daemon and init "+
			"runs before proxy runs)")
}

// registerLimit attaches the --limit flag to cmd. Only the commands
// that print a bounded number of rows take the flag. The summary
// prints one row for each pair of a source and a decision, so it does
// not take it. The commands do not print a row for a limit of zero,
// and they print every row for a negative limit.
func (f *statsFlags) registerLimit(cmd *cobra.Command) {
	cmd.Flags().IntVar(&f.limit, "limit", 20, "maximum rows returned")
}

// resolved bundles the parsed/validated form of [statsFlags] used by
// every handler. [resolveFlags] pulls everything that must succeed
// before opening the DB into one place.
type resolvedFlags struct {
	since  time.Time
	until  time.Time
	source eventstore.Source
	format outputFormat
}

// resolveFlags parses the --since, --until, --source, and --format
// values together so the per-subcommand handlers stay focused on
// query construction.
func resolveFlags(f *statsFlags, now time.Time) (resolvedFlags, error) {
	since, err := resolveSince(f.since, now)
	if err != nil {
		return resolvedFlags{}, err
	}

	until, err := resolveUntil(f.until, now)
	if err != nil {
		return resolvedFlags{}, err
	}

	source, err := parseSource(f.source)
	if err != nil {
		return resolvedFlags{}, err
	}

	format, err := parseFormat(f.format)
	if err != nil {
		return resolvedFlags{}, err
	}

	return resolvedFlags{since: since, until: until, source: source, format: format}, nil
}

// resolveSince parses the --since flag with [eventstore.ParseSince].
func resolveSince(value string, now time.Time) (time.Time, error) {
	t, err := eventstore.ParseSince(value, now)
	if err != nil {
		return time.Time{}, fmt.Errorf("parsing --since: %w", err)
	}

	return t, nil
}

// resolveUntil parses the --until flag with [eventstore.ParseUntil].
func resolveUntil(value string, now time.Time) (time.Time, error) {
	t, err := eventstore.ParseUntil(value, now)
	if err != nil {
		return time.Time{}, fmt.Errorf("parsing --until: %w", err)
	}

	return t, nil
}

// statsDB is the stats database that a command reads.
type statsDB struct {
	// Path is the path of the database file.
	path string

	// Disabled reports that the config file does not enable stats,
	// so no terrarium process with that config writes the database.
	// It is false when no config file decides: for an explicit --db
	// value, and for a config file that does not exist.
	disabled bool
}

// resolveStatsDB picks the DB file path with the same precedence the
// daemon writes through: explicit --db, then the YAML stats.path,
// then the XDG default. It returns an error when the config file
// exists and does not load.
func resolveStatsDB(ctx context.Context, usr *config.User, override string) (statsDB, error) {
	if override != "" {
		return statsDB{path: override}, nil
	}

	def := config.StatsDBDefault()

	cfg, err := status.LoadConfig(ctx, usr.ConfigPath)

	switch {
	case err != nil:
		return statsDB{}, err
	case cfg == nil:
		return statsDB{path: def}, nil
	}

	return statsDB{path: cfg.StatsPath(def), disabled: !cfg.StatsEnabled()}, nil
}

// dbPathOrDefault returns the path of [resolveStatsDB] for the stats
// commands. They read the database at the XDG default path when the
// config file does not load.
func dbPathOrDefault(ctx context.Context, usr *config.User, override string) string {
	db, err := resolveStatsDB(ctx, usr, override)
	if err != nil {
		return config.StatsDBDefault()
	}

	return db.path
}

// openStatsReader opens a reader on the event store at the given
// path. When the file does not exist, the error says which config
// value makes terrarium create it.
func openStatsReader(ctx context.Context, path string) (*eventstore.Reader, error) {
	r, err := eventstore.OpenReader(ctx, path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("opening stats db %q: %w "+
			"(terrarium creates the database when its config sets `stats.enabled: true`)",
			path, err)
	}

	if err != nil {
		return nil, fmt.Errorf("opening stats db %q: %w", path, err)
	}

	return r, nil
}

// resolveInstance returns the instance ID to filter on. The empty
// explicit ID selects the instance of
// [eventstore.Reader.DefaultInstanceID]. That instance is a run that
// is still running when the store holds one, and the latest run when
// each run stopped. In both cases, an init or daemon run comes before
// a proxy run. The MCP tools read the same instance by default, and
// `terrarium stats instances` marks it. The status report reads the
// heartbeat of the instance of
// [eventstore.Reader.DefaultFirewallInstanceID], which is the same
// instance unless the default is a proxy run.
func resolveInstance(ctx context.Context, r *eventstore.Reader, explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}

	id, _, err := r.DefaultInstanceID(ctx)
	if err != nil {
		return "", err
	}

	return id, nil
}

// statsCmd is the parent of every `terrarium stats <sub>` command.
func statsCmd(usr *config.User) *cobra.Command {
	var f statsFlags

	cmd := &cobra.Command{
		Use:   "stats",
		Short: "Inspect captured egress decisions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runStatsSummary(cmd.Context(), cmd.OutOrStdout(), usr, &f)
		},
	}

	f.register(cmd)
	f.registerEvents(cmd)

	cmd.AddCommand(statsTopCmd(usr))
	cmd.AddCommand(statsListCmd(usr))
	cmd.AddCommand(statsInstancesCmd(usr))

	return cmd
}

// statsTopCmd implements `terrarium stats top`: top-N domains by
// allow/deny decision count over the chosen window.
func statsTopCmd(usr *config.User) *cobra.Command {
	var (
		f       statsFlags
		denied  bool
		allowed bool
		groupBy string
	)

	cmd := &cobra.Command{
		Use:   "top", //nolint:goconst // the other occurrences are test inputs.
		Short: "Top-N domains by event count (denied by default)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			decision := eventstore.DecisionDeny

			switch {
			case allowed && denied:
				return fmt.Errorf("--allowed and --denied are mutually exclusive")
			case allowed:
				decision = eventstore.DecisionAllow
			}

			return runStatsTop(cmd.Context(), cmd.OutOrStdout(), usr, &f, decision, groupBy)
		},
	}

	f.register(cmd)
	f.registerEvents(cmd)
	f.registerLimit(cmd)
	cmd.Flags().BoolVar(&denied, "denied", false, "show top denied domains (default)")
	cmd.Flags().BoolVar(&allowed, "allowed", false, "show top allowed domains")
	cmd.Flags().StringVar(&groupBy, "by", string(eventstore.TopByDomain),
		"group by: domain, sni, path")

	return cmd
}

// statsListCmd implements `terrarium stats list`: raw events.
func statsListCmd(usr *config.User) *cobra.Command {
	var (
		f      statsFlags
		cursor string
	)

	cmd := &cobra.Command{
		Use:   "list", //nolint:goconst // the other occurrences are test inputs.
		Short: "List raw events",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runStatsList(cmd.Context(), cmd.OutOrStdout(), usr, &f, cursor)
		},
	}

	f.register(cmd)
	f.registerEvents(cmd)
	f.registerLimit(cmd)
	cmd.Flags().StringVar(&cursor, "cursor", "",
		"opaque pagination cursor returned by a previous run")

	return cmd
}

// statsInstancesCmd implements `terrarium stats instances`: the runs
// of terrarium that the store holds.
func statsInstancesCmd(usr *config.User) *cobra.Command {
	var f statsFlags

	cmd := &cobra.Command{
		Use:   "instances", //nolint:goconst // the other occurrences are test inputs.
		Short: "List the runs of terrarium, with the ID that --instance takes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runStatsInstances(cmd.Context(), cmd.OutOrStdout(), usr, &f)
		},
	}

	f.register(cmd)
	f.registerLimit(cmd)

	return cmd
}

// instanceRow is one run in `terrarium stats instances` output.
type instanceRow struct {
	// ID is the value that --instance takes to read the run.
	ID string `json:"id"`
	// Mode is the terrarium command of the run: init, daemon, or
	// proxy.
	Mode string `json:"mode"`
	// Name is the name of the run. It is empty for a run that did
	// not record a name. See [eventstore.Instance.Name].
	Name string `json:"name"`
	// StartedAt is the start of the run.
	StartedAt string `json:"started_at"`
	// EndedAt is the end of the run. It is empty for a run that did
	// not record an end. Such a run is still running, or its process
	// stopped without a clean exit.
	EndedAt string `json:"ended_at"`
	// ConfigPath is the path of the config file of the run. It is
	// empty for a run that did not record a path.
	ConfigPath string `json:"config_path"`
	// Default marks the run that the other commands read without
	// --instance. See [resolveInstance].
	Default bool `json:"default"`
}

// topRow is one bucket of `terrarium stats top` output.
type topRow struct {
	Bucket string `json:"bucket"`
	// Instance is the ID of the instance whose events the command
	// counted.
	Instance string `json:"instance"`
	Count    int64  `json:"count"`
}

// listRow is one event in `terrarium stats list` output.
type listRow struct {
	Time     string `json:"time"`
	Source   string `json:"source"`
	Decision string `json:"decision"`
	Domain   string `json:"domain"`
	// DstIP is the destination address of the flow. It is empty for
	// an event without one. See [eventstore.Event.DstIP].
	DstIP      string `json:"dst_ip"`
	Protocol   string `json:"protocol"`
	HTTPMethod string `json:"http_method"`
	HTTPPath   string `json:"http_path"`
	Flags      string `json:"flags"`
	Reason     string `json:"reason"`
	// RuleIndex is the index of the rule that decided the event, in
	// the `egress` list of the policy that was in force at the time
	// of the event. It is nil, and null in JSON, for an event
	// without a rule index. See [eventstore.Event.RuleIndex].
	RuleIndex *int `json:"rule_index"`
	// Instance is the ID of the instance that recorded the event.
	Instance   string `json:"instance"`
	NextCursor string `json:"next_cursor,omitempty"`
	Port       int    `json:"port"`
	HTTPStatus int    `json:"http_status"`
}

// runStatsInstances prints the runs of terrarium that the store
// holds, latest start first. It is the handler of `terrarium stats
// instances`. Each row holds the ID that --instance takes, and the
// `default` of a row is true for the run that the other commands
// read without --instance. The start and the end of a row are RFC
// 3339 times, and the end is empty for a run that did not record an
// end.
//
// The --limit flag bounds the rows. The default run is therefore not
// among them when at least as many runs as the limit started after
// it.
func runStatsInstances(
	ctx context.Context, out io.Writer, usr *config.User, f *statsFlags,
) error {
	format, err := parseFormat(f.format)
	if err != nil {
		return err
	}

	dbPath := dbPathOrDefault(ctx, usr, f.dbPath)

	r, err := openStatsReader(ctx, dbPath)
	if err != nil {
		return err
	}

	defer r.Close() //nolint:errcheck // read-only.

	instances, err := r.Instances(ctx)
	if err != nil {
		return err
	}

	def, _, err := r.DefaultInstanceID(ctx)
	if err != nil {
		return err
	}

	if f.limit >= 0 && f.limit < len(instances) {
		instances = instances[:f.limit]
	}

	results := make([]instanceRow, 0, len(instances))
	csvRows := make([][]string, 0, len(instances))

	for _, in := range instances {
		row := instanceRow{
			ID:         in.ID,
			Mode:       string(in.Mode),
			Name:       in.Name,
			StartedAt:  in.StartedAt.UTC().Format(time.RFC3339),
			ConfigPath: in.ConfigPath,
			Default:    in.ID == def,
		}

		if !in.EndedAt.IsZero() {
			row.EndedAt = in.EndedAt.UTC().Format(time.RFC3339)
		}

		results = append(results, row)
		csvRows = append(csvRows, []string{
			row.ID, row.Mode, row.Name, row.StartedAt, row.EndedAt,
			strconv.FormatBool(row.Default), row.ConfigPath,
		})
	}

	headers := []string{
		"id", "mode", "name", "started_at", "ended_at", "default", "config_path",
	}

	return renderRows(out, format, results, headers, csvRows)
}

// runStatsTop prints the buckets behind `terrarium stats top`. Each
// row names the instance whose events the command counted.
func runStatsTop(
	ctx context.Context, out io.Writer, usr *config.User,
	f *statsFlags, decision eventstore.Decision, groupBy string,
) error {
	rf, err := resolveFlags(f, time.Now())
	if err != nil {
		return err
	}

	by, err := parseGroupBy(groupBy)
	if err != nil {
		return err
	}

	dbPath := dbPathOrDefault(ctx, usr, f.dbPath)

	r, err := openStatsReader(ctx, dbPath)
	if err != nil {
		return err
	}

	defer r.Close() //nolint:errcheck // read-only.

	instance, err := resolveInstance(ctx, r, f.instance)
	if err != nil {
		return err
	}

	buckets, err := r.Top(ctx, eventstore.TopQuery{
		By: by,
		Filter: eventstore.Filter{
			Since:    rf.since,
			Until:    rf.until,
			Source:   rf.source,
			Decision: decision,
			Instance: instance,
		},
		Limit: f.limit,
	})
	if err != nil {
		return err
	}

	var (
		results []topRow
		csvRows [][]string
	)

	for _, b := range buckets {
		results = append(results, topRow{Bucket: b.Bucket, Count: b.Count, Instance: instance})
		csvRows = append(csvRows, []string{b.Bucket, strconv.FormatInt(b.Count, 10), instance})
	}

	return renderRows(out, rf.format, results, []string{groupBy, "count", instanceHeader}, csvRows)
}

// parseGroupBy validates the --by flag as an [eventstore.TopBy].
// Empty input maps to the domain default.
func parseGroupBy(by string) (eventstore.TopBy, error) {
	switch eventstore.TopBy(by) {
	case "", eventstore.TopByDomain:
		return eventstore.TopByDomain, nil
	case eventstore.TopBySNI:
		return eventstore.TopBySNI, nil
	case eventstore.TopByPath:
		return eventstore.TopByPath, nil
	default:
		return "", fmt.Errorf("unsupported --by value %q (expected: domain, sni, path)", by)
	}
}

// runStatsList prints the raw event rows over the chosen window,
// latest first. When non-empty, cursor is the opaque token that a
// prior call printed as `next_cursor`. The command then prints the
// rows that follow the rows of that call.
//
// Each row holds the destination address and the rule index of its
// event. Both are empty in the CSV and in the table for an event
// without them. In JSON, `dst_ip` is then the empty string and
// `rule_index` is null. Each row also names the instance that
// recorded its event.
func runStatsList(
	ctx context.Context, out io.Writer, usr *config.User,
	f *statsFlags, cursor string,
) error {
	rf, err := resolveFlags(f, time.Now())
	if err != nil {
		return err
	}

	dbPath := dbPathOrDefault(ctx, usr, f.dbPath)

	r, err := openStatsReader(ctx, dbPath)
	if err != nil {
		return err
	}

	defer r.Close() //nolint:errcheck // read-only.

	instance, err := resolveInstance(ctx, r, f.instance)
	if err != nil {
		return err
	}

	page, err := r.Events(ctx, eventstore.EventsQuery{
		Cursor: cursor,
		Filter: eventstore.Filter{
			Since:    rf.since,
			Until:    rf.until,
			Source:   rf.source,
			Instance: instance,
		},
		Limit: f.limit,
	})
	if err != nil {
		return err
	}

	var (
		results []listRow
		csvRows [][]string
	)

	for i := range page.Events {
		e := &page.Events[i]

		row := listRow{
			Time:       e.Time.UTC().Format(time.RFC3339),
			Source:     string(e.Source),
			Decision:   string(e.Decision),
			Domain:     e.Domain,
			Protocol:   string(e.Protocol),
			HTTPMethod: e.HTTPMethod,
			HTTPPath:   e.HTTPPath,
			Flags:      e.Flags,
			Reason:     string(e.Reason),
			Instance:   e.InstanceID,
			Port:       e.Port,
			HTTPStatus: e.HTTPStatus,
		}

		// The CSV and the table leave the cell of an unset
		// destination address or rule index empty.
		var ruleIndex string

		if e.DstIP.IsValid() {
			row.DstIP = e.DstIP.String()
		}

		if e.HasRuleIndex {
			row.RuleIndex = &e.RuleIndex
			ruleIndex = strconv.Itoa(e.RuleIndex)
		}

		results = append(results, row)
		csvRows = append(csvRows, []string{
			row.Time, row.Source, row.Decision, row.Domain, row.DstIP,
			strconv.Itoa(row.Port), row.Protocol,
			row.HTTPMethod, row.HTTPPath,
			strconv.Itoa(row.HTTPStatus),
			row.Flags, row.Reason, ruleIndex, row.Instance,
		})
	}

	if page.NextCursor != "" {
		results[len(results)-1].NextCursor = page.NextCursor
	}

	headers := []string{
		"time", "source", "decision", "domain", "dst_ip", "port",
		"protocol", "method", "path", "status", "flags", "reason",
		"rule_index", instanceHeader,
	}

	return renderRows(out, rf.format, results, headers, csvRows)
}

// runStatsSummary prints the number of events for each pair of a
// source and a decision. It is the handler of `terrarium stats`
// without a subcommand. The --since and --until flags bound the
// events that it counts, and the window covers the last 24 hours by
// default. The --source flag limits the rows to one source. Each row
// names the instance whose events the command counted.
func runStatsSummary(
	ctx context.Context, out io.Writer, usr *config.User, f *statsFlags,
) error {
	rf, err := resolveFlags(f, time.Now())
	if err != nil {
		return err
	}

	dbPath := dbPathOrDefault(ctx, usr, f.dbPath)

	r, err := openStatsReader(ctx, dbPath)
	if err != nil {
		return err
	}

	defer r.Close() //nolint:errcheck // read-only.

	instance, err := resolveInstance(ctx, r, f.instance)
	if err != nil {
		return err
	}

	type summary struct {
		Source   string `json:"source"`
		Decision string `json:"decision"`
		Instance string `json:"instance"`
		Count    int64  `json:"count"`
	}

	counts, err := r.Summary(ctx, eventstore.Filter{
		Since:    rf.since,
		Until:    rf.until,
		Source:   rf.source,
		Instance: instance,
	})
	if err != nil {
		return err
	}

	var (
		entries []summary
		csvRows [][]string
	)

	for _, c := range counts {
		s := summary{
			Source:   string(c.Source),
			Decision: string(c.Decision),
			Instance: instance,
			Count:    c.Count,
		}

		entries = append(entries, s)
		csvRows = append(csvRows, []string{
			s.Source, s.Decision, strconv.FormatInt(s.Count, 10), s.Instance,
		})
	}

	headers := []string{"source", "decision", "count", instanceHeader}

	return renderRows(out, rf.format, entries, headers, csvRows)
}

// renderRows writes the rows of a command in the given format. JSON
// encodes structured as an array, so the field names and the types
// come from the JSON-tagged struct of the caller. The array is empty
// when structured does not hold a row. CSV writes lowercase headers
// and csvRows. The table renderer uppercases the headers and aligns
// the columns of csvRows through [status.NewTabwriter].
func renderRows[T any](
	out io.Writer, format outputFormat, structured []T, headers []string, csvRows [][]string,
) error {
	switch format {
	case formatJSON:
		// The encoder writes a nil slice as null.
		if structured == nil {
			structured = []T{}
		}

		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")

		return enc.Encode(structured)

	case formatCSV:
		w := csv.NewWriter(out)

		err := w.Write(headers)
		if err != nil {
			return err
		}

		err = w.WriteAll(csvRows)
		if err != nil {
			return err
		}

		return w.Error()

	default:
		tw := status.NewTabwriter(out)

		upper := make([]string, len(headers))
		for i, h := range headers {
			upper[i] = strings.ToUpper(h)
		}

		_, err := fmt.Fprintln(tw, strings.Join(upper, "\t"))
		if err != nil {
			return fmt.Errorf("writing header row: %w", err)
		}

		for _, row := range csvRows {
			_, err = fmt.Fprintln(tw, strings.Join(row, "\t"))
			if err != nil {
				return fmt.Errorf("writing row: %w", err)
			}
		}

		return tw.Flush()
	}
}
