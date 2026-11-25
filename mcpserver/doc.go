// Package mcpserver serves the terrarium event store to a Model
// Context Protocol (MCP) client, such as a coding agent, as a set of
// tools. The `terrarium mcp` command runs a [Server] on its standard
// input and output.
//
// # Reads
//
// No tool writes. Each tool call opens the database with
// [eventstore.OpenReader] and closes it when the call returns. The
// queries open the file for reads only, so they leave the database
// file and the frames of its `-wal` file as they found them. The close
// of each call removes the empty `-wal` and `-shm` files that the
// queries created, in the cases that [eventstore.OpenReadOnly] lists.
// For that removal, the close holds the exclusive lock of the database
// file for a moment. It does not checkpoint a frame. No tool takes SQL
// or a file path, and each tool declares the read-only hint of the
// protocol.
//
// A [Server] asks its [LocateFunc] for the path of the database at
// each tool call. The server can therefore start before the process
// that creates the database. A tool call on a missing database
// returns a tool error that wraps [ErrNoDatabase] and names the path.
// The server keeps running, and a later call reads the database
// after it appears.
//
// # Windows and instances
//
// The event tools read the events of one time window and of one
// instance, which is one run of terrarium. The window bounds accept
// the values of [eventstore.ParseSince] and [eventstore.ParseUntil].
// A call that names no instance reads the instance of
// [eventstore.Reader.DefaultInstanceID], as the `terrarium stats`
// commands do. That instance is a run that is still running when the
// store holds one, and the latest run when each run stopped. In both
// cases, an init or daemon run comes before a proxy run. Each result
// names the instance that it read.
//
// # Policy snapshots
//
// The policy tools read the snapshots that an instance records each
// time that it applies a policy. The get_policy tool returns one
// snapshot, which is the latest one of the instance or the one of
// [eventstore.Reader.PolicyAt] for a time. The time of an event
// selects the policy that decided the event, except during a reload.
// The result holds the stored policy document and its `egress` and
// `egressDeny` rules, each rule with its index in its list. The rule
// index and the reason of a firewall event name a rule by that index.
// The keys of the document that are not rules, such as `logging`, are
// only in the document.
//
// A reload switches the firewall rules and the DNS proxy before the
// instance records the snapshot of the reload. An event from that time
// can therefore come from the policy of the next snapshot. For the
// time of such an event, get_policy returns the snapshot before it.
//
// The list_policies tool returns the snapshots of an instance without
// their documents, so a client can see each reload and whether it
// changed the stored document. A reload that changes only a header
// value leaves the stored document unchanged, because the document
// holds the redaction marker in place of each header value.
//
// The store holds
// [go.jacobcolvin.com/terrarium/config.RedactedValue] in place of
// each header value of a policy, because such a value can be a
// credential. The policy tools read only the store, so they return
// that marker and never the value.
//
// A database from before the policy snapshots holds none, and
// neither does an instance that recorded none. The store also holds
// none for an instance that its retention removed. See
// [go.jacobcolvin.com/terrarium/eventstore.Retention]. The policy
// tools then return a result without a snapshot and with a message
// that says so, not a tool error.
//
// # Bounds
//
// Each result has a bounded size. The list_instances, top_events,
// list_events, and list_policies tools take a `limit`, which is
// [DefaultLimit] when the call omits it and [MaxLimit] at most.
// Strings longer than [MaxFieldBytes] end in [TruncationMarker] after
// that many bytes, except in the policy document and the rules of the
// get_policy tool.
//
// [MaxPolicyBytes] bounds the policy document of the get_policy tool
// and each rule of its two rule lists.
//
// The result holds one part of the policy document, which is at most
// [MaxPolicyBytes] bytes of it. The part does not end in
// [TruncationMarker]. The `yaml_offset` argument is the byte offset
// in the document at which the part starts. The result names the
// length of the document and, when the document holds more bytes, the
// offset of the byte that follows the part. A client therefore reads
// every byte of the document with one call for each part, and the
// parts join to the document. A part starts and ends at a rune
// boundary.
//
// A rule whose JSON form is longer than the bound is a truncated
// rule, and it is the only rule of its list. Every other rule list
// ends before the rule that takes the JSON forms of its rules past
// the bound. The result still holds the number of rules in the
// policy. The `first_rule` argument selects the first rule of both
// lists, so a client reads the remaining rules with another call.
//
// The result holds a truncated rule as a string, which is one part
// of the JSON form of the rule. A part holds at most [MaxPolicyBytes]
// bytes, and it does not end in [TruncationMarker]. The `rule_offset`
// argument is the byte offset in that JSON form at which the part of
// the rule at `first_rule` starts. Each truncated rule names the
// offset of the byte that follows its part. A client therefore reads
// every byte of a truncated rule with one call for each part, and the
// parts join to the JSON form. A part starts and ends at a rune
// boundary.
//
// [MaxFieldBytes] does not cut the strings inside a rule. A client
// therefore reads each string of a rule in full. The JSON form of a
// rule is the output of [encoding/json.Marshal], so it holds the
// escapes `\u003c`, `\u003e`, and `\u0026` for the characters `<`,
// `>`, and `&`.
//
// A call without `at` reads the latest snapshot, and a reload between
// two calls changes that snapshot. A client that reads the parts of a
// rule or of the document therefore passes the time of the snapshot
// as `at` in each call.
//
// # Untrusted values
//
// The sandboxed workload chooses the domain names, the TLS server
// names, and the HTTP methods and paths of its own requests. It can
// write text there that reads like an instruction to the client. The
// tools return those values only as JSON field values, and the
// instructions of the server tell the client to treat them as
// untrusted data.
package mcpserver
