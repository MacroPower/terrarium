package config

import (
	"slices"
	"strings"
)

// RedactedValue is the value that [Config.Redacted] writes in place of
// a header value of an [HTTPRule]. It differs from the empty value, so
// a reader can tell a redacted value from a value that the policy left
// empty.
const RedactedValue = "<redacted>"

// Redacted returns a copy of c in which [RedactedValue] replaces
// every header value of an [HTTPRule] that is not empty. The header
// values are the Value of each [HeaderMatch] and the value of each
// Headers entry that has one. Such a value can be a credential. A rule
// can require the token that the sandboxed process sends. The ADD and
// REPLACE actions write a value into the requests of that process.
// Pass the copy to [MarshalConfig] to write the policy to a place that
// the sandboxed process can read, such as the stats event store.
//
// The copy keeps every rule at its index in `egress` and in
// `egressDeny`, and it keeps an empty value empty. An entry with an
// empty value matches on the presence of the header, so the copy
// still shows which kind of match each entry is. A Headers entry keeps
// its name and its first space, so the entry "X-A: 1" becomes
// "X-A: <redacted>".
//
// [ParseConfig] accepts the marshaled copy whenever it accepts the
// marshaled c, with one exception. Two HTTP rules with a mismatch
// action can require different values of one header. The validation
// then proves that one request cannot match both rules, see
// [MismatchRuleSets]. The copy holds [RedactedValue] in place of both
// values, so that proof fails for the copy. When no other proof holds
// for the two rules, [ParseConfig] might reject the copy, for example
// with [ErrHTTPRuleMismatchPaths].
//
// Redacted does not change c. The copy shares with c every part
// without an [HTTPRule].
func (c *Config) Redacted() *Config {
	out := *c

	if c.Egress != nil {
		rules := slices.Clone(*c.Egress)

		for i := range rules {
			rules[i].ToPorts = redactPortRules(rules[i].ToPorts)
		}

		out.Egress = &rules
	}

	if c.EgressDeny != nil {
		rules := slices.Clone(*c.EgressDeny)

		for i := range rules {
			rules[i].ToPorts = redactPortRules(rules[i].ToPorts)
		}

		out.EgressDeny = &rules
	}

	return &out
}

// redactPortRules returns ports with [RedactedValue] in place of
// every header value that is not empty, in the Headers and in the
// HeaderMatches of each HTTP rule. It returns ports itself when no
// port rule holds an HTTP rule, and a copy otherwise.
func redactPortRules(ports []PortRule) []PortRule {
	var out []PortRule

	for i := range ports {
		rules := ports[i].Rules
		if rules == nil || len(rules.HTTP) == 0 {
			continue
		}

		if out == nil {
			out = slices.Clone(ports)
		}

		l7 := *rules
		l7.HTTP = slices.Clone(rules.HTTP)

		for j := range l7.HTTP {
			l7.HTTP[j].Headers = redactHeaders(l7.HTTP[j].Headers)
			l7.HTTP[j].HeaderMatches = redactHeaderMatches(l7.HTTP[j].HeaderMatches)
		}

		out[i].Rules = &l7
	}

	if out == nil {
		return ports
	}

	return out
}

// redactHeaders returns a copy of headers with [RedactedValue] in
// place of the value of every entry that has one, see
// [splitHeadersEntry]. Each such entry keeps the text up to its first
// space. The function returns headers itself when no entry has a value
// that is not empty.
func redactHeaders(headers []string) []string {
	var out []string

	for i, entry := range headers {
		name, value, _ := strings.Cut(entry, " ")
		if value == "" {
			continue
		}

		if out == nil {
			out = slices.Clone(headers)
		}

		out[i] = name + " " + RedactedValue
	}

	if out == nil {
		return headers
	}

	return out
}

// redactHeaderMatches returns a copy of matches with [RedactedValue]
// in place of every value that is not empty. It returns matches
// itself when it holds no entry.
func redactHeaderMatches(matches []HeaderMatch) []HeaderMatch {
	if len(matches) == 0 {
		return matches
	}

	out := slices.Clone(matches)

	for i := range out {
		if out[i].Value != "" {
			out[i].Value = RedactedValue
		}
	}

	return out
}
