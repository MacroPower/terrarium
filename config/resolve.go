package config

import (
	"cmp"
	"context"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// httpRuleKey returns the key that deduplicates [ResolvedHTTPRule]
// entries. Two rules get the same key only when they have the same
// Method, Path, and Host, the same Headers, and the same HeaderMatches.
// Two HeaderMatches entries are the same when they have the same Name,
// Value, and Mismatch.
//
// The key does not depend on the order of the Headers or of the
// HeaderMatches. Two rules that differ only in that order therefore get
// the same key. The key holds both lists in sorted order. It holds each
// field as [writeHTTPRuleKey] writes it, so the bytes of one field
// never read as another field.
func httpRuleKey(hr ResolvedHTTPRule) string {
	hr.Headers = slices.Clone(hr.Headers)
	slices.Sort(hr.Headers)

	hr.HeaderMatches = slices.Clone(hr.HeaderMatches)
	slices.SortFunc(hr.HeaderMatches, func(a, b HeaderMatch) int {
		return cmp.Or(
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Value, b.Value),
			cmp.Compare(a.Mismatch, b.Mismatch),
		)
	})

	var b strings.Builder

	writeHTTPRuleKey(&b, hr)

	return b.String()
}

// writeHTTPRuleKey writes the fields of hr to b. It writes the Method,
// the Path, the Host, and each Headers entry, and then the Name, the
// Value, and the Mismatch of each HeaderMatches entry. It puts the
// length of each string and of each list before its content, so the
// bytes of one field never read as another field. Two rules therefore
// give the same bytes only when they hold the same fields, with the
// Headers and the HeaderMatches in the same order.
func writeHTTPRuleKey(b *strings.Builder, hr ResolvedHTTPRule) {
	writeKeyString(b, hr.Method)
	writeKeyString(b, hr.Path)
	writeKeyString(b, hr.Host)

	writeKeyCount(b, len(hr.Headers))

	for _, h := range hr.Headers {
		writeKeyString(b, h)
	}

	writeKeyCount(b, len(hr.HeaderMatches))

	for _, hm := range hr.HeaderMatches {
		writeKeyString(b, hm.Name)
		writeKeyString(b, hm.Value)
		writeKeyString(b, string(hm.Mismatch))
	}
}

// writeKeyString writes the length of s, a colon, and s to b.
func writeKeyString(b *strings.Builder, s string) {
	b.WriteString(strconv.Itoa(len(s)))
	b.WriteByte(':')
	b.WriteString(s)
}

// writeKeyCount writes n and a semicolon to b.
func writeKeyCount(b *strings.Builder, n int) {
	b.WriteString(strconv.Itoa(n))
	b.WriteByte(';')
}

// keyedHTTPRule holds a [ResolvedHTTPRule] and its [httpRuleKey].
type keyedHTTPRule struct {
	key  string
	rule ResolvedHTTPRule
}

// sortedHTTPRules returns the rules of keyed, sorted by path, method,
// and host, and then by key. Each entry of keyed must have its own key.
// The key then decides the order of two rules that tie on path, method,
// and host. The order therefore does not depend on the order of keyed.
// It sorts keyed in place.
func sortedHTTPRules(keyed []keyedHTTPRule) []ResolvedHTTPRule {
	slices.SortFunc(keyed, func(a, b keyedHTTPRule) int {
		return cmp.Or(
			cmp.Compare(a.rule.Path, b.rule.Path),
			cmp.Compare(a.rule.Method, b.rule.Method),
			cmp.Compare(a.rule.Host, b.rule.Host),
			cmp.Compare(a.key, b.key),
		)
	})

	rules := make([]ResolvedHTTPRule, len(keyed))
	for i, kr := range keyed {
		rules[i] = kr.rule
	}

	return rules
}

// Prefixes for nftables set names. Set names are built by
// concatenating one of these prefixes with the rule's 0-indexed
// position. Exported so external callers (e.g. terrarium status) can
// bucket sets back to their rule family without re-deriving the
// naming scheme.
const (
	// FQDNSetPrefix4 prefixes IPv4 set names for FQDN-bearing rules
	// with non-TCP ports.
	FQDNSetPrefix4 = "terrarium_fqdn4_"

	// FQDNSetPrefix6 prefixes IPv6 set names for FQDN-bearing rules
	// with non-TCP ports.
	FQDNSetPrefix6 = "terrarium_fqdn6_"

	// ICMPFQDNSetPrefix4 prefixes IPv4 set names for ICMP+FQDN rules.
	ICMPFQDNSetPrefix4 = "terrarium_fqdnicmp4_"

	// ICMPFQDNSetPrefix6 prefixes IPv6 set names for ICMP+FQDN rules.
	ICMPFQDNSetPrefix6 = "terrarium_fqdnicmp6_"

	// CatchAllFQDNSetPrefix4 prefixes IPv4 set names for catch-all
	// FQDN rules. See [Config.ResolveCatchAllFQDNRules] for those rules.
	CatchAllFQDNSetPrefix4 = "terrarium_fqdnca4_"

	// CatchAllFQDNSetPrefix6 prefixes IPv6 set names for catch-all
	// FQDN rules. See [Config.ResolveCatchAllFQDNRules] for those rules.
	CatchAllFQDNSetPrefix6 = "terrarium_fqdnca6_"
)

// FQDNSetName returns the nftables set name for a FQDN rule index
// and address family. Names follow terrarium_fqdn{4,6}_R where R is
// the 0-indexed position among FQDN-bearing rules with non-TCP ports.
func FQDNSetName(ruleIdx int, ipv6 bool) string {
	prefix := FQDNSetPrefix4
	if ipv6 {
		prefix = FQDNSetPrefix6
	}

	return prefix + strconv.Itoa(ruleIdx)
}

// ICMPFQDNSetName returns the nftables set name for an ICMP FQDN
// rule index and address family. Names follow
// terrarium_fqdnicmp{4,6}_R where R is the 0-indexed position among
// ICMP+FQDN rules.
func ICMPFQDNSetName(ruleIdx int, ipv6 bool) string {
	prefix := ICMPFQDNSetPrefix4
	if ipv6 {
		prefix = ICMPFQDNSetPrefix6
	}

	return prefix + strconv.Itoa(ruleIdx)
}

// CatchAllFQDNSetName returns the nftables set name for a catch-all
// FQDN rule index and address family. Names follow
// terrarium_fqdnca{4,6}_R where R is the 0-indexed position among
// catch-all FQDN rules. See [Config.ResolveCatchAllFQDNRules] for
// those rules.
func CatchAllFQDNSetName(ruleIdx int, ipv6 bool) string {
	prefix := CatchAllFQDNSetPrefix4
	if ipv6 {
		prefix = CatchAllFQDNSetPrefix6
	}

	return prefix + strconv.Itoa(ruleIdx)
}

// TCPForwardHosts returns a deduplicated, sorted list of hostnames from
// the config's [TCPForward] entries.
func (c *Config) TCPForwardHosts() []string {
	seen := make(map[string]bool)

	var hosts []string

	for _, fwd := range c.TCPForwards {
		if !seen[fwd.Host] {
			seen[fwd.Host] = true
			hosts = append(hosts, fwd.Host)
		}
	}

	sort.Strings(hosts)

	return hosts
}

// ResolveRulesForPort returns the resolved rules of the toFQDNs rules
// for the TCP of a specific port. A rule adds its domains only when it
// has no toPorts, or when one of its toPorts entries covers the TCP of
// the port. An entry without ports covers the TCP of every
// port. An entry with ports covers the TCP of the port when it lists
// the port itself, a range that holds the port, or port 0, for TCP,
// for ANY, or without a protocol. A rule that lists the port only for
// UDP does not allow the TCP of the port, so the result leaves it out.
// Rules with icmps allow only ICMP, so they do not match a port.
//
// The HTTP rules of the result come only from the [PortRule] entries
// that cover the TCP of the port. When several rules name the same
// domain, the domain gets the HTTP rules of each of them. So a request
// passes when one of those rules allows it. When one of those rules
// allows the domain on the port without HTTP rules, the domain has no
// HTTP rules in the result.
//
// A [PortRule] entry with serverNames allows only the TLS connections
// that name a listed server name. On a port other than
// [PlainHTTPPort], a rule with such an entry for the port adds those
// server names in place of its domains. It adds its domains when
// another of its entries covers the TCP of the port without
// serverNames and without HTTP rules. Envoy reads plain HTTP on
// [PlainHTTPPort], so an entry with serverNames adds nothing to the
// result for that port.
//
// The result leaves out the rules with toCIDR or toCIDRSet. Such a
// rule selects destination addresses and does not name a domain. See
// [Config.ResolveCIDRHTTPRegions] for the HTTP rules of those rules
// and [Config.ResolveCIDRServerNameRegions] for their serverNames.
//
// Note: matchPattern values (e.g. "*.example.com", "**.example.com")
// are preserved as domain keys. The filter chain matcher of each TLS
// listener matches the SNI of a connection against the pattern with
// the correct depth (single-label for *, multi-label for **), which
// is the meaning of the pattern in a CiliumNetworkPolicy.
func (c *Config) ResolveRulesForPort(ctx context.Context, port int) []ResolvedRule {
	type merged struct {
		httpRules    []ResolvedHTTPRule
		unrestricted bool
	}

	byDomain := make(map[string]*merged)

	var order []string

	egressRules := c.EgressRules()
	for i := range egressRules {
		if len(egressRules[i].ToFQDNs) == 0 {
			continue
		}

		matched, hasPlainL4, httpRules, serverNames := matchRuleForPort(ctx, egressRules[i], port)
		if !matched {
			continue
		}

		domains := fqdnDomains(egressRules[i].ToFQDNs)

		// The serverNames list replaces FQDN domains for SNI
		// filtering: DNS resolution still uses FQDN
		// matchName/matchPattern, but the Envoy SNI
		// allowlist uses serverNames instead.
		if len(serverNames) > 0 && !hasPlainL4 {
			domains = serverNames
		}

		for _, domain := range domains {
			m, exists := byDomain[domain]
			if !exists {
				m = &merged{}
				byDomain[domain] = m
				order = append(order, domain)
			}

			if hasPlainL4 {
				m.unrestricted = true
			} else {
				m.httpRules = append(m.httpRules, httpRules...)
			}
		}
	}

	sort.Strings(order)

	result := make([]ResolvedRule, 0, len(order))
	for _, d := range order {
		m := byDomain[d]
		r := ResolvedRule{Domain: d}

		if !m.unrestricted && len(m.httpRules) > 0 {
			r.HTTPRules = mergeHTTPRules(m.httpRules)
		}

		result = append(result, r)
	}

	return result
}

// mergeHTTPRules returns the HTTP rules of rules in the order of
// [sortedHTTPRules], with each rule one time. Two rules are the same
// rule when all their fields are equal.
func mergeHTTPRules(rules []ResolvedHTTPRule) []ResolvedHTTPRule {
	seen := make(map[string]bool, len(rules))
	keyed := make([]keyedHTTPRule, 0, len(rules))

	for _, hr := range rules {
		k := httpRuleKey(hr)
		if !seen[k] {
			seen[k] = true

			keyed = append(keyed, keyedHTTPRule{key: k, rule: hr})
		}
	}

	return sortedHTTPRules(keyed)
}

// ruleHasL7 reports whether an egress rule has any L7 HTTP rules
// in its toPorts entries.
func ruleHasL7(rule EgressRule) bool {
	for _, pr := range rule.ToPorts {
		if pr.Rules != nil && len(pr.Rules.HTTP) > 0 {
			return true
		}
	}

	return false
}

// fqdnDomains extracts the effective domain from each
// [FQDNSelector], preferring matchName over matchPattern. Bare
// double-star patterns ("**") are normalized to a single star.
func fqdnDomains(fqdns []FQDNSelector) []string {
	domains := make([]string, 0, len(fqdns))
	for _, fqdn := range fqdns {
		domain := fqdn.MatchName
		if domain == "" {
			domain = fqdn.MatchPattern
			if domain == "**" {
				domain = "*"
			}
		}

		domains = append(domains, domain)
	}

	return domains
}

// matchRuleForPort determines whether an egress rule applies to the
// TCP of the given port and collects L7 rules and serverNames from
// matching toPorts entries. A toPorts entry matches when it covers the
// TCP of the port, see [portRuleHasTCPPort]. The callers build the TCP
// listeners of Envoy, so an entry that lists the port only for UDP
// does not match.
//
// Two-way distinction for PortRule.Rules:
//   - Rules == nil, Rules.HTTP == nil, or len(HTTP) == 0: plain L4, no L7
//     inspection.
//   - Rules.HTTP non-empty: L7 active with rules.
//
// A PortRule with serverNames but no L7 rules is TLS-restricted, not
// plain L4. The collected serverNames are returned separately for the
// caller to use as SNI allowlist domains.
//
// A PortRule with serverNames does not match [PlainHTTPPort]. It
// allows only TLS connections, and Envoy reads plain HTTP on that
// port. So the rule does not match that port when each of its entries
// that cover the TCP of the port has serverNames.
//
// Cilium semantics: if ANY matching PortRule for this port has no L7
// rules and no serverNames (plain L4), it nullifies sibling L7 rules
// on the same port within this EgressRule.
//
// A rule with icmps matches no port. See [ruleHasICMPs].
func matchRuleForPort(ctx context.Context, rule EgressRule, port int) (bool, bool, []ResolvedHTTPRule, []string) {
	if ruleHasICMPs(rule) {
		return false, false, nil, nil
	}

	if len(rule.ToPorts) == 0 {
		// No toPorts: domain allowed on all ports, no L7
		// restrictions from this rule.
		return true, true, nil, nil
	}

	var (
		matched     bool
		hasPlainL4  bool
		httpRules   []ResolvedHTTPRule
		serverNames []string
	)

	for _, pr := range rule.ToPorts {
		// Only an entry that covers the TCP of the port applies to
		// that TCP. A UDP entry for the port neither allows TCP nor
		// cancels the HTTP rules of a TCP entry.
		if !portRuleHasTCPPort(ctx, pr, port) {
			continue
		}

		// An entry with serverNames allows only TLS connections with
		// a listed server name. Envoy reads plain HTTP on
		// [PlainHTTPPort], so the entry allows nothing there.
		if port == PlainHTTPPort && len(pr.ServerNames) > 0 {
			continue
		}

		matched = true

		if pr.Rules == nil || pr.Rules.HTTP == nil || len(pr.Rules.HTTP) == 0 {
			// PortRule with serverNames is TLS-restricted,
			// not plain L4. Collect serverNames separately.
			if len(pr.ServerNames) > 0 {
				serverNames = append(serverNames, pr.ServerNames...)
			} else {
				// Plain L4 rule on this port: nullifies
				// all sibling L7 for this EgressRule.
				hasPlainL4 = true
			}
		} else {
			for _, h := range pr.Rules.HTTP {
				httpRules = append(httpRules, resolveHTTPRule(h))
			}
		}
	}

	return matched, hasPlainL4, httpRules, serverNames
}

// resolveHTTPRule converts h into a [ResolvedHTTPRule]. A headers
// entry with a value becomes a [HeaderMatch] without a Mismatch action,
// see [splitHeadersEntry]. The result holds those entries before the
// HeaderMatches of h, and it keeps each other headers entry as a header
// name. The result shares the HeaderMatches of h when no headers entry
// has a value.
func resolveHTTPRule(h HTTPRule) ResolvedHTTPRule {
	hr := ResolvedHTTPRule{
		Method:        h.Method,
		Path:          h.Path,
		Host:          h.Host,
		HeaderMatches: h.HeaderMatches,
	}

	var valued []HeaderMatch

	for _, entry := range h.Headers {
		name, value, hasValue := splitHeadersEntry(entry)
		if hasValue {
			valued = append(valued, HeaderMatch{Name: name, Value: value})
		} else {
			hr.Headers = append(hr.Headers, name)
		}
	}

	if len(valued) > 0 {
		hr.HeaderMatches = slices.Concat(valued, h.HeaderMatches)
	}

	return hr
}

// splitHeadersEntry splits an entry of the Headers list of an
// [HTTPRule] into a header name and a header value, as Cilium does.
// The last result reports whether the entry has a value. An entry
// without a space is a header name and has no value. Each other entry
// holds the name before its first space and the value after that
// space. The name of such an entry loses each ":" at its end. The
// entry "X-A: 1" therefore has the name "X-A" and the value "1", and
// so does the entry "X-A 1".
func splitHeadersEntry(entry string) (string, string, bool) {
	name, value, hasValue := strings.Cut(entry, " ")
	if hasValue {
		name = strings.TrimRight(name, ":")
	}

	return name, value, hasValue
}

// portRuleHasTCPPort reports whether pr covers the TCP of port. A
// [PortRule] without ports covers the TCP of every port. A [PortRule]
// with ports covers the TCP of port when it lists port 0, port itself,
// or a range that holds port. The protocol of that entry of Ports must
// be TCP, ANY, or empty, and an empty protocol stands for ANY.
//
// A port that pr lists only for UDP does not count. So a UDP entry
// does not cancel the HTTP rules that another [PortRule] of the same
// rule applies to the TCP of the port. Cilium keeps one L4Filter for
// each pair of a port and a protocol, with the same result.
func portRuleHasTCPPort(ctx context.Context, pr PortRule, port int) bool {
	if len(pr.Ports) == 0 {
		// An entry without ports allows every port.
		return true
	}

	for _, p := range pr.Ports {
		proto := normalizeProtocol(p.Protocol)
		if proto != ProtoAny && proto != ProtoTCP {
			continue // UDP -- skip
		}

		resolved, err := ResolvePort(ctx, p.Port)
		if err != nil {
			continue
		}

		n := int(resolved)

		if n == 0 {
			return true
		}

		if p.EndPort > 0 && port >= n && port <= p.EndPort {
			return true
		}

		if n == port {
			return true
		}
	}

	return false
}

// ResolveRules converts egress rules into a flat, deduplicated, sorted
// list of [ResolvedRule] across all resolved ports. Delegates to
// [Config.ResolveRulesForPort] for each port from
// [Config.ResolvePorts] and unions the results. When a domain
// appears unrestricted on any port, the global result is unrestricted.
func (c *Config) ResolveRules(ctx context.Context) []ResolvedRule {
	ports := c.ResolvePorts(ctx)

	type merged struct {
		httpRules    map[string]ResolvedHTTPRule
		unrestricted bool
	}

	byDomain := make(map[string]*merged)

	var order []string

	for _, port := range ports {
		portRules := c.ResolveRulesForPort(ctx, port)

		for _, r := range portRules {
			m, exists := byDomain[r.Domain]
			if !exists {
				m = &merged{
					httpRules: make(map[string]ResolvedHTTPRule),
				}
				byDomain[r.Domain] = m
				order = append(order, r.Domain)
			}

			if !r.IsRestricted() {
				m.unrestricted = true
			}

			for _, hr := range r.HTTPRules {
				k := httpRuleKey(hr)
				m.httpRules[k] = hr
			}
		}
	}

	sort.Strings(order)

	result := make([]ResolvedRule, 0, len(order))
	for _, d := range order {
		m := byDomain[d]
		r := ResolvedRule{Domain: d}
		if !m.unrestricted && len(m.httpRules) > 0 {
			keyed := make([]keyedHTTPRule, 0, len(m.httpRules))
			for k, hr := range m.httpRules {
				keyed = append(keyed, keyedHTTPRule{key: k, rule: hr})
			}

			r.HTTPRules = sortedHTTPRules(keyed)
		}

		result = append(result, r)
	}

	return result
}

// ResolveDomains resolves all egress rules into a flat, deduplicated,
// sorted domain list.
func (c *Config) ResolveDomains(ctx context.Context) []string {
	rules := c.ResolveRules(ctx)

	domains := make([]string, len(rules))
	for i, r := range rules {
		domains[i] = r.Domain
	}

	return domains
}

// ResolvePorts collects port numbers for Envoy listeners from egress
// rules. Returns nil when egress is unrestricted or blocked, since
// neither mode needs Envoy FQDN listeners. ResolvePorts skips each
// rule with toCIDR or toCIDRSet that has no serverNames and no HTTP
// rules. The listener on [CIDRCatchAllPort] forwards the locally
// originated TCP of such a rule, so the rule does not need a per-port
// listener. ResolvePorts also excludes the ports that are exclusively
// non-TCP, such as UDP-only ports, because Envoy creates only TCP
// listeners. Ports from FQDN-bearing rules and single-port
// toPorts-only rules (no L3 selectors) both contribute to the
// resolved set. Open-port ranges (endPort > 0 on toPorts-only rules)
// are skipped because they bypass Envoy via direct iptables ACCEPT.
// Returns a sorted, deduplicated list.
//
// Non-TCP ports from FQDN rules are handled separately by
// [Config.ResolveFQDNNonTCPPorts] and enforced via ipset-backed iptables rules.
func (c *Config) ResolvePorts(ctx context.Context) []int {
	if c.IsEgressUnrestricted() {
		return nil
	}

	rules := c.EgressRules()
	if rules == nil {
		return nil
	}

	seen := make(map[int]bool)
	for ri := range rules {
		// Empty rules have no selectors, so they contribute
		// nothing to Envoy listeners.
		if len(rules[ri].ToFQDNs) == 0 && len(rules[ri].ToPorts) == 0 &&
			len(rules[ri].ToCIDR) == 0 && len(rules[ri].ToCIDRSet) == 0 {
			continue
		}

		// A rule with toCIDR or toCIDRSet contributes its ports
		// only when it has serverNames or HTTP rules. Envoy
		// checks the serverNames against the SNI and applies the
		// HTTP rules to each request. Without them, the listener
		// on [CIDRCatchAllPort] forwards the locally originated
		// TCP of the rule, so the rule does not need a per-port
		// listener. Validation rejects a rule that combines
		// toFQDNs with toCIDR or toCIDRSet, so each rule that this
		// check skips has no toFQDNs.
		if len(rules[ri].ToCIDRSet) > 0 || len(rules[ri].ToCIDR) > 0 {
			if !ruleHasServerNames(rules[ri]) && !ruleHasL7(rules[ri]) {
				continue
			}
		}

		isOpenPortRule := len(rules[ri].ToFQDNs) == 0

		// Explicit ports from FQDN and open-port rules contribute.
		// FQDN rules without toPorts (catch-all) are handled by
		// [Config.ResolveCatchAllFQDNRules]. They do not need a
		// per-port listener, because the listener on
		// [CIDRCatchAllPort] forwards their TCP.
		//
		// Skip ports that are exclusively non-TCP, such as UDP-only
		// ports, because the per-port listeners take only TCP.
		// Open-port ranges bypass Envoy via direct iptables ACCEPT,
		// so they do not need REDIRECT listeners.
		for _, pr := range rules[ri].ToPorts {
			for _, p := range pr.Ports {
				proto := normalizeProtocol(p.Protocol)
				if proto != ProtoAny && proto != ProtoTCP {
					continue
				}

				if isOpenPortRule && p.EndPort > 0 {
					continue
				}

				resolved, err := ResolvePort(ctx, p.Port)
				if err == nil && resolved > 0 {
					seen[int(resolved)] = true

					// FQDN rules with endPort need individual
					// Envoy listeners for each port in the range.
					// Validation caps the range size.
					if !isOpenPortRule && p.EndPort > 0 {
						for ep := int(resolved) + 1; ep <= p.EndPort; ep++ {
							seen[ep] = true
						}
					}
				}
			}
		}
	}

	result := make([]int, 0, len(seen))
	for p := range seen {
		result = append(result, p)
	}

	sort.Ints(result)

	if len(result) == 0 {
		return nil
	}

	return result
}

// ExtraPorts returns resolved ports that are not in DefaultPorts
// (80 and 443), since those have dedicated redirect rules.
func (c *Config) ExtraPorts(ctx context.Context) []int {
	var extra []int

	for _, p := range c.ResolvePorts(ctx) {
		if p != 80 && p != 443 {
			extra = append(extra, p)
		}
	}

	return extra
}

// UnrestrictedOpenPortsIndex returns the egress index of the first
// rule with toPorts and no L3 selector that allows every protocol on
// every port, and true. It returns false when the policy does not hold
// such a rule. Such a rule has a toPorts entry with an empty Ports
// list. In Cilium, an empty Ports list selects every port of every
// protocol, and a rule without an L3 selector selects every
// destination. So the rule allows all traffic, which includes ICMP.
// The firewall accepts the traffic of the workload with one rule.
// Egress rules allow the traffic that any one of them allows. So that
// rule also covers the traffic of the CIDR rules and of the other
// rules with toPorts.
//
// A rule that lists port 0 is not such a rule. Port 0 opens every port
// of the protocol of its entry and no other protocol, see
// [Config.ResolveOpenPortRules].
func (c *Config) UnrestrictedOpenPortsIndex() (int, bool) {
	eRules := c.EgressRules()
	for ri := range eRules {
		if len(eRules[ri].ToFQDNs) > 0 || len(eRules[ri].ToCIDR) > 0 || len(eRules[ri].ToCIDRSet) > 0 {
			continue
		}

		for _, pr := range eRules[ri].ToPorts {
			if len(pr.Ports) == 0 {
				return ri, true
			}
		}
	}

	return 0, false
}

// ResolveOpenPortRules returns resolved open port entries from rules
// that have toPorts but neither toFQDNs nor toCIDRSet. These ports
// allow all destinations (passthrough without domain filtering). ANY
// protocol is expanded into separate TCP and UDP entries. When several
// rules list the same protocol, port, and end port, the entry holds the
// egress index of the first of them. The result is in port order, not
// in egress order. A range of a later rule can come before a port of
// an earlier rule that the range holds.
//
// Port 0 opens every port of the protocol of its entry and no other
// protocol, as it does in Cilium. It resolves to an entry with Port 0
// for that protocol, beside the entries of the other ports. The
// entries with Port 0 come first in the result. Port 0 has no range.
// Validation accepts an endPort beside it and ignores the endPort, as
// Cilium does. A toPorts entry with an empty Ports list does not add
// an entry, see [Config.UnrestrictedOpenPortsIndex].
func (c *Config) ResolveOpenPortRules(ctx context.Context) []ResolvedOpenPort {
	seen := make(map[string]bool)

	var result []ResolvedOpenPort

	openRules := c.EgressRules()
	for ri := range openRules {
		if len(openRules[ri].ToFQDNs) > 0 || len(openRules[ri].ToCIDR) > 0 || len(openRules[ri].ToCIDRSet) > 0 {
			continue
		}

		for _, pr := range openRules[ri].ToPorts {
			for _, p := range pr.Ports {
				resolved, err := ResolvePort(ctx, p.Port)
				if err != nil {
					continue
				}

				n := int(resolved)

				endPort := p.EndPort
				if n == 0 {
					endPort = 0
				}

				proto := normalizeProtocol(p.Protocol)
				protos := []string{proto}
				if proto == ProtoAny {
					protos = []string{ProtoTCP, ProtoUDP}
				}

				for _, pr := range protos {
					k := pr + "/" + strconv.Itoa(n) + "/" + strconv.Itoa(endPort)
					if !seen[k] {
						seen[k] = true

						result = append(result, ResolvedOpenPort{
							Port:        n,
							EndPort:     endPort,
							Protocol:    pr,
							EgressIndex: ri,
						})
					}
				}
			}
		}
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].Port != result[j].Port {
			return result[i].Port < result[j].Port
		}

		if result[i].EndPort != result[j].EndPort {
			return result[i].EndPort < result[j].EndPort
		}

		return result[i].Protocol < result[j].Protocol
	})

	return result
}

// ResolveOpenTCPPorts returns the ports of the TCP entries of
// [Config.ResolveOpenPortRules]. A port with protocol ANY or without
// a protocol also gives a TCP entry. For a range, the result holds
// only its first port. A rule that lists a port only for UDP does not
// add the port. An entry with Port 0 does not add a port, see
// [Config.OpensEveryTCPPort]. The result is in port order and holds
// each port one time.
//
// The TCP listeners of Envoy treat each port of the result as open.
// See [Config.CheckCIDRL7Ports] for the HTTP rules of a rule with
// toCIDR or toCIDRSet on such a port.
func (c *Config) ResolveOpenTCPPorts(ctx context.Context) []int {
	openRules := c.ResolveOpenPortRules(ctx)
	seen := make(map[int]bool, len(openRules))

	var result []int

	for _, r := range openRules {
		if r.Protocol == ProtoTCP && r.Port != 0 && !seen[r.Port] {
			seen[r.Port] = true
			result = append(result, r.Port)
		}
	}

	return result
}

// OpensTCPPort reports whether a rule with toPorts and no L3 selector
// allows every TCP connection to port. Such a rule lists the port for
// TCP, for ANY, or without a protocol, as a single port or inside a
// range, or it opens every TCP port, see [Config.OpensEveryTCPPort].
// A rule that lists the port, or port 0, only for UDP does not allow
// its TCP.
func (c *Config) OpensTCPPort(ctx context.Context, port int) bool {
	if c.OpensEveryTCPPort(ctx) {
		return true
	}

	return slices.ContainsFunc(c.ResolveOpenPortRules(ctx), func(op ResolvedOpenPort) bool {
		return op.Protocol == ProtoTCP && op.Port != 0 &&
			op.Port <= port && port <= max(op.Port, op.EndPort)
	})
}

// OpensEveryTCPPort reports whether a rule with toPorts and no L3
// selector allows every TCP connection to every port. Such a rule has
// a toPorts entry with an empty Ports list, see
// [Config.UnrestrictedOpenPortsIndex], or it lists port 0 for TCP, for
// ANY, or without a protocol. A rule that lists port 0 only for UDP
// opens every UDP port and does not open a TCP port.
func (c *Config) OpensEveryTCPPort(ctx context.Context) bool {
	if _, ok := c.UnrestrictedOpenPortsIndex(); ok {
		return true
	}

	return slices.ContainsFunc(c.ResolveOpenPortRules(ctx), func(op ResolvedOpenPort) bool {
		return op.Protocol == ProtoTCP && op.Port == 0
	})
}

// ResolveOpenPortListeners returns the TCP ports whose per-port
// listener of Envoy forwards every connection to its original
// destination. A rule with toPorts and no L3 selector opens such a
// port when it lists the port as a single port without endPort, for
// TCP, for ANY, or without a protocol. The rule allows every TCP
// connection to the port, to each address that the host does not own.
// So the listener forwards a connection whether or not it is TLS, and
// it does not match a server name. The result is in port order and
// holds each port one time.
//
// The firewall sends the TCP of the port to the listener only when
// the destination is an address that the host does not own. The
// addresses of the host include 127.0.0.0/8 and ::1. The listener
// connects with the UID of Envoy, which the firewall does not filter.
// So TCP to an address of the host does not reach the listener.
//
// The result leaves out port 80. The HTTP forward listener of Envoy
// handles that port, and it allows every HTTP request when a rule
// opens the port. The result also leaves out port 0, which stands for
// every port and does not get a listener.
//
// Each port of the result is also a port of [Config.ResolvePorts].
// The listener of the port listens on [ProxyPortBase] plus the port.
func (c *Config) ResolveOpenPortListeners(ctx context.Context) []int {
	var result []int

	// The entries come in port order, and each port has at most one
	// TCP entry without an end port.
	for _, op := range c.ResolveOpenPortRules(ctx) {
		if op.Protocol != ProtoTCP || op.Port == 0 || op.EndPort != 0 || op.Port == PlainHTTPPort {
			continue
		}

		result = append(result, op.Port)
	}

	return result
}

// ruleHasNonTCPPorts reports whether an egress rule has any ports with
// a non-TCP protocol (UDP or ANY which expands to UDP).
//
// The ports of a toPorts entry with serverNames or with HTTP rules do
// not count. An entry with serverNames allows only TLS connections
// over TCP with a listed server name. An entry with HTTP rules allows
// only the HTTP requests over TCP that match one of them. So the
// empty protocol of the ports of such an entry stands for TCP.
// Validation rejects every other protocol beside serverNames and
// beside HTTP rules.
func ruleHasNonTCPPorts(rule EgressRule) bool {
	for _, pr := range portRulesWithoutServerNamesOrHTTP(rule.ToPorts) {
		for _, p := range pr.Ports {
			proto := normalizeProtocol(p.Protocol)
			if proto != ProtoTCP {
				return true
			}
		}
	}

	return false
}

// ResolveFQDNNonTCPPorts returns resolved non-TCP port entries from
// FQDN rules, grouped per rule. Each qualifying rule (FQDN selectors
// with non-TCP ports) gets its own [FQDNRulePorts] entry so iptables
// can reference per-rule ipsets. These ports are enforced via
// ipset-backed iptables rules that restrict traffic to DNS-resolved
// IPs (the security decision). TPROXY independently routes all
// terrarium UDP through Envoy for access logging, but the filter
// chain ACCEPT here is what permits the traffic. ANY protocol is
// expanded into UDP entries (TCP is handled by
// [Config.ResolvePorts] + Envoy). Returns nil when egress is
// unrestricted, blocked, or has no FQDN rules with non-TCP ports.
//
// The ports of a result come only from the toPorts entries that have
// neither serverNames nor HTTP rules. An entry with serverNames
// allows only the TLS connections over TCP with a listed server name.
// An entry with HTTP rules allows only the HTTP requests over TCP
// that match one of them. The firewall cannot read a server name or
// an HTTP request. So a port of such an entry without a protocol does
// not expand into a UDP entry. A rule that lists a port without the
// protocol TCP only in such entries does not get a result. RuleIndex
// does not count the rule.
func (c *Config) ResolveFQDNNonTCPPorts(ctx context.Context) []FQDNRulePorts {
	if c.IsEgressUnrestricted() {
		return nil
	}

	rules := c.EgressRules()
	if rules == nil {
		return nil
	}

	var result []FQDNRulePorts

	ruleIdx := 0

	for ri := range rules {
		if len(rules[ri].ToFQDNs) == 0 || !ruleHasNonTCPPorts(rules[ri]) {
			continue
		}

		seen := make(map[string]bool)

		var ports []ResolvedOpenPort

		for _, pr := range portRulesWithoutServerNamesOrHTTP(rules[ri].ToPorts) {
			for _, p := range pr.Ports {
				resolved, err := ResolvePort(ctx, p.Port)
				if err != nil || resolved == 0 {
					continue
				}

				n := int(resolved)
				proto := normalizeProtocol(p.Protocol)

				// TCP is handled by Envoy via ResolvePorts.
				var protos []string

				switch proto {
				case ProtoTCP:
					continue
				case ProtoUDP:
					protos = []string{proto}
				case ProtoAny:
					// ANY: expand to non-TCP protocols only.
					protos = []string{ProtoUDP}
				}

				for _, pr := range protos {
					k := pr + "/" + strconv.Itoa(n) + "/" + strconv.Itoa(p.EndPort)
					if !seen[k] {
						seen[k] = true

						ports = append(ports, ResolvedOpenPort{
							Port:        n,
							EndPort:     p.EndPort,
							Protocol:    pr,
							EgressIndex: ri,
						})
					}
				}
			}
		}

		if len(ports) > 0 {
			sort.Slice(ports, func(i, j int) bool {
				if ports[i].Port != ports[j].Port {
					return ports[i].Port < ports[j].Port
				}

				if ports[i].EndPort != ports[j].EndPort {
					return ports[i].EndPort < ports[j].EndPort
				}

				return ports[i].Protocol < ports[j].Protocol
			})

			result = append(result, FQDNRulePorts{RuleIndex: ruleIdx, EgressIndex: ri, Ports: ports})
		}

		ruleIdx++
	}

	return result
}

// HasFQDNNonTCPPorts reports whether the config contains any FQDN
// rules with non-TCP ports that need ipset-backed iptables rules.
func (c *Config) HasFQDNNonTCPPorts(ctx context.Context) bool {
	return len(c.ResolveFQDNNonTCPPorts(ctx)) > 0
}

// CompileFQDNPatterns returns compiled regexes for all [FQDNSelector]
// entries in FQDN rules that have non-TCP ports. Each pattern carries
// a RuleIndex matching the index used by [Config.ResolveFQDNNonTCPPorts], so
// DNS responses can populate the correct per-rule ipset. Patterns are
// deduplicated within each rule (same selector appearing twice in one
// rule produces one entry) but not across rules (same selector in two
// rules produces two entries with different RuleIndex values).
// [TCPForward] hosts are excluded (they use Envoy, not ipset
// filtering).
func (c *Config) CompileFQDNPatterns() []FQDNPattern {
	var patterns []FQDNPattern

	ruleIdx := 0

	patRules := c.EgressRules()
	for ri := range patRules {
		if len(patRules[ri].ToFQDNs) == 0 || !ruleHasNonTCPPorts(patRules[ri]) {
			continue
		}

		seen := make(map[string]bool)

		for _, fqdn := range patRules[ri].ToFQDNs {
			var original string

			var isMatchName bool

			if fqdn.MatchName != "" {
				original = fqdn.MatchName
				isMatchName = true
			} else {
				original = fqdn.MatchPattern
			}

			if seen[original] {
				continue
			}

			seen[original] = true

			regex := patternToAnchoredRegex(original, isMatchName)
			patterns = append(patterns, FQDNPattern{
				Original:  original,
				Regex:     regexp.MustCompile(regex),
				RuleIndex: ruleIdx,
			})
		}

		ruleIdx++
	}

	return patterns
}

// patternToAnchoredRegex converts an FQDN selector value into an
// anchored regex that matches FQDN-form names (with trailing dot).
// Follows Cilium's matchpattern.ToAnchoredRegexp, including the
// "**." prefix (multi-label depth matching via Cilium's
// subdomainWildcardSpecifierPrefix in matchpattern.go).
func patternToAnchoredRegex(pattern string, isMatchName bool) string {
	if isMatchName {
		escaped := strings.ReplaceAll(pattern, ".", "[.]")

		return "^" + escaped + "[.]$"
	}

	// Collapse runs of 3+ stars to ** so that e.g. "***.example.com"
	// is treated identically to "**.example.com" (Cilium equivalence).
	for strings.Contains(pattern, "***") {
		pattern = strings.ReplaceAll(pattern, "***", "**")
	}

	if isBareWildcard(pattern) {
		return `(^([-a-zA-Z0-9_]+[.])+$)|(^[.]$)`
	}

	// "**." prefix: one or more dot-separated DNS labels followed by
	// the fixed suffix. Matches arbitrary depth (a.b.c.suffix.).
	if strings.HasPrefix(pattern, "**.") {
		suffix := pattern[3:]
		escaped := strings.ReplaceAll(suffix, ".", "[.]")

		return `^([-a-zA-Z0-9_]+([.][-a-zA-Z0-9_]+){0,})[.]` + escaped + `[.]$`
	}

	// Standard Cilium: each "." becomes "[.]", each "*" becomes
	// "[-a-zA-Z0-9_]*" (zero or more chars within a single label).
	// Mid-position "**" naturally collapses to single-label since
	// each star is expanded independently.
	result := strings.ReplaceAll(pattern, ".", "[.]")
	result = strings.ReplaceAll(result, "*", "[-a-zA-Z0-9_]*")

	return "^" + result + "[.]$"
}

// isBareWildcard reports whether pattern consists entirely of "*"
// characters (e.g. "*", "**", "***").
func isBareWildcard(pattern string) bool {
	return strings.TrimLeft(pattern, "*") == ""
}

// ResolveCIDRRules collects toCIDR and toCIDRSet entries from all
// egress rules, preserving port associations from each rule's toPorts,
// and separates them by address family. Under Cilium semantics, CIDR
// rules are direct L3 allow selectors. On a port without HTTP rules,
// a CIDR rule does not need a per-port listener of Envoy. The
// listener on [CIDRCatchAllPort] forwards the locally originated TCP
// of that port to its original destination. In daemon mode, the VM
// forwards the TCP of a container to the CIDR on that port without
// Envoy, also when another rule gives the port a listener of Envoy.
// The firewall sends the TCP of the ports in L7Ports to Envoy, which
// applies the HTTP rules.
//
// If the parent rule has toPorts, the CIDR is port-scoped (L3 AND L4);
// otherwise the CIDR allows any port. Port 0 scopes the CIDR to
// every port of the protocol of its toPorts entry, with one
// [ResolvedPortProto] that has Port 0 for each such protocol.
// ResolveCIDRRules skips rules with icmps, because they allow only
// ICMP to their CIDRs. [Config.ResolveICMPRules] resolves them.
//
// The ports of a result come only from the toPorts entries without
// serverNames. An entry with serverNames allows only the TLS
// connections with a listed server name, so the firewall does not
// accept the traffic of its ports. The listener on [CIDRTLSPort]
// applies the serverNames, see [Config.ResolveCIDRServerNameRegions].
// ResolveCIDRRules skips a rule when each of its toPorts entries has
// serverNames.
//
// A port that a toPorts entry with HTTP rules lists without a
// protocol resolves to TCP alone. Such an entry allows only the HTTP
// requests over TCP that match one of its HTTP rules, so it does not
// allow UDP to its ports. The result holds such a port for UDP only
// when an entry without HTTP rules and without serverNames allows
// UDP to the port.
func (c *Config) ResolveCIDRRules(ctx context.Context) ([]ResolvedCIDR, []ResolvedCIDR) {
	var ipv4, ipv6 []ResolvedCIDR

	cidrRules := c.EgressRules()
	for ri := range cidrRules {
		if len(cidrRules[ri].ToCIDRSet) == 0 && len(cidrRules[ri].ToCIDR) == 0 {
			continue
		}

		if ruleHasICMPs(cidrRules[ri]) {
			continue
		}

		// An empty list of port rules selects every port, so a
		// rule whose entries all have serverNames must not reach
		// [resolvePortsFromPortRules].
		portRules := portRulesWithoutServerNames(cidrRules[ri].ToPorts)
		if len(cidrRules[ri].ToPorts) > 0 && len(portRules) == 0 {
			continue
		}

		ports := resolvePortsFromPortRules(ctx, portRules)

		// Collect ports that have L7 rules so the firewall can
		// redirect those to Envoy instead of issuing RETURN.
		l7Ports := resolveL7Ports(ctx, cidrRules[ri])

		// Combine toCIDR and toCIDRSet into a unified list.
		allCIDRs := make([]CIDRRule, 0, len(cidrRules[ri].ToCIDR)+len(cidrRules[ri].ToCIDRSet))
		for _, cidr := range cidrRules[ri].ToCIDR {
			allCIDRs = append(allCIDRs, CIDRRule{CIDR: cidr})
		}

		allCIDRs = append(allCIDRs, cidrRules[ri].ToCIDRSet...)

		for _, cidr := range allCIDRs {
			v4, v6 := classifyCIDR(cidr, ports, ri)
			if v4 != nil {
				v4.L7Ports = l7Ports
				ipv4 = append(ipv4, *v4)
			}

			if v6 != nil {
				v6.L7Ports = l7Ports
				ipv6 = append(ipv6, *v6)
			}
		}
	}

	return ipv4, ipv6
}

// portRulesWithoutServerNames returns the entries of portRules that
// have no serverNames, in their order.
func portRulesWithoutServerNames(portRules []PortRule) []PortRule {
	var result []PortRule

	for _, pr := range portRules {
		if len(pr.ServerNames) == 0 {
			result = append(result, pr)
		}
	}

	return result
}

// portRulesWithoutServerNamesOrHTTP returns the entries of portRules
// that have neither serverNames nor HTTP rules, in their order.
func portRulesWithoutServerNamesOrHTTP(portRules []PortRule) []PortRule {
	var result []PortRule

	for _, pr := range portRulesWithoutServerNames(portRules) {
		if pr.Rules == nil || len(pr.Rules.HTTP) == 0 {
			result = append(result, pr)
		}
	}

	return result
}

// resolveL7Ports returns the ports on which rule applies HTTP rules,
// see [cidrHTTPRules]. The rule must have toCIDR or toCIDRSet. The
// result is nil when the rule does not apply HTTP rules on any port.
func resolveL7Ports(ctx context.Context, rule EgressRule) map[int]bool {
	var result map[int]bool

	for _, pr := range rule.ToPorts {
		if pr.Rules == nil || len(pr.Rules.HTTP) == 0 {
			continue
		}

		for _, p := range pr.Ports {
			resolved, err := ResolvePort(ctx, p.Port)
			if err != nil || resolved == 0 {
				continue
			}

			if len(cidrHTTPRules(ctx, rule, int(resolved))) == 0 {
				continue
			}

			if result == nil {
				result = make(map[int]bool)
			}

			result[int(resolved)] = true
		}
	}

	return result
}

// ruleHasServerNames reports whether any toPorts entry in an egress
// rule has serverNames set.
func ruleHasServerNames(rule EgressRule) bool {
	for _, pr := range rule.ToPorts {
		if len(pr.ServerNames) > 0 {
			return true
		}
	}

	return false
}

// resolvePortsFromPortRules extracts a sorted, deduplicated list of
// resolved port-protocol pairs from a list of [PortRule]s. It returns
// nil when the list is empty or when a PortRule has an empty Ports
// list. Both select every port of every protocol.
//
// Port 0 selects every port of the protocol of its entry and no
// other protocol, as it does in Cilium. It resolves to a pair with
// Port 0 for that protocol, beside the pairs of the other ports of
// the list. Protocol ANY and an empty protocol resolve to one pair
// for TCP and one pair for UDP.
//
// In a PortRule with HTTP rules, an empty protocol resolves to one
// pair for TCP. Such a PortRule allows only the HTTP requests over
// TCP that match one of its HTTP rules. Validation rejects the
// protocols ANY and UDP beside HTTP rules.
func resolvePortsFromPortRules(ctx context.Context, portRules []PortRule) []ResolvedPortProto {
	if len(portRules) == 0 {
		return nil
	}

	seen := make(map[string]bool)

	var ports []ResolvedPortProto

	for _, pr := range portRules {
		if len(pr.Ports) == 0 {
			// Empty Ports list means all ports.
			return nil
		}

		hasHTTP := pr.Rules != nil && len(pr.Rules.HTTP) > 0

		for _, p := range pr.Ports {
			resolved, err := ResolvePort(ctx, p.Port)
			if err != nil {
				continue
			}

			n := int(resolved)

			// Port 0 has no range. Validation accepts an endPort
			// beside it and ignores the endPort, as Cilium does.
			endPort := p.EndPort
			if n == 0 {
				endPort = 0
			}

			proto := normalizeProtocol(p.Protocol)
			// Expand ANY protocol into separate TCP and UDP entries
			// so port matching always has a concrete protocol.
			// Beside HTTP rules, ANY stands for TCP alone.
			protos := []string{proto}

			switch {
			case proto == ProtoAny && hasHTTP:
				protos = []string{ProtoTCP}
			case proto == ProtoAny:
				protos = []string{ProtoTCP, ProtoUDP}
			}

			for _, expandedProto := range protos {
				k := expandedProto + "/" + strconv.Itoa(n) + "/" + strconv.Itoa(endPort)
				if !seen[k] {
					seen[k] = true

					ports = append(ports, ResolvedPortProto{
						Port:     n,
						EndPort:  endPort,
						Protocol: expandedProto,
					})
				}
			}
		}
	}

	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Port != ports[j].Port {
			return ports[i].Port < ports[j].Port
		}

		if ports[i].EndPort != ports[j].EndPort {
			return ports[i].EndPort < ports[j].EndPort
		}

		return ports[i].Protocol < ports[j].Protocol
	})

	return ports
}

// classifyCIDR parses a CIDR rule and classifies it by address family,
// filtering except entries to only include those matching the same
// family. The ruleIndex is propagated to the resulting [ResolvedCIDR]
// to track which egress rule it came from.
func classifyCIDR(cidr CIDRRule, ports []ResolvedPortProto, ruleIndex int) (*ResolvedCIDR, *ResolvedCIDR) {
	_, _, err := net.ParseCIDR(cidr.CIDR)
	if err != nil {
		return nil, nil
	}

	// Filter except entries by address family. Use string-based
	// detection to avoid Go's IPv4-mapped IPv6 normalization where
	// To4() returns non-nil for "::ffff:10.0.0.0/104".
	var v4Except, v6Except []string

	for _, exc := range cidr.Except {
		_, _, excErr := net.ParseCIDR(exc)
		if excErr != nil {
			continue
		}

		if strings.Contains(exc, ":") {
			v6Except = append(v6Except, exc)
		} else {
			v4Except = append(v4Except, exc)
		}
	}

	if strings.Contains(cidr.CIDR, ":") {
		resolved := ResolvedCIDR{CIDR: cidr.CIDR, Except: v6Except, Ports: ports, RuleIndex: ruleIndex}
		if len(resolved.Except) == 0 {
			resolved.Except = nil
		}

		return nil, &resolved
	}

	resolved := ResolvedCIDR{CIDR: cidr.CIDR, Except: v4Except, Ports: ports, RuleIndex: ruleIndex}
	if len(resolved.Except) == 0 {
		resolved.Except = nil
	}

	return &resolved, nil
}

// ResolveDenyCIDRRules collects toCIDR and toCIDRSet entries from all
// egress deny rules, preserving port associations, and separates them
// by address family. Same shape as [Config.ResolveCIDRRules] but for
// deny rules. ResolveDenyCIDRRules skips rules with icmps, because
// they deny only ICMP to their CIDRs. [Config.ResolveDenyICMPRules]
// resolves them.
//
// A rule without toPorts denies every protocol to its CIDRs, and so
// does a rule with a toPorts entry without ports. Port 0 scopes the
// rule to every port of the protocol of its toPorts entry, with one
// [ResolvedPortProto] that has Port 0 for each such protocol. So a
// rule with port 0 and the protocol TCP does not deny UDP or ICMP.
func (c *Config) ResolveDenyCIDRRules(ctx context.Context) ([]ResolvedCIDR, []ResolvedCIDR) {
	var ipv4, ipv6 []ResolvedCIDR

	denyRules := c.EgressDenyRules()
	for ri := range denyRules {
		if len(denyRules[ri].ToCIDRSet) == 0 && len(denyRules[ri].ToCIDR) == 0 {
			continue
		}

		// Under Cilium semantics, icmps is an L4 selector like
		// toPorts, and validation rejects a rule that has both. A
		// CIDR entry without ports denies every protocol, so an
		// entry for a rule with icmps widens the rule.
		if len(denyRules[ri].ICMPs) > 0 {
			continue
		}

		ports := resolvePortsFromPortRules(ctx, denyRules[ri].ToPorts)

		allCIDRs := make([]CIDRRule, 0, len(denyRules[ri].ToCIDR)+len(denyRules[ri].ToCIDRSet))
		for _, cidr := range denyRules[ri].ToCIDR {
			allCIDRs = append(allCIDRs, CIDRRule{CIDR: cidr})
		}

		allCIDRs = append(allCIDRs, denyRules[ri].ToCIDRSet...)

		for _, cidr := range allCIDRs {
			v4, v6 := classifyCIDR(cidr, ports, ri)
			if v4 != nil {
				ipv4 = append(ipv4, *v4)
			}

			if v6 != nil {
				ipv6 = append(ipv6, *v6)
			}
		}
	}

	return ipv4, ipv6
}

// ResolveICMPRules flattens all ICMPRule entries across egress allow
// rules into per-field [ResolvedICMP] entries with their rule index.
// Type codes are already resolved to numeric strings during
// normalization. A field of a rule with toCIDR or toCIDRSet produces
// no entry when none of those CIDRs has the address family of the
// field. Such a field matches no destination of its rule. Returns nil
// when no field produces an entry.
func (c *Config) ResolveICMPRules() []ResolvedICMP {
	return resolveICMPs(c.EgressRules())
}

// ResolveDenyICMPRules flattens all ICMPRule entries across egress
// deny rules into per-field [ResolvedICMP] entries. Same shape as
// [Config.ResolveICMPRules] but for deny rules. CIDRs from sibling
// L3 selectors are attached for destination scoping, and a field
// whose address family matches none of those CIDRs produces no entry.
func (c *Config) ResolveDenyICMPRules() []ResolvedICMP {
	return resolveICMPs(c.denyICMPRules())
}

// denyICMPRules returns the egress deny rules as [EgressRule] values
// that hold only the selectors that scope ICMP: toCIDR, toCIDRSet, and
// icmps. Each rule keeps its index in the egressDeny list.
func (c *Config) denyICMPRules() []EgressRule {
	deny := c.EgressDenyRules()
	rules := make([]EgressRule, len(deny))

	for i := range deny {
		rules[i] = EgressRule{
			ToCIDR:    deny[i].ToCIDR,
			ToCIDRSet: deny[i].ToCIDRSet,
			ICMPs:     deny[i].ICMPs,
		}
	}

	return rules
}

// ICMPFamilyMismatches returns the egress and egressDeny rules whose
// ICMP fields match no destination of their rule. Every ICMP field of
// such a rule has one address family, and every CIDR of the rule has
// the other address family. [Config.ResolveICMPRules] and
// [Config.ResolveDenyICMPRules] produce no entry for the rule, so an
// egress rule allows nothing and an egressDeny rule denies nothing.
//
// Validation accepts these rules, as Cilium does. Callers report each
// returned rule to the user as a warning. The egress rules come first,
// and each list keeps the order of its rules. Returns nil when the
// policy has no such rule.
func (c *Config) ICMPFamilyMismatches() []ICMPFamilyMismatch {
	return append(
		icmpFamilyMismatches(c.EgressRules(), false),
		icmpFamilyMismatches(c.denyICMPRules(), true)...,
	)
}

// icmpFamilyMismatches is the shared implementation for
// [Config.ICMPFamilyMismatches]. It reports the rules for which
// [resolveICMPs] skips every ICMP field. The deny argument sets Deny
// on each returned entry.
func icmpFamilyMismatches(rules []EgressRule, deny bool) []ICMPFamilyMismatch {
	var result []ICMPFamilyMismatch

	for ri := range rules {
		// An FQDN set scopes the fields of a rule with toFQDNs, and a
		// rule without CIDRs applies its fields to every destination.
		cidrs := icmpScopeCIDRs(rules[ri])
		if len(cidrs) == 0 || len(rules[ri].ToFQDNs) > 0 {
			continue
		}

		var fields, matched int

		family := FamilyIPv4

		for _, icmp := range rules[ri].ICMPs {
			for _, f := range icmp.Fields {
				fields++

				if len(cidrsOfICMPFamily(cidrs, f.Family)) > 0 {
					matched++
				}

				if f.Family == FamilyIPv6 {
					family = FamilyIPv6
				}
			}
		}

		if fields == 0 || matched > 0 {
			continue
		}

		// The CIDRs have at least one address family, so fields that
		// all miss the CIDRs all have the other family.
		cidrFamily := FamilyIPv6
		if family == FamilyIPv6 {
			cidrFamily = FamilyIPv4
		}

		result = append(result, ICMPFamilyMismatch{
			Family:     family,
			CIDRFamily: cidrFamily,
			RuleIndex:  ri,
			Deny:       deny,
		})
	}

	return result
}

// icmpScopeCIDRs returns the CIDRs of the toCIDR and toCIDRSet
// selectors of a rule, which scope the ICMP fields of that rule.
func icmpScopeCIDRs(rule EgressRule) []CIDRRule {
	var cidrs []CIDRRule

	for _, cidr := range rule.ToCIDR {
		cidrs = append(cidrs, CIDRRule{CIDR: cidr})
	}

	return append(cidrs, rule.ToCIDRSet...)
}

// cidrsOfICMPFamily returns the CIDRs that have the address family of
// an ICMP field. It returns the IPv6 CIDRs for [FamilyIPv6], and the
// IPv4 CIDRs for every other value of family.
func cidrsOfICMPFamily(cidrs []CIDRRule, family string) []CIDRRule {
	var result []CIDRRule

	isV6 := family == FamilyIPv6
	for _, c := range cidrs {
		if cidrIsIPv6(c.CIDR) == isV6 {
			result = append(result, c)
		}
	}

	return result
}

// resolveICMPs is the shared implementation for ResolveICMPRules.
// CIDRs from sibling toCIDR/toCIDRSet selectors on each rule are
// attached to the resolved entries, filtered by address family, so
// the firewall can scope ICMP rules to the correct L3 destinations.
// A field of a rule with CIDRs is skipped when none of the CIDRs has
// its address family. An entry without CIDRs applies to every
// destination, so an entry for that field would widen the rule.
// When a rule has toFQDNs, UseFQDNSet and FQDNRuleIndex are set on
// each emitted entry so the firewall can use FQDN ipset lookups.
func resolveICMPs(rules []EgressRule) []ResolvedICMP {
	if len(rules) == 0 {
		return nil
	}

	var result []ResolvedICMP

	fqdnRuleIdx := 0

	for ri := range rules {
		hasFQDNs := len(rules[ri].ToFQDNs) > 0

		// Collect CIDRs from sibling L3 selectors on this rule.
		allCIDRs := icmpScopeCIDRs(rules[ri])

		for _, icmp := range rules[ri].ICMPs {
			for _, f := range icmp.Fields {
				code, err := strconv.ParseUint(f.Type, 10, 8)
				if err != nil {
					continue // already validated and normalized
				}

				// Filter CIDRs by address family to match the
				// ICMP family (IPv4 CIDRs for IPv4 ICMP, etc.).
				var cidrs []CIDRRule

				if len(allCIDRs) > 0 {
					cidrs = cidrsOfICMPFamily(allCIDRs, f.Family)

					// The rule's CIDRs all have the other address
					// family, so the field matches no destination
					// of the rule. An FQDN set still scopes the
					// entry of a rule that also has toFQDNs.
					// [Config.ICMPFamilyMismatches] reports a rule
					// that loses every field here.
					if len(cidrs) == 0 && !hasFQDNs {
						continue
					}
				}

				entry := ResolvedICMP{
					CIDRs:     cidrs,
					Family:    f.Family,
					Type:      uint8(code),
					RuleIndex: ri,
				}

				if hasFQDNs {
					entry.UseFQDNSet = true
					entry.FQDNRuleIndex = fqdnRuleIdx
				}

				result = append(result, entry)
			}
		}

		if hasFQDNs && len(rules[ri].ICMPs) > 0 {
			fqdnRuleIdx++
		}
	}

	return result
}

// ResolveDenyPortOnlyRules collects port-protocol pairs from egress
// deny rules that have toPorts but no L3 selectors (no toCIDR or
// toCIDRSet). Under Cilium semantics, a deny rule with only toPorts
// means "deny traffic to any destination on these ports." These are
// separate from [Config.ResolveDenyCIDRRules], which handles deny
// rules with CIDR selectors.
//
// Port 0 denies every port of the protocol of its toPorts entry and
// no other protocol. It resolves to one pair with Port 0 for each such
// protocol, beside the pairs of the other ports of the rule. A toPorts
// entry without ports denies every port of every protocol. A rule
// with such an entry resolves to one pair that is the zero
// [ResolvedPortProto].
//
// Each pair appears one time, with the index in the egressDeny list
// of the first rule that denies it.
func (c *Config) ResolveDenyPortOnlyRules(ctx context.Context) []ResolvedDenyPort {
	denyRules := c.EgressDenyRules()

	seen := make(map[string]bool)

	var result []ResolvedDenyPort

	for ri := range denyRules {
		if len(denyRules[ri].ToCIDR) > 0 || len(denyRules[ri].ToCIDRSet) > 0 {
			continue
		}

		// An empty deny rule (no L3 or L4 selectors) is a no-op
		// under Cilium semantics; skip it.
		if len(denyRules[ri].ToPorts) == 0 {
			continue
		}

		ports := resolvePortsFromPortRules(ctx, denyRules[ri].ToPorts)
		if ports == nil {
			// A nil slice means every port of every protocol. Emit
			// the zero pair, so that the firewall adds a DROP
			// without a protocol match.
			ports = []ResolvedPortProto{{}}
		}

		for _, pp := range ports {
			k := pp.Protocol + "/" + strconv.Itoa(pp.Port) + "/" + strconv.Itoa(pp.EndPort)
			if !seen[k] {
				seen[k] = true

				result = append(result, ResolvedDenyPort{ResolvedPortProto: pp, DenyIndex: ri})
			}
		}
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].Port != result[j].Port {
			return result[i].Port < result[j].Port
		}

		if result[i].EndPort != result[j].EndPort {
			return result[i].EndPort < result[j].EndPort
		}

		return result[i].Protocol < result[j].Protocol
	})

	return result
}

// isCatchAllFQDNRule reports whether an egress rule with toFQDNs
// applies on every port to its domains. A rule without toPorts does.
// So does a rule with a toPorts entry that has no ports or that lists
// port 0. The entries of toPorts and the ports of an entry are
// alternatives. So their order does not change the result, and
// neither does another port of the rule. A rule with icmps is not a
// catch-all rule, because it allows only ICMP to its domains.
//
// A catch-all rule can also list ports other than 0.
// [Config.ResolvePorts] and [Config.ResolveFQDNNonTCPPorts] resolve
// those ports as they do for every other rule with toFQDNs.
func isCatchAllFQDNRule(rule EgressRule) bool {
	if len(rule.ToFQDNs) == 0 || ruleHasICMPs(rule) {
		return false
	}

	if len(rule.ToPorts) == 0 {
		return true
	}

	return slices.ContainsFunc(rule.ToPorts, func(pr PortRule) bool {
		return len(pr.Ports) == 0 || slices.ContainsFunc(pr.Ports, func(p Port) bool {
			return isWildcardPort(p.Port)
		})
	})
}

// ResolveCatchAllFQDNRules returns the FQDN rules that need all-port
// ipset-based enforcement. Each of them has toFQDNs and no icmps. It
// also has no toPorts, a toPorts entry without ports, or a toPorts
// entry that lists port 0. The order of the toPorts entries and of
// the ports of an entry does not change the result. Another port of
// the rule does not change it either.
//
// Each rule gets its own ipset pair. The AllProtocols
// field and the Protocols field of each rule give the protocols that
// the firewall accepts to the addresses of that pair. The TCP field
// of each rule reports whether the firewall also redirects the TCP of
// the rule to the Envoy listener on [CIDRCatchAllPort]. The
// ServerNames field of each rule holds the server names that the rule
// applies on every port. Returns nil when egress is unrestricted,
// blocked, or has no catch-all FQDN rules.
func (c *Config) ResolveCatchAllFQDNRules() []CatchAllFQDNRule {
	if c.IsEgressUnrestricted() {
		return nil
	}

	rules := c.EgressRules()
	if rules == nil {
		return nil
	}

	var result []CatchAllFQDNRule

	ruleIdx := 0

	for ri := range rules {
		if !isCatchAllFQDNRule(rules[ri]) {
			continue
		}

		all, protocols := catchAllFQDNRuleProtocols(rules[ri])

		result = append(result, CatchAllFQDNRule{
			Protocols:    protocols,
			ServerNames:  catchAllFQDNRuleServerNames(rules[ri]),
			RuleIndex:    ruleIdx,
			EgressIndex:  ri,
			AllProtocols: all,
			TCP:          catchAllFQDNRuleAllowsTCP(rules[ri]),
		})
		ruleIdx++
	}

	return result
}

// ResolveCatchAllFQDNServerNames returns the server names that the
// Envoy listener on [FQDNTLSPort] allows. They are the ServerNames of
// every rule of [Config.ResolveCatchAllFQDNRules], each name one
// time, in sorted order. It returns nil when no rule has ServerNames.
//
// The firewall sends TCP to the listener when the destination address
// is in the ipset pair of a rule with ServerNames. The listener does
// not learn which rule selects the address. So it forwards a
// connection to an address of one rule when the server name of the
// connection is a server name of another rule.
func (c *Config) ResolveCatchAllFQDNServerNames() []string {
	var names []string

	for _, rule := range c.ResolveCatchAllFQDNRules() {
		names = append(names, rule.ServerNames...)
	}

	slices.Sort(names)

	return slices.Compact(names)
}

// catchAllFQDNRuleProtocols returns the protocols that the firewall
// accepts to the domains of a catch-all FQDN rule. The first result
// reports whether the rule allows every IP protocol. When it is
// false, the second result lists the transport protocols that the
// rule allows. See [isCatchAllFQDNRule] for the rules that the
// function takes.
//
// A rule without toPorts allows every protocol, as a rule without
// toPorts does in Cilium. So does a rule with a toPorts entry
// without ports. Port 0 allows every port of the protocol of its
// entry and no other protocol. Protocol ANY and an empty protocol
// stand for TCP and UDP.
//
// A toPorts entry with serverNames allows only TLS connections with
// a listed server name. The firewall cannot read the server name, so
// such an entry does not add a protocol.
func catchAllFQDNRuleProtocols(rule EgressRule) (bool, []string) {
	if len(rule.ToPorts) == 0 {
		return true, nil
	}

	var tcp, udp bool

	for _, pr := range rule.ToPorts {
		if len(pr.ServerNames) > 0 {
			continue
		}

		if len(pr.Ports) == 0 {
			return true, nil
		}

		for _, p := range pr.Ports {
			if !isWildcardPort(p.Port) {
				continue
			}

			switch normalizeProtocol(p.Protocol) {
			case ProtoTCP:
				tcp = true
			case ProtoUDP:
				udp = true
			default:
				tcp, udp = true, true
			}
		}
	}

	var protocols []string

	if tcp {
		protocols = append(protocols, ProtoTCP)
	}

	if udp {
		protocols = append(protocols, ProtoUDP)
	}

	return false, protocols
}

// catchAllFQDNRuleAllowsTCP reports whether a catch-all FQDN rule
// allows TCP on every port to its domains. See [isCatchAllFQDNRule]
// for the rules that it takes. A rule without toPorts allows TCP on
// every port. So does a toPorts entry without serverNames that has no
// ports or that has port 0 with a protocol other than UDP.
//
// A toPorts entry with serverNames allows only TLS connections with a
// listed server name. The listener on [CIDRCatchAllPort] does not
// check the server name, so such an entry does not count. See
// [catchAllFQDNRuleServerNames] for its server names.
//
// Among the ports of an entry, only port 0 counts.
// [Config.ResolvePorts] gives each other TCP port of the rule a
// listener of its own.
func catchAllFQDNRuleAllowsTCP(rule EgressRule) bool {
	if len(rule.ToPorts) == 0 {
		return true
	}

	for _, pr := range rule.ToPorts {
		if len(pr.ServerNames) > 0 {
			continue
		}

		if len(pr.Ports) == 0 {
			return true
		}

		for _, p := range pr.Ports {
			if isWildcardPort(p.Port) && normalizeProtocol(p.Protocol) != ProtoUDP {
				return true
			}
		}
	}

	return false
}

// catchAllFQDNRuleServerNames returns the server names that a
// catch-all FQDN rule applies on every TCP port, each name one time,
// in sorted order. See [isCatchAllFQDNRule] for the rules that it
// takes. The names come from each toPorts entry with serverNames that
// has no ports or that has port 0. Validation rejects serverNames
// beside a port with a protocol other than TCP, so port 0 of such an
// entry stands for every TCP port.
//
// It returns nil for a rule that [catchAllFQDNRuleAllowsTCP] reports.
// Another entry of that rule allows every TCP connection to the
// domains, so the server names do not restrict the rule.
func catchAllFQDNRuleServerNames(rule EgressRule) []string {
	if catchAllFQDNRuleAllowsTCP(rule) {
		return nil
	}

	var names []string

	for _, pr := range rule.ToPorts {
		if len(pr.ServerNames) == 0 {
			continue
		}

		everyPort := len(pr.Ports) == 0 || slices.ContainsFunc(pr.Ports, func(p Port) bool {
			return isWildcardPort(p.Port)
		})
		if everyPort {
			names = append(names, pr.ServerNames...)
		}
	}

	slices.Sort(names)

	return slices.Compact(names)
}

// ruleHasICMPs reports whether an egress rule has icmps. Under Cilium
// semantics, icmps is an L4 selector like toPorts, and validation
// rejects a rule that has both. A rule with icmps therefore allows
// only its ICMP types to its destinations, and no TCP or UDP port.
// [Config.ResolveICMPRules] resolves these rules.
func ruleHasICMPs(rule EgressRule) bool {
	return len(rule.ICMPs) > 0
}

// isICMPFQDNRule reports whether an egress rule has both ICMPs and
// toFQDNs, qualifying it for ICMP FQDN set enforcement.
func isICMPFQDNRule(rule EgressRule) bool {
	return ruleHasICMPs(rule) && len(rule.ToFQDNs) > 0
}

// ResolveICMPFQDNRules returns rule indices for rules with both ICMPs
// and toFQDNs. Each qualifying rule gets its own ipset pair for
// destination matching. Returns nil when no rules qualify.
func (c *Config) ResolveICMPFQDNRules() []int {
	if c.IsEgressUnrestricted() {
		return nil
	}

	rules := c.EgressRules()
	if rules == nil {
		return nil
	}

	var result []int

	ruleIdx := 0

	for ri := range rules {
		if !isICMPFQDNRule(rules[ri]) {
			continue
		}

		result = append(result, ruleIdx)
		ruleIdx++
	}

	return result
}

// CompileICMPFQDNPatterns returns compiled regexes for all
// [FQDNSelector] entries in ICMP+FQDN rules. Each pattern carries a
// RuleIndex matching the index used by [Config.ResolveICMPFQDNRules]
// and the FQDNRuleIndex in [ResolvedICMP], so DNS responses can
// populate the correct per-rule ipset.
func (c *Config) CompileICMPFQDNPatterns() []FQDNPattern {
	var patterns []FQDNPattern

	ruleIdx := 0

	rules := c.EgressRules()
	for ri := range rules {
		if !isICMPFQDNRule(rules[ri]) {
			continue
		}

		seen := make(map[string]bool)

		for _, fqdn := range rules[ri].ToFQDNs {
			var original string

			var isMatchName bool

			if fqdn.MatchName != "" {
				original = fqdn.MatchName
				isMatchName = true
			} else {
				original = fqdn.MatchPattern
			}

			if seen[original] {
				continue
			}

			seen[original] = true

			regex := patternToAnchoredRegex(original, isMatchName)
			patterns = append(patterns, FQDNPattern{
				Original:  original,
				Regex:     regexp.MustCompile(regex),
				RuleIndex: ruleIdx,
			})
		}

		ruleIdx++
	}

	return patterns
}

// CompileCatchAllFQDNPatterns returns compiled regexes for all
// [FQDNSelector] entries in the catch-all FQDN rules, which
// [Config.ResolveCatchAllFQDNRules] describes. Each pattern carries a
// RuleIndex matching the index used by that method, so DNS responses
// can populate the correct per-rule ipset.
func (c *Config) CompileCatchAllFQDNPatterns() []FQDNPattern {
	var patterns []FQDNPattern

	ruleIdx := 0

	rules := c.EgressRules()
	for ri := range rules {
		if !isCatchAllFQDNRule(rules[ri]) {
			continue
		}

		seen := make(map[string]bool)

		for _, fqdn := range rules[ri].ToFQDNs {
			var original string

			var isMatchName bool

			if fqdn.MatchName != "" {
				original = fqdn.MatchName
				isMatchName = true
			} else {
				original = fqdn.MatchPattern
			}

			if seen[original] {
				continue
			}

			seen[original] = true

			regex := patternToAnchoredRegex(original, isMatchName)
			patterns = append(patterns, FQDNPattern{
				Original:  original,
				Regex:     regexp.MustCompile(regex),
				RuleIndex: ruleIdx,
			})
		}

		ruleIdx++
	}

	return patterns
}
