package config

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
)

// CIDRHTTPRegion is a set of destination addresses to which the same
// HTTP rules of the rules with toCIDR or toCIDRSet apply on port 80.
// [Config.ResolveCIDRHTTPRegions] returns the regions of a policy.
type CIDRHTTPRegion struct {
	// CIDRs are the prefixes of the region. Of the prefixes of all
	// regions, the longest one that covers an address gives the
	// region of that address. So an address inside an except entry
	// of a toCIDRSet rule belongs to the region that holds the
	// except entry. It does not belong to the region that holds the
	// wider CIDR of the rule.
	CIDRs []netip.Prefix

	// HTTPRules are the HTTP rules of each rule that selects the
	// addresses of the region. A request to such an address passes
	// when it matches one of them. HTTPRules is nil when no rule
	// with HTTP rules on port 80 selects the addresses, and when
	// AllowAll is true.
	HTTPRules []ResolvedHTTPRule

	// AllowAll reports whether a rule with toCIDR or toCIDRSet
	// allows the TCP of port 80 to the addresses of the region
	// without HTTP rules. Every request to such an address passes.
	AllowAll bool
}

// VirtualHostRule returns the rule of the Envoy virtual host that
// applies the HTTP rules of the region. The rule has the domain "*",
// because that virtual host takes every Host header, and the HTTP rules
// of the region. [MismatchRuleSets] and the mismatch check of
// [Config.Validate] then compare the Host patterns with the optional
// port, because a Host header with a port reaches the routes of that
// virtual host.
func (r *CIDRHTTPRegion) VirtualHostRule() ResolvedRule {
	return ResolvedRule{Domain: "*", HTTPRules: r.HTTPRules}
}

// allowAllRegionKey is the key of the region with the AllowAll field
// in [Config.cidrHTTPRegions]. Each key of another region is the
// result of [ruleSetKey], which starts with "port;".
const allowAllRegionKey = "allow-all"

// cidrHTTPEntry is one toCIDR or toCIDRSet entry of a rule that
// allows the TCP of port 80. The rule field is an index into the HTTP
// rule lists that [Config.cidrHTTPRegions] collects. The allowAll
// field is true, and the rule field is -1, when the rule allows that
// TCP without HTTP rules.
type cidrHTTPEntry struct {
	cidr     netip.Prefix
	except   []netip.Prefix
	rule     int
	allowAll bool
}

// selects reports whether the entry selects every address that has
// prefix as its longest covering prefix. The prefix must be the CIDR
// or an except entry of an entry, or a prefix of length 0.
func (e cidrHTTPEntry) selects(prefix netip.Prefix) bool {
	if !prefixCovers(e.cidr, prefix) {
		return false
	}

	return !slices.ContainsFunc(e.except, func(exc netip.Prefix) bool {
		return prefixCovers(exc, prefix)
	})
}

// ResolveCIDRHTTPRegions returns the regions of the destination
// addresses for plain HTTP on port 80. The rules with toCIDR or
// toCIDRSet that allow the TCP of port 80 divide the addresses into
// these regions. Envoy reads plain HTTP only on port 80, so the HTTP rules
// of such a rule apply only there. Together the regions cover every
// IPv4 address and every IPv6 address. Each address belongs to one
// region, see [CIDRHTTPRegion]. The regions come in the order of their
// first prefix. Each region differs from every other region in its
// HTTP rules or in its AllowAll field.
//
// A rule selects an address when one of its CIDRs covers the address
// and no except entry of that CIDR covers it. The HTTP rules of a
// region are the HTTP rules of every rule that selects its addresses,
// so a request passes when one of those rules allows it. The listener
// of [CIDRHTTPPort] forwards such a request to the destination address
// of its connection. So the HTTP rules of a rule never allow a request
// to an address outside the CIDRs of the rule.
//
// A rule with toCIDR or toCIDRSet that allows the TCP of port 80
// without HTTP rules also selects addresses. Such a rule has no
// toPorts, or a toPorts entry for TCP port 80 without HTTP rules and
// without serverNames, see [matchRuleForPort]. The region of an
// address that such a rule selects has AllowAll set, so every request
// to the address passes. Such a rule alone does not make a region.
//
// The result is nil when the policy does not hold a rule with toCIDR
// or toCIDRSet that applies HTTP rules on port 80, see [cidrHTTPRules].
// The result is also nil when another rule allows every HTTP request
// on port 80, because the HTTP rules then do not deny a request. Two
// kinds of rules allow every such request:
//
//   - A rule with toPorts and no L3 selector that lists port 80 for
//     TCP, see [Config.OpensTCPPort].
//   - A toFQDNs rule with matchPattern "*" that lists port 80 for TCP
//     without HTTP rules.
//
// A rule that lists port 80 only for UDP does not allow a request.
func (c *Config) ResolveCIDRHTTPRegions(ctx context.Context) []CIDRHTTPRegion {
	if c.OpensTCPPort(ctx, PlainHTTPPort) {
		return nil
	}

	if c.allowsEveryDomain(ctx, PlainHTTPPort) {
		return nil
	}

	return c.cidrHTTPRegions(ctx)
}

// cidrHTTPRegions computes the result of
// [Config.ResolveCIDRHTTPRegions] from the rules with toCIDR or
// toCIDRSet alone. It does not check whether another rule allows
// every HTTP request on port 80.
//
// The CIDRs and the except entries of the rules are prefixes. Two
// prefixes with a common address nest, so one of them holds the
// other. All addresses with the same longest covering prefix therefore
// lie inside the same CIDRs and the same except entries, and the same
// rules select them. The prefixes of length 0 of both address families
// take the addresses outside every CIDR.
func (c *Config) cidrHTTPRegions(ctx context.Context) []CIDRHTTPRegion {
	var (
		entries   []cidrHTTPEntry
		ruleHTTP  [][]ResolvedHTTPRule
		allPrefix = []netip.Prefix{
			netip.PrefixFrom(netip.IPv4Unspecified(), 0),
			netip.PrefixFrom(netip.IPv6Unspecified(), 0),
		}
	)

	rules := c.EgressRules()
	for i := range rules {
		httpRules := cidrHTTPRules(ctx, rules[i], PlainHTTPPort)

		allowAll := len(httpRules) == 0 && cidrAllowsPort(ctx, rules[i], PlainHTTPPort)
		if len(httpRules) == 0 && !allowAll {
			continue
		}

		ruleIndex := -1
		if !allowAll {
			ruleIndex = len(ruleHTTP)
			ruleHTTP = append(ruleHTTP, httpRules)
		}

		cidrs := make([]CIDRRule, 0, len(rules[i].ToCIDR)+len(rules[i].ToCIDRSet))
		for _, cidr := range rules[i].ToCIDR {
			cidrs = append(cidrs, CIDRRule{CIDR: cidr})
		}

		cidrs = append(cidrs, rules[i].ToCIDRSet...)

		for _, cidr := range cidrs {
			prefix, ok := parseCIDRPrefix(cidr.CIDR)
			if !ok {
				continue
			}

			entry := cidrHTTPEntry{cidr: prefix, rule: ruleIndex, allowAll: allowAll}
			allPrefix = append(allPrefix, prefix)

			for _, exc := range cidr.Except {
				excPrefix, ok := parseCIDRPrefix(exc)
				if !ok {
					continue
				}

				entry.except = append(entry.except, excPrefix)
				allPrefix = append(allPrefix, excPrefix)
			}

			entries = append(entries, entry)
		}
	}

	if !slices.ContainsFunc(entries, func(e cidrHTTPEntry) bool { return !e.allowAll }) {
		return nil
	}

	slices.SortFunc(allPrefix, comparePrefixes)

	allPrefix = slices.Compact(allPrefix)

	var regions []CIDRHTTPRegion

	byKey := make(map[string]int)

	for _, prefix := range allPrefix {
		var (
			httpRules []ResolvedHTTPRule
			allowAll  bool
		)

		selected := make([]bool, len(ruleHTTP))

		for _, e := range entries {
			switch {
			case !e.selects(prefix):
			case e.allowAll:
				allowAll = true
			case !selected[e.rule]:
				selected[e.rule] = true

				httpRules = append(httpRules, ruleHTTP[e.rule]...)
			}
		}

		switch {
		case allowAll:
			httpRules = nil
		case httpRules != nil:
			httpRules = mergeHTTPRules(httpRules)
		}

		region := CIDRHTTPRegion{HTTPRules: httpRules, AllowAll: allowAll}

		key := allowAllRegionKey
		if !allowAll {
			key = ruleSetKey(region.VirtualHostRule())
		}

		n, ok := byKey[key]
		if !ok {
			n = len(regions)
			byKey[key] = n

			regions = append(regions, region)
		}

		regions[n].CIDRs = append(regions[n].CIDRs, prefix)
	}

	return regions
}

// CheckCIDRL7Ports returns [ErrCIDRL7RequiresHTTPPort] for the first
// rule with toCIDR or toCIDRSet that keeps HTTP rules on a port other
// than 80. Envoy reads plain HTTP only on port 80 and handles every
// other port of these rules with a TLS listener. That listener
// terminates TLS only for a server name of the policy. A rule with
// toCIDR or toCIDRSet does not name a server, so the listener cannot
// apply the HTTP rules of the rule.
//
// A rule keeps its HTTP rules on a port unless another rule allows
// every connection to the port. The open argument holds the ports that
// the rules with toPorts and no L3 selector open in the mode of the
// caller. Terrarium drops the HTTP rules on those ports. A toFQDNs
// rule with matchPattern "*" and without HTTP rules on the port also
// allows every connection.
func (c *Config) CheckCIDRL7Ports(ctx context.Context, open map[int]bool) error {
	keeps := make(map[int]bool)

	keepsHTTPRules := func(port int) bool {
		if port == PlainHTTPPort || open[port] {
			return false
		}

		keep, ok := keeps[port]
		if !ok {
			keep = !c.allowsEveryDomain(ctx, port)
			keeps[port] = keep
		}

		return keep
	}

	rules := c.EgressRules()
	for i := range rules {
		for _, pr := range rules[i].ToPorts {
			if pr.Rules == nil || len(pr.Rules.HTTP) == 0 {
				continue
			}

			for _, p := range pr.Ports {
				// The rule check rejects a port that does not
				// resolve, and the HTTP rules of port 0.
				n, err := ResolvePort(ctx, p.Port)
				if err != nil {
					continue
				}

				for port := int(n); port <= max(int(n), p.EndPort); port++ {
					if len(cidrHTTPRules(ctx, rules[i], port)) > 0 && keepsHTTPRules(port) {
						return fmt.Errorf("%w: rule %d port %d",
							ErrCIDRL7RequiresHTTPPort, i, port)
					}
				}
			}
		}
	}

	return nil
}

// allowsEveryDomain reports whether a toFQDNs rule allows every TCP
// connection to port, whatever its server name or its Host header.
// Such a rule has matchPattern "*" and lists the port for TCP without
// HTTP rules, see [Config.ResolveRulesForPort].
func (c *Config) allowsEveryDomain(ctx context.Context, port int) bool {
	return slices.ContainsFunc(c.ResolveRulesForPort(ctx, port), func(r ResolvedRule) bool {
		return r.Domain == "*" && !r.IsRestricted()
	})
}

// cidrHTTPRules returns the HTTP rules that rule applies to the TCP
// of port. The result is nil unless rule has toCIDR or toCIDRSet and a
// toPorts entry with HTTP rules for the port.
//
// The result is also nil when another toPorts entry of rule lists the
// port for TCP without HTTP rules and without serverNames. In Cilium
// such an entry allows every connection to the port, so the HTTP rules
// of the other entries do not deny a request. See [matchRuleForPort].
func cidrHTTPRules(ctx context.Context, rule EgressRule, port int) []ResolvedHTTPRule {
	if len(rule.ToFQDNs) > 0 || (len(rule.ToCIDR) == 0 && len(rule.ToCIDRSet) == 0) {
		return nil
	}

	matched, hasPlainL4, httpRules, _ := matchRuleForPort(ctx, rule, port)
	if !matched || hasPlainL4 {
		return nil
	}

	return httpRules
}

// cidrAllowsPort reports whether rule has toCIDR or toCIDRSet and
// allows the TCP of port without HTTP rules. Such a rule has no
// toPorts, or a toPorts entry that lists the port for TCP without HTTP
// rules and without serverNames. See [matchRuleForPort].
func cidrAllowsPort(ctx context.Context, rule EgressRule, port int) bool {
	if len(rule.ToFQDNs) > 0 || (len(rule.ToCIDR) == 0 && len(rule.ToCIDRSet) == 0) {
		return false
	}

	matched, hasPlainL4, _, _ := matchRuleForPort(ctx, rule, port)

	return matched && hasPlainL4
}

// parseCIDRPrefix parses the CIDR notation s into a prefix. Each bit
// of its address past the prefix length is 0. It reports false when s
// is not a CIDR.
//
// An IPv4-mapped IPv6 CIDR, such as "::ffff:10.0.0.0/104", gives the
// IPv4 prefix that it maps. A connection to an address of that CIDR is
// an IPv4 connection.
func parseCIDRPrefix(s string) (netip.Prefix, bool) {
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		return netip.Prefix{}, false
	}

	ones, bits := ipNet.Mask.Size()

	if ip4 := ipNet.IP.To4(); ip4 != nil {
		ones = max(0, ones-(bits-net.IPv4len*8))

		return netip.PrefixFrom(netip.AddrFrom4([4]byte(ip4)), ones).Masked(), true
	}

	addr, ok := netip.AddrFromSlice(ipNet.IP)
	if !ok {
		return netip.Prefix{}, false
	}

	return netip.PrefixFrom(addr, ones).Masked(), true
}

// prefixCovers reports whether outer holds every address of inner.
func prefixCovers(outer, inner netip.Prefix) bool {
	return outer.Addr().Is4() == inner.Addr().Is4() &&
		outer.Bits() <= inner.Bits() &&
		outer.Contains(inner.Addr())
}

// comparePrefixes orders IPv4 prefixes before IPv6 prefixes, then by
// address, then by prefix length.
func comparePrefixes(a, b netip.Prefix) int {
	return cmp.Or(
		a.Addr().Compare(b.Addr()),
		cmp.Compare(a.Bits(), b.Bits()),
	)
}
