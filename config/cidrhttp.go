package config

import (
	"context"
	"fmt"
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
// toPorts, or a toPorts entry without HTTP rules and without
// serverNames that covers the TCP of port 80, see [cidrAllowsPort].
// The region of an address that such a rule selects has AllowAll set,
// so every request to the address passes. Such a rule alone does not
// make a region.
//
// The result is nil when the policy does not hold a rule with toCIDR
// or toCIDRSet that applies HTTP rules on port 80, see [cidrHTTPRules].
// The result is also nil when another rule allows every HTTP request
// on port 80, because the HTTP rules then do not deny a request. Two
// kinds of rules allow every such request:
//
//   - A rule with toPorts and no L3 selector that opens the TCP of
//     port 80, see [Config.OpensTCPPort].
//   - A toFQDNs rule with matchPattern "*" or "**" that allows every
//     domain on the TCP of port 80, see [Config.allowsEveryDomain].
//
// A rule that covers port 80 only for UDP does not allow a request.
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
// every HTTP request on port 80. See [partitionCIDRs] for the
// addresses of a region.
func (c *Config) cidrHTTPRegions(ctx context.Context) []CIDRHTTPRegion {
	var (
		selectors []cidrSelector
		ruleHTTP  [][]ResolvedHTTPRule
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

		selectors = appendCIDRSelectors(selectors, rules[i], ruleIndex, allowAll)
	}

	if !slices.ContainsFunc(selectors, func(s cidrSelector) bool { return !s.allowAll }) {
		return nil
	}

	var regions []CIDRHTTPRegion

	byKey := make(map[string]int)

	for _, part := range partitionCIDRs(selectors) {
		var httpRules []ResolvedHTTPRule

		if !part.allowAll {
			for _, rule := range part.rules {
				httpRules = append(httpRules, ruleHTTP[rule]...)
			}

			if httpRules != nil {
				httpRules = mergeHTTPRules(httpRules)
			}
		}

		region := CIDRHTTPRegion{HTTPRules: httpRules, AllowAll: part.allowAll}

		key := allowAllRegionKey
		if !part.allowAll {
			key = ruleSetKey(region.VirtualHostRule())
		}

		n, ok := byKey[key]
		if !ok {
			n = len(regions)
			byKey[key] = n

			regions = append(regions, region)
		}

		regions[n].CIDRs = append(regions[n].CIDRs, part.prefix)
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
// rule with matchPattern "*" or "**" that allows every domain on the
// TCP of the port also allows every connection, see
// [Config.allowsEveryDomain].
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
// Such a rule has matchPattern "*" or "**" and no icmps. It also has
// no toPorts, or a toPorts entry without HTTP rules and without
// serverNames that covers the TCP of port. An entry without ports
// covers the TCP of every port. An entry with ports covers the TCP of
// port when it lists port itself, a range that holds port, or port 0,
// for TCP, for ANY, or without a protocol. An entry that lists one of
// them only for UDP does not allow a TCP connection. See
// [Config.ResolveRulesForPort].
func (c *Config) allowsEveryDomain(ctx context.Context, port int) bool {
	return slices.ContainsFunc(c.ResolveRulesForPort(ctx, port), func(r ResolvedRule) bool {
		return r.Domain == "*" && !r.IsRestricted()
	})
}

// cidrHTTPRules returns the HTTP rules that rule applies to the TCP
// of port. The result is nil unless rule has toCIDR or toCIDRSet and a
// toPorts entry with HTTP rules for the port.
//
// The result is also nil when another toPorts entry of rule has no
// HTTP rules and no serverNames. That entry has no ports, or it covers
// the port for TCP, for ANY, or without a protocol, as a single port,
// inside a range, or as port 0. In Cilium such an entry allows every
// connection to the port, so the HTTP rules of the other entries do
// not deny a request. See [matchRuleForPort].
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
