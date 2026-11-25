package config

import (
	"context"
	"net/netip"
	"slices"
	"strings"
)

// CIDRServerNameRegion is a set of destination addresses to which the
// same serverNames of the rules with toCIDR or toCIDRSet apply on one
// TCP port. [Config.ResolveCIDRServerNameRegions] returns the regions
// of a port.
type CIDRServerNameRegion struct {
	// CIDRs are the prefixes of the region. Of the prefixes of all
	// regions, the longest one that covers an address gives the
	// region of that address. So an address inside an except entry
	// of a toCIDRSet rule belongs to the region that holds the
	// except entry. It does not belong to the region that holds the
	// wider CIDR of the rule.
	CIDRs []netip.Prefix

	// ServerNames are the serverNames of each rule that selects the
	// addresses of the region, in sorted order. A TLS connection to
	// such an address passes when its server name matches one of
	// them. ServerNames is nil when no rule with serverNames on the
	// port selects the addresses, and when AllowAll is true.
	ServerNames []string

	// AllowAll reports whether a rule with toCIDR or toCIDRSet
	// allows the TCP of the port to the addresses of the region
	// without serverNames. Every connection to such an address
	// passes.
	AllowAll bool
}

// ResolveCIDRServerNameRegions returns the regions of the destination
// addresses for the TCP of port. The rules with toCIDR or toCIDRSet
// that allow the TCP of the port divide the addresses into these
// regions. Together the regions cover every IPv4 address and every
// IPv6 address. Each address belongs to one region, see
// [CIDRServerNameRegion]. The regions come in the order of their
// first prefix. Each region differs from every other region in its
// serverNames or in its AllowAll field.
//
// A rule selects an address when one of its CIDRs covers the address
// and no except entry of that CIDR covers it. The serverNames of a
// region are the serverNames of every rule that selects its
// addresses. So a connection passes when one of those rules allows
// it. The listener of [CIDRTLSPort] forwards such a connection to its
// destination address. So the serverNames of a rule never allow a
// connection to an address outside the CIDRs of the rule.
//
// A rule applies serverNames on the port when one of its toPorts
// entries with serverNames lists the port for TCP, see
// [cidrServerNames]. A rule with toCIDR or toCIDRSet that allows the
// TCP of the port without serverNames also selects addresses, see
// [cidrAllowsPort]. The region of an address that such a rule selects
// has AllowAll set. Such a rule alone does not make a region.
//
// The result is nil in these cases:
//
//   - No rule with toCIDR or toCIDRSet applies serverNames on the
//     port.
//   - The port is [PlainHTTPPort]. Envoy reads plain HTTP there, so
//     the serverNames of that port do not allow a connection.
//   - The port is a port of [Config.ResolveOpenPortListeners]. The
//     listener of such a port forwards every connection.
func (c *Config) ResolveCIDRServerNameRegions(ctx context.Context, port int) []CIDRServerNameRegion {
	if port == PlainHTTPPort || slices.Contains(c.ResolveOpenPortListeners(ctx), port) {
		return nil
	}

	var (
		selectors []cidrSelector
		ruleNames [][]string
	)

	rules := c.EgressRules()
	for i := range rules {
		names := cidrServerNames(ctx, rules[i], port)

		allowAll := len(names) == 0 && cidrAllowsPort(ctx, rules[i], port)
		if len(names) == 0 && !allowAll {
			continue
		}

		ruleIndex := -1
		if !allowAll {
			ruleIndex = len(ruleNames)
			ruleNames = append(ruleNames, names)
		}

		selectors = appendCIDRSelectors(selectors, rules[i], ruleIndex, allowAll)
	}

	if !slices.ContainsFunc(selectors, func(s cidrSelector) bool { return !s.allowAll }) {
		return nil
	}

	var regions []CIDRServerNameRegion

	byKey := make(map[string]int)

	for _, part := range partitionCIDRs(selectors) {
		var names []string

		if !part.allowAll {
			for _, rule := range part.rules {
				names = append(names, ruleNames[rule]...)
			}

			slices.Sort(names)

			names = slices.Compact(names)
		}

		// A server name does not hold a comma, so the key of each
		// list of names differs from the key of every other list.
		key := allowAllRegionKey
		if !part.allowAll {
			key = "names:" + strings.Join(names, ",")
		}

		n, ok := byKey[key]
		if !ok {
			n = len(regions)
			byKey[key] = n

			regions = append(regions, CIDRServerNameRegion{ServerNames: names, AllowAll: part.allowAll})
		}

		regions[n].CIDRs = append(regions[n].CIDRs, part.prefix)
	}

	return regions
}

// ResolveCIDRServerNamePorts returns the TCP ports on which the
// listener of [CIDRTLSPort] applies the serverNames of the rules with
// toCIDR or toCIDRSet. They are the ports of [Config.ResolvePorts] for
// which [Config.ResolveCIDRServerNameRegions] returns regions. The
// result is in port order.
//
// A toPorts entry with serverNames adds a port to
// [Config.ResolvePorts] only when it lists the port as a single port.
// An entry that lists a port range, port 0, or no port applies its
// serverNames only on the ports of [Config.ResolvePorts] that it
// covers. It does not allow a connection to another port.
func (c *Config) ResolveCIDRServerNamePorts(ctx context.Context) []int {
	var ports []int

	for _, port := range c.ResolvePorts(ctx) {
		if len(c.ResolveCIDRServerNameRegions(ctx, port)) > 0 {
			ports = append(ports, port)
		}
	}

	return ports
}

// cidrServerNames returns the serverNames that rule applies to the
// TCP of port. The result is nil unless rule has toCIDR or toCIDRSet
// and a toPorts entry with serverNames for the port.
//
// The result is also nil when another toPorts entry of rule has no
// HTTP rules and no serverNames. That entry has no ports, or it covers
// the port for TCP, for ANY, or without a protocol, as a single port,
// inside a range, or as port 0. In Cilium such an entry allows every
// connection to the port, so the serverNames of the other entries do
// not deny a connection. See [matchRuleForPort].
func cidrServerNames(ctx context.Context, rule EgressRule, port int) []string {
	if len(rule.ToFQDNs) > 0 || (len(rule.ToCIDR) == 0 && len(rule.ToCIDRSet) == 0) {
		return nil
	}

	matched, hasPlainL4, _, names := matchRuleForPort(ctx, rule, port)
	if !matched || hasPlainL4 {
		return nil
	}

	return names
}
