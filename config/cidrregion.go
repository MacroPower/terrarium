package config

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"slices"
)

// allowAllRegionKey is the key of the region with the AllowAll field
// in [Config.cidrHTTPRegions] and in
// [Config.ResolveCIDRServerNameRegions]. The key of another region
// never equals it.
const allowAllRegionKey = "allow-all"

// cidrSelector is one toCIDR or toCIDRSet entry of a rule that allows
// the TCP of a port. The rule field is an index that the caller of
// [partitionCIDRs] chooses for the rule. Some rules allow that TCP
// without a condition on the connection, such as HTTP rules or
// serverNames. For such a rule, the allowAll field is true and the
// rule field is -1.
type cidrSelector struct {
	cidr     netip.Prefix
	except   []netip.Prefix
	rule     int
	allowAll bool
}

// selects reports whether the selector selects every address that has
// prefix as its longest covering prefix. The prefix must be the CIDR
// or an except entry of a selector, or a prefix of length 0.
func (s cidrSelector) selects(prefix netip.Prefix) bool {
	if !prefixCovers(s.cidr, prefix) {
		return false
	}

	return !slices.ContainsFunc(s.except, func(exc netip.Prefix) bool {
		return prefixCovers(exc, prefix)
	})
}

// appendCIDRSelectors appends to selectors one selector for each
// toCIDR and toCIDRSet entry of rule, with the given rule index and
// allowAll field. It skips an entry that is not a CIDR.
func appendCIDRSelectors(selectors []cidrSelector, rule EgressRule, index int, allowAll bool) []cidrSelector {
	cidrs := make([]CIDRRule, 0, len(rule.ToCIDR)+len(rule.ToCIDRSet))
	for _, cidr := range rule.ToCIDR {
		cidrs = append(cidrs, CIDRRule{CIDR: cidr})
	}

	cidrs = append(cidrs, rule.ToCIDRSet...)

	for _, cidr := range cidrs {
		prefix, ok := parseCIDRPrefix(cidr.CIDR)
		if !ok {
			continue
		}

		selector := cidrSelector{cidr: prefix, rule: index, allowAll: allowAll}

		for _, exc := range cidr.Except {
			excPrefix, ok := parseCIDRPrefix(exc)
			if !ok {
				continue
			}

			selector.except = append(selector.except, excPrefix)
		}

		selectors = append(selectors, selector)
	}

	return selectors
}

// cidrPart holds the addresses that have prefix as their longest
// covering prefix among the prefixes of [partitionCIDRs]. The rules
// field holds the rule index of each selector that selects those
// addresses and does not have the allowAll field. Each index appears
// one time, in the order of the selectors. The allowAll field reports
// whether a selector with the allowAll field selects the addresses.
type cidrPart struct {
	prefix   netip.Prefix
	rules    []int
	allowAll bool
}

// partitionCIDRs divides the IPv4 addresses and the IPv6 addresses by
// the selectors that select them. The result holds one part for each
// CIDR and each except entry of the selectors. It also holds one part
// for the prefix of length 0 of each address family. The parts come in
// the order of [comparePrefixes], and each prefix appears one time.
//
// The CIDRs and the except entries are prefixes. Two prefixes with a
// common address nest, so one of them holds the other. All addresses
// with the same longest covering prefix therefore lie inside the same
// CIDRs and the same except entries, and the same selectors select
// them. The prefixes of length 0 take the addresses outside every
// CIDR.
func partitionCIDRs(selectors []cidrSelector) []cidrPart {
	prefixes := []netip.Prefix{
		netip.PrefixFrom(netip.IPv4Unspecified(), 0),
		netip.PrefixFrom(netip.IPv6Unspecified(), 0),
	}

	for _, s := range selectors {
		prefixes = append(prefixes, s.cidr)
		prefixes = append(prefixes, s.except...)
	}

	slices.SortFunc(prefixes, comparePrefixes)

	prefixes = slices.Compact(prefixes)

	parts := make([]cidrPart, 0, len(prefixes))

	for _, prefix := range prefixes {
		part := cidrPart{prefix: prefix}

		for _, s := range selectors {
			switch {
			case !s.selects(prefix):
			case s.allowAll:
				part.allowAll = true
			case !slices.Contains(part.rules, s.rule):
				part.rules = append(part.rules, s.rule)
			}
		}

		parts = append(parts, part)
	}

	return parts
}

// cidrAllowsPort reports whether rule has toCIDR or toCIDRSet and
// allows the TCP of port without HTTP rules and without serverNames.
// Such a rule has no toPorts and no icmps, or a toPorts entry without
// HTTP rules and without serverNames. That entry has no ports, or it
// covers the port for TCP, for ANY, or without a protocol, as a single
// port, inside a range, or as port 0. See [matchRuleForPort].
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
