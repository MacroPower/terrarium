package envoy

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"

	"go.jacobcolvin.com/terrarium/config"
)

const (
	// The transport protocol that the TLS inspector listener filter
	// sets on a connection that starts with a TLS ClientHello.
	tlsTransportProtocol = "tls"

	transportProtocolInputName    = "envoy.matching.inputs.transport_protocol"
	transportProtocolInputTypeURL = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.TransportProtocolInput"

	serverNameInputName    = "envoy.matching.inputs.server_name"
	serverNameInputTypeURL = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.ServerNameInput"

	destinationPortInputName    = "envoy.matching.inputs.destination_port"
	destinationPortInputTypeURL = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationPortInput"

	destinationIPInputName    = "envoy.matching.inputs.destination_ip"
	destinationIPInputTypeURL = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationIPInput"

	// The matcher extension that matches an IP address against
	// prefixes, and the Any type URL of its config.
	ipRangeMatcherName    = "envoy.matching.custom_matchers.ip_range_matcher"
	ipRangeMatcherTypeURL = "type.googleapis.com/xds.type.matcher.v3.IPMatcher"

	stringValueTypeURL = "type.googleapis.com/google.protobuf.StringValue"
)

// serverNameRoute names the filter chain for the TLS connections whose
// SNI matches one domain of the policy.
type serverNameRoute struct {
	// The domain field is an exact server name or a wildcard pattern
	// such as "*.example.com" or "**.example.com".
	domain string

	// The chain field is the name of the filter chain.
	chain string

	// The mitm field reports whether the chain terminates TLS.
	mitm bool

	// The originalDst field reports whether the chain of the route
	// forwards the connection to its original destination.
	// [BuildCIDRTLSListener] sets it for the server names of each rule
	// with toCIDR or toCIDRSet. [BuildFQDNTLSListener] sets it for the
	// server names that toFQDNs rules apply on every port.
	originalDst bool
}

// specificity orders the routes of a matcher. An exact server name has
// a higher value than every wildcard pattern. A wildcard pattern has
// the number of labels after its last wildcard label, so the value of
// "*.api.example.com" is higher than the value of "**.example.com".
func (r serverNameRoute) specificity() int {
	if !IsWildcardDomain(r.domain) {
		return math.MaxInt
	}

	return strings.Count(WildcardServerName(r.domain), ".")
}

// buildTLSFilterChainMatcher builds the filter chain matcher of a TLS
// listener. The matcher selects the chain of each TLS connection by
// the SNI of the connection, before a network filter of a chain runs.
//
// The matcher checks the routes in this order and selects the chain of
// the first route whose domain matches the SNI:
//
//  1. Each route with the originalDst field.
//  2. Each route with an exact server name.
//  3. Each route with a wildcard pattern. A pattern with more labels
//     after its last wildcard label comes first.
//
// A route with the originalDst field comes first because its rule
// allows the connection to the address that the client connected to,
// without an L7 restriction. The other routes send the connection to
// an address of the SNI.
//
// When two routes are equal in this order, a route to a passthrough
// chain comes before a route to a MITM chain. For example, the rules
// of "*.example.com" with L7 restrictions and of "**.example.com"
// without them both match "a.example.com". The matcher then selects
// the passthrough chain, so the connection has no L7 restriction.
//
// An exact server name matches only an SNI that equals it. A wildcard
// pattern matches an SNI with the regular expression of
// [WildcardToSNIRegex]. So "*.example.com" matches one label before
// "example.com", and "**.example.com" matches one or more labels. This
// rule is the meaning of matchPattern in a CiliumNetworkPolicy.
//
// A TLS connection whose SNI matches no route, or that has no SNI,
// uses the chain openChain. When openChain is empty, the matcher gives
// that connection no chain. The matcher also gives no chain to a
// connection that is not TLS. Envoy handles a connection without a
// chain in the default filter chain of the listener, which resolves no
// name and connects to no upstream.
//
// It returns nil when routes is empty and openChain is empty. Every
// connection of the listener then uses the default filter chain.
func buildTLSFilterChainMatcher(routes []serverNameRoute, openChain string) *matcher {
	routes = slices.Clone(routes)
	slices.SortStableFunc(routes, func(a, b serverNameRoute) int {
		return cmp.Or(
			cmp.Compare(boolRank(b.originalDst), boolRank(a.originalDst)),
			cmp.Compare(b.specificity(), a.specificity()),
			cmp.Compare(boolRank(a.mitm), boolRank(b.mitm)),
		)
	})

	var fallback *onMatch

	if openChain != "" {
		fallback = &onMatch{Action: filterChainAction(openChain)}
	}

	onTLS := fallback

	if len(routes) > 0 {
		entries := make([]fieldMatcher, 0, len(routes))
		seen := make(map[serverNameRoute]bool, len(routes))

		for _, r := range routes {
			if seen[r] {
				continue
			}

			seen[r] = true

			entries = append(entries, fieldMatcher{
				Predicate: matcherPredicate{SinglePredicate: singlePredicate{
					Input: typedExtensionConfig{
						Name:        serverNameInputName,
						TypedConfig: typeOnly{AtType: serverNameInputTypeURL},
					},
					ValueMatch: serverNameMatch(r.domain),
				}},
				OnMatch: onMatch{Action: filterChainAction(r.chain)},
			})
		}

		onTLS = &onMatch{Matcher: &matcher{
			MatcherList: &matcherList{Matchers: entries},
			OnNoMatch:   fallback,
		}}
	}

	if onTLS == nil {
		return nil
	}

	return &matcher{
		MatcherTree: &matcherTree{
			Input: typedExtensionConfig{
				Name:        transportProtocolInputName,
				TypedConfig: typeOnly{AtType: transportProtocolInputTypeURL},
			},
			ExactMatchMap: &matchMap{Map: map[string]onMatch{tlsTransportProtocol: *onTLS}},
		},
	}
}

// cidrTLSPortMatch holds the policy of one destination port for
// [buildCIDRTLSFilterChainMatcher].
type cidrTLSPortMatch struct {
	// The originalDstChain field is the name of the filter chain
	// that forwards a connection to its original destination.
	originalDstChain string

	// The openChain field is the name of the filter chain for each
	// TLS connection that no route matches. It is empty when the
	// policy does not allow such a connection.
	openChain string

	// The regions field is the result of
	// [config.Config.ResolveCIDRServerNameRegions] for the port.
	regions []config.CIDRServerNameRegion

	// The routes field holds the routes of the toFQDNs rules of the
	// port.
	routes []serverNameRoute

	// The port field is the destination port.
	port int
}

// buildCIDRTLSFilterChainMatcher builds the filter chain matcher of
// the listener of [BuildCIDRTLSListener]. The matcher selects the
// chain of each connection in these steps:
//
//  1. The destination port of the connection selects the entry of
//     ports. That port is the port that the client connected to,
//     which the original_dst listener filter restores.
//  2. The destination address selects the region of that entry. The
//     region that holds the longest prefix that covers the address
//     takes the connection.
//  3. In a region with the AllowAll field, the connection uses the
//     chain originalDstChain of the entry, whether or not it is TLS.
//  4. In every other region, the matcher of
//     [buildTLSFilterChainMatcher] selects the chain by the SNI. Its
//     routes are one route to the chain originalDstChain for each
//     server name of the region, and then the routes of the entry.
//
// A region without server names can have no route and no open chain.
// The matcher then selects the chain rejectChain for each connection
// to an address of the region. The region needs a result of its own,
// because Envoy otherwise takes the result of the region that holds
// the next shorter prefix. See [ipRangeMatcher].
//
// The matcher does not give a chain to a connection to another port.
// It also leaves a connection without a chain when the matcher of the
// region of the connection does. Envoy handles such a connection in
// the default filter chain of the listener.
func buildCIDRTLSFilterChainMatcher(ports []cidrTLSPortMatch, rejectChain string) *matcher {
	byPort := make(map[string]onMatch, len(ports))

	for _, p := range ports {
		ranges := make([]ipRangeMatcher, 0, len(p.regions))

		for _, region := range p.regions {
			prefixes := make([]cidrRange, 0, len(region.CIDRs))
			for _, prefix := range region.CIDRs {
				prefixes = append(prefixes, cidrRange{
					AddressPrefix: prefix.Addr().String(),
					PrefixLen:     prefix.Bits(),
				})
			}

			ranges = append(ranges, ipRangeMatcher{
				Ranges:    prefixes,
				OnMatch:   cidrTLSRegionOnMatch(p, region, rejectChain),
				Exclusive: true,
			})
		}

		byPort[strconv.Itoa(p.port)] = onMatch{Matcher: &matcher{
			MatcherTree: &matcherTree{
				Input: typedExtensionConfig{
					Name:        destinationIPInputName,
					TypedConfig: typeOnly{AtType: destinationIPInputTypeURL},
				},
				CustomMatch: &typedExtensionConfig{
					Name: ipRangeMatcherName,
					TypedConfig: ipMatcherConfig{
						AtType:        ipRangeMatcherTypeURL,
						RangeMatchers: ranges,
					},
				},
			},
		}}
	}

	return &matcher{
		MatcherTree: &matcherTree{
			Input: typedExtensionConfig{
				Name:        destinationPortInputName,
				TypedConfig: typeOnly{AtType: destinationPortInputTypeURL},
			},
			ExactMatchMap: &matchMap{Map: byPort},
		},
	}
}

// cidrTLSRegionOnMatch returns the result of
// [buildCIDRTLSFilterChainMatcher] for the connections of port p to
// an address of region.
func cidrTLSRegionOnMatch(p cidrTLSPortMatch, region config.CIDRServerNameRegion, rejectChain string) onMatch {
	if region.AllowAll {
		return onMatch{Action: filterChainAction(p.originalDstChain)}
	}

	routes := make([]serverNameRoute, 0, len(region.ServerNames)+len(p.routes))
	for _, name := range region.ServerNames {
		routes = append(routes, serverNameRoute{domain: name, chain: p.originalDstChain, originalDst: true})
	}

	routes = append(routes, p.routes...)

	m := buildTLSFilterChainMatcher(routes, p.openChain)
	if m == nil {
		return onMatch{Action: filterChainAction(rejectChain)}
	}

	return onMatch{Matcher: m}
}

// serverNameMatch returns the string matcher for the SNI of a
// connection and domain, which is an exact server name or a wildcard
// pattern.
func serverNameMatch(domain string) xdsStringMatch {
	if IsWildcardDomain(domain) {
		return xdsStringMatch{SafeRegex: &xdsSafeRegex{Regex: WildcardToSNIRegex(domain)}}
	}

	return xdsStringMatch{Exact: domain}
}

// filterChainAction returns the matcher action that selects the filter
// chain with the name name.
func filterChainAction(name string) *typedExtensionConfig {
	return &typedExtensionConfig{
		Name:        name,
		TypedConfig: stringValue{AtType: stringValueTypeURL, Value: name},
	}
}

// boolRank returns 0 for false and 1 for true.
func boolRank(b bool) int {
	if b {
		return 1
	}

	return 0
}
