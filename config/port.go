package config

import (
	"context"
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
)

// ProxyPortBase is the base port added to destination ports to derive
// the Envoy proxy listen port. Ports above MaxProxyablePort overflow
// uint16 when offset and are rejected at validation time.
const ProxyPortBase = 15000

// MaxProxyablePort is the maximum port number that can be offset by
// ProxyPortBase without overflowing uint16.
const MaxProxyablePort = 65535 - ProxyPortBase

// CatchAllProxyPort is the Envoy listener port that handles TCP
// traffic not matched by any specialized per-port listener.
// Follows the Istio convention for port 15001.
const CatchAllProxyPort = 15001

// CatchAllUDPProxyPort is the Envoy listener port that handles UDP
// traffic via TPROXY. Unlike TCP (which uses NAT REDIRECT and
// SO_ORIGINAL_DST), UDP requires TPROXY to preserve the original
// destination address in the socket itself.
const CatchAllUDPProxyPort = 15002

// CIDRCatchAllPort is the Envoy listener port that handles the TCP
// traffic of CIDR rules and of FQDN rules without ports. Unlike the
// main catch-all ([CatchAllProxyPort]) which rejects non-policy
// traffic via a blackhole cluster, this listener forwards to the
// original destination via the ORIGINAL_DST cluster. The TLS
// inspector extracts SNI for access log visibility.
const CIDRCatchAllPort = 15003

// PlainHTTPPort is the only port on which Envoy reads plain HTTP. It
// handles every other port with a TLS listener, or with a listener
// that forwards every connection. A port that a rule opens has such a
// listener, see [Config.ResolveOpenPortListeners]. So have ports 443
// and 80 of an unrestricted policy, under which Envoy does not read
// plain HTTP on any port.
const PlainHTTPPort = 80

// CIDRHTTPPort is the Envoy listener port that handles the plain HTTP
// of port 80 when a rule with toCIDR or toCIDRSet applies HTTP rules
// there. The listener selects the HTTP rules of each connection by its
// original destination address, see [Config.ResolveCIDRHTTPRegions].
// It forwards each request that passes those rules to that address
// via the ORIGINAL_DST cluster.
const CIDRHTTPPort = 15004

// CIDRTLSPort is the Envoy listener port that handles the TCP of each
// port on which a rule with toCIDR or toCIDRSet applies serverNames.
// The listener selects the serverNames of each connection by its
// original destination address, see
// [Config.ResolveCIDRServerNameRegions]. It forwards each TLS
// connection whose server name matches one of them to that address
// via the ORIGINAL_DST cluster.
const CIDRTLSPort = 15005

// FQDNTLSPort is the Envoy listener port that handles the TCP of the
// toFQDNs rules that apply serverNames on every port. The firewall
// sends to the listener the TCP to the addresses of the domains of
// those rules, on each port that no other NAT rule takes. The
// listener forwards each TLS connection whose server name matches a
// name of [Config.ResolveCatchAllFQDNServerNames] to its original
// destination via the ORIGINAL_DST cluster.
const FQDNTLSPort = 15006

// collidesWithBuiltinListener reports whether the proxy port of
// destination port p is [CatchAllProxyPort], [CIDRCatchAllPort],
// [CIDRHTTPPort], [CIDRTLSPort], or [FQDNTLSPort]. The proxy port is
// [ProxyPortBase] plus p. The bootstrap can hold a TCP listener on
// each of those ports, and Envoy rejects a bootstrap that holds two
// listeners on one address. [CatchAllUDPProxyPort] does not count,
// because a UDP listener and a TCP listener can share a port.
func collidesWithBuiltinListener(p int) bool {
	proxyPort := ProxyPortBase + p

	return slices.Contains(
		[]int{CatchAllProxyPort, CIDRCatchAllPort, CIDRHTTPPort, CIDRTLSPort, FQDNTLSPort},
		proxyPort,
	)
}

const (
	// ProtoTCP is the canonical protocol string for TCP.
	ProtoTCP = "TCP"
	// ProtoUDP is the canonical protocol string for UDP.
	ProtoUDP = "UDP"
	// ProtoAny is the canonical protocol string for ANY (matches
	// TCP and UDP). Empty protocol is normalized to this value.
	ProtoAny = "ANY"
)

// isSvcName reports whether s is a valid IANA service name per RFC
// 6335: 1-15 characters, alphanumeric with non-consecutive hyphens,
// containing at least one letter. Matches Cilium's pkg/iana.IsSvcName.
func isSvcName(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}

	hasLetter := false
	prevHyphen := false

	for i, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			hasLetter = true
			prevHyphen = false

		case c >= '0' && c <= '9':
			prevHyphen = false
		case c == '-':
			if i == 0 || i == len(s)-1 || prevHyphen {
				return false
			}

			prevHyphen = true

		default:
			return false
		}
	}

	return hasLetter
}

// kubernetesPortAliases maps Kubernetes naming conventions to port
// numbers for service names not present in the IANA registry
// (/etc/services). These are checked as a fallback when
// [net.LookupPort] finds no match.
var kubernetesPortAliases = map[string]uint16{
	"dns":     53, // IANA name is "domain"
	"dns-tcp": 53, // Kubernetes convention for DNS over TCP
}

// ResolvePort converts a port string to a number. It accepts numeric
// strings ("443") and IANA service names ("https"). Named ports are
// resolved via [net.LookupPort] using the system's /etc/services
// file, which covers the full IANA registry. Names not found in
// /etc/services fall back to [kubernetesPortAliases] for common
// Kubernetes conventions. Container images without /etc/services
// (e.g. scratch) must use numeric ports.
//
// Uses base 10 (not base 0) because terrarium reads YAML config
// files, not Kubernetes API objects, so hex/octal/binary port literals
// are not meaningful.
func ResolvePort(ctx context.Context, s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err == nil {
		return uint16(n), nil
	}

	if !isSvcName(s) {
		return 0, fmt.Errorf("invalid port name syntax %q", s)
	}

	lower := strings.ToLower(s)

	port, lookupErr := net.DefaultResolver.LookupPort(ctx, "", lower)
	if lookupErr == nil && port >= 0 && port <= math.MaxUint16 {
		//nolint:gosec // G115: port is bounds-checked above.
		return uint16(port), nil
	}

	if n, ok := kubernetesPortAliases[lower]; ok {
		return n, nil
	}

	return 0, fmt.Errorf("unknown service name %q", s)
}

// isWildcardPort reports whether s is a spelling of port 0, which
// stands for every port of its protocol. [ResolvePort] reads each
// string of zeros as port 0, such as "0" and "00", so each of them
// is such a spelling.
func isWildcardPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)

	return err == nil && n == 0
}

// normalizeProtocol converts a protocol string to the canonical form.
// Valid input is already uppercase (validated by [validProtocols]), so
// this mainly handles empty strings (mapped to [ProtoAny]).
func normalizeProtocol(proto string) string {
	switch proto {
	case ProtoTCP:
		return ProtoTCP
	case ProtoUDP:
		return ProtoUDP
	case "", ProtoAny:
		return ProtoAny
	default:
		return ProtoAny
	}
}
