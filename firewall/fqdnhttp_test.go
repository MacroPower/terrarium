//go:build linux

package firewall_test

import (
	"testing"

	"go.jacobcolvin.com/terrarium/config"
)

// TestApplyRules_FQDNHTTPPortFilter checks the accept rules that the
// filter chain holds for a rule with toFQDNs that has HTTP rules on a
// port. Such a toPorts entry allows only the HTTP requests over TCP
// that match one of its HTTP rules. The listener of the port applies
// the HTTP rules, because the firewall cannot read an HTTP request.
// So the port of the entry does not add an accept rule for UDP, with
// or without the protocol TCP.
func TestApplyRules_FQDNHTTPPortFilter(t *testing.T) {
	t.Parallel()

	fqdn := func(toPorts ...config.PortRule) config.EgressRule {
		return config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: toPorts,
		}
	}

	http := func(ports ...config.Port) config.PortRule {
		return config.PortRule{
			Ports: ports,
			Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
		}
	}

	runFQDNPortFilterCases(t, map[string]fqdnPortFilterCase{
		"port without a protocol": {
			egress: []config.EgressRule{fqdn(http(config.Port{Port: "443"}))},
		},
		"port with TCP": {
			egress: []config.EgressRule{fqdn(http(config.Port{Port: "443", Protocol: "TCP"}))},
		},
		"port range without a protocol": {
			egress: []config.EgressRule{fqdn(http(config.Port{Port: "8000", EndPort: 8010}))},
		},
		"two ports without a protocol": {
			egress: []config.EgressRule{fqdn(http(config.Port{Port: "443"}, config.Port{Port: "8443"}))},
		},
		// The entry without HTTP rules allows UDP on its port.
		"beside a UDP entry of the same rule": {
			egress: []config.EgressRule{fqdn(
				http(config.Port{Port: "443"}, config.Port{Port: "8443"}),
				config.PortRule{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}},
			)},
			want: fqdnUDPAccepts("443"),
		},
		// The entry without HTTP rules lists the port without a
		// protocol, which stands for TCP and UDP there.
		"beside the same port without HTTP rules": {
			egress: []config.EgressRule{fqdn(
				http(config.Port{Port: "443"}),
				config.PortRule{Ports: []config.Port{{Port: "443"}}},
			)},
			want: fqdnUDPAccepts("443"),
		},
		// The rule with HTTP rules does not get an ipset pair, so the
		// other rule has the first pair.
		"before a rule with a port without a protocol": {
			egress: []config.EgressRule{
				fqdn(http(config.Port{Port: "443"})),
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "other.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8443"}}}},
				},
			},
			want: fqdnUDPAccepts("8443"),
		},
	})
}
