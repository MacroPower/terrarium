package config_test

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
)

// httpPorts returns one toPorts entry that applies rules to TCP on
// port.
func httpPorts(port string, rules ...config.HTTPRule) []config.PortRule {
	return []config.PortRule{{
		Ports: []config.Port{{Port: port, Protocol: config.ProtoTCP}},
		Rules: &config.L7Rules{HTTP: rules},
	}}
}

// prefixes parses each CIDR of cidrs.
func prefixes(cidrs ...string) []netip.Prefix {
	result := make([]netip.Prefix, 0, len(cidrs))
	for _, cidr := range cidrs {
		result = append(result, netip.MustParsePrefix(cidr))
	}

	return result
}

func TestResolveCIDRHTTPRegions(t *testing.T) {
	t.Parallel()

	var (
		get  = config.HTTPRule{Method: "GET"}
		post = config.HTTPRule{Method: "POST"}

		resolvedGet  = config.ResolvedHTTPRule{Method: "GET"}
		resolvedPost = config.ResolvedHTTPRule{Method: "POST"}
	)

	tests := map[string]struct {
		egress []config.EgressRule
		want   []config.CIDRHTTPRegion
	}{
		"no rule with HTTP rules": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: config.ProtoTCP}}}},
			}},
		},
		"toFQDNs rule with HTTP rules": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: httpPorts("80", get),
			}},
		},
		"one CIDR": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: httpPorts("80", get),
			}},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"address bits past the prefix length": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.77/24"},
				ToPorts: httpPorts("80", get),
			}},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"except entry belongs to the region without rules": {
			egress: []config.EgressRule{{
				ToCIDRSet: []config.CIDRRule{{CIDR: "10.1.0.0/24", Except: []string{"10.1.0.3/32", "10.1.0.128/25"}}},
				ToPorts:   httpPorts("80", get),
			}},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "10.1.0.3/32", "10.1.0.128/25", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"world CIDRs leave no address without rules": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"0.0.0.0/0", "::/0"},
				ToPorts: httpPorts("80", get),
			}},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"IPv6 CIDR": {
			egress: []config.EgressRule{{
				ToCIDRSet: []config.CIDRRule{{CIDR: "fd00:1::/32", Except: []string{"fd00:1:2::/48"}}},
				ToPorts:   httpPorts("80", get),
			}},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0", "fd00:1:2::/48")},
				{CIDRs: prefixes("fd00:1::/32"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"IPv4-mapped IPv6 CIDR is an IPv4 prefix": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"::ffff:10.1.0.0/120"},
				ToPorts: httpPorts("80", get),
			}},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"rules with separate CIDRs keep their HTTP rules apart": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
				{ToCIDR: []string{"10.2.0.0/24"}, ToPorts: httpPorts("80", post)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
				{CIDRs: prefixes("10.2.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedPost}},
			},
		},
		"nested CIDRs merge the HTTP rules of both rules": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.0.0.0/8"}, ToPorts: httpPorts("80", get)},
				{ToCIDR: []string{"10.1.0.0/16"}, ToPorts: httpPorts("80", post)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.0.0.0/8"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
				{CIDRs: prefixes("10.1.0.0/16"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet, resolvedPost}},
			},
		},
		"except entry that another rule selects": {
			egress: []config.EgressRule{
				{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}}},
					ToPorts:   httpPorts("80", get),
				},
				{ToCIDR: []string{"10.1.0.0/16"}, ToPorts: httpPorts("80", post)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.0.0.0/8"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
				{CIDRs: prefixes("10.1.0.0/16"), HTTPRules: []config.ResolvedHTTPRule{resolvedPost}},
			},
		},
		"CIDR inside the except entry of another rule": {
			egress: []config.EgressRule{
				{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}}},
					ToPorts:   httpPorts("80", get),
				},
				{ToCIDR: []string{"10.1.2.0/24"}, ToPorts: httpPorts("80", post)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "10.1.0.0/16", "::/0")},
				{CIDRs: prefixes("10.0.0.0/8"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
				{CIDRs: prefixes("10.1.2.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedPost}},
			},
		},
		"rules with the same HTTP rules share a region": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
				{ToCIDR: []string{"10.2.0.0/24", "10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24", "10.2.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"CIDR rule without toPorts allows every request to its CIDR": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
				{ToCIDR: []string{"10.2.0.0/24"}},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
				{CIDRs: prefixes("10.2.0.0/24"), AllowAll: true},
			},
		},
		"CIDR rule without HTTP rules for port 80 overrides nested HTTP rules": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
				{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.128/25"}}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: config.ProtoTCP}}}},
				},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.0.0.0/8", "10.1.0.0/24"), AllowAll: true},
				{CIDRs: prefixes("10.1.0.128/25"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"CIDR rule with a toPorts entry and HTTP rules for port 80 in another entry": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
				{
					ToCIDR: []string{"10.2.0.0/24"},
					ToPorts: append(httpPorts("80", post),
						config.PortRule{Ports: []config.Port{{Port: "80", Protocol: config.ProtoTCP}}}),
				},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
				{CIDRs: prefixes("10.2.0.0/24"), AllowAll: true},
			},
		},
		"CIDR rules that do not allow TCP port 80 without HTTP rules": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
				{
					ToCIDR:  []string{"10.2.0.0/24"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: config.ProtoUDP}}}},
				},
				{
					ToCIDR:  []string{"10.3.0.0/24"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: config.ProtoTCP}}}},
				},
				{
					ToCIDR: []string{"10.4.0.0/24"},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "80", Protocol: config.ProtoTCP}},
						ServerNames: []string{"db.example.test"},
					}},
				},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"CIDR rules without HTTP rules alone": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.2.0.0/24"}},
				{
					ToCIDR:  []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: config.ProtoTCP}}}},
				},
			},
		},
		"HTTP rules of another port": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: config.ProtoTCP}}}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8080", get)},
			},
		},
		"entry without HTTP rules for port 80 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("80", get),
					config.PortRule{Ports: []config.Port{{Port: "80", Protocol: config.ProtoTCP}}}),
			}},
		},
		"UDP entry for port 80 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("80", get),
					config.PortRule{Ports: []config.Port{{Port: "80", Protocol: config.ProtoUDP}}}),
			}},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"rule with toPorts and no L3 selector opens port 80": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: config.ProtoTCP}}}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"rule with toPorts and no L3 selector opens another port": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: config.ProtoTCP}}}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"matchPattern star allows every domain on port 80": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: config.ProtoTCP}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"matchPattern star on port 80 for ANY": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: config.ProtoAny}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"matchPattern star on port 80 without a protocol": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"rule with toPorts and no L3 selector opens port 80 for UDP": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: config.ProtoUDP}}}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"rule with toPorts and no L3 selector opens port 80 for ANY": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: config.ProtoAny}}}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"rule with toPorts and no L3 selector opens a range that holds port 80": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "70", EndPort: 90, Protocol: config.ProtoTCP}},
				}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"rule with toPorts and no L3 selector opens port 0": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: config.ProtoTCP}}}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"rule with toPorts and no L3 selector opens port 0 for UDP": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: config.ProtoUDP}}}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"rule with toPorts and no L3 selector has an entry without ports": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"matchPattern star on port 80 for UDP": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: config.ProtoUDP}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"matchPattern star on another port": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: config.ProtoTCP}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"matchPattern star without toPorts": {
			egress: []config.EgressRule{
				{ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"matchPattern double star without toPorts": {
			egress: []config.EgressRule{
				{ToFQDNs: []config.FQDNSelector{{MatchPattern: "**"}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"matchPattern triple star without toPorts": {
			egress: []config.EgressRule{
				{ToFQDNs: []config.FQDNSelector{{MatchPattern: "***"}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"matchPattern star with an entry without ports": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"matchPattern star on port 0": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"matchPattern star on port 0 for UDP": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: config.ProtoUDP}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"matchPattern star on a range that holds port 80": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "70", EndPort: 90}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
		},
		"matchPattern star on a range that does not hold port 80": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "81", EndPort: 90}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"matchPattern star with icmps": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ICMPs:   []config.ICMPRule{{Fields: []config.ICMPField{{Type: "8"}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"matchPattern star with serverNames on port 80": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "80", Protocol: config.ProtoTCP}},
						ServerNames: []string{"example.com"},
					}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)},
			},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
		"entry without ports in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("80", get), config.PortRule{}),
			}},
		},
		"entry for port 0 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("80", get),
					config.PortRule{Ports: []config.Port{{Port: "0"}}}),
			}},
		},
		"entry for a range that holds port 80 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("80", get),
					config.PortRule{Ports: []config.Port{{Port: "70", EndPort: 90}}}),
			}},
		},
		"UDP entry for port 0 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("80", get),
					config.PortRule{Ports: []config.Port{{Port: "0", Protocol: config.ProtoUDP}}}),
			}},
			want: []config.CIDRHTTPRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), HTTPRules: []config.ResolvedHTTPRule{resolvedGet}},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{Egress: egressRules(tt.egress...)}
			require.NoError(t, cfg.Validate(t.Context()))

			assert.Equal(t, tt.want, cfg.ResolveCIDRHTTPRegions(t.Context()))
		})
	}
}

// TestResolveCIDRHTTPRegionsEntities checks that a toEntities rule
// gives the regions of the CIDRs that its entities stand for.
func TestResolveCIDRHTTPRegionsEntities(t *testing.T) {
	t.Parallel()

	cfg, err := config.ParseConfig(t.Context(), []byte(`egress:
  - toEntities:
      - world-ipv4
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
        rules:
          http:
            - method: GET
`))
	require.NoError(t, err)

	assert.Equal(t, []config.CIDRHTTPRegion{
		{CIDRs: prefixes("0.0.0.0/0"), HTTPRules: []config.ResolvedHTTPRule{{Method: "GET"}}},
		{CIDRs: prefixes("::/0")},
	}, cfg.ResolveCIDRHTTPRegions(t.Context()))
}

func TestCheckCIDRL7Ports(t *testing.T) {
	t.Parallel()

	get := config.HTTPRule{Method: "GET"}

	tests := map[string]struct {
		err    error
		open   map[int]bool
		want   string
		egress []config.EgressRule
	}{
		"port 80": {
			egress: []config.EgressRule{{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("80", get)}},
		},
		"TLS port": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.2.0.0/24"}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
			err:  config.ErrCIDRL7RequiresHTTPPort,
			want: "rule 1 port 8443",
		},
		"TLS port that the mode of the caller opens": {
			egress: []config.EgressRule{{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)}},
			open:   map[int]bool{8443: true},
		},
		"another port that the mode of the caller opens": {
			egress: []config.EgressRule{{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)}},
			open:   map[int]bool{443: true},
			err:    config.ErrCIDRL7RequiresHTTPPort,
			want:   "rule 0 port 8443",
		},
		"TLS port with matchPattern star": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8443", Protocol: config.ProtoTCP}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
		},
		"TLS port with matchPattern star for ANY": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8443", Protocol: config.ProtoAny}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
		},
		"TLS port with matchPattern star without a protocol": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8443"}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
		},
		"TLS port with matchPattern star for UDP": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8443", Protocol: config.ProtoUDP}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
			err:  config.ErrCIDRL7RequiresHTTPPort,
			want: "rule 1 port 8443",
		},
		"TLS port with matchPattern star without toPorts": {
			egress: []config.EgressRule{
				{ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
		},
		"TLS port with matchPattern double star without toPorts": {
			egress: []config.EgressRule{
				{ToFQDNs: []config.FQDNSelector{{MatchPattern: "**"}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
		},
		"TLS port with matchPattern star and an entry without ports": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
		},
		"TLS port with matchPattern star on port 0": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
		},
		"TLS port with matchPattern star on port 0 for UDP": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: config.ProtoUDP}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
			err:  config.ErrCIDRL7RequiresHTTPPort,
			want: "rule 1 port 8443",
		},
		"TLS port with matchPattern star on a range that holds the port": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8400", EndPort: 8500}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
		},
		"TLS port with matchPattern star on a range that does not hold the port": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8342", EndPort: 8442}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
			err:  config.ErrCIDRL7RequiresHTTPPort,
			want: "rule 1 port 8443",
		},
		"TLS port with matchPattern star and icmps": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ICMPs:   []config.ICMPRule{{Fields: []config.ICMPField{{Type: "8"}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
			err:  config.ErrCIDRL7RequiresHTTPPort,
			want: "rule 1 port 8443",
		},
		"TLS port with matchPattern star and serverNames": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "8443", Protocol: config.ProtoTCP}},
						ServerNames: []string{"example.com"},
					}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
			err:  config.ErrCIDRL7RequiresHTTPPort,
			want: "rule 1 port 8443",
		},
		"entry without ports in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("8443", get), config.PortRule{}),
			}},
		},
		"entry for port 0 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("8443", get),
					config.PortRule{Ports: []config.Port{{Port: "0"}}}),
			}},
		},
		"entry for a range that holds the TLS port in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("8443", get),
					config.PortRule{Ports: []config.Port{{Port: "8000", EndPort: 9000}}}),
			}},
		},
		"UDP entry for port 0 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("8443", get),
					config.PortRule{Ports: []config.Port{{Port: "0", Protocol: config.ProtoUDP}}}),
			}},
			err:  config.ErrCIDRL7RequiresHTTPPort,
			want: "rule 0 port 8443",
		},
		"entry without HTTP rules for the TLS port in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(httpPorts("8443", get),
					config.PortRule{Ports: []config.Port{{Port: "8443", Protocol: config.ProtoTCP}}}),
			}},
		},
		"entry without HTTP rules for the TLS port in another CIDR rule": {
			egress: []config.EgressRule{
				{
					ToCIDR: []string{"10.1.0.0/24"},
					ToPorts: append(httpPorts("8443", get),
						config.PortRule{Ports: []config.Port{{Port: "8443", Protocol: config.ProtoTCP}}}),
				},
				{ToCIDR: []string{"10.2.0.0/24"}, ToPorts: httpPorts("8443", get)},
			},
			err:  config.ErrCIDRL7RequiresHTTPPort,
			want: "rule 1 port 8443",
		},
		"toFQDNs rule on a TLS port": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: httpPorts("8443", get),
			}},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{Egress: egressRules(tt.egress...)}

			err := cfg.CheckCIDRL7Ports(t.Context(), tt.open)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				assert.ErrorContains(t, err, tt.want)

				return
			}

			require.NoError(t, err)
		})
	}
}
