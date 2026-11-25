//go:build linux

package firewall_test

import (
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/firewall"
)

// ruleDNATPort returns the port of the DNAT of a rule, and false for a
// rule without a DNAT to a port.
func ruleDNATPort(r *nftables.Rule) (int, bool) {
	for _, e := range r.Exprs {
		nat, ok := e.(*expr.NAT)
		if !ok {
			continue
		}

		for _, e := range r.Exprs {
			imm, ok := e.(*expr.Immediate)
			if ok && imm.Register == nat.RegProtoMin && len(imm.Data) == 2 {
				return int(binaryutil.BigEndian.Uint16(imm.Data)), true
			}
		}
	}

	return 0, false
}

// TestApplyRules_CIDRHTTPListener checks the NAT rules that send the
// TCP of port 80 to the Envoy listener on [config.CIDRHTTPPort]. That
// listener applies the HTTP rules of the rules with toCIDR or
// toCIDRSet, and it forwards each request that passes them to the
// original destination of its connection. So the rules match only TCP
// to an address that the host does not own. The next rule of port 80
// sends the other TCP of the port to the HTTP forward listener, which
// does not forward to the original destination.
//
// The chains hold the rules only when the bootstrap holds the
// listener, which [config.Config.ResolveCIDRHTTPRegions] decides.
func TestApplyRules_CIDRHTTPListener(t *testing.T) {
	t.Parallel()

	const httpForward = 15080

	tcp := func(port string) []config.Port {
		return []config.Port{{Port: port, Protocol: "TCP"}}
	}

	http := func(port string) config.PortRule {
		return config.PortRule{
			Ports: tcp(port),
			Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
		}
	}

	tcs := map[string]struct {
		egress []config.EgressRule
		// want reports whether the chains must send TCP to the
		// listener on the CIDR HTTP port.
		want bool
	}{
		"CIDR rule with HTTP rules on port 80": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{http("80")},
			}},
			want: true,
		},
		"CIDR that covers the addresses of the host": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"0.0.0.0/0", "::/0"},
				ToPorts: []config.PortRule{http("80")},
			}},
			want: true,
		},
		"CIDR rule with HTTP rules beside an FQDN rule on port 80": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: tcp("80")}},
				},
				{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}}},
					ToPorts:   []config.PortRule{http("80")},
				},
			},
			want: true,
		},
		"CIDR rule without HTTP rules": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: tcp("80")}},
				},
				{
					ToCIDR:  []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{{Ports: tcp("80")}},
				},
			},
		},
		"FQDN rule with HTTP rules on port 80": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{http("80")},
			}},
		},
		// Every HTTP request of port 80 passes, so the HTTP forward
		// listener serves the port.
		"rule with toPorts and no L3 selector opens port 80": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: tcp("80")}}},
				{
					ToCIDR:  []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{http("80")},
				},
			},
		},
		"rule with toPorts and no L3 selector opens port 0": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: tcp("0")}}},
				{
					ToCIDR:  []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{http("80")},
				},
			},
		},
		"matchPattern star allows every domain on port 80": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: tcp("80")}},
				},
				{
					ToCIDR:  []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{http("80")},
				},
			},
		},
		// A rule that lists port 80 only for UDP does not allow
		// the TCP of the port, so the HTTP rules of the CIDR rule
		// still apply.
		"rule with toPorts and no L3 selector opens port 80 for UDP": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "UDP"}}}}},
				{
					ToCIDR:  []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{http("80")},
				},
			},
			want: true,
		},
		"matchPattern star on port 80 for UDP": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "UDP"}}}},
				},
				{
					ToCIDR:  []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{http("80")},
				},
			},
			want: true,
		},
		// The entry without HTTP rules allows every connection to
		// port 80 of the CIDR, so the CIDR catch-all listener
		// forwards that TCP.
		"entry without HTTP rules for port 80 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{http("80"), {Ports: tcp("80")}},
			}},
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	// checkPair checks the two rules of port 80 in rules. The first
	// one sends TCP to an address that the host does not own to the
	// CIDR HTTP port. The second one sends the other TCP of the port
	// to the HTTP forward listener. The natPort function returns the
	// port that a rule rewrites the destination to.
	checkPair := func(
		t *testing.T, chain string, rules []*nftables.Rule,
		natPort func(*nftables.Rule) (int, bool), want bool,
	) {
		t.Helper()

		var cidrHTTP, forward []int

		for i, r := range rules {
			port, ok := natPort(r)
			if !ok {
				continue
			}

			switch port {
			case config.CIDRHTTPPort:
				cidrHTTP = append(cidrHTTP, i)
			case httpForward:
				forward = append(forward, i)
			}
		}

		require.Len(t, forward, 1, "%s: one rule must send TCP to the HTTP forward listener", chain)
		assert.False(t, ruleMatchesNotLocalDst(rules[forward[0]]),
			"%s: the rule of the HTTP forward listener must match every address", chain)

		if !want {
			assert.Empty(t, cidrHTTP, "%s: no rule must send TCP to the CIDR HTTP port", chain)

			return
		}

		require.Len(t, cidrHTTP, 1, "%s: one rule must send TCP to the CIDR HTTP port", chain)

		rule := rules[cidrHTTP[0]]

		assert.Equal(t, forward[0]-1, cidrHTTP[0],
			"%s: the rule of the CIDR HTTP port must come right before the rule of the HTTP forward listener", chain)
		assert.True(t, ruleMatchesL4Proto(rule, unix.IPPROTO_TCP), "%s: the rule must match TCP", chain)
		assert.True(t, ruleHasDstPort(rule, 80), "%s: the rule must match port 80", chain)
		assert.True(t, ruleMatchesNotLocalDst(rule),
			"%s: the rule must match only an address that the host does not own", chain)
	}

	for name, tc := range tcs {
		// The subtests of both modes share the policy and run in
		// parallel, and the validation normalizes a policy in place.
		cfg := &config.Config{Egress: egressRules(tc.egress...)}
		require.NoError(t, cfg.Validate(t.Context()))

		for mode, uids := range modes {
			t.Run(name+" "+mode, func(t *testing.T) {
				t.Parallel()

				rec := &ruleRecorder{}
				require.NoError(t, firewall.ApplyRules(t.Context(), rec, cfg, uids))

				output := rec.rulesForChain("nat_output")
				checkPair(t, "nat_output", output, ruleRedirPort, tc.want)

				for _, r := range output {
					port, ok := ruleRedirPort(r)
					if !ok || port != config.CIDRHTTPPort {
						continue
					}

					// The REDIRECT ends the rule, so every match of
					// the rule comes before it.
					assert.IsType(t, &expr.Redir{}, r.Exprs[len(r.Exprs)-1])
					assert.Equal(t, !uids.VMMode, ruleMatchesUID(r, uids.Terrarium),
						"nat_output: only container mode limits the rule to the UID of the workload")
				}

				// No other chain sends TCP to the listener.
				for _, chain := range rec.chainNames() {
					if chain == "nat_output" || chain == "nat_prerouting" {
						continue
					}

					for i, r := range rec.rulesForChain(chain) {
						port, ok := ruleRedirPort(r)
						assert.False(t, ok && port == config.CIDRHTTPPort,
							"%s: rule %d must not redirect to the CIDR HTTP port", chain, i)

						port, ok = ruleDNATPort(r)
						assert.False(t, ok && port == config.CIDRHTTPPort,
							"%s: rule %d must not DNAT to the CIDR HTTP port", chain, i)
					}
				}

				if !uids.VMMode {
					assert.NotContains(t, rec.chainNames(), "nat_prerouting")

					return
				}

				prerouting := rec.rulesForChain("nat_prerouting")
				checkPair(t, "nat_prerouting", prerouting, ruleDNATPort, tc.want)

				for _, r := range prerouting {
					port, ok := ruleDNATPort(r)
					if !ok || port != config.CIDRHTTPPort {
						continue
					}

					// The DNAT serves forwarded IPv4 TCP only, as the
					// other DNAT rules of the chain do.
					assert.IsType(t, &expr.NAT{}, r.Exprs[len(r.Exprs)-1])
					assert.True(t, ruleExcludesIIFName(r, "lo"),
						"nat_prerouting: the rule must not match TCP from loopback")
					assert.True(t, ruleMatchesNFProto(r, unix.NFPROTO_IPV4),
						"nat_prerouting: the rule must match IPv4 only")
				}
			})
		}
	}
}

// TestApplyRules_CIDRHTTPRulesBesidePlainEntry checks the rules of a
// CIDR rule whose toPorts entries list port 80 with HTTP rules and
// without them. The entry without HTTP rules allows every connection
// to the port, so the firewall handles the port as a port without HTTP
// rules. The filter chain accepts its TCP, and the NAT chain sends
// that TCP to the CIDR catch-all listener.
func TestApplyRules_CIDRHTTPRulesBesidePlainEntry(t *testing.T) {
	t.Parallel()

	http := config.PortRule{
		Ports: []config.Port{{Port: "80", Protocol: "TCP"}},
		Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
	}
	plain := config.PortRule{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}

	tcs := map[string]struct {
		toPorts []config.PortRule
		// want reports whether the per-rule chains must hold the
		// rules of a port without HTTP rules.
		want bool
	}{
		"HTTP rules only": {
			toPorts: []config.PortRule{http},
		},
		"HTTP rules beside an entry without them": {
			toPorts: []config.PortRule{http, plain},
			want:    true,
		},
	}

	for name, tc := range tcs {
		// The cases share toPorts entries and their subtests run in
		// parallel, and the validation normalizes a policy in place.
		cfg := &config.Config{Egress: egressRules(config.EgressRule{
			ToCIDR:  []string{"10.1.0.0/24"},
			ToPorts: tc.toPorts,
		})}
		require.NoError(t, cfg.Validate(t.Context()))

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}
			require.NoError(t, firewall.ApplyRules(t.Context(), rec, cfg, testUIDs))

			accepts := 0

			for _, r := range rec.rulesForChain("cidr_0") {
				kind, _ := ruleVerdict(r)
				if kind == expr.VerdictAccept && ruleHasDstPort(r, 80) {
					accepts++
				}
			}

			redirects := 0

			for _, r := range rec.rulesForChain("cidr_nat_0") {
				port, ok := ruleRedirPort(r)
				if ok && port == config.CIDRCatchAllPort && ruleHasDstPort(r, 80) {
					redirects++
				}
			}

			if !tc.want {
				assert.Zero(t, accepts, "cidr_0 must not accept the TCP of port 80")
				assert.NotContains(t, rec.chainNames(), "cidr_nat_0")

				return
			}

			assert.Equal(t, 1, accepts, "cidr_0 must accept the TCP of port 80")
			assert.Equal(t, 1, redirects,
				"cidr_nat_0 must send the TCP of port 80 to the CIDR catch-all listener")
		})
	}
}
