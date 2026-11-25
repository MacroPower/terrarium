//go:build linux

package firewall_test

import (
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/firewall"
)

// TestApplyRules_CIDRTLSListener checks the NAT rules that send TCP
// to the Envoy listener on [config.CIDRTLSPort]. That listener applies
// the serverNames of the rules with toCIDR or toCIDRSet, and it
// forwards each connection that passes them to its original
// destination. So the rules match only TCP to an address that the
// host does not own. The next rule of each port sends the other TCP
// of the port to the listener of the port, which does not forward to
// the original destination.
//
// The chains hold a rule for each port of
// [config.Config.ResolveCIDRServerNamePorts].
func TestApplyRules_CIDRTLSListener(t *testing.T) {
	t.Parallel()

	tcp := func(port string) []config.Port {
		return []config.Port{{Port: port, Protocol: "TCP"}}
	}

	sni := func(ports ...string) config.PortRule {
		pr := config.PortRule{ServerNames: []string{"db.example.com"}}
		for _, port := range ports {
			pr.Ports = append(pr.Ports, tcp(port)...)
		}

		return pr
	}

	tcs := map[string]struct {
		egress []config.EgressRule
		// want holds the destination ports whose TCP the chains
		// must send to the listener on the CIDR TLS port.
		want []uint16
		// notWant holds the destination ports that have a per-port
		// rule and whose TCP must not go to that listener.
		notWant []uint16
	}{
		"CIDR rule with serverNames": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{sni("443")},
			}},
			want: []uint16{443},
		},
		"CIDR that covers the addresses of the host": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"0.0.0.0/0", "::/0"},
				ToPorts: []config.PortRule{sni("443")},
			}},
			want: []uint16{443},
		},
		"CIDR rule with serverNames on two ports beside an FQDN rule": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: tcp("443")}, {Ports: tcp("9443")}},
				},
				{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}}},
					ToPorts:   []config.PortRule{sni("443", "8443")},
				},
			},
			want:    []uint16{443, 8443},
			notWant: []uint16{9443},
		},
		"CIDR rule without serverNames": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: tcp("443")}},
				},
				{
					ToCIDR:  []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{{Ports: tcp("443")}},
				},
			},
			notWant: []uint16{443},
		},
		"FQDN rule with serverNames": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{sni("443")},
			}},
			notWant: []uint16{443},
		},
		// The listener of an open port forwards every connection
		// to an address that the host does not own.
		"rule with toPorts and no L3 selector opens the port": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: tcp("443")}}},
				{
					ToCIDR:  []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{sni("443")},
				},
			},
			notWant: []uint16{443},
		},
		// The entry without serverNames allows every connection to
		// the port of the CIDR, so the CIDR catch-all listener
		// forwards that TCP.
		"entry without serverNames for the port in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{sni("443"), {Ports: tcp("443")}},
			}},
			notWant: []uint16{443},
		},
		// Envoy reads plain HTTP on port 80.
		"CIDR rule with serverNames on port 80": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{sni("80")},
			}},
			notWant: []uint16{80},
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	// checkPairs checks the rules of each port of want and of
	// notWant in rules. For a port of want, one rule sends TCP to an
	// address that the host does not own to the CIDR TLS port. The
	// next rule sends the other TCP of the port to the listener of
	// the port. The natPort function returns the port that a rule
	// rewrites the destination to.
	checkPairs := func(
		t *testing.T, chain string, rules []*nftables.Rule,
		natPort func(*nftables.Rule) (int, bool), want, notWant []uint16,
	) {
		t.Helper()

		cidrTLS := map[uint16][]int{}
		listener := map[uint16]int{}

		for i, r := range rules {
			port, ok := natPort(r)
			if !ok {
				continue
			}

			for _, dport := range append(append([]uint16{}, want...), notWant...) {
				if !ruleHasDstPort(r, dport) {
					continue
				}

				switch port {
				case config.CIDRTLSPort:
					cidrTLS[dport] = append(cidrTLS[dport], i)
				case config.ProxyPortBase + int(dport):
					listener[dport] = i
				}
			}
		}

		for _, dport := range notWant {
			assert.Empty(t, cidrTLS[dport],
				"%s: no rule must send the TCP of port %d to the CIDR TLS port", chain, dport)
			assert.Contains(t, listener, dport,
				"%s: one rule must send the TCP of port %d to its listener", chain, dport)
		}

		for _, dport := range want {
			require.Len(t, cidrTLS[dport], 1,
				"%s: one rule must send the TCP of port %d to the CIDR TLS port", chain, dport)
			require.Contains(t, listener, dport,
				"%s: one rule must send the TCP of port %d to its listener", chain, dport)

			rule := rules[cidrTLS[dport][0]]

			assert.Equal(t, listener[dport]-1, cidrTLS[dport][0],
				"%s: the rule of the CIDR TLS port must come right before the rule of the listener of port %d",
				chain, dport)
			assert.True(t, ruleMatchesL4Proto(rule, unix.IPPROTO_TCP), "%s: the rule must match TCP", chain)
			assert.True(t, ruleMatchesNotLocalDst(rule),
				"%s: the rule must match only an address that the host does not own", chain)
			assert.False(t, ruleMatchesNotLocalDst(rules[listener[dport]]),
				"%s: the rule of the listener of port %d must match every address", chain, dport)
		}

		// Every rule that sends TCP to the listener matches one
		// port of want.
		count := 0

		for _, r := range rules {
			if port, ok := natPort(r); ok && port == config.CIDRTLSPort {
				count++
			}
		}

		assert.Equal(t, len(want), count, "%s: rules that send TCP to the CIDR TLS port", chain)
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
				checkPairs(t, "nat_output", output, ruleRedirPort, tc.want, tc.notWant)

				for _, r := range output {
					port, ok := ruleRedirPort(r)
					if !ok || port != config.CIDRTLSPort {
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
						assert.False(t, ok && port == config.CIDRTLSPort,
							"%s: rule %d must not redirect to the CIDR TLS port", chain, i)

						port, ok = ruleDNATPort(r)
						assert.False(t, ok && port == config.CIDRTLSPort,
							"%s: rule %d must not DNAT to the CIDR TLS port", chain, i)
					}
				}

				if !uids.VMMode {
					assert.NotContains(t, rec.chainNames(), "nat_prerouting")

					return
				}

				prerouting := rec.rulesForChain("nat_prerouting")
				checkPairs(t, "nat_prerouting", prerouting, ruleDNATPort, tc.want, tc.notWant)

				for _, r := range prerouting {
					port, ok := ruleDNATPort(r)
					if !ok || port != config.CIDRTLSPort {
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
