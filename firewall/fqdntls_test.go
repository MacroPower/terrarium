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

// TestApplyRules_FQDNTLSListener checks the NAT rules that send TCP
// to the Envoy listener on [config.FQDNTLSPort]. That listener
// applies the serverNames that a rule with toFQDNs applies on every
// port. It forwards each connection that passes them to its original
// destination. So the rules match only TCP to an address of the
// ipset pair of such a rule that the host does not own.
//
// The rules come after the per-port rules, so a port with a listener
// of its own keeps that listener. They come before the rule that
// sends the remaining TCP to the blackhole listener.
func TestApplyRules_FQDNTLSListener(t *testing.T) {
	t.Parallel()

	fqdn := func(name string, toPorts ...config.PortRule) config.EgressRule {
		return config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: name}},
			ToPorts: toPorts,
		}
	}

	sni := func(ports ...config.Port) config.PortRule {
		return config.PortRule{Ports: ports, ServerNames: []string{"allowed.example.com"}}
	}

	tcp := func(port string) config.PortRule {
		return config.PortRule{Ports: []config.Port{{Port: port, Protocol: "TCP"}}}
	}

	tcs := map[string]struct {
		egress []config.EgressRule
		// want holds the rule index of each catch-all FQDN rule whose
		// sets the chains must match, in rule order.
		want []int
	}{
		"serverNames without ports": {
			egress: []config.EgressRule{fqdn("example.com", sni())},
			want:   []int{0},
		},
		"serverNames on port 0": {
			egress: []config.EgressRule{fqdn("example.com", sni(config.Port{Port: "0"}))},
			want:   []int{0},
		},
		"serverNames on port 0 with TCP": {
			egress: []config.EgressRule{fqdn("example.com", sni(config.Port{Port: "0", Protocol: "TCP"}))},
			want:   []int{0},
		},
		// The listener of port 443 takes the TCP of that port.
		"beside a rule with a port": {
			egress: []config.EgressRule{
				fqdn("api.example.com", tcp("443")),
				fqdn("example.com", sni()),
			},
			want: []int{0},
		},
		// The rule without toPorts has the first ipset pair, and
		// the CIDR catch-all listener forwards its TCP.
		"beside a rule without toPorts": {
			egress: []config.EgressRule{
				fqdn("open.example.com"),
				fqdn("a.example.com", sni()),
				fqdn("b.example.com", sni(config.Port{Port: "0"})),
			},
			want: []int{1, 2},
		},
		// The UDP entry does not allow TCP.
		"beside a UDP entry of the same rule": {
			egress: []config.EgressRule{fqdn("example.com",
				sni(),
				config.PortRule{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}},
			)},
			want: []int{0},
		},
		// The entry without serverNames allows every TCP connection
		// to the domains, so the CIDR catch-all listener forwards
		// that TCP.
		"beside an entry without serverNames of the same rule": {
			egress: []config.EgressRule{fqdn("example.com", sni(), config.PortRule{})},
		},
		// The listener of the port applies the server names.
		"serverNames on a port": {
			egress: []config.EgressRule{fqdn("example.com", sni(config.Port{Port: "443", Protocol: "TCP"}))},
		},
		"rule without toPorts": {
			egress: []config.EgressRule{fqdn("example.com")},
		},
		// A CIDR rule applies its serverNames only on the ports that
		// it lists as a single port.
		"CIDR rule with serverNames on port 0": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{sni(config.Port{Port: "0", Protocol: "TCP"})},
			}},
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	// natRules returns the index of each rule of rules that rewrites
	// the destination to the FQDN TLS port.
	natRules := func(rules []*nftables.Rule, natPort func(*nftables.Rule) (int, bool)) []int {
		var indexes []int

		for i, r := range rules {
			if port, ok := natPort(r); ok && port == config.FQDNTLSPort {
				indexes = append(indexes, i)
			}
		}

		return indexes
	}

	for name, tc := range tcs {
		// The subtests of both modes share the policy and run in
		// parallel, and the validation normalizes a policy in place.
		cfg := &config.Config{Egress: egressRules(tc.egress...)}
		require.NoError(t, cfg.Validate(t.Context()))

		var wantOutput, wantPrerouting []string

		for _, ruleIndex := range tc.want {
			set4 := config.CatchAllFQDNSetName(ruleIndex, false)
			set6 := config.CatchAllFQDNSetName(ruleIndex, true)

			wantOutput = append(wantOutput, set4, set6)
			wantPrerouting = append(wantPrerouting, set4)
		}

		for mode, uids := range modes {
			t.Run(name+" "+mode, func(t *testing.T) {
				t.Parallel()

				rec := &ruleRecorder{}
				require.NoError(t, firewall.ApplyRules(t.Context(), rec, cfg, uids))

				// No chain but the two NAT chains sends TCP to the
				// listener.
				for _, chain := range rec.chainNames() {
					if chain == "nat_output" || chain == "nat_prerouting" {
						continue
					}

					rules := rec.rulesForChain(chain)
					assert.Empty(t, natRules(rules, ruleRedirPort), "%s must not redirect to the FQDN TLS port", chain)
					assert.Empty(t, natRules(rules, ruleDNATPort), "%s must not DNAT to the FQDN TLS port", chain)
				}

				output := rec.rulesForChain("nat_output")
				require.NotEmpty(t, output)

				// The chain ends with the REDIRECT of the remaining
				// TCP to the blackhole listener.
				last := len(output) - 1
				port, ok := ruleRedirPort(output[last])
				require.True(t, ok, "nat_output must end with a REDIRECT")
				require.Equal(t, config.CatchAllProxyPort, port)

				var got []string

				indexes := natRules(output, ruleRedirPort)
				for n, i := range indexes {
					r := output[i]

					// The rules sit right before the last rule, so
					// every per-port rule comes before them.
					assert.Equal(t, last-len(indexes)+n, i, "nat_output: position of rule %d", i)
					assert.IsType(t, &expr.Redir{}, r.Exprs[len(r.Exprs)-1])
					assert.True(t, ruleMatchesL4Proto(r, unix.IPPROTO_TCP), "nat_output: rule %d must match TCP", i)
					assert.Empty(t, ruleDstPorts(r), "nat_output: rule %d must match every port", i)
					assert.True(t, ruleMatchesNotLocalDst(r),
						"nat_output: rule %d must match only an address that the host does not own", i)
					assert.False(t, ruleHasLog(r), "nat_output: rule %d must not log", i)
					assert.Equal(t, !uids.VMMode, ruleMatchesUID(r, uids.Terrarium),
						"nat_output: only container mode limits rule %d to the UID of the workload", i)

					nfProto := byte(unix.NFPROTO_IPV4)
					if n%2 == 1 {
						nfProto = unix.NFPROTO_IPV6
					}

					assert.True(t, ruleMatchesNFProto(r, nfProto),
						"nat_output: rule %d must match address family %d", i, nfProto)

					got = append(got, ruleLookupSet(r))
				}

				assert.Equal(t, wantOutput, got, "sets of the REDIRECT rules of nat_output")

				for _, set := range wantOutput {
					assert.Contains(t, rec.setNames(), set)
				}

				if !uids.VMMode {
					assert.NotContains(t, rec.chainNames(), "nat_prerouting")

					return
				}

				// The DNAT rules serve forwarded IPv4 TCP only, as
				// the other DNAT rules of the chain do. They end the
				// chain, so every per-port rule comes before them.
				prerouting := rec.rulesForChain("nat_prerouting")

				got = nil

				indexes = natRules(prerouting, ruleDNATPort)
				for n, i := range indexes {
					r := prerouting[i]

					assert.Equal(t, len(prerouting)-len(indexes)+n, i, "nat_prerouting: position of rule %d", i)
					assert.IsType(t, &expr.NAT{}, r.Exprs[len(r.Exprs)-1])
					assert.True(t, ruleExcludesIIFName(r, "lo"),
						"nat_prerouting: rule %d must not match TCP from loopback", i)
					assert.True(t, ruleMatchesNFProto(r, unix.NFPROTO_IPV4),
						"nat_prerouting: rule %d must match IPv4 only", i)
					assert.True(t, ruleMatchesL4Proto(r, unix.IPPROTO_TCP),
						"nat_prerouting: rule %d must match TCP", i)
					assert.Empty(t, ruleDstPorts(r), "nat_prerouting: rule %d must match every port", i)
					assert.True(t, ruleMatchesNotLocalDst(r),
						"nat_prerouting: rule %d must match only an address that the host does not own", i)

					got = append(got, ruleLookupSet(r))
				}

				assert.Equal(t, wantPrerouting, got, "sets of the DNAT rules of nat_prerouting")
			})
		}
	}
}

// TestApplyRules_FQDNTLSPreRoutingOtherRules checks the forwarded TCP
// of VM mode that another egress rule allows beside a rule with
// toFQDNs that applies serverNames on every port. The FORWARD chain
// accepts that TCP with its destination. So the NAT prerouting chain
// ACCEPTs it before the DNAT rules that send TCP to the listener on
// [config.FQDNTLSPort], and a rule that opens every port leaves
// the chain without those DNAT rules.
func TestApplyRules_FQDNTLSPreRoutingOtherRules(t *testing.T) {
	t.Parallel()

	// sniRule returns a new rule for each subtest, because the
	// validation normalizes a policy in place.
	sniRule := func() config.EgressRule {
		return config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: []config.PortRule{{ServerNames: []string{"allowed.example.com"}}},
		}
	}

	tcs := map[string]struct {
		other config.EgressRule
		// wantSets holds the set of each set-lookup ACCEPT rule
		// before the DNAT rules.
		wantSets []string
		// wantPorts holds the ports of each port ACCEPT rule before
		// the DNAT rules.
		wantPorts []string
		// wantCIDR describes each rule of the CIDR chain that the
		// chain jumps to before the DNAT rules. It is nil when the
		// chain does not jump to a CIDR chain.
		wantCIDR []string
		// noDNAT reports that the chain holds no DNAT rule to the
		// FQDN TLS port.
		noDNAT bool
	}{
		"FQDN rule without toPorts": {
			other:    config.EgressRule{ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}}},
			wantSets: []string{config.CatchAllFQDNSetName(1, false)},
		},
		"FQDN rule on port 0 with TCP": {
			other: config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "other.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}},
			},
			wantSets: []string{config.CatchAllFQDNSetName(1, false)},
		},
		// The FQDN rule allows only UDP.
		"FQDN rule on port 0 with UDP": {
			other: config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "other.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
			},
		},
		"CIDR rule": {
			other:    config.EgressRule{ToCIDR: []string{"10.9.9.0/24"}},
			wantCIDR: []string{"return local", "accept 10.9.9.0/24"},
		},
		"CIDR rule with an except entry": {
			other: config.EgressRule{ToCIDRSet: []config.CIDRRule{{
				CIDR:   "10.9.0.0/16",
				Except: []string{"10.9.9.0/24"},
			}}},
			wantCIDR: []string{"return local", "return 10.9.9.0/24", "accept 10.9.0.0/16"},
		},
		"CIDR rule on a port": {
			other: config.EgressRule{
				ToCIDR:  []string{"10.9.9.0/24"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
			},
			wantCIDR: []string{"return local", "accept 10.9.9.0/24 8080"},
		},
		// The CIDR rule allows only UDP.
		"CIDR rule on a UDP port": {
			other: config.EgressRule{
				ToCIDR:  []string{"10.9.9.0/24"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "UDP"}}}},
			},
		},
		"TCP port range": {
			other: config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8000", EndPort: 9000, Protocol: "TCP"}}}},
			},
			wantPorts: []string{"8000-9000"},
		},
		"UDP port range": {
			other: config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8000", EndPort: 9000, Protocol: "UDP"}}}},
			},
		},
		"rule that opens every port": {
			other:  config.EgressRule{ToPorts: []config.PortRule{{}}},
			noDNAT: true,
		},
		"rule that opens every TCP port": {
			other: config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}},
			},
			noDNAT: true,
		},
		"rule that opens every TCP port and every UDP port": {
			other: config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
			},
			noDNAT: true,
		},
		// The rule allows only UDP, so the serverNames still apply
		// to the forwarded TCP.
		"rule that opens every UDP port": {
			other: config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
			},
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{Egress: egressRules(sniRule(), tc.other)}
			require.NoError(t, cfg.Validate(t.Context()))

			rec := &ruleRecorder{}
			require.NoError(t, firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs))

			prerouting := rec.rulesForChain("nat_prerouting")

			firstDNAT := len(prerouting)

			for i, r := range prerouting {
				if port, ok := ruleDNATPort(r); ok && port == config.FQDNTLSPort {
					firstDNAT = i

					break
				}
			}

			if tc.noDNAT {
				assert.Equal(t, len(prerouting), firstDNAT, "nat_prerouting must not DNAT to the FQDN TLS port")
			} else {
				require.Less(t, firstDNAT, len(prerouting), "nat_prerouting must DNAT to the FQDN TLS port")
			}

			var (
				gotSets, gotPorts []string
				gotCIDR           []string
			)

			for i, r := range prerouting {
				verdict, target := ruleVerdict(r)

				if verdict == expr.VerdictJump {
					require.Less(t, i, firstDNAT, "nat_prerouting: jump rule %d must come before the DNAT rules", i)

					for _, c := range rec.rulesForChain(target) {
						v, _ := ruleVerdict(c)

						desc := "accept"
						if v == expr.VerdictReturn {
							desc = "return"
						}

						if cidr := ruleDstCIDR(c); cidr != "" {
							desc += " " + cidr
						} else {
							desc += " local"
						}

						if ports := ruleDstPorts(c); ports != "" {
							desc += " " + ports
						}

						assert.True(t, ruleMatchesL4Proto(c, unix.IPPROTO_TCP) || desc == "return local",
							"%s: rule %q must match TCP", target, desc)

						gotCIDR = append(gotCIDR, desc)
					}

					continue
				}

				if verdict == expr.VerdictAccept {
					require.Less(t, i, firstDNAT, "nat_prerouting: ACCEPT rule %d must come before the DNAT rules", i)
					assert.True(t, ruleExcludesIIFName(r, "lo"), "nat_prerouting: rule %d must not match loopback", i)
					assert.True(t, ruleMatchesNFProto(r, unix.NFPROTO_IPV4),
						"nat_prerouting: rule %d must match IPv4", i)
					assert.True(t, ruleMatchesL4Proto(r, unix.IPPROTO_TCP), "nat_prerouting: rule %d must match TCP", i)
					assert.True(t, ruleMatchesNotLocalDst(r),
						"nat_prerouting: rule %d must match only an address that the host does not own", i)

					if set := ruleLookupSet(r); set != "" {
						gotSets = append(gotSets, set)
					} else {
						gotPorts = append(gotPorts, ruleDstPorts(r))
					}
				}
			}

			assert.Equal(t, tc.wantSets, gotSets, "sets of the ACCEPT rules")
			assert.Equal(t, tc.wantPorts, gotPorts, "ports of the ACCEPT rules")
			assert.Equal(t, tc.wantCIDR, gotCIDR, "rules of the CIDR chain")
		})
	}
}

// TestApplyRules_FQDNServerNamesPortFilter checks the accept rules
// that the filter chain holds for a rule with toFQDNs that has
// serverNames on a port other than 0. Such a toPorts entry allows
// only TLS connections over TCP with a listed server name, and the
// listener of the port applies the server names. The firewall cannot
// read a server name. So the port of the entry does not add an accept
// rule for UDP, with or without the protocol TCP.
func TestApplyRules_FQDNServerNamesPortFilter(t *testing.T) {
	t.Parallel()

	fqdn := func(toPorts ...config.PortRule) config.EgressRule {
		return config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: toPorts,
		}
	}

	sni := func(ports ...config.Port) config.PortRule {
		return config.PortRule{Ports: ports, ServerNames: []string{"allowed.example.com"}}
	}

	runFQDNPortFilterCases(t, map[string]fqdnPortFilterCase{
		"port without a protocol": {
			egress: []config.EgressRule{fqdn(sni(config.Port{Port: "443"}))},
		},
		"port with TCP": {
			egress: []config.EgressRule{fqdn(sni(config.Port{Port: "443", Protocol: "TCP"}))},
		},
		"port range without a protocol": {
			egress: []config.EgressRule{fqdn(sni(config.Port{Port: "8000", EndPort: 8010}))},
		},
		"two ports without a protocol": {
			egress: []config.EgressRule{fqdn(sni(config.Port{Port: "443"}, config.Port{Port: "8443"}))},
		},
		// The entry without serverNames allows UDP on its port.
		"beside a UDP entry of the same rule": {
			egress: []config.EgressRule{fqdn(
				sni(config.Port{Port: "443"}, config.Port{Port: "8443"}),
				config.PortRule{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}},
			)},
			want: fqdnUDPAccepts("443"),
		},
		// The rule with serverNames does not get an ipset pair, so
		// the other rule has the first pair.
		"before a rule with a port without a protocol": {
			egress: []config.EgressRule{
				fqdn(sni(config.Port{Port: "443"})),
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "other.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8443"}}}},
				},
			},
			want: fqdnUDPAccepts("8443"),
		},
	})
}

// fqdnPortFilterCase is one policy of [runFQDNPortFilterCases].
type fqdnPortFilterCase struct {
	egress []config.EgressRule
	// want describes each accept rule of terrarium_output, in rule
	// order. A description holds the protocol and the port of the
	// rule. It ends with "established" for a rule that matches the
	// conntrack state, and with the set of every other rule.
	want []string
}

// fqdnUDPAccepts returns the descriptions of the rules that accept
// UDP on a port to the first ipset pair, as the want field of
// [fqdnPortFilterCase] holds them.
func fqdnUDPAccepts(port string) []string {
	return []string{
		"UDP " + port + " established",
		"UDP " + port + " " + config.FQDNSetName(0, false),
		"UDP " + port + " " + config.FQDNSetName(0, true),
	}
}

// runFQDNPortFilterCases applies the policy of each case in container
// mode and in VM mode. It checks that terrarium_output holds only the
// accept rules that the case describes, before the DROP that ends the
// chain. It also checks that the table holds the first ipset pair
// only when the case describes an accept rule.
func runFQDNPortFilterCases(t *testing.T, tcs map[string]fqdnPortFilterCase) {
	t.Helper()

	const chainName = "terrarium_output"

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	for name, tc := range tcs {
		// The subtests of both modes share the policy and run in
		// parallel, and the validation normalizes a policy in place.
		cfg := &config.Config{Egress: egressRules(tc.egress...)}
		require.NoError(t, cfg.Validate(t.Context()))

		var wantSets []string

		if len(tc.want) > 0 {
			wantSets = []string{config.FQDNSetName(0, false), config.FQDNSetName(0, true)}
		}

		for mode, uids := range modes {
			t.Run(name+" "+mode, func(t *testing.T) {
				t.Parallel()

				rec := &ruleRecorder{}
				require.NoError(t, firewall.ApplyRules(t.Context(), rec, cfg, uids))

				assert.ElementsMatch(t, wantSets, rec.setNames(), "sets of the table")

				rules := rec.rulesForChain(chainName)
				require.NotEmpty(t, rules)

				// The chain ends with the DROP of every packet that
				// no rule accepts.
				last := len(rules) - 1
				require.True(t, ruleIsBareVerdict(rules[last]), "%s must end with a bare verdict", chainName)

				verdict, _ := ruleVerdict(rules[last])
				assert.Equal(t, expr.VerdictDrop, verdict, "%s must end with a DROP", chainName)

				var got []string

				for i, r := range rules[:last] {
					verdict, _ := ruleVerdict(r)
					require.Equal(t, expr.VerdictAccept, verdict, "%s: rule %d must ACCEPT", chainName, i)

					desc := ruleL4ProtoDesc(r) + " " + ruleDstPorts(r) + " "
					if ruleHasCtState(r) {
						desc += "established"
					} else {
						desc += ruleLookupSet(r)
					}

					got = append(got, desc)
				}

				assert.Equal(t, tc.want, got, "accept rules of %s", chainName)
			})
		}
	}
}
