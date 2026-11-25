//go:build linux

package firewall_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/firewall"
)

// TestApplyRules_NATPreRoutingAllowAccept checks the forwarded TCP of
// VM mode that a CIDR rule or an FQDN rule without ports allows on a
// port that Envoy proxies for another rule. Egress rules allow
// traffic when any of them allows it, and the listener of a port
// applies only the rules that name the port. So the NAT prerouting
// chain ACCEPTs that TCP before its first DNAT rule to an Envoy
// listener. The TCP keeps its destination, and the FORWARD chain
// accepts it.
//
// The ACCEPT rules follow the ACCEPT rules of the deny rules, because
// a deny rule overrides each allow rule. They match only IPv4 TCP to
// an address that the host does not own.
func TestApplyRules_NATPreRoutingAllowAccept(t *testing.T) {
	t.Parallel()

	const (
		chainPrefix     = "cidr_nat_pre_"
		denyChainPrefix = "deny_cidr_nat_pre_"
	)

	tcp := func(port string) []config.Port {
		return []config.Port{{Port: port, Protocol: "TCP"}}
	}

	fqdn := func(name string, ports ...config.Port) config.EgressRule {
		rule := config.EgressRule{ToFQDNs: []config.FQDNSelector{{MatchName: name}}}
		if len(ports) > 0 {
			rule.ToPorts = []config.PortRule{{Ports: ports}}
		}

		return rule
	}

	tcs := map[string]struct {
		// egress returns the egress rules of the policy. The test
		// adds a rule with toFQDNs for ports 443 and 8443 to them,
		// so each of those ports has a listener of Envoy. Validate
		// changes the rules in place, so each subtest gets its own
		// rules.
		egress func() []config.EgressRule
		deny   []config.EgressDenyRule
		// wantCIDR holds the rules of each cidr_nat_pre_N chain, in
		// chain order and in rule order. Each rule is its verdict,
		// its destination CIDR, and its destination port when it
		// matches one. The RETURN rule for the addresses of the host
		// is "return local".
		wantCIDR [][]string
		// wantSets holds the set of each ACCEPT rule of the chain
		// with a set lookup, in rule order.
		wantSets []string
	}{
		"CIDR rule without ports": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToCIDR: []string{"10.9.9.9/32"}}}
			},
			wantCIDR: [][]string{{"return local", "accept 10.9.9.9/32"}},
		},
		"CIDR rule with an except entry": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToCIDRSet: []config.CIDRRule{{
					CIDR:   "10.9.0.0/16",
					Except: []string{"10.9.9.0/24"},
				}}}}
			},
			wantCIDR: [][]string{{"return local", "return 10.9.9.0/24", "accept 10.9.0.0/16"}},
		},
		"CIDR rule on a port with a listener": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR:  []string{"10.9.9.0/24"},
					ToPorts: []config.PortRule{{Ports: tcp("443")}},
				}}
			},
			wantCIDR: [][]string{{"return local", "accept 10.9.9.0/24 443"}},
		},
		// The listener on the CIDR HTTP port applies the HTTP rules
		// of port 80. Port 8443 has no HTTP rules, so the rule allows
		// every connection to it.
		"CIDR rule with HTTP rules beside an entry for another port": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR: []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{
						{
							Ports: tcp("80"),
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						},
						{Ports: tcp("8443")},
					},
				}}
			},
			wantCIDR: [][]string{{"return local", "accept 10.1.0.0/24 8443"}},
		},
		// The listener on the CIDR TLS port applies the serverNames
		// of port 443.
		"CIDR rule with serverNames beside an entry for another port": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR: []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{
						{Ports: tcp("443"), ServerNames: []string{"internal.example.com"}},
						{Ports: tcp("8443")},
					},
				}}
			},
			wantCIDR: [][]string{{"return local", "accept 10.1.0.0/24 8443"}},
		},
		"CIDR rule with HTTP rules on its only port": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR: []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{{
						Ports: tcp("80"),
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				}}
			},
		},
		// The CIDR rule allows only UDP.
		"CIDR rule on a UDP port": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR:  []string{"10.9.9.0/24"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}}
			},
		},
		// The chain DNATs only IPv4.
		"IPv6 CIDR rule": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToCIDR: []string{"2001:db8::/32"}}}
			},
		},
		"IPv6 CIDR rule before an IPv4 CIDR rule": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{
					{ToCIDR: []string{"2001:db8::/32"}},
					{ToCIDR: []string{"10.9.9.0/24"}},
				}
			},
			wantCIDR: [][]string{{"return local", "accept 10.9.9.0/24"}},
		},
		"two CIDR rules": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{
					{ToCIDR: []string{"10.9.9.0/24", "10.8.0.0/16"}},
					{ToCIDR: []string{"192.0.2.0/24"}, ToPorts: []config.PortRule{{Ports: tcp("8443")}}},
				}
			},
			wantCIDR: [][]string{
				{"return local", "accept 10.9.9.0/24", "accept 10.8.0.0/16"},
				{"return local", "accept 192.0.2.0/24 8443"},
			},
		},
		"FQDN rule without toPorts": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{fqdn("example.org")}
			},
			wantSets: []string{config.CatchAllFQDNSetName(0, false)},
		},
		"FQDN rule on port 0 for TCP": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{fqdn("example.org", config.Port{Port: "0", Protocol: "TCP"})}
			},
			wantSets: []string{config.CatchAllFQDNSetName(0, false)},
		},
		// The FQDN rule allows only UDP.
		"FQDN rule on port 0 for UDP": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{fqdn("example.org", config.Port{Port: "0", Protocol: "UDP"})}
			},
		},
		"beside deny rules": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{
					{ToCIDR: []string{"10.0.0.0/8"}},
					fqdn("example.org"),
				}
			},
			deny: []config.EgressDenyRule{
				{ToCIDR: []string{"10.9.9.0/24"}},
				{ToPorts: []config.PortRule{{Ports: tcp("23")}}},
			},
			wantCIDR: [][]string{{"return local", "accept 10.0.0.0/8"}},
			wantSets: []string{config.CatchAllFQDNSetName(0, false)},
		},
		// The listener of port 443 keeps the rules of the port
		// beside a rule that opens every port.
		"beside a rule that opens every port": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{
					{ToCIDR: []string{"10.9.9.0/24"}},
					fqdn("example.org"),
					{ToPorts: []config.PortRule{{}}},
				}
			},
			wantCIDR: [][]string{{"return local", "accept 10.9.9.0/24"}},
			wantSets: []string{config.CatchAllFQDNSetName(0, false)},
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			newConfig := func() *config.Config {
				cfg := &config.Config{Egress: egressRules(append(tc.egress(),
					fqdn("example.com", tcp("443")[0], tcp("8443")[0]))...)}
				if tc.deny != nil {
					deny := slices.Clone(tc.deny)
					cfg.EgressDeny = &deny
				}

				require.NoError(t, cfg.Validate(t.Context()))

				return cfg
			}

			rec := &ruleRecorder{}
			require.NoError(t, firewall.ApplyRules(t.Context(), rec, newConfig(), testVMUIDs))

			rules := rec.rulesForChain("nat_prerouting")

			firstToEnvoy := slices.IndexFunc(rules, natSendsTCPToEnvoy)
			require.NotEqual(t, -1, firstToEnvoy, "nat_prerouting must send TCP to Envoy")

			// The rules of the deny rules: each jump to a deny CIDR
			// chain, and each ACCEPT without a set lookup.
			lastDeny := -1

			var (
				gotCIDR  [][]string
				gotSets  []string
				gotJumps []string
			)

			for i, r := range rules {
				verdict, target := ruleVerdict(r)

				switch {
				case verdict == expr.VerdictJump && strings.HasPrefix(target, denyChainPrefix):
					lastDeny = i

				case verdict == expr.VerdictJump:
					gotJumps = append(gotJumps, target)

					assert.Greater(t, i, lastDeny, "jump to %s must follow the rules of the deny rules", target)
					assert.Less(t, i, firstToEnvoy,
						"jump to %s must precede the rules that send TCP to Envoy", target)

					gotCIDR = append(gotCIDR, allowCIDRNATPreRules(t, target, rec.rulesForChain(target)))

				case verdict == expr.VerdictAccept && ruleLookupSet(r) == "":
					lastDeny = i

				case verdict == expr.VerdictAccept:
					gotSets = append(gotSets, ruleLookupSet(r))

					assert.Greater(t, i, lastDeny, "ACCEPT rule %d must follow the rules of the deny rules", i)
					assert.Less(t, i, firstToEnvoy,
						"ACCEPT rule %d must precede the rules that send TCP to Envoy", i)
					assert.True(t, ruleExcludesIIFName(r, "lo"), "ACCEPT rule %d must not match loopback", i)
					assert.True(t, ruleMatchesNFProto(r, unix.NFPROTO_IPV4), "ACCEPT rule %d must match IPv4", i)
					assert.True(t, ruleMatchesL4Proto(r, unix.IPPROTO_TCP), "ACCEPT rule %d must match TCP", i)
					assert.True(t, ruleMatchesNotLocalDst(r),
						"ACCEPT rule %d must match only an address that the host does not own", i)
					assert.Empty(t, ruleDstPorts(r), "ACCEPT rule %d must match every port", i)
					assert.False(t, ruleHasLog(r), "ACCEPT rule %d must not log", i)
				}
			}

			var wantJumps []string

			for i := range tc.wantCIDR {
				wantJumps = append(wantJumps, chainPrefix+strconv.Itoa(i))
			}

			assert.Equal(t, wantJumps, gotJumps, "jumps of nat_prerouting to the %sN chains", chainPrefix)
			assert.Equal(t, tc.wantCIDR, gotCIDR, "rules of the %sN chains", chainPrefix)
			assert.Equal(t, tc.wantSets, gotSets, "sets of the ACCEPT rules of nat_prerouting")

			// Container mode has no nat_prerouting chain, so it has
			// no chain for that chain to jump to.
			rec = &ruleRecorder{}
			require.NoError(t, firewall.ApplyRules(t.Context(), rec, newConfig(), testUIDs))

			for _, chain := range rec.chainNames() {
				assert.False(t, strings.HasPrefix(chain, chainPrefix), "container mode must not create %s", chain)
			}
		})
	}
}

// allowCIDRNATPreRules describes the rules of a per-rule CIDR chain
// of the NAT prerouting chain. The description of a rule holds its
// verdict, its destination CIDR, and its destination port when the
// rule matches one. The first rule must be the RETURN rule for the
// addresses of the host, which the result names "return local". Each
// other rule must be an ACCEPT or a RETURN for forwarded IPv4 TCP,
// without a log expression and without a UID match.
func allowCIDRNATPreRules(t *testing.T, chain string, rules []*nftables.Rule) []string {
	t.Helper()

	require.NotEmpty(t, rules, "%s must hold rules", chain)
	assert.Equal(t, localDstReturn(), rules[0].Exprs,
		"%s: rule 0 must RETURN TCP to an address of the host", chain)

	descs := []string{"return local"}

	for i, r := range rules[1:] {
		n := 1 + i

		var desc string

		switch verdict, _ := ruleVerdict(r); verdict {
		case expr.VerdictAccept:
			desc = "accept"
		case expr.VerdictReturn:
			desc = "return"
		default:
			require.Failf(t, "unexpected verdict", "%s: rule %d has verdict %v", chain, n, verdict)
		}

		assert.False(t, ruleHasNAT(r), "%s: rule %d must not DNAT", chain, n)
		assert.True(t, ruleExcludesIIFName(r, "lo"), "%s: rule %d must not match loopback", chain, n)
		assert.True(t, ruleMatchesNFProto(r, unix.NFPROTO_IPV4), "%s: rule %d must match IPv4", chain, n)
		assert.True(t, ruleMatchesL4Proto(r, unix.IPPROTO_TCP), "%s: rule %d must match TCP", chain, n)
		assert.False(t, ruleHasLog(r), "%s: rule %d must not log", chain, n)
		assert.False(t, ruleHasMetaKey(r, expr.MetaKeySKUID), "%s: rule %d must match every UID", chain, n)

		desc += " " + ruleDstCIDR(r)
		if ports := ruleDstPorts(r); ports != "" {
			desc += " " + ports
		}

		descs = append(descs, desc)
	}

	return descs
}
