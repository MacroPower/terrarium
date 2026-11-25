//go:build linux

package firewall_test

import (
	"bytes"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/firewall"
	"go.jacobcolvin.com/terrarium/firewall/logprefix"
)

var (
	testUIDs   = firewall.UIDs{Terrarium: 1000, Envoy: 999, Root: 0}
	testVMUIDs = firewall.UIDs{Envoy: 999, Root: 0, VMMode: true}
)

func egressRules(rules ...config.EgressRule) *[]config.EgressRule {
	return &rules
}

// ruleVerdict returns the VerdictKind for the terminal verdict in a rule.
func ruleVerdict(r *nftables.Rule) (expr.VerdictKind, string) {
	for _, e := range r.Exprs {
		if v, ok := e.(*expr.Verdict); ok {
			return v.Kind, v.Chain
		}
	}

	return -99, ""
}

// ruleHasMetaKey reports whether a rule contains a Meta expression
// with the given key.
func ruleHasMetaKey(r *nftables.Rule, key expr.MetaKey) bool {
	for _, e := range r.Exprs {
		if m, ok := e.(*expr.Meta); ok && m.Key == key {
			return true
		}
	}

	return false
}

// ruleHasRedir reports whether a rule contains a Redir expression.
func ruleHasRedir(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if _, ok := e.(*expr.Redir); ok {
			return true
		}
	}

	return false
}

// ruleHasLookup reports whether a rule contains a Lookup expression.
func ruleHasLookup(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if _, ok := e.(*expr.Lookup); ok {
			return true
		}
	}

	return false
}

// ruleHasCtState reports whether a rule loads conntrack state.
func ruleHasCtState(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if ct, ok := e.(*expr.Ct); ok && ct.Key == expr.CtKeySTATE {
			return true
		}
	}

	return false
}

// findLog returns the *expr.Log expression in r, or nil if absent.
func findLog(r *nftables.Rule) *expr.Log {
	for _, e := range r.Exprs {
		if l, ok := e.(*expr.Log); ok {
			return l
		}
	}

	return nil
}

// ruleHasLog reports whether a rule contains a Log expression.
func ruleHasLog(r *nftables.Rule) bool {
	return findLog(r) != nil
}

func TestApplyRules_Unrestricted(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{} // nil Egress = unrestricted

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// Table created.
	require.Len(t, rec.tables, 1)
	assert.Equal(t, "terrarium", rec.tables[0].Name)
	assert.Equal(t, nftables.TableFamilyINet, rec.tables[0].Family)

	// Chains: output, nat_output, mangle, postrouting_guard
	// (no terrarium_output).
	names := rec.chainNames()
	assert.NotContains(t, names, "input")
	assert.Contains(t, names, "output")
	assert.Contains(t, names, "nat_output")
	assert.Contains(t, names, "postrouting_guard")
	assert.NotContains(t, names, "terrarium_output")

	// No FQDN sets.
	assert.Empty(t, rec.sets)

	// OUTPUT chain ends with ACCEPT.
	outputRules := rec.rulesForChain("output")
	require.NotEmpty(t, outputRules)

	lastVerdict, _ := ruleVerdict(outputRules[len(outputRules)-1])
	assert.Equal(t, expr.VerdictAccept, lastVerdict)

	// No DROP in output.
	for _, r := range outputRules {
		v, _ := ruleVerdict(r)
		assert.NotEqual(t, expr.VerdictDrop, v, "unrestricted mode should not DROP")
	}

	// NAT: DNS UDP, DNS TCP, port 80, port 443, catch-all TCP REDIRECTs.
	natRules := rec.rulesForChain("nat_output")
	require.NotEmpty(t, natRules)

	var redirCount int

	for _, r := range natRules {
		if ruleHasRedir(r) {
			redirCount++
		}
	}

	assert.Equal(t, 5, redirCount, "should have REDIRECTs for DNS UDP, DNS TCP, port 80, 443, and catch-all")
}

func TestApplyRules_UnrestrictedWithLogging(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{Logging: &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}}}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	outputRules := rec.rulesForChain("output")
	// Second-to-last should be LOG, last should be ACCEPT.
	require.GreaterOrEqual(t, len(outputRules), 2)
	assert.True(t, ruleHasLog(outputRules[len(outputRules)-2]))

	v, _ := ruleVerdict(outputRules[len(outputRules)-1])
	assert.Equal(t, expr.VerdictAccept, v)
}

func TestApplyRules_UnrestrictedWithTCPForwards(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		TCPForwards: []config.TCPForward{{Host: "example.com", Port: 3000}},
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	assert.Contains(t, rec.chainNames(), "nat_output")

	natRules := rec.rulesForChain("nat_output")
	// DNS UDP, DNS TCP, port 80, port 443, TCPForward port 3000, catch-all TCP = 6 REDIRECTs.
	var redirCount int

	for _, r := range natRules {
		if ruleHasRedir(r) {
			redirCount++
		}
	}

	assert.Equal(
		t, 6, redirCount,
		"should have REDIRECTs for DNS UDP, DNS TCP, port 80, 443, TCPForward, and catch-all",
	)
}

func TestApplyRules_Blocked(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(config.EgressRule{}),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.NotContains(t, names, "input")
	assert.Contains(t, names, "output")
	assert.NotContains(t, names, "terrarium_output")
	assert.Contains(t, names, "nat_output")

	// NAT: DNS REDIRECT (UDP + TCP).
	natRules := rec.rulesForChain("nat_output")
	require.NotEmpty(t, natRules)

	var redirCount int

	for _, r := range natRules {
		if ruleHasRedir(r) {
			redirCount++
		}
	}

	assert.Equal(t, 2, redirCount, "should have DNS UDP and DNS TCP REDIRECTs")

	// OUTPUT ends with DROP.
	outputRules := rec.rulesForChain("output")
	require.NotEmpty(t, outputRules)

	v, _ := ruleVerdict(outputRules[len(outputRules)-1])
	assert.Equal(t, expr.VerdictDrop, v)
}

func TestApplyRules_BlockedWithLogging(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress:  egressRules(config.EgressRule{}),
		Logging: &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}},
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// Blocked mode with logging should still have nat_output for DNS REDIRECT.
	names := rec.chainNames()
	assert.Contains(t, names, "nat_output")

	outputRules := rec.rulesForChain("output")
	require.GreaterOrEqual(t, len(outputRules), 2)
	assert.True(t, ruleHasLog(outputRules[len(outputRules)-2]))

	v, _ := ruleVerdict(outputRules[len(outputRules)-1])
	assert.Equal(t, expr.VerdictDrop, v)
}

func TestApplyRules_RulesMode(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{ToCIDRSet: []config.CIDRRule{
				{CIDR: "0.0.0.0/0", Except: []string{
					"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
				}},
				{CIDR: "::/0", Except: []string{"fc00::/7", "fe80::/10"}},
			}},
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "80"}, {Port: "443"}, {Port: "8080"},
				}}},
			},
		),
		Logging: &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}},
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.NotContains(t, names, "input")
	assert.Contains(t, names, "output")
	assert.Contains(t, names, "terrarium_output")
	assert.Contains(t, names, "cidr_0")
	assert.Contains(t, names, "nat_output")

	// OUTPUT chain: verify UID 1000 dispatch to terrarium_output
	// appears before ESTABLISHED.
	outputRules := rec.rulesForChain("output")

	var jumpIdx, estIdx int

	for i, r := range outputRules {
		v, chain := ruleVerdict(r)
		if v == expr.VerdictJump && chain == "terrarium_output" {
			jumpIdx = i
		}

		if ruleHasCtState(r) && v == expr.VerdictAccept && !ruleHasMetaKey(r, expr.MetaKeySKUID) {
			estIdx = i
			break // first ESTABLISHED accept
		}
	}

	assert.Greater(t, estIdx, jumpIdx,
		"UID 1000 dispatch must come before ESTABLISHED accept")

	// OUTPUT ends with DROP.
	v, _ := ruleVerdict(outputRules[len(outputRules)-1])
	assert.Equal(t, expr.VerdictDrop, v)

	// terrarium_output ends with DROP.
	terrariumRules := rec.rulesForChain("terrarium_output")
	require.NotEmpty(t, terrariumRules)

	v, _ = ruleVerdict(terrariumRules[len(terrariumRules)-1])
	assert.Equal(t, expr.VerdictDrop, v)

	// terrarium_output has jump to cidr_0.
	var hasCIDRJump bool

	for _, r := range terrariumRules {
		vk, chain := ruleVerdict(r)
		if vk == expr.VerdictJump && chain == "cidr_0" {
			hasCIDRJump = true
			break
		}
	}

	assert.True(t, hasCIDRJump, "terrarium_output must jump to cidr_0")

	// cidr_0 chain has RETURN for excepts and ACCEPT for CIDRs.
	cidrRules := rec.rulesForChain("cidr_0")
	require.NotEmpty(t, cidrRules)

	var hasReturn, hasAccept bool

	for _, r := range cidrRules {
		vk, _ := ruleVerdict(r)
		if vk == expr.VerdictReturn {
			hasReturn = true
		}

		if vk == expr.VerdictAccept {
			hasAccept = true
		}
	}

	assert.True(t, hasReturn, "cidr_0 should have RETURN for excepts")
	assert.True(t, hasAccept, "cidr_0 should have ACCEPT for CIDRs")

	// Verify RETURN appears before ACCEPT in cidr chain (except
	// before allow).
	firstReturn, firstAccept := -1, -1
	for i, r := range cidrRules {
		vk, _ := ruleVerdict(r)
		if vk == expr.VerdictReturn && firstReturn == -1 {
			firstReturn = i
		}

		if vk == expr.VerdictAccept && firstAccept == -1 {
			firstAccept = i
		}
	}

	assert.Less(t, firstReturn, firstAccept,
		"except RETURN must precede CIDR ACCEPT")

	// NAT: verify REDIRECT rules exist.
	natRules := rec.rulesForChain("nat_output")
	require.NotEmpty(t, natRules)

	var redirCount int

	for _, r := range natRules {
		if ruleHasRedir(r) {
			redirCount++
		}
	}

	assert.Equal(t, 6, redirCount, "should have REDIRECTs for DNS UDP, DNS TCP, ports 80, 443, 8080, and catch-all")

	// NAT: verify RETURN for CIDRs appears before REDIRECT.
	firstNATReturn, firstNATRedir := -1, -1
	for i, r := range natRules {
		vk, _ := ruleVerdict(r)
		if vk == expr.VerdictReturn && firstNATReturn == -1 {
			firstNATReturn = i
		}

		if ruleHasRedir(r) && firstNATRedir == -1 {
			firstNATRedir = i
		}
	}

	if firstNATReturn >= 0 {
		assert.Less(t, firstNATReturn, firstNATRedir,
			"NAT RETURN must precede REDIRECT")
	}

	// Logging: terrarium_output has LOG before DROP.
	assert.True(t, ruleHasLog(terrariumRules[len(terrariumRules)-2]))
}

func TestApplyRules_RulesMode_EnvoyAcceptPlacement(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	outputRules := rec.rulesForChain("output")

	// Envoy ACCEPT (UID 999) must be in the output chain, placed
	// before the UID 1000 dispatch and before ESTABLISHED. Envoy
	// is excluded first so its traffic never enters policy
	// evaluation. Only UID 1000 enters terrarium_output.
	envoyIdx, terrariumJumpIdx, estIdx := -1, -1, -1
	for i, r := range outputRules {
		vk, chain := ruleVerdict(r)
		if vk == expr.VerdictJump && chain == "terrarium_output" {
			terrariumJumpIdx = i
		}

		if envoyIdx == -1 && vk == expr.VerdictAccept && ruleHasMetaKey(r, expr.MetaKeySKUID) {
			envoyIdx = i
		}

		if ruleHasCtState(r) && vk == expr.VerdictAccept && !ruleHasMetaKey(r, expr.MetaKeySKUID) {
			estIdx = i
			break
		}
	}

	require.NotEqual(t, -1, envoyIdx, "Envoy ACCEPT must exist in output chain")
	require.NotEqual(t, -1, terrariumJumpIdx, "terrarium_output jump must exist")
	require.NotEqual(t, -1, estIdx, "ESTABLISHED ACCEPT must exist")

	assert.Less(t, envoyIdx, terrariumJumpIdx,
		"Envoy ACCEPT must come before UID 1000 dispatch")
	assert.Less(t, envoyIdx, estIdx,
		"Envoy ACCEPT must come before ESTABLISHED")
}

func TestApplyRules_FQDNSets(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "443", Protocol: "UDP"},
				}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// FQDN sets created (v4 + v6).
	setNames := rec.setNames()
	assert.Contains(t, setNames, "terrarium_fqdn4_0")
	assert.Contains(t, setNames, "terrarium_fqdn6_0")

	// Sets have correct key types.
	for _, s := range rec.sets {
		if s.Name == "terrarium_fqdn4_0" {
			assert.Equal(t, nftables.TypeIPAddr, s.KeyType)
			assert.True(t, s.HasTimeout)
		}

		if s.Name == "terrarium_fqdn6_0" {
			assert.Equal(t, nftables.TypeIP6Addr, s.KeyType)
			assert.True(t, s.HasTimeout)
		}
	}

	// terrarium_output has FQDN set lookup rules.
	terrariumRules := rec.rulesForChain("terrarium_output")

	var lookupCount int

	for _, r := range terrariumRules {
		if ruleHasLookup(r) {
			lookupCount++
		}
	}

	assert.Equal(t, 2, lookupCount, "should have v4 and v6 set lookup rules")
}

func TestApplyRules_FQDNZombieCTOrdering(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "443", Protocol: "UDP"},
				}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	terrariumRules := rec.rulesForChain("terrarium_output")

	// Find ESTABLISHED and Lookup rule positions for FQDN port.
	estIdx, lookupIdx := -1, -1
	for i, r := range terrariumRules {
		if ruleHasCtState(r) && ruleHasMetaKey(r, expr.MetaKeySKUID) {
			if estIdx == -1 {
				estIdx = i
			}
		}

		if ruleHasLookup(r) && lookupIdx == -1 {
			lookupIdx = i
		}
	}

	require.NotEqual(t, -1, estIdx, "should have ESTABLISHED rule for FQDN port")
	require.NotEqual(t, -1, lookupIdx, "should have Lookup rule for FQDN port")
	assert.Less(t, estIdx, lookupIdx,
		"ESTABLISHED must come before Lookup (zombie/CT semantics)")
}

// TestApplyRules_PortOnly_Protocols checks the ACCEPT rules of
// terrarium_output for a rule with toPorts and no L3 selector. A
// toPorts entry without ports accepts every protocol, and the accept
// then replaces the chains of the CIDR rules. Port 0 accepts every
// port only of the protocol of its entry, so ICMP and each other
// protocol stay with the other rules.
func TestApplyRules_PortOnly_Protocols(t *testing.T) {
	t.Parallel()

	ports := func(ports ...config.Port) config.PortRule {
		return config.PortRule{Ports: ports}
	}

	tests := map[string]struct {
		toPorts []config.PortRule
		// want holds the ACCEPT rules that terrarium_output holds
		// for the rule, in rule order. Each entry names the
		// transport protocol of the rule, and its destination port
		// when the rule matches one. See [ruleL4ProtoDesc].
		want []string
		// unrestricted reports whether the rule accepts all traffic,
		// so that the CIDR rule of the policy does not get a chain.
		unrestricted bool
	}{
		"toPorts entry without ports": {
			toPorts:      []config.PortRule{{}},
			want:         []string{"any"},
			unrestricted: true,
		},
		"wildcard TCP port": {
			toPorts: []config.PortRule{ports(config.Port{Port: "0", Protocol: "TCP"})},
			want:    []string{"TCP"},
		},
		"wildcard UDP port": {
			toPorts: []config.PortRule{ports(config.Port{Port: "0", Protocol: "UDP"})},
			want:    []string{"UDP"},
		},
		"wildcard ANY port": {
			toPorts: []config.PortRule{ports(config.Port{Port: "0", Protocol: "ANY"})},
			want:    []string{"TCP", "UDP"},
		},
		"wildcard port without a protocol": {
			toPorts: []config.PortRule{ports(config.Port{Port: "0"})},
			want:    []string{"TCP", "UDP"},
		},
		"wildcard TCP port with an end port": {
			toPorts: []config.PortRule{ports(config.Port{Port: "0", EndPort: 9000, Protocol: "TCP"})},
			want:    []string{"TCP"},
		},
		"wildcard TCP port beside a UDP port": {
			toPorts: []config.PortRule{ports(
				config.Port{Port: "5353", Protocol: "UDP"},
				config.Port{Port: "0", Protocol: "TCP"},
			)},
			want: []string{"TCP", "UDP 5353"},
		},
		"wildcard UDP port beside a TCP port": {
			// Envoy handles the TCP of a single port, so the port
			// does not get an ACCEPT.
			toPorts: []config.PortRule{ports(
				config.Port{Port: "8443", Protocol: "TCP"},
				config.Port{Port: "0", Protocol: "UDP"},
			)},
			want: []string{"UDP"},
		},
		"wildcard TCP port before an entry without ports": {
			toPorts:      []config.PortRule{ports(config.Port{Port: "0", Protocol: "TCP"}), {}},
			want:         []string{"any"},
			unrestricted: true,
		},
		"TCP port": {
			toPorts: []config.PortRule{ports(config.Port{Port: "8443", Protocol: "TCP"})},
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	for name, tc := range tests {
		for modeName, uids := range modes {
			t.Run(name+"/"+modeName, func(t *testing.T) {
				t.Parallel()

				cfg := &config.Config{Egress: egressRules(
					config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
					config.EgressRule{ToPorts: tc.toPorts},
				)}

				rec := &ruleRecorder{}

				err := firewall.ApplyRules(t.Context(), rec, cfg, uids)
				require.NoError(t, err)

				var got []string

				for _, r := range rec.rulesForChain("terrarium_output") {
					if verdict, _ := ruleVerdict(r); verdict != expr.VerdictAccept {
						continue
					}

					// In container mode, each ACCEPT matches the UID
					// of the workload. In VM mode, the chain holds
					// only the traffic that the policy filters.
					assert.Equal(t, !uids.VMMode, ruleMatchesUID(r, uids.Terrarium))

					desc := ruleL4ProtoDesc(r)
					if ports := ruleDstPorts(r); ports != "" {
						desc += " " + ports
					}

					got = append(got, desc)
				}

				assert.Equal(t, tc.want, got, "ACCEPT rules of terrarium_output")

				// The accept of all traffic covers the CIDR rule. An
				// accept of one protocol does not, because the CIDR
				// rule also allows ICMP.
				if tc.unrestricted {
					assert.NotContains(t, rec.chainNames(), "cidr_0")
				} else {
					assert.Contains(t, rec.chainNames(), "cidr_0")
				}
			})
		}
	}
}

func TestApplyRules_OpenTCPSinglePortGoThroughEnvoy(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
			// Open TCP port (no L3 selector).
			config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "443", Protocol: "TCP"},
				}}},
			},
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "443"},
				}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// NAT should have CIDR RETURN (for security), per-port REDIRECT,
	// and catch-all REDIRECT. No open-port-specific RETURN rules.
	natRules := rec.rulesForChain("nat_output")

	// Count port-specific RETURN vs CIDR RETURN. Port-specific
	// RETURN rules match a destination port; CIDR RETURN rules
	// match a destination CIDR. With the new behavior, only CIDR
	// RETURNs should exist.
	var redirCount int

	for _, r := range natRules {
		if ruleHasRedir(r) {
			redirCount++
		}
	}

	// DNS UDP, DNS TCP, per-port REDIRECT (443), catch-all REDIRECT = 4.
	assert.Equal(t, 4, redirCount,
		"should have DNS UDP, DNS TCP, per-port REDIRECT, and catch-all REDIRECT")
}

func TestApplyRules_TCPForwards(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
		TCPForwards: []config.TCPForward{
			{Host: "db.example.com", Port: 5432},
		},
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	natRules := rec.rulesForChain("nat_output")

	// TCPForward REDIRECT should appear after Envoy REDIRECT.
	envoyRedirIdx, fwdRedirIdx := -1, -1
	for i, r := range natRules {
		if !ruleHasRedir(r) {
			continue
		}

		if envoyRedirIdx == -1 {
			envoyRedirIdx = i
		}

		fwdRedirIdx = i // last redirect is the TCPForward
	}

	require.NotEqual(t, -1, envoyRedirIdx)
	require.NotEqual(t, -1, fwdRedirIdx)
	assert.Greater(t, fwdRedirIdx, envoyRedirIdx,
		"TCPForward REDIRECT should appear after Envoy REDIRECT")
}

func TestApplyRules_PerRuleFQDNSetIsolation(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "a.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "5000", Protocol: "UDP"},
				}}},
			},
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "b.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "6000", Protocol: "UDP"},
				}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// Each FQDN rule should get its own pair of sets.
	setNames := rec.setNames()
	assert.Contains(t, setNames, "terrarium_fqdn4_0")
	assert.Contains(t, setNames, "terrarium_fqdn6_0")
	assert.Contains(t, setNames, "terrarium_fqdn4_1")
	assert.Contains(t, setNames, "terrarium_fqdn6_1")
}

func TestApplyRules_OpenPortFilterRules(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
			// UDP open port.
			config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "5000", Protocol: "UDP"},
				}}},
			},
			// TCP port range.
			config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "8000", EndPort: 9000, Protocol: "TCP"},
				}}},
			},
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "443", Protocol: "TCP"},
				}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	terrariumRules := rec.rulesForChain("terrarium_output")

	// Count ACCEPT rules that have UID matching (open port rules).
	var acceptCount int

	for _, r := range terrariumRules {
		v, _ := ruleVerdict(r)
		if v == expr.VerdictAccept && ruleHasMetaKey(r, expr.MetaKeySKUID) {
			acceptCount++
		}
	}

	// Should have: UDP open port ACCEPT + TCP range ACCEPT = 2.
	// Envoy ACCEPT is in the output chain, not terrarium_output.
	// The FQDN rule is TCP-only so no set lookup rules are generated.
	assert.Equal(t, 2, acceptCount)
}

func TestApplyRules_MultipleRuleCIDRChains(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
			config.EgressRule{ToCIDRSet: []config.CIDRRule{
				{CIDR: "172.16.0.0/12", Except: []string{"172.16.1.0/24"}},
			}},
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// Two separate CIDR chains for two CIDR rules.
	names := rec.chainNames()
	assert.Contains(t, names, "cidr_0")
	assert.Contains(t, names, "cidr_1")

	// Both get jumped from terrarium_output.
	terrariumRules := rec.rulesForChain("terrarium_output")

	var jumpChains []string

	for _, r := range terrariumRules {
		v, chain := ruleVerdict(r)
		if v == expr.VerdictJump {
			jumpChains = append(jumpChains, chain)
		}
	}

	assert.Contains(t, jumpChains, "cidr_0")
	assert.Contains(t, jumpChains, "cidr_1")
}

func TestApplyRules_CIDROnlyFilteredMode(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
			config.EgressRule{ToCIDRSet: []config.CIDRRule{
				{CIDR: "172.16.0.0/12", Except: []string{"172.16.1.0/24"}},
			}},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// NAT chain exists even with zero resolved ports.
	assert.Contains(t, rec.chainNames(), "nat_output")

	// CIDR NAT redirect chains exist (one per rule group).
	assert.Contains(t, rec.chainNames(), "cidr_nat_0")
	assert.Contains(t, rec.chainNames(), "cidr_nat_1")

	// CIDR NAT chains have TCP REDIRECT rules to CIDR catch-all.
	for _, chainName := range []string{"cidr_nat_0", "cidr_nat_1"} {
		cidrNATRules := rec.rulesForChain(chainName)
		require.NotEmpty(t, cidrNATRules, "chain %s should have rules", chainName)

		var hasRedir bool

		for _, r := range cidrNATRules {
			if ruleHasRedir(r) {
				hasRedir = true
			}
		}

		assert.True(t, hasRedir, "chain %s should have REDIRECT rules", chainName)
	}

	// nat_output should have jumps to CIDR NAT chains and catch-all REDIRECT.
	natRules := rec.rulesForChain("nat_output")
	require.NotEmpty(t, natRules)

	var hasJump, hasRedir bool

	for _, r := range natRules {
		v, chain := ruleVerdict(r)
		if v == expr.VerdictJump && (chain == "cidr_nat_0" || chain == "cidr_nat_1") {
			hasJump = true
		}

		if ruleHasRedir(r) {
			hasRedir = true
		}
	}

	assert.True(t, hasJump, "should have jumps to CIDR NAT chains")
	assert.True(t, hasRedir, "should have catch-all REDIRECT")
}

// ruleHasTProxy reports whether a rule contains a TProxy expression.
func ruleHasTProxy(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if _, ok := e.(*expr.TProxy); ok {
			return true
		}
	}

	return false
}

// ruleHasSocketTransparent reports whether a rule contains a Socket
// expression with SocketKeyTransparent.
func ruleHasSocketTransparent(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if s, ok := e.(*expr.Socket); ok && s.Key == expr.SocketKeyTransparent {
			return true
		}
	}

	return false
}

// ruleHasMark reports whether a rule contains a Meta expression that
// sets or reads the fwmark.
func ruleHasMark(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if m, ok := e.(*expr.Meta); ok && m.Key == expr.MetaKeyMARK {
			return true
		}
	}

	return false
}

func TestApplyRules_MangleChains_Unrestricted(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.Contains(t, names, "mangle_output")
	assert.Contains(t, names, "mangle_prerouting")

	// mangle_output should mark UDP packets.
	mangleRules := rec.rulesForChain("mangle_output")
	require.NotEmpty(t, mangleRules)

	var hasMarkSet bool

	for _, r := range mangleRules {
		if ruleHasMark(r) {
			hasMarkSet = true
		}
	}

	assert.True(t, hasMarkSet, "mangle_output should set fwmark")

	// mangle_prerouting should have TPROXY rules.
	preRules := rec.rulesForChain("mangle_prerouting")
	require.NotEmpty(t, preRules)

	var tproxyCount int

	for _, r := range preRules {
		if ruleHasTProxy(r) {
			tproxyCount++

			v, _ := ruleVerdict(r)
			assert.Equal(t, expr.VerdictAccept, v,
				"TPROXY rule should accept to prevent catch-all override")
		}
	}

	assert.Equal(t, 2, tproxyCount, "should have IPv4 and IPv6 TPROXY rules")
}

func TestApplyRules_MangleChains_Filtered(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.Contains(t, names, "mangle_output")
	assert.Contains(t, names, "mangle_prerouting")
	assert.Contains(t, names, "postrouting_guard")

	// Filtered mode: no blanket oifname "lo" accept. Traffic to
	// non-loopback IPs on lo must reach policy evaluation so deny
	// rules can fire. Only 127.0.0.0/8 and ::1 are accepted.
	outputRules := rec.rulesForChain("output")
	require.NotEmpty(t, outputRules)

	// First rule is the guard mark (no oifname); filtered mode omits
	// the blanket oifname "lo" accept.
	firstRule := outputRules[0]
	assert.False(t, ruleHasMetaKey(firstRule, expr.MetaKeyOIFNAME),
		"filtered mode should not have oifname lo accept")
}

func TestApplyRules_MangleChains_Blocked(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(config.EgressRule{}),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.NotContains(t, names, "mangle_output",
		"blocked mode should not have mangle chains")
	assert.NotContains(t, names, "mangle_prerouting",
		"blocked mode should not have mangle chains")
}

func TestApplyRules_MangleChains_DNSExclusion(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// mangle_output should have a port 53 exclusion (CmpOpNeq on
	// dst port).
	mangleRules := rec.rulesForChain("mangle_output")
	require.NotEmpty(t, mangleRules)

	var hasDstPortNeq bool

	for _, r := range mangleRules {
		for _, e := range r.Exprs {
			if c, ok := e.(*expr.Cmp); ok && c.Op == expr.CmpOpNeq {
				hasDstPortNeq = true
			}
		}
	}

	assert.True(t, hasDstPortNeq, "mangle_output should exclude port 53 via CmpOpNeq")
}

func TestApplyRules_CIDRWithPorts(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToCIDR: []string{"10.0.0.0/8"},
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "443", Protocol: "TCP"},
					{Port: "80", Protocol: "TCP"},
				}}},
			},
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	cidrRules := rec.rulesForChain("cidr_0")
	// With 2 ports on one CIDR, we get 2 ACCEPT rules (one per port).
	var acceptCount int

	for _, r := range cidrRules {
		v, _ := ruleVerdict(r)
		if v == expr.VerdictAccept {
			acceptCount++
		}
	}

	assert.Equal(t, 2, acceptCount)
}

func TestApplyRules_ICMPOnly(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(config.EgressRule{
			ICMPs: []config.ICMPRule{{
				Fields: []config.ICMPField{
					{Family: "IPv4", Type: "8"},
					{Family: "IPv6", Type: "128"},
				},
			}},
		}),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// ICMP rules should appear in terrarium_output chain.
	outputRules := rec.rulesForChain("terrarium_output")

	var icmpAccepts int

	for _, r := range outputRules {
		v, _ := ruleVerdict(r)
		if v == expr.VerdictAccept && ruleHasPayload(r) {
			icmpAccepts++
		}
	}

	// Two ICMP ACCEPTs: one IPv4 type 8, one IPv6 type 128.
	assert.Equal(t, 2, icmpAccepts)
}

func TestApplyRules_DenyICMP(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	denyRules := []config.EgressDenyRule{{
		ICMPs: []config.ICMPRule{{
			Fields: []config.ICMPField{
				{Family: "IPv4", Type: "8"},
			},
		}},
	}}
	cfg := &config.Config{
		Egress: egressRules(config.EgressRule{
			ToCIDR: []string{"10.0.0.0/8"},
		}),
		EgressDeny: &denyRules,
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// Deny ICMP rules appear in terrarium_output chain as DROPs.
	outputRules := rec.rulesForChain("terrarium_output")

	var icmpDrops int

	for _, r := range outputRules {
		v, _ := ruleVerdict(r)
		if v == expr.VerdictDrop && ruleHasPayload(r) {
			icmpDrops++
		}
	}

	assert.Equal(t, 1, icmpDrops)
}

// assertOnlyICMPDrops fails the test when a DROP of the named chain
// matches packets of a protocol other than ICMP and ICMPv6.
func assertOnlyICMPDrops(t *testing.T, rec *ruleRecorder, chain string) {
	t.Helper()

	for i, r := range rec.rulesForChain(chain) {
		if v, _ := ruleVerdict(r); v != expr.VerdictDrop {
			continue
		}

		assert.True(t,
			ruleMatchesL4Proto(r, unix.IPPROTO_ICMP) || ruleMatchesL4Proto(r, unix.IPPROTO_ICMPV6),
			"rule %d of chain %s drops a protocol other than ICMP", i, chain)
	}
}

func TestApplyRules_DenyICMPWithCIDR(t *testing.T) {
	t.Parallel()

	// Validate normalizes the fields in place, so each case gets its
	// own slice.
	echo := func() []config.ICMPRule {
		return []config.ICMPRule{{
			Fields: []config.ICMPField{
				{Family: "IPv4", Type: "8"},
			},
		}}
	}

	tests := map[string]struct {
		rule config.EgressDenyRule
		uids firewall.UIDs
	}{
		"toCIDR": {
			rule: config.EgressDenyRule{ToCIDR: []string{"203.0.113.0/24"}, ICMPs: echo()},
			uids: testUIDs,
		},
		"toCIDRSet": {
			rule: config.EgressDenyRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "203.0.113.0/24", Except: []string{"203.0.113.128/25"}}},
				ICMPs:     echo(),
			},
			uids: testUIDs,
		},
		"toEntities": {
			rule: config.EgressDenyRule{ToEntities: []string{"world"}, ICMPs: echo()},
			uids: testUIDs,
		},
		"toCIDR in VM mode": {
			rule: config.EgressDenyRule{ToCIDR: []string{"203.0.113.0/24"}, ICMPs: echo()},
			uids: testVMUIDs,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}
			cfg := &config.Config{
				Egress:     egressRules(config.EgressRule{ToCIDR: []string{"0.0.0.0/0"}}),
				EgressDeny: &[]config.EgressDenyRule{tc.rule},
			}

			// Validate expands toEntities into CIDRs.
			require.NoError(t, cfg.Validate(t.Context()))

			err := firewall.ApplyRules(t.Context(), rec, cfg, tc.uids)
			require.NoError(t, err)

			// The rule denies only ICMP to its CIDR, so the CIDR
			// gets no chain that drops TCP or UDP, and no chain
			// that keeps its TCP away from Envoy.
			for _, name := range rec.chainNames() {
				assert.False(t, strings.HasPrefix(name, "deny_cidr_"),
					"ICMP rule must not create the deny CIDR chain %s", name)
			}

			// The ICMP chain holds one DROP, for the ICMP type of
			// the rule.
			var icmpDrops int

			for _, r := range rec.rulesForChain("deny_icmp_0") {
				if v, _ := ruleVerdict(r); v == expr.VerdictDrop {
					icmpDrops++
				}
			}

			assert.Equal(t, 1, icmpDrops)
			assertOnlyICMPDrops(t, rec, "deny_icmp_0")

			// The only other DROP that the user traffic reaches
			// is the catch-all at the end of terrarium_output.
			rules := rec.rulesForChain("terrarium_output")
			require.NotEmpty(t, rules)

			for i, r := range rules[:len(rules)-1] {
				v, _ := ruleVerdict(r)
				assert.NotEqual(t, expr.VerdictDrop, v,
					"rule %d of terrarium_output drops traffic before the allow rules", i)
			}
		})
	}
}

// natSendsTCPToEnvoy reports whether a rule of a NAT base chain sends
// TCP to an Envoy listener. A REDIRECT or a DNAT that does not match
// port 53 is such a rule. So is a jump to a per-rule CIDR chain of
// the NAT output chain or to the fqdn_nat chain. A jump to a per-rule
// CIDR chain of the NAT prerouting chain is not such a rule, because
// that chain ACCEPTs its TCP.
func natSendsTCPToEnvoy(r *nftables.Rule) bool {
	if verdict, chain := ruleVerdict(r); verdict == expr.VerdictJump {
		if strings.HasPrefix(chain, "cidr_nat_pre_") {
			return false
		}

		return strings.HasPrefix(chain, "cidr_nat_") || chain == "fqdn_nat"
	}

	return (ruleHasRedir(r) || ruleHasNAT(r)) && !ruleHasDstPort(r, 53)
}

// ruleDstPorts returns the destination port match of a rule. The
// result is "443" for one port, "400-500" for a port range, and the
// empty string for a rule that matches every port.
func ruleDstPorts(r *nftables.Rule) string {
	var ports []string

	for i, e := range r.Exprs {
		p, ok := e.(*expr.Payload)
		if !ok || p.Base != expr.PayloadBaseTransportHeader || p.Offset != 2 {
			continue
		}

		for _, next := range r.Exprs[i+1:] {
			c, ok := next.(*expr.Cmp)
			if !ok {
				break
			}

			ports = append(ports, strconv.Itoa(int(binaryutil.BigEndian.Uint16(c.Data))))
		}
	}

	return strings.Join(ports, "-")
}

// tcpAccepts returns the indexes of the rules that ACCEPT TCP.
func tcpAccepts(rules []*nftables.Rule) []int {
	var idx []int

	for i, r := range rules {
		if verdict, _ := ruleVerdict(r); verdict == expr.VerdictAccept && ruleMatchesL4Proto(r, unix.IPPROTO_TCP) {
			idx = append(idx, i)
		}
	}

	return idx
}

// ruleMatchesDstCIDR reports whether a rule matches the destination
// address against the given CIDR.
func ruleMatchesDstCIDR(r *nftables.Rule, cidr string) bool {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}

	ip, offset := ipNet.IP.To4(), uint32(16)
	if ip == nil {
		ip, offset = ipNet.IP.To16(), 24
	}

	for i, e := range r.Exprs {
		p, ok := e.(*expr.Payload)
		if !ok || p.Base != expr.PayloadBaseNetworkHeader || p.Offset != offset || i+2 >= len(r.Exprs) {
			continue
		}

		b, ok := r.Exprs[i+1].(*expr.Bitwise)
		if !ok || !assert.ObjectsAreEqual([]byte(ipNet.Mask), b.Mask) {
			continue
		}

		if c, ok := r.Exprs[i+2].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && ip.Equal(net.IP(c.Data)) {
			return true
		}
	}

	return false
}

func TestApplyRules_DenyPortOnly_SkipsNAT(t *testing.T) {
	t.Parallel()

	fqdn443 := config.EgressRule{
		ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
		ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
	}

	tests := map[string]struct {
		egress      []config.EgressRule
		tcpForwards []config.TCPForward
		deny        []config.Port
		// want holds the port match of each ACCEPT rule for TCP that
		// the NAT chains must hold, in rule order. The empty string
		// is the match of a rule that accepts every port.
		want []string
	}{
		"port of an FQDN rule": {
			egress: []config.EgressRule{fqdn443},
			deny:   []config.Port{{Port: "443", Protocol: "TCP"}},
			want:   []string{"443"},
		},
		"port of a CIDR rule": {
			egress: []config.EgressRule{{ToCIDR: []string{"0.0.0.0/0"}}},
			deny:   []config.Port{{Port: "443", Protocol: "TCP"}},
			want:   []string{"443"},
		},
		"port of an FQDN rule without toPorts": {
			egress: []config.EgressRule{{ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}}}},
			deny:   []config.Port{{Port: "443", Protocol: "TCP"}},
			want:   []string{"443"},
		},
		"port of a TCP forward": {
			egress:      []config.EgressRule{fqdn443},
			tcpForwards: []config.TCPForward{{Port: 22, Host: "github.com"}},
			deny:        []config.Port{{Port: "22", Protocol: "TCP"}},
			want:        []string{"22"},
		},
		"port that no rule allows": {
			egress: []config.EgressRule{fqdn443},
			deny:   []config.Port{{Port: "8443", Protocol: "TCP"}},
			want:   []string{"8443"},
		},
		"port range": {
			egress: []config.EgressRule{fqdn443},
			deny:   []config.Port{{Port: "400", EndPort: 500, Protocol: "TCP"}},
			want:   []string{"400-500"},
		},
		"two ports": {
			egress: []config.EgressRule{fqdn443},
			deny: []config.Port{
				{Port: "443", Protocol: "TCP"},
				{Port: "80", Protocol: "TCP"},
			},
			want: []string{"80", "443"},
		},
		"ANY protocol": {
			egress: []config.EgressRule{fqdn443},
			deny:   []config.Port{{Port: "443"}},
			want:   []string{"443"},
		},
		"UDP port": {
			egress: []config.EgressRule{fqdn443},
			deny:   []config.Port{{Port: "443", Protocol: "UDP"}},
		},
		"every port": {
			egress: []config.EgressRule{fqdn443},
			deny:   []config.Port{{Port: "0"}},
			want:   []string{""},
		},
		"every TCP port": {
			egress: []config.EgressRule{fqdn443},
			deny:   []config.Port{{Port: "0", Protocol: "TCP"}},
			want:   []string{""},
		},
		"every UDP port": {
			egress: []config.EgressRule{fqdn443},
			deny:   []config.Port{{Port: "0", Protocol: "UDP"}},
		},
		"every UDP port beside a TCP port": {
			egress: []config.EgressRule{fqdn443},
			deny: []config.Port{
				{Port: "0", Protocol: "UDP"},
				{Port: "443", Protocol: "TCP"},
			},
			want: []string{"443"},
		},
	}

	modes := map[string]struct {
		uids   firewall.UIDs
		chains []string
	}{
		"container": {uids: testUIDs, chains: []string{"nat_output"}},
		"VM":        {uids: testVMUIDs, chains: []string{"nat_output", "nat_prerouting"}},
	}

	for name, tc := range tests {
		for modeName, mode := range modes {
			t.Run(name+"/"+modeName, func(t *testing.T) {
				t.Parallel()

				rec := &ruleRecorder{}
				cfg := &config.Config{
					Egress:      &tc.egress,
					EgressDeny:  &[]config.EgressDenyRule{{ToPorts: []config.PortRule{{Ports: tc.deny}}}},
					TCPForwards: tc.tcpForwards,
				}

				err := firewall.ApplyRules(t.Context(), rec, cfg, mode.uids)
				require.NoError(t, err)

				for _, chain := range mode.chains {
					rules := rec.rulesForChain(chain)

					// The first rule that sends TCP to Envoy. Every
					// ACCEPT of a denied port must precede it. The
					// catch-all REDIRECT of nat_output is such a rule
					// in every policy.
					firstToEnvoy := slices.IndexFunc(rules, natSendsTCPToEnvoy)
					if chain == "nat_output" {
						require.NotEqual(t, -1, firstToEnvoy, "%s must send TCP to Envoy", chain)
					}

					if firstToEnvoy == -1 {
						firstToEnvoy = len(rules)
					}

					// nat_prerouting holds its ACCEPT rules. nat_output
					// jumps to deny_port_nat, which holds them after the
					// RETURN rules for loopback destinations.
					acceptChain := chain
					acceptRules := rules
					lastLoopback := -1

					if chain == "nat_output" {
						assert.Empty(t, tcpAccepts(rules), "%s must hold no ACCEPT for TCP", chain)

						jump := slices.IndexFunc(rules, func(r *nftables.Rule) bool {
							verdict, target := ruleVerdict(r)

							return verdict == expr.VerdictJump && target == "deny_port_nat"
						})

						if tc.want == nil {
							assert.Equal(t, -1, jump, "%s must not jump to deny_port_nat", chain)
							assert.NotContains(t, rec.chainNames(), "deny_port_nat")

							continue
						}

						require.NotEqual(t, -1, jump, "%s must jump to deny_port_nat", chain)
						assert.Less(t, jump, firstToEnvoy,
							"%s: the jump to deny_port_nat must precede the rules that send TCP to Envoy", chain)

						acceptChain = "deny_port_nat"
						acceptRules = rec.rulesForChain(acceptChain)
						firstToEnvoy = len(acceptRules)

						for _, loopback := range []string{"127.0.0.0/8", "::1/128"} {
							i := slices.IndexFunc(acceptRules, func(r *nftables.Rule) bool {
								verdict, _ := ruleVerdict(r)

								return verdict == expr.VerdictReturn && ruleMatchesDstCIDR(r, loopback)
							})
							require.NotEqual(t, -1, i, "%s must return TCP to %s", acceptChain, loopback)

							lastLoopback = max(lastLoopback, i)
						}
					}

					var got []string

					// The first ACCEPT of nat_prerouting for the TCP
					// that an FQDN rule without ports allows. Every
					// ACCEPT of a denied port must precede it, because
					// a deny rule overrides each allow rule.
					firstAllow := len(acceptRules)

					for _, i := range tcpAccepts(acceptRules) {
						r := acceptRules[i]

						if chain == "nat_prerouting" && ruleLookupSet(r) != "" {
							firstAllow = min(firstAllow, i)

							continue
						}

						assert.Less(t, i, firstAllow,
							"%s: ACCEPT %d must precede the ACCEPT rules of the allow rules", acceptChain, i)
						assert.Less(t, i, firstToEnvoy,
							"%s: ACCEPT %d must precede the rules that send TCP to Envoy", acceptChain, i)
						assert.Greater(t, i, lastLoopback,
							"%s: ACCEPT %d must follow the RETURN rules for loopback", acceptChain, i)
						assert.False(t, ruleHasLog(r), "%s: ACCEPT %d must not log", acceptChain, i)

						switch {
						case chain == "nat_prerouting":
							assert.True(t, ruleHasMetaKey(r, expr.MetaKeyIIFNAME),
								"%s: ACCEPT %d must match the input interface", acceptChain, i)
							assert.True(t, ruleMatchesNFProto(r, unix.NFPROTO_IPV4),
								"%s: ACCEPT %d must match IPv4", acceptChain, i)
							assert.True(t, ruleMatchesNotLocalDst(r),
								"%s: ACCEPT %d must not match TCP to an address of the host", acceptChain, i)

						case mode.uids.VMMode:
							assert.False(t, ruleHasMetaKey(r, expr.MetaKeySKUID),
								"%s: ACCEPT %d must match every UID", acceptChain, i)

						default:
							assert.True(t, ruleMatchesUID(r, mode.uids.Terrarium),
								"%s: ACCEPT %d must match the Terrarium UID", acceptChain, i)
						}

						got = append(got, ruleDstPorts(r))
					}

					assert.Equal(t, tc.want, got, "ACCEPT rules for TCP of %s", chain)
				}

				// The filter chain still drops the denied ports.
				var drops int

				for _, r := range rec.rulesForChain("terrarium_output") {
					if verdict, _ := ruleVerdict(r); verdict == expr.VerdictDrop {
						drops++
					}
				}

				// One DROP for each denied port and protocol, and the
				// terminal DROP.
				wantDrops := len(cfg.ResolveDenyPortOnlyRules(t.Context())) + 1
				assert.Equal(t, wantDrops, drops, "DROP rules of terrarium_output")
			})
		}
	}
}

// assertOnlyICMPAccepts fails the test when an ACCEPT of the named
// chain matches packets of a protocol other than ICMP and ICMPv6.
func assertOnlyICMPAccepts(t *testing.T, rec *ruleRecorder, chain string) {
	t.Helper()

	for i, r := range rec.rulesForChain(chain) {
		if v, _ := ruleVerdict(r); v != expr.VerdictAccept {
			continue
		}

		assert.True(t,
			ruleMatchesL4Proto(r, unix.IPPROTO_ICMP) || ruleMatchesL4Proto(r, unix.IPPROTO_ICMPV6),
			"rule %d of chain %s accepts a protocol other than ICMP", i, chain)
	}
}

func TestApplyRules_ICMPWithCIDR(t *testing.T) {
	t.Parallel()

	icmps := []config.ICMPRule{{
		Fields: []config.ICMPField{
			{Family: "IPv4", Type: "8"},
		},
	}}

	tests := map[string]struct {
		rule config.EgressRule
		uids firewall.UIDs
	}{
		"toCIDR": {
			rule: config.EgressRule{ToCIDR: []string{"203.0.113.0/24"}, ICMPs: icmps},
			uids: testUIDs,
		},
		"toCIDRSet": {
			rule: config.EgressRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "203.0.113.0/24"}},
				ICMPs:     icmps,
			},
			uids: testUIDs,
		},
		"toCIDR in VM mode": {
			rule: config.EgressRule{ToCIDR: []string{"203.0.113.0/24"}, ICMPs: icmps},
			uids: testVMUIDs,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}
			cfg := &config.Config{Egress: egressRules(tc.rule)}

			err := firewall.ApplyRules(t.Context(), rec, cfg, tc.uids)
			require.NoError(t, err)

			// The rule allows only ICMP to its CIDR, so the CIDR
			// gets no chain that accepts, redirects, or routes
			// TCP or UDP.
			for _, name := range rec.chainNames() {
				assert.False(t, strings.HasPrefix(name, "cidr_"),
					"ICMP rule must not create the CIDR chain %s", name)
			}

			// ICMP with CIDRs uses a per-rule chain instead of
			// flat rules on the output chain.
			icmpChainRules := rec.rulesForChain("icmp_0")
			assert.NotEmpty(t, icmpChainRules, "ICMP chain should be created for CIDR-scoped rule")

			// The ICMP chain should have a CIDR-scoped ACCEPT
			// with payload.
			var icmpAccepts int

			for _, r := range icmpChainRules {
				v, _ := ruleVerdict(r)
				if v == expr.VerdictAccept && ruleHasPayload(r) {
					icmpAccepts++
				}
			}

			assert.Equal(t, 1, icmpAccepts)

			assertOnlyICMPAccepts(t, rec, "icmp_0")
			assertOnlyICMPAccepts(t, rec, "terrarium_output")
		})
	}
}

// TestApplyRules_ICMPFamilyWithoutCIDR checks that an ICMP field
// creates no firewall rule when none of the rule's CIDRs has the
// address family of the field. Such a field matches no destination
// of its rule.
func TestApplyRules_ICMPFamilyWithoutCIDR(t *testing.T) {
	t.Parallel()

	icmps := func(fields ...config.ICMPField) []config.ICMPRule {
		return []config.ICMPRule{{Fields: fields}}
	}

	echo4 := config.ICMPField{Family: "IPv4", Type: "8"}
	echo6 := config.ICMPField{Family: "IPv6", Type: "128"}

	tests := map[string]struct {
		cfg *config.Config
		// want lists the chains that hold the ICMP verdicts of
		// the rule, one chain for each field that has a CIDR of
		// its family.
		want    []string
		verdict expr.VerdictKind
	}{
		"allow IPv4 field to IPv6 CIDR": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDR: []string{"2001:db8::/32"},
				ICMPs:  icmps(echo4),
			})},
			verdict: expr.VerdictAccept,
			want:    nil,
		},
		"allow IPv6 field to IPv4 CIDR set": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "203.0.113.0/24"}},
				ICMPs:     icmps(echo6),
			})},
			verdict: expr.VerdictAccept,
			want:    nil,
		},
		"allow both fields to IPv6 CIDR": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDR: []string{"2001:db8::/32"},
				ICMPs:  icmps(echo4, echo6),
			})},
			verdict: expr.VerdictAccept,
			want:    []string{"icmp_0"},
		},
		"deny IPv4 field to IPv6 CIDR": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
				}),
				EgressDeny: &[]config.EgressDenyRule{{
					ToCIDR: []string{"2001:db8::/32"},
					ICMPs:  icmps(echo4),
				}},
			},
			verdict: expr.VerdictDrop,
			want:    nil,
		},
		"deny both fields to IPv6 CIDR": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
				}),
				EgressDeny: &[]config.EgressDenyRule{{
					ToCIDR: []string{"2001:db8::/32"},
					ICMPs:  icmps(echo4, echo6),
				}},
			},
			verdict: expr.VerdictDrop,
			want:    []string{"deny_icmp_0"},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NoError(t, tc.cfg.Validate(t.Context()))

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, tc.cfg, testUIDs)
			require.NoError(t, err)

			// No rule of the parent chain holds the verdict for an
			// ICMP type without a destination match.
			for i, r := range rec.rulesForChain("terrarium_output") {
				if v, _ := ruleVerdict(r); v != tc.verdict {
					continue
				}

				assert.False(t,
					ruleMatchesL4Proto(r, unix.IPPROTO_ICMP) || ruleMatchesL4Proto(r, unix.IPPROTO_ICMPV6),
					"rule %d of terrarium_output holds an ICMP verdict for every destination", i)
			}

			var got []string

			for _, name := range rec.chainNames() {
				if strings.HasPrefix(name, "icmp_") || strings.HasPrefix(name, "deny_icmp_") {
					got = append(got, name)
				}
			}

			assert.Equal(t, tc.want, got)
		})
	}
}

func TestApplyRules_ICMPWithoutCIDR(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ICMPs: []config.ICMPRule{{
					Fields: []config.ICMPField{
						{Family: "IPv4", Type: "8"},
					},
				}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// Standalone ICMP (no CIDRs) should be flat on the output chain.
	outputRules := rec.rulesForChain("terrarium_output")

	var icmpAccepts int

	for _, r := range outputRules {
		v, _ := ruleVerdict(r)
		if v == expr.VerdictAccept && ruleHasPayload(r) {
			icmpAccepts++
		}
	}

	assert.Equal(t, 1, icmpAccepts)
}

// ruleMatchesUID reports whether a rule matches a specific UID value
// by checking for a Meta SKUID load followed by a Cmp with the UID
// value in native endian.
func ruleMatchesUID(r *nftables.Rule, uid uint32) bool {
	hasMetaSKUID := false

	for _, e := range r.Exprs {
		if m, ok := e.(*expr.Meta); ok && m.Key == expr.MetaKeySKUID {
			hasMetaSKUID = true
		}

		if hasMetaSKUID {
			if c, ok := e.(*expr.Cmp); ok && c.Op == expr.CmpOpEq {
				expected := binaryutil.NativeEndian.PutUint32(uid)
				if assert.ObjectsAreEqual(expected, c.Data) {
					return true
				}
			}
		}
	}

	return false
}

// ruleHasPayload reports whether a rule contains a Payload expression
// (used by ICMP type matching).
func ruleHasPayload(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if _, ok := e.(*expr.Payload); ok {
			return true
		}
	}

	return false
}

func TestApplyRules_ICMPWithFQDN(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ICMPs: []config.ICMPRule{{
				Fields: []config.ICMPField{
					{Family: "IPv4", Type: "8"},
					{Family: "IPv6", Type: "128"},
				},
			}},
		}),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	// The firewall creates only the ICMP FQDN sets. The rule allows
	// only ICMP to its domains, so it is not a catch-all FQDN rule
	// and gets no set that accepts every protocol.
	assert.Equal(t, []string{"terrarium_fqdnicmp4_0", "terrarium_fqdnicmp6_0"}, rec.setNames())

	// terrarium_output should have ICMP ESTABLISHED and set lookup
	// rules, and no ACCEPT for another protocol.
	assertOnlyICMPAccepts(t, rec, "terrarium_output")

	outputRules := rec.rulesForChain("terrarium_output")

	// Count lookup rules that include ICMP type matching (Payload
	// at ICMP offset). ICMP FQDN lookups have matchICMPType +
	// setLookupDst, producing two Payload expressions per rule.
	var icmpLookups int

	for _, r := range outputRules {
		payloadCount := 0
		hasLookup := false

		for _, e := range r.Exprs {
			if _, ok := e.(*expr.Payload); ok {
				payloadCount++
			}

			if _, ok := e.(*expr.Lookup); ok {
				hasLookup = true
			}
		}

		// ICMP FQDN lookup rules have 2 Payload expressions:
		// one for ICMP type matching, one for dst IP set lookup.
		if hasLookup && payloadCount >= 2 {
			icmpLookups++
		}
	}

	// One v4 lookup (IPv4 type 8) and one v6 lookup (IPv6 type 128).
	assert.Equal(t, 2, icmpLookups, "should have ICMP FQDN set lookup rules")
}

func TestApplyRules_PostroutingGuard(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg       *config.Config
		wantChain bool
		wantLog   bool
	}{
		"unrestricted": {
			cfg:       &config.Config{},
			wantChain: true,
		},
		"unrestricted with logging": {
			cfg:       &config.Config{Logging: &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}}},
			wantChain: true,
			wantLog:   true,
		},
		"filtered": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			wantChain: true,
		},
		"filtered with logging": {
			cfg: &config.Config{
				Logging: &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}},
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			wantChain: true,
			wantLog:   true,
		},
		"blocked": {
			cfg:       &config.Config{Egress: egressRules(config.EgressRule{})},
			wantChain: false,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, tt.cfg, testUIDs)
			require.NoError(t, err)

			// Find the postrouting_guard chain.
			var guardChain *nftables.Chain

			for _, c := range rec.chains {
				if c.Name == "postrouting_guard" {
					guardChain = c
					break
				}
			}

			if !tt.wantChain {
				assert.Nil(t, guardChain, "blocked mode should not have postrouting_guard")

				return
			}

			require.NotNil(t, guardChain, "postrouting_guard chain should exist")
			assert.Equal(t, nftables.ChainHookPostrouting, guardChain.Hooknum)
			assert.Equal(t, nftables.ChainPolicyAccept, *guardChain.Policy)

			rules := rec.rulesForChain("postrouting_guard")
			require.NotEmpty(t, rules)

			// Last rule should be DROP with oifname != "lo" and UID match.
			lastRule := rules[len(rules)-1]
			v, _ := ruleVerdict(lastRule)
			assert.Equal(t, expr.VerdictDrop, v)
			assert.True(t, ruleHasMetaKey(lastRule, expr.MetaKeyOIFNAME),
				"DROP rule should match oifname")
			assert.True(t, ruleHasMetaKey(lastRule, expr.MetaKeySKUID),
				"DROP rule should match UID")

			// Verify oifname comparison is CmpOpNeq (not equal to "lo").
			var foundOIFNeq bool

			for _, e := range lastRule.Exprs {
				c, ok := e.(*expr.Cmp)
				if !ok || c.Op != expr.CmpOpNeq {
					continue
				}

				// "lo" padded to IFNAMSIZ (16 bytes).
				if len(c.Data) == 16 && c.Data[0] == 'l' && c.Data[1] == 'o' && c.Data[2] == 0 {
					foundOIFNeq = true
				}
			}

			assert.True(t, foundOIFNeq, "DROP rule must use CmpOpNeq for oifname != lo")

			// LOG rule presence.
			var hasLog bool

			for _, r := range rules {
				if ruleHasLog(r) {
					hasLog = true
				}
			}

			assert.Equal(t, tt.wantLog, hasLog,
				"LOG rule presence should match logging config")

			// ICMP accept rules should exist before the log/drop rules.
			var icmpAccept, icmpv6Accept bool

			for _, r := range rules {
				rv, _ := ruleVerdict(r)
				if rv != expr.VerdictAccept {
					continue
				}

				if ruleMatchesL4Proto(r, 1) { // IPPROTO_ICMP
					icmpAccept = true
				}

				if ruleMatchesL4Proto(r, 58) { // IPPROTO_ICMPV6
					icmpv6Accept = true
				}
			}

			assert.True(t, icmpAccept, "postrouting_guard should accept ICMP")
			assert.True(t, icmpv6Accept, "postrouting_guard should accept ICMPv6")
		})
	}
}

func TestApplyRules_VMMode_Filtered(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.Contains(t, names, "terrarium_output")
	assert.Contains(t, names, "nat_output")

	outputRules := rec.rulesForChain("output")

	// Envoy ACCEPT must appear before the jump to terrarium_output.
	envoyIdx, jumpIdx := -1, -1
	for i, r := range outputRules {
		v, chain := ruleVerdict(r)
		if envoyIdx == -1 && v == expr.VerdictAccept && ruleMatchesUID(r, testVMUIDs.Envoy) {
			envoyIdx = i
		}

		if v == expr.VerdictJump && chain == "terrarium_output" {
			jumpIdx = i
		}
	}

	require.NotEqual(t, -1, envoyIdx, "Envoy ACCEPT must exist")
	require.NotEqual(t, -1, jumpIdx, "terrarium_output jump must exist")
	assert.Less(t, envoyIdx, jumpIdx,
		"Envoy ACCEPT must come before terrarium_output jump")

	// Root DNS accept and CT established must appear before the
	// unconditional jump to terrarium_output, otherwise the jump
	// intercepts root DNS queries and established connections.
	rootDNSIdx, ctEstabIdx := -1, -1
	for i, r := range outputRules {
		if rootDNSIdx == -1 && ruleMatchesUID(r, testVMUIDs.Root) {
			v, _ := ruleVerdict(r)
			if v == expr.VerdictAccept {
				rootDNSIdx = i
			}
		}

		if ctEstabIdx == -1 && ruleHasCtState(r) {
			v, _ := ruleVerdict(r)
			if v == expr.VerdictAccept {
				ctEstabIdx = i
			}
		}
	}

	require.NotEqual(t, -1, rootDNSIdx, "root DNS ACCEPT must exist")
	require.NotEqual(t, -1, ctEstabIdx, "CT established ACCEPT must exist")
	assert.Less(t, rootDNSIdx, jumpIdx,
		"root DNS ACCEPT must come before terrarium_output jump")
	assert.Less(t, ctEstabIdx, jumpIdx,
		"CT established ACCEPT must come before terrarium_output jump")

	// The jump to terrarium_output must NOT have a UID match
	// (all non-Envoy traffic enters the policy chain in VM mode).
	jumpRule := outputRules[jumpIdx]
	assert.False(t, ruleHasMetaKey(jumpRule, expr.MetaKeySKUID),
		"VM mode jump to terrarium_output should not match UID")

	// terrarium_output ends with DROP.
	terrariumRules := rec.rulesForChain("terrarium_output")
	require.NotEmpty(t, terrariumRules)

	v, _ := ruleVerdict(terrariumRules[len(terrariumRules)-1])
	assert.Equal(t, expr.VerdictDrop, v)

	// Rules inside terrarium_output should NOT have UID matching
	// (matchFilteredTraffic returns nil in VM mode).
	for _, r := range terrariumRules {
		assert.False(t, ruleHasMetaKey(r, expr.MetaKeySKUID),
			"VM mode terrarium_output rules should not match UID")
	}
}

func TestApplyRules_VMMode_NATExclusions(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	natRules := rec.rulesForChain("nat_output")
	require.NotEmpty(t, natRules)

	// First two rules should be Envoy and root UID ACCEPTs.
	require.GreaterOrEqual(t, len(natRules), 2)

	v0, _ := ruleVerdict(natRules[0])
	assert.Equal(t, expr.VerdictAccept, v0)
	assert.True(t, ruleMatchesUID(natRules[0], testVMUIDs.Envoy),
		"first NAT rule should accept Envoy UID")

	v1, _ := ruleVerdict(natRules[1])
	assert.Equal(t, expr.VerdictAccept, v1)
	assert.True(t, ruleMatchesUID(natRules[1], testVMUIDs.Root),
		"second NAT rule should accept root UID")

	// REDIRECT rules should NOT have UID matching.
	for _, r := range natRules[2:] {
		if ruleHasRedir(r) {
			assert.False(t, ruleHasMetaKey(r, expr.MetaKeySKUID),
				"VM mode NAT REDIRECT rules should not match UID")
		}
	}
}

func TestApplyRules_VMMode_MangleExclusions(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	mangleRules := rec.rulesForChain("mangle_output")
	require.NotEmpty(t, mangleRules)

	// First two rules should ACCEPT Envoy and root UIDs.
	require.GreaterOrEqual(t, len(mangleRules), 3)

	v0, _ := ruleVerdict(mangleRules[0])
	assert.Equal(t, expr.VerdictAccept, v0)
	assert.True(t, ruleMatchesUID(mangleRules[0], testVMUIDs.Envoy),
		"first mangle rule should accept Envoy UID")

	v1, _ := ruleVerdict(mangleRules[1])
	assert.Equal(t, expr.VerdictAccept, v1)
	assert.True(t, ruleMatchesUID(mangleRules[1], testVMUIDs.Root),
		"second mangle rule should accept root UID")

	// The mark rule should NOT have UID matching.
	markRule := mangleRules[2]
	assert.True(t, ruleHasMark(markRule), "third mangle rule should set mark")
	assert.False(t, ruleHasMetaKey(markRule, expr.MetaKeySKUID),
		"VM mode mark rule should not match UID")
}

func TestApplyRules_VMMode_PostroutingGuard(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	rules := rec.rulesForChain("postrouting_guard")
	require.NotEmpty(t, rules)

	// First two rules should ACCEPT Envoy and root UIDs, plus ICMP/ICMPv6 accepts and drop.
	require.GreaterOrEqual(t, len(rules), 5)

	v0, _ := ruleVerdict(rules[0])
	assert.Equal(t, expr.VerdictAccept, v0)
	assert.True(t, ruleMatchesUID(rules[0], testVMUIDs.Envoy),
		"first postrouting rule should accept Envoy UID")

	v1, _ := ruleVerdict(rules[1])
	assert.Equal(t, expr.VerdictAccept, v1)
	assert.True(t, ruleMatchesUID(rules[1], testVMUIDs.Root),
		"second postrouting rule should accept root UID")

	// DROP rule should use matchHasSocketOwner (MetaKeySKUID with
	// CmpOpGte) so forwarded traffic (no socket) passes through.
	lastRule := rules[len(rules)-1]
	v, _ := ruleVerdict(lastRule)
	assert.Equal(t, expr.VerdictDrop, v)
	assert.True(t, ruleHasMetaKey(lastRule, expr.MetaKeySKUID),
		"VM mode postrouting DROP should use matchHasSocketOwner")

	// Verify CmpOpGte (matchHasSocketOwner) rather than CmpOpEq (matchUID).
	var hasCmpGte bool

	for _, e := range lastRule.Exprs {
		if c, ok := e.(*expr.Cmp); ok && c.Op == expr.CmpOpGte {
			hasCmpGte = true
		}
	}

	assert.True(t, hasCmpGte,
		"VM mode postrouting DROP should use CmpOpGte (matchHasSocketOwner), not CmpOpEq (matchUID)")

	// ICMP accept rules should exist between UID accepts and drop.
	var icmpAccept, icmpv6Accept bool

	for _, r := range rules {
		rv, _ := ruleVerdict(r)
		if rv != expr.VerdictAccept {
			continue
		}

		if ruleMatchesL4Proto(r, 1) { // IPPROTO_ICMP
			icmpAccept = true
		}

		if ruleMatchesL4Proto(r, 58) { // IPPROTO_ICMPV6
			icmpv6Accept = true
		}
	}

	assert.True(t, icmpAccept, "VM mode postrouting_guard should accept ICMP")
	assert.True(t, icmpv6Accept, "VM mode postrouting_guard should accept ICMPv6")
}

func TestApplyRules_VMMode_Unrestricted(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	// NAT chain should have Envoy and root exclusions.
	natRules := rec.rulesForChain("nat_output")
	require.GreaterOrEqual(t, len(natRules), 2)
	assert.True(t, ruleMatchesUID(natRules[0], testVMUIDs.Envoy))
	assert.True(t, ruleMatchesUID(natRules[1], testVMUIDs.Root))

	// REDIRECT rules should not have UID matching.
	for _, r := range natRules[2:] {
		if ruleHasRedir(r) {
			assert.False(t, ruleHasMetaKey(r, expr.MetaKeySKUID),
				"VM mode NAT REDIRECT should not match UID")
		}
	}
}

func TestApplyRules_VMMode_Blocked(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(config.EgressRule{}),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	outputRules := rec.rulesForChain("output")
	require.NotEmpty(t, outputRules)

	// Should have Envoy ACCEPT before terminal DROP.
	var envoyAcceptIdx, dropIdx int

	for i, r := range outputRules {
		v, _ := ruleVerdict(r)
		if v == expr.VerdictAccept && ruleMatchesUID(r, testVMUIDs.Envoy) {
			envoyAcceptIdx = i
		}

		if v == expr.VerdictDrop {
			dropIdx = i
		}
	}

	assert.Less(t, envoyAcceptIdx, dropIdx,
		"Envoy ACCEPT must come before terminal DROP in VM blocked mode")

	// NAT: DNS REDIRECT with Envoy/Root ACCEPT before them.
	natRules := rec.rulesForChain("nat_output")
	require.NotEmpty(t, natRules, "blocked VM mode should have nat_output for DNS REDIRECT")

	// First two rules: Envoy ACCEPT, Root ACCEPT.
	require.GreaterOrEqual(t, len(natRules), 4)

	v, _ := ruleVerdict(natRules[0])
	assert.Equal(t, expr.VerdictAccept, v)
	assert.True(t, ruleMatchesUID(natRules[0], testVMUIDs.Envoy))

	v, _ = ruleVerdict(natRules[1])
	assert.Equal(t, expr.VerdictAccept, v)
	assert.True(t, ruleMatchesUID(natRules[1], testVMUIDs.Root))

	// Remaining rules: DNS REDIRECT (UDP + TCP).
	var vmRedirCount int

	for _, r := range natRules[2:] {
		if ruleHasRedir(r) {
			vmRedirCount++
		}
	}

	assert.Equal(t, 2, vmRedirCount, "should have DNS UDP and DNS TCP REDIRECTs")
}

// ruleIsBareVerdict reports whether a rule holds one verdict and no
// match, so that the verdict applies to every packet that reaches the
// rule.
func ruleIsBareVerdict(r *nftables.Rule) bool {
	if len(r.Exprs) != 1 {
		return false
	}

	_, ok := r.Exprs[0].(*expr.Verdict)

	return ok
}

// policyModeCase holds one policy and the UIDs of one mode.
type policyModeCase struct {
	cfg  *config.Config
	uids firewall.UIDs
}

// policyModeCases returns one case for each pair of a policy
// (unrestricted, blocked, filtered) and a mode (container, VM). Each
// call builds new configs, so that parallel tests do not share one.
func policyModeCases() map[string]policyModeCase {
	filtered := func() *config.Config {
		return &config.Config{
			Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				},
			),
		}
	}
	blocked := func() *config.Config {
		return &config.Config{Egress: egressRules(config.EgressRule{})}
	}

	return map[string]policyModeCase{
		"container unrestricted": {cfg: &config.Config{}, uids: testUIDs},
		"container blocked":      {cfg: blocked(), uids: testUIDs},
		"container filtered":     {cfg: filtered(), uids: testUIDs},
		"vm unrestricted":        {cfg: &config.Config{}, uids: testVMUIDs},
		"vm blocked":             {cfg: blocked(), uids: testVMUIDs},
		"vm filtered":            {cfg: filtered(), uids: testVMUIDs},
	}
}

// ruleMatchesICMPType reports whether a rule compares the ICMP type
// field with the given type.
func ruleMatchesICMPType(r *nftables.Rule, icmpType byte) bool {
	for i, e := range r.Exprs {
		p, ok := e.(*expr.Payload)
		if !ok || p.Base != expr.PayloadBaseTransportHeader || p.Offset != 0 || p.Len != 1 {
			continue
		}

		if i+1 >= len(r.Exprs) {
			continue
		}

		c, ok := r.Exprs[i+1].(*expr.Cmp)
		if ok && c.Op == expr.CmpOpEq && bytes.Equal(c.Data, []byte{icmpType}) {
			return true
		}
	}

	return false
}

func TestApplyRules_KernelICMPv6Jump(t *testing.T) {
	t.Parallel()

	// The ICMPv6 types that the kernel_icmpv6 chain accepts. The
	// first three are the router solicitation, the neighbor
	// solicitation, and the neighbor advertisement. The last three
	// are the MLDv1 listener report, the MLDv1 listener done message,
	// and the MLDv2 listener report.
	kernelICMPv6Types := []byte{133, 135, 136, 131, 132, 143}

	for name, tc := range policyModeCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, tc.cfg, tc.uids)
			require.NoError(t, err)

			rules := rec.rulesForChain("output")

			// The first rule without a match is the terminal verdict
			// of the chain, or the jump that sends every packet into
			// policy evaluation. No later rule sees a packet.
			terminal := slices.IndexFunc(rules, ruleIsBareVerdict)
			require.NotEqual(t, -1, terminal, "output chain must end in a rule without a match")

			// The rule matches no UID and no CT state. The kernel
			// sends its neighbor discovery and MLD messages without
			// a socket owner, and conntrack does not track them.
			want := []expr.Any{
				// meta nfproto ipv6
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV6}},
				// meta l4proto icmpv6
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_ICMPV6}},
				// jump kernel_icmpv6
				&expr.Verdict{Kind: expr.VerdictJump, Chain: "kernel_icmpv6"},
			}

			idx := slices.IndexFunc(rules, func(r *nftables.Rule) bool {
				return assert.ObjectsAreEqual(want, r.Exprs)
			})
			require.NotEqual(t, -1, idx, "output chain must send ICMPv6 through kernel_icmpv6")
			assert.Less(t, idx, terminal,
				"jump to kernel_icmpv6 must come before the rule that ends the chain")

			// Only the kernel_icmpv6 chain accepts these types, so
			// that the output chain accepts none of them from a
			// process with a raw socket.
			for _, icmpType := range kernelICMPv6Types {
				for i, r := range rules[:terminal] {
					assert.False(t, ruleMatchesICMPType(r, icmpType),
						"output rule %d must not match ICMPv6 type %d", i, icmpType)
				}
			}
		})
	}
}

func TestApplyRules_KernelICMPv6Chain(t *testing.T) {
	t.Parallel()

	// nfproto returns "meta nfproto ipv6".
	nfproto := func() []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV6}},
		}
	}

	// hopLimit returns "ip6 hoplimit <limit>".
	hopLimit := func(limit byte) []expr.Any {
		return []expr.Any{
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseNetworkHeader,
				Offset:       7,
				Len:          1,
			},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{limit}},
		}
	}

	// acceptType returns the match of the ICMPv6 protocol and of the
	// given ICMPv6 type, and the accept verdict.
	acceptType := func(icmpType byte) []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_ICMPV6}},
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseTransportHeader,
				Offset:       0,
				Len:          1,
			},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{icmpType}},
			&expr.Verdict{Kind: expr.VerdictAccept},
		}
	}

	// multicast returns "ip6 daddr ff00::/8" without its nfproto
	// match.
	multicast := func() []expr.Any {
		return []expr.Any{
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseNetworkHeader,
				Offset:       24,
				Len:          16,
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            16,
				Mask:           append([]byte{0xff}, make([]byte, 15)...),
				Xor:            make([]byte, 16),
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     append([]byte{0xff}, make([]byte, 15)...),
			},
		}
	}

	want := [][]expr.Any{
		// A packet with a socket owner comes from a process. The
		// chain returns it first, so that no accept rule sees it.
		// The load of meta skuid ends the rule for a packet without
		// a socket owner, such as a packet that the kernel sends.
		{
			&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
			&expr.Cmp{Op: expr.CmpOpGte, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Verdict{Kind: expr.VerdictReturn},
		},
	}

	// Router solicitation, neighbor solicitation, and neighbor
	// advertisement, with the hop limit of neighbor discovery.
	for _, icmpType := range []byte{133, 135, 136} {
		want = append(want, slices.Concat(nfproto(), hopLimit(255), acceptType(icmpType)))
	}

	// MLDv1 listener report, MLDv1 listener done, and MLDv2 listener
	// report to a multicast destination, with the hop limit of MLD.
	for _, icmpType := range []byte{131, 132, 143} {
		want = append(want, slices.Concat(nfproto(), multicast(), hopLimit(1), acceptType(icmpType)))
	}

	for name, tc := range policyModeCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, tc.cfg, tc.uids)
			require.NoError(t, err)

			var got [][]expr.Any

			for _, r := range rec.rulesForChain("kernel_icmpv6") {
				got = append(got, r.Exprs)
			}

			assert.Equal(t, want, got)
		})
	}
}

func TestApplyRules_ExcludeUIDs(t *testing.T) {
	t.Parallel()

	const dnsmasqUID uint32 = 997

	tests := map[string]struct {
		uids firewall.UIDs
		cfg  *config.Config
	}{
		"container_unrestricted": {
			uids: firewall.UIDs{
				Terrarium:   1000,
				Envoy:       999,
				Root:        0,
				ExcludeUIDs: []uint32{dnsmasqUID},
			},
			cfg: &config.Config{},
		},
		"container_blocked": {
			uids: firewall.UIDs{
				Terrarium:   1000,
				Envoy:       999,
				Root:        0,
				ExcludeUIDs: []uint32{dnsmasqUID},
			},
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{}),
			},
		},
		"vm_unrestricted": {
			uids: firewall.UIDs{
				Envoy:       999,
				Root:        0,
				VMMode:      true,
				ExcludeUIDs: []uint32{dnsmasqUID},
			},
			cfg: &config.Config{},
		},
		"vm_blocked": {
			uids: firewall.UIDs{
				Envoy:       999,
				Root:        0,
				VMMode:      true,
				ExcludeUIDs: []uint32{dnsmasqUID},
			},
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{}),
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, tc.cfg, tc.uids)
			require.NoError(t, err)

			natRules := rec.rulesForChain("nat_output")
			require.NotEmpty(t, natRules)

			// Find the first excluded-UID ACCEPT and first DNS REDIRECT.
			firstExcludeAccept := -1
			firstDNSRedir := -1

			for i, r := range natRules {
				if firstExcludeAccept == -1 &&
					ruleMatchesUID(r, dnsmasqUID) &&
					ruleHasDstPort(r, 53) {
					v, _ := ruleVerdict(r)
					if v == expr.VerdictAccept {
						firstExcludeAccept = i
					}
				}

				if firstDNSRedir == -1 &&
					ruleHasRedir(r) &&
					ruleHasDstPort(r, 53) {
					firstDNSRedir = i
				}
			}

			require.NotEqual(t, -1, firstExcludeAccept,
				"should have ACCEPT rule for excluded UID on port 53")
			require.NotEqual(t, -1, firstDNSRedir,
				"should have DNS REDIRECT rule")
			assert.Less(t, firstExcludeAccept, firstDNSRedir,
				"excluded UID ACCEPT must come before DNS REDIRECT")

			// Both UDP and TCP should have ACCEPT rules for the
			// excluded UID.
			var excludeAcceptCount int

			for _, r := range natRules {
				if ruleMatchesUID(r, dnsmasqUID) && ruleHasDstPort(r, 53) {
					v, _ := ruleVerdict(r)
					if v == expr.VerdictAccept {
						excludeAcceptCount++
					}
				}
			}

			assert.Equal(t, 2, excludeAcceptCount,
				"should have ACCEPT rules for excluded UID on both UDP and TCP port 53")

			// The filter output chain must also allow excluded UID DNS
			// so their queries to external upstream resolvers are not
			// dropped by the chain policy.
			outputRules := rec.rulesForChain("output")
			require.NotEmpty(t, outputRules)

			var filterAcceptCount int

			for _, r := range outputRules {
				if ruleMatchesUID(r, dnsmasqUID) && ruleHasDstPort(r, 53) {
					v, _ := ruleVerdict(r)
					if v == expr.VerdictAccept {
						filterAcceptCount++
					}
				}
			}

			assert.Equal(t, 2, filterAcceptCount,
				"should have filter output ACCEPT rules for excluded UID on both UDP and TCP port 53")

			// VM mode (non-blocked): the postrouting_guard must also
			// allow excluded UID DNS so upstream queries can egress on
			// non-loopback. Blocked mode has no postrouting_guard since
			// the output chain drops all traffic.
			pgRules := rec.rulesForChain("postrouting_guard")
			if tc.uids.VMMode && len(pgRules) > 0 {
				var pgAcceptCount int

				for _, r := range pgRules {
					if ruleMatchesUID(r, dnsmasqUID) && ruleHasDstPort(r, 53) {
						v, _ := ruleVerdict(r)
						if v == expr.VerdictAccept {
							pgAcceptCount++
						}
					}
				}

				assert.Equal(t, 2, pgAcceptCount,
					"should have postrouting_guard ACCEPT rules for excluded UID on both UDP and TCP port 53")
			}
		})
	}
}

func TestApplyRules_VMMode_NATPreRouting(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.Contains(t, names, "nat_prerouting")

	rules := rec.rulesForChain("nat_prerouting")
	require.NotEmpty(t, rules)

	// Should have DNS DNAT for UDP and TCP port 53. Forwarded IPv4
	// TCP to the ports of Envoy uses DNAT in this chain as well. The
	// DNS DNAT rules match every destination address, so they also
	// catch the queries to bridge-local resolvers, such as BuildKit
	// on the CNI gateway.
	var dnsDNATCount int

	for _, r := range rules {
		if ruleHasNAT(r) && ruleHasDstPort(r, 53) {
			dnsDNATCount++
		}
	}

	assert.Equal(t, 2, dnsDNATCount, "should have DNS DNAT for UDP and TCP")

	// Bridge-local DNAT for resolved ports (port 443 in this config).
	var bridgeLocalDNATCount int

	for _, r := range rules {
		if ruleHasNAT(r) && !ruleHasDstPort(r, 53) {
			bridgeLocalDNATCount++
		}
	}

	assert.Equal(t, 1, bridgeLocalDNATCount,
		"should have bridge-local DNAT for resolved port 443")
}

func TestApplyRules_VMMode_NATPreRouting_Unrestricted(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.Contains(t, names, "nat_prerouting")

	rules := rec.rulesForChain("nat_prerouting")
	require.NotEmpty(t, rules)

	// Should have DNS DNAT for UDP + TCP (2) plus bridge-local DNAT
	// for ports 80 and 443 (2) = 4 total.
	var natCount int

	for _, r := range rules {
		if ruleHasNAT(r) {
			natCount++
		}
	}

	assert.Equal(t, 4, natCount,
		"should have DNAT for DNS (UDP+TCP) and bridge-local (80+443)")
}

func TestApplyRules_VMMode_NATPreRouting_TCPForwards(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
		TCPForwards: []config.TCPForward{
			{Port: 22, Host: "github.com"},
		},
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	rules := rec.rulesForChain("nat_prerouting")
	require.NotEmpty(t, rules)

	// 2 DNS (UDP+TCP) + 1 resolved port (443) + 1 TCPForward (22) = 4.
	var natCount int

	for _, r := range rules {
		if ruleHasNAT(r) {
			natCount++
		}
	}

	assert.Equal(t, 4, natCount,
		"should have DNAT for DNS, resolved port, and TCPForward")

	// Verify the TCPForward port is present.
	var hasTCPForwardPort bool

	for _, r := range rules {
		if ruleHasNAT(r) && ruleHasDstPort(r, 22) {
			hasTCPForwardPort = true
		}
	}

	assert.True(t, hasTCPForwardPort,
		"should have bridge-local DNAT for TCPForward port 22")
}

// ruleMatchesNotLocalDst reports whether a rule matches only packets
// to a destination address that the host does not own.
func ruleMatchesNotLocalDst(r *nftables.Rule) bool {
	for i, e := range r.Exprs {
		f, ok := e.(*expr.Fib)
		if !ok || !f.FlagDADDR || !f.ResultADDRTYPE || i+1 >= len(r.Exprs) {
			continue
		}

		c, ok := r.Exprs[i+1].(*expr.Cmp)
		if ok && c.Op == expr.CmpOpNeq && c.Register == f.Register &&
			bytes.Equal(c.Data, binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)) {
			return true
		}
	}

	return false
}

// ruleDstCIDR returns the CIDR that a rule matches the destination
// address against, or the empty string for a rule without that match.
func ruleDstCIDR(r *nftables.Rule) string {
	for i, e := range r.Exprs {
		p, ok := e.(*expr.Payload)
		if !ok || p.Base != expr.PayloadBaseNetworkHeader || i+2 >= len(r.Exprs) {
			continue
		}

		if (p.Offset != 16 || p.Len != 4) && (p.Offset != 24 || p.Len != 16) {
			continue
		}

		b, ok := r.Exprs[i+1].(*expr.Bitwise)
		if !ok {
			continue
		}

		if c, ok := r.Exprs[i+2].(*expr.Cmp); ok && c.Op == expr.CmpOpEq {
			return (&net.IPNet{IP: c.Data, Mask: b.Mask}).String()
		}
	}

	return ""
}

// denyCIDRNATRuleDesc describes rule i of a per-rule deny CIDR chain
// of a NAT chain. The description holds the verdict of the rule, its
// destination CIDR, and its destination port when the rule matches
// one. A verdict other than ACCEPT and RETURN fails the test.
func denyCIDRNATRuleDesc(t *testing.T, chain string, i int, r *nftables.Rule) string {
	t.Helper()

	verdict, _ := ruleVerdict(r)

	var kind string

	switch verdict {
	case expr.VerdictAccept:
		kind = "accept"
	case expr.VerdictReturn:
		kind = "return"
	default:
		require.Failf(t, "unexpected verdict", "%s: rule %d has verdict %v", chain, i, verdict)
	}

	desc := kind + " " + ruleDstCIDR(r)
	if ports := ruleDstPorts(r); ports != "" {
		desc += " " + ports
	}

	return desc
}

func TestApplyRules_DenyCIDR_SkipsNAT(t *testing.T) {
	t.Parallel()

	const (
		chainPrefix    = "deny_cidr_nat_"
		preChainPrefix = "deny_cidr_nat_pre_"
	)

	tcp443 := []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}}

	// The rules that open each chain. They send TCP to a loopback
	// address back to nat_output, where a REDIRECT rule matches it.
	loopback := []string{"return 127.0.0.0/8", "return ::1/128"}

	tests := map[string]struct {
		deny []config.EgressDenyRule
		// want holds the rules of each deny_cidr_nat_N chain that
		// follow the RETURN rules for loopback, in chain order and in
		// rule order. Each rule is its verdict, its destination CIDR,
		// and its destination port when it matches one.
		want [][]string
	}{
		"every IPv4 address": {
			deny: []config.EgressDenyRule{{ToCIDR: []string{"0.0.0.0/0"}}},
			want: [][]string{{"accept 0.0.0.0/0"}},
		},
		"every IPv6 address": {
			deny: []config.EgressDenyRule{{ToCIDR: []string{"::/0"}}},
			want: [][]string{{"accept ::/0"}},
		},
		"loopback CIDRs": {
			deny: []config.EgressDenyRule{{ToCIDR: []string{"127.0.0.0/8", "::1/128"}}},
			want: [][]string{{"accept 127.0.0.0/8", "accept ::1/128"}},
		},
		"CIDR that does not cover loopback": {
			deny: []config.EgressDenyRule{{ToCIDR: []string{"10.99.0.0/24"}}},
			want: [][]string{{"accept 10.99.0.0/24"}},
		},
		"CIDR with except": {
			deny: []config.EgressDenyRule{{
				ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0", Except: []string{"10.0.0.0/8"}}},
			}},
			want: [][]string{{"return 10.0.0.0/8", "accept 0.0.0.0/0"}},
		},
		"CIDR with a TCP port": {
			deny: []config.EgressDenyRule{{ToCIDR: []string{"0.0.0.0/0"}, ToPorts: tcp443}},
			want: [][]string{{"accept 0.0.0.0/0 443"}},
		},
		"two rules": {
			deny: []config.EgressDenyRule{
				{ToCIDR: []string{"0.0.0.0/0"}},
				{ToCIDR: []string{"::/0"}},
			},
			want: [][]string{{"accept 0.0.0.0/0"}, {"accept ::/0"}},
		},
		"port-only rule": {
			deny: []config.EgressDenyRule{{ToPorts: tcp443}},
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	for name, tc := range tests {
		for modeName, uids := range modes {
			t.Run(name+"/"+modeName, func(t *testing.T) {
				t.Parallel()

				cfg := &config.Config{
					Egress: egressRules(config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
						ToPorts: tcp443,
					}),
					EgressDeny: &tc.deny,
				}

				rec := &ruleRecorder{}

				err := firewall.ApplyRules(t.Context(), rec, cfg, uids)
				require.NoError(t, err)

				// The rules of each chain.
				var (
					got        [][]string
					wantChains []string
				)

				for _, chain := range rec.chainNames() {
					if !strings.HasPrefix(chain, chainPrefix) || strings.HasPrefix(chain, preChainPrefix) {
						continue
					}

					wantChains = append(wantChains, chainPrefix+strconv.Itoa(len(wantChains)))

					var rules []string

					for i, r := range rec.rulesForChain(chain) {
						assert.False(t, ruleHasLog(r), "%s: rule %d must not log", chain, i)

						rules = append(rules, denyCIDRNATRuleDesc(t, chain, i, r))
					}

					require.GreaterOrEqual(t, len(rules), len(loopback),
						"%s must open with the RETURN rules for loopback", chain)
					assert.Equal(t, loopback, rules[:len(loopback)],
						"%s must open with the RETURN rules for loopback", chain)

					got = append(got, rules[len(loopback):])
				}

				assert.Equal(t, tc.want, got,
					"rules of the %sN chains after the RETURN rules for loopback", chainPrefix)

				// nat_output jumps to each chain before the rules
				// that send TCP to Envoy.
				rules := rec.rulesForChain("nat_output")

				firstToEnvoy := slices.IndexFunc(rules, natSendsTCPToEnvoy)
				require.NotEqual(t, -1, firstToEnvoy, "nat_output must send TCP to Envoy")

				var jumps []string

				for i, r := range rules {
					verdict, target := ruleVerdict(r)
					if verdict != expr.VerdictJump || !strings.HasPrefix(target, chainPrefix) {
						continue
					}

					jumps = append(jumps, target)

					assert.Less(t, i, firstToEnvoy,
						"jump to %s must precede the rules that send TCP to Envoy", target)
				}

				assert.Equal(t, wantChains, jumps, "jumps of nat_output to the %sN chains", chainPrefix)
			})
		}
	}
}

// ruleRedirPort returns the port of the REDIRECT of a rule, and false
// for a rule without a REDIRECT.
func ruleRedirPort(r *nftables.Rule) (int, bool) {
	for _, e := range r.Exprs {
		redir, ok := e.(*expr.Redir)
		if !ok {
			continue
		}

		for _, e := range r.Exprs {
			imm, ok := e.(*expr.Immediate)
			if ok && imm.Register == redir.RegisterProtoMin && len(imm.Data) == 2 {
				return int(binaryutil.BigEndian.Uint16(imm.Data)), true
			}
		}
	}

	return 0, false
}

// ruleLookupSet returns the name of the set that a rule looks up, or
// the empty string for a rule without a set lookup.
func ruleLookupSet(r *nftables.Rule) string {
	for _, e := range r.Exprs {
		if l, ok := e.(*expr.Lookup); ok {
			return l.SetName
		}
	}

	return ""
}

// localDstReturn returns the expressions of the rule "fib daddr type
// local return". The rule returns each packet to an address of the
// host to the calling chain.
func localDstReturn() []expr.Any {
	return []expr.Any{
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL),
		},
		&expr.Verdict{Kind: expr.VerdictReturn},
	}
}

// cidrNATRuleDesc describes rule i of a per-rule CIDR chain of the
// NAT output chain. The description holds the action of the rule, its
// destination CIDR, and its destination port when the rule matches
// one. The action is "redirect" for a REDIRECT to the CIDR catch-all
// listener and "return" for a RETURN. Every other rule fails the
// test.
func cidrNATRuleDesc(t *testing.T, chain string, i int, r *nftables.Rule) string {
	t.Helper()

	var kind string

	port, redirects := ruleRedirPort(r)
	verdict, _ := ruleVerdict(r)

	switch {
	case redirects:
		require.Equal(t, config.CIDRCatchAllPort, port,
			"%s: rule %d must REDIRECT to the CIDR catch-all listener", chain, i)

		kind = "redirect"

	case verdict == expr.VerdictReturn:
		kind = "return"
	default:
		require.Failf(t, "unexpected rule", "%s: rule %d has verdict %v and no REDIRECT", chain, i, verdict)
	}

	desc := kind + " " + ruleDstCIDR(r)
	if ports := ruleDstPorts(r); ports != "" {
		desc += " " + ports
	}

	return desc
}

func TestApplyRules_CIDR_NATRedirect(t *testing.T) {
	t.Parallel()

	const (
		chainPrefix    = "cidr_nat_"
		preChainPrefix = "cidr_nat_pre_"
	)

	tcp := func(port string, endPort int) []config.PortRule {
		return []config.PortRule{{Ports: []config.Port{{Port: port, EndPort: endPort, Protocol: "TCP"}}}}
	}

	tests := map[string]struct {
		// egress returns the egress rules of the policy. Validate
		// changes the rules in place, so each subtest gets its own
		// rules.
		egress func() []config.EgressRule
		// want holds the rules of each cidr_nat_N chain that follow
		// the RETURN rule for the addresses of the host, in rule
		// order. Each rule is its action, its destination CIDR, and
		// its destination port when it matches one. A policy that
		// must not create a chain has no entry.
		want map[string][]string
	}{
		"CIDR without ports": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToCIDR: []string{"10.0.0.0/8"}}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 10.0.0.0/8"}},
		},
		"every IPv4 address": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToCIDR: []string{"0.0.0.0/0"}}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 0.0.0.0/0"}},
		},
		"every IPv6 address": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToCIDR: []string{"::/0"}}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect ::/0"}},
		},
		"loopback CIDRs": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToCIDR: []string{"127.0.0.0/8", "::1/128"}}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 127.0.0.0/8", "redirect ::1/128"}},
		},
		"world entity": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToEntities: []string{"world"}}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 0.0.0.0/0", "redirect ::/0"}},
		},
		"CIDR with except": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0", Except: []string{"10.0.0.0/8"}}},
				}}
			},
			want: map[string][]string{"cidr_nat_0": {"return 10.0.0.0/8", "redirect 0.0.0.0/0"}},
		},
		"CIDR with a TCP port": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToCIDR: []string{"0.0.0.0/0"}, ToPorts: tcp("8080", 0)}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 0.0.0.0/0 8080"}},
		},
		"CIDR with a TCP port range": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToCIDR: []string{"0.0.0.0/0"}, ToPorts: tcp("8000", 8100)}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 0.0.0.0/0 8000-8100"}},
		},
		"two rules": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{
					{ToCIDR: []string{"0.0.0.0/0"}},
					{ToCIDRSet: []config.CIDRRule{{CIDR: "172.16.0.0/12", Except: []string{"172.16.1.0/24"}}}},
				}
			},
			want: map[string][]string{
				"cidr_nat_0": {"redirect 0.0.0.0/0"},
				"cidr_nat_1": {"return 172.16.1.0/24", "redirect 172.16.0.0/12"},
			},
		},
		"CIDR with a UDP port": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR:  []string{"0.0.0.0/0"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "5000", Protocol: "UDP"}}}},
				}}
			},
			want: map[string][]string{},
		},
		"CIDR with port 0 for TCP": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{ToCIDR: []string{"0.0.0.0/0"}, ToPorts: tcp("0", 0)}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 0.0.0.0/0"}},
		},
		"CIDR with port 0 for TCP and except": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0", Except: []string{"10.0.0.0/8"}}},
					ToPorts:   tcp("0", 0),
				}}
			},
			want: map[string][]string{"cidr_nat_0": {"return 10.0.0.0/8", "redirect 0.0.0.0/0"}},
		},
		"CIDR with port 0 without a protocol": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR:  []string{"0.0.0.0/0"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 0.0.0.0/0"}},
		},
		"CIDR with port 0 for UDP": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR:  []string{"0.0.0.0/0"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
				}}
			},
			want: map[string][]string{},
		},
		"CIDR with port 0 for UDP beside a TCP port": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR: []string{"0.0.0.0/0"},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "0", Protocol: "UDP"},
						{Port: "8080", Protocol: "TCP"},
					}}},
				}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 0.0.0.0/0 8080"}},
		},
		"CIDR with serverNames": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR: []string{"0.0.0.0/0"},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"example.com"},
					}},
				}}
			},
			want: map[string][]string{},
		},
		"CIDR with serverNames beside an entry for another port": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR: []string{"0.0.0.0/0"},
					ToPorts: []config.PortRule{
						{
							Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
							ServerNames: []string{"example.com"},
						},
						{Ports: []config.Port{{Port: "22", Protocol: "TCP"}}},
					},
				}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 0.0.0.0/0 22"}},
		},
		"CIDR with serverNames beside an entry without them for the same port": {
			egress: func() []config.EgressRule {
				return []config.EgressRule{{
					ToCIDR: []string{"0.0.0.0/0"},
					ToPorts: []config.PortRule{
						{
							Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
							ServerNames: []string{"example.com"},
						},
						{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}},
					},
				}}
			},
			want: map[string][]string{"cidr_nat_0": {"redirect 0.0.0.0/0 443"}},
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	for name, tc := range tests {
		for modeName, uids := range modes {
			t.Run(name+"/"+modeName, func(t *testing.T) {
				t.Parallel()

				egress := tc.egress()
				cfg := &config.Config{Egress: &egress}

				// Validate expands toEntities into CIDRs.
				require.NoError(t, cfg.Validate(t.Context()))

				rec := &ruleRecorder{}

				err := firewall.ApplyRules(t.Context(), rec, cfg, uids)
				require.NoError(t, err)

				got := map[string][]string{}

				for _, chain := range rec.chainNames() {
					if !strings.HasPrefix(chain, chainPrefix) || strings.HasPrefix(chain, preChainPrefix) {
						continue
					}

					rules := rec.rulesForChain(chain)

					// The chain opens with "fib daddr type local
					// return". So a CIDR that covers an address of
					// the host does not open a path through Envoy to
					// an Envoy listener or to another local service.
					require.NotEmpty(t, rules, "%s must hold rules", chain)
					assert.Equal(t, localDstReturn(), rules[0].Exprs,
						"%s: rule 0 must RETURN TCP to an address of the host", chain)

					got[chain] = []string{}

					for i, r := range rules[1:] {
						assert.True(t, ruleMatchesL4Proto(r, unix.IPPROTO_TCP),
							"%s: rule %d must match TCP", chain, 1+i)
						assert.False(t, ruleHasLog(r), "%s: rule %d must not log", chain, 1+i)

						if uids.VMMode {
							assert.False(t, ruleHasMetaKey(r, expr.MetaKeySKUID),
								"%s: rule %d must match every UID", chain, 1+i)
						} else {
							assert.True(t, ruleMatchesUID(r, uids.Terrarium),
								"%s: rule %d must match the Terrarium UID", chain, 1+i)
						}

						got[chain] = append(got[chain], cidrNATRuleDesc(t, chain, 1+i, r))
					}
				}

				assert.Equal(t, tc.want, got,
					"rules of the %sN chains after the RETURN rule for the addresses of the host", chainPrefix)

				// nat_output jumps to each chain. Its last rule
				// REDIRECTs the TCP that the chains return to the
				// catch-all listener, which rejects it.
				natRules := rec.rulesForChain("nat_output")
				require.NotEmpty(t, natRules)

				var jumps []string

				for _, r := range natRules[:len(natRules)-1] {
					if verdict, target := ruleVerdict(r); verdict == expr.VerdictJump &&
						strings.HasPrefix(target, chainPrefix) {
						jumps = append(jumps, target)
					}
				}

				assert.ElementsMatch(t, slices.Collect(maps.Keys(tc.want)), jumps,
					"jumps of nat_output to the %sN chains", chainPrefix)

				last := natRules[len(natRules)-1]

				port, ok := ruleRedirPort(last)
				require.True(t, ok, "the last rule of nat_output must REDIRECT")
				assert.Equal(t, config.CatchAllProxyPort, port,
					"the last rule of nat_output must REDIRECT to the catch-all listener")
				assert.True(t, ruleMatchesL4Proto(last, unix.IPPROTO_TCP),
					"the last rule of nat_output must match TCP")
				assert.Empty(t, ruleDstCIDR(last), "the last rule of nat_output must match every address")
				assert.Empty(t, ruleDstPorts(last), "the last rule of nat_output must match every port")
			})
		}
	}
}

// ruleL4ProtoDesc names the transport protocol that a rule matches.
// The name is "any" for a rule without a protocol match, and "other"
// for a rule that matches a protocol other than TCP and UDP.
func ruleL4ProtoDesc(r *nftables.Rule) string {
	switch {
	case !ruleHasMetaKey(r, expr.MetaKeyL4PROTO):
		return "any"
	case ruleMatchesL4Proto(r, unix.IPPROTO_TCP):
		return "TCP"
	case ruleMatchesL4Proto(r, unix.IPPROTO_UDP):
		return "UDP"
	default:
		return "other"
	}
}

// cidrFilterRuleDesc describes rule i of a per-rule CIDR chain of the
// filter. The description holds the verdict of the rule, the
// transport protocol that it matches, and its destination CIDR. It
// also holds the destination port when the rule matches one. See
// [ruleL4ProtoDesc] for the protocol. A verdict other than ACCEPT and
// RETURN fails the test.
func cidrFilterRuleDesc(t *testing.T, chain string, i int, r *nftables.Rule) string {
	t.Helper()

	verdict, _ := ruleVerdict(r)

	var kind string

	switch verdict {
	case expr.VerdictAccept:
		kind = "accept"
	case expr.VerdictReturn:
		kind = "return"
	default:
		require.Failf(t, "unexpected verdict", "%s: rule %d has verdict %v", chain, i, verdict)
	}

	desc := kind + " " + ruleL4ProtoDesc(r) + " " + ruleDstCIDR(r)
	if ports := ruleDstPorts(r); ports != "" {
		desc += " " + ports
	}

	return desc
}

func TestApplyRules_CIDR_FilterProtocols(t *testing.T) {
	t.Parallel()

	const (
		chainPrefix    = "cidr_"
		natChainPrefix = "cidr_nat_"
		cidr           = "192.0.2.0/24"
	)

	toCIDR := func(toPorts ...config.PortRule) config.EgressRule {
		return config.EgressRule{ToCIDR: []string{cidr}, ToPorts: toPorts}
	}

	ports := func(ports ...config.Port) config.PortRule {
		return config.PortRule{Ports: ports}
	}

	sni := func(ports ...config.Port) config.PortRule {
		return config.PortRule{Ports: ports, ServerNames: []string{"db.example.com"}}
	}

	http := func(ports ...config.Port) config.PortRule {
		return config.PortRule{
			Ports: ports,
			Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
		}
	}

	tests := map[string]struct {
		egress []config.EgressRule
		// want holds the rules of each cidr_N chain of the filter,
		// in rule order. See cidrFilterRuleDesc.
		want map[string][]string
	}{
		"rule without toPorts": {
			egress: []config.EgressRule{toCIDR()},
			want:   map[string][]string{"cidr_0": {"accept any " + cidr}},
		},
		"toPorts entry without ports": {
			egress: []config.EgressRule{toCIDR(config.PortRule{})},
			want:   map[string][]string{"cidr_0": {"accept any " + cidr}},
		},
		"TCP port": {
			egress: []config.EgressRule{toCIDR(ports(config.Port{Port: "8080", Protocol: "TCP"}))},
			want:   map[string][]string{"cidr_0": {"accept TCP " + cidr + " 8080"}},
		},
		"wildcard TCP port": {
			egress: []config.EgressRule{toCIDR(ports(config.Port{Port: "0", Protocol: "TCP"}))},
			want:   map[string][]string{"cidr_0": {"accept TCP " + cidr}},
		},
		"wildcard UDP port": {
			egress: []config.EgressRule{toCIDR(ports(config.Port{Port: "0", Protocol: "UDP"}))},
			want:   map[string][]string{"cidr_0": {"accept UDP " + cidr}},
		},
		"wildcard ANY port": {
			egress: []config.EgressRule{toCIDR(ports(config.Port{Port: "0", Protocol: "ANY"}))},
			want:   map[string][]string{"cidr_0": {"accept TCP " + cidr, "accept UDP " + cidr}},
		},
		"wildcard port without a protocol": {
			egress: []config.EgressRule{toCIDR(ports(config.Port{Port: "0"}))},
			want:   map[string][]string{"cidr_0": {"accept TCP " + cidr, "accept UDP " + cidr}},
		},
		"wildcard TCP port beside a UDP port": {
			egress: []config.EgressRule{toCIDR(ports(
				config.Port{Port: "53", Protocol: "UDP"},
				config.Port{Port: "0", Protocol: "TCP"},
			))},
			want: map[string][]string{"cidr_0": {"accept TCP " + cidr, "accept UDP " + cidr + " 53"}},
		},
		"wildcard TCP port before an entry without ports": {
			egress: []config.EgressRule{toCIDR(
				ports(config.Port{Port: "0", Protocol: "TCP"}),
				config.PortRule{},
			)},
			want: map[string][]string{"cidr_0": {"accept any " + cidr}},
		},
		"wildcard TCP port with except": {
			egress: []config.EgressRule{{
				ToCIDRSet: []config.CIDRRule{{CIDR: cidr, Except: []string{"192.0.2.128/25"}}},
				ToPorts:   []config.PortRule{ports(config.Port{Port: "0", Protocol: "TCP"})},
			}},
			want: map[string][]string{"cidr_0": {"return TCP 192.0.2.128/25", "accept TCP " + cidr}},
		},
		"wildcard TCP port to an IPv6 CIDR": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"2001:db8::/32"},
				ToPorts: []config.PortRule{ports(config.Port{Port: "0", Protocol: "TCP"})},
			}},
			want: map[string][]string{"cidr_0": {"accept TCP 2001:db8::/32"}},
		},
		// Envoy checks the server name of the TCP of an entry with
		// serverNames, so the chain accepts only the traffic of the
		// other entries. A rule without another entry has no chain.
		"entry with serverNames": {
			egress: []config.EgressRule{toCIDR(sni(config.Port{Port: "443", Protocol: "TCP"}))},
			want:   map[string][]string{},
		},
		"entry with serverNames for the wildcard TCP port": {
			egress: []config.EgressRule{toCIDR(sni(config.Port{Port: "0", Protocol: "TCP"}))},
			want:   map[string][]string{},
		},
		"entry with serverNames and without ports": {
			egress: []config.EgressRule{toCIDR(sni())},
			want:   map[string][]string{},
		},
		"entry with serverNames beside an entry for another port": {
			egress: []config.EgressRule{toCIDR(
				sni(config.Port{Port: "443", Protocol: "TCP"}),
				ports(config.Port{Port: "22", Protocol: "TCP"}),
			)},
			want: map[string][]string{"cidr_0": {"accept TCP " + cidr + " 22"}},
		},
		"entry with serverNames beside an entry without them for the same port": {
			egress: []config.EgressRule{toCIDR(
				sni(config.Port{Port: "443", Protocol: "TCP"}),
				ports(config.Port{Port: "443", Protocol: "TCP"}),
			)},
			want: map[string][]string{"cidr_0": {"accept TCP " + cidr + " 443"}},
		},
		// The serverNames of an entry apply only to TCP. An entry
		// without serverNames that lists the same port for UDP
		// allows only UDP to the port.
		"entry with serverNames beside an entry for UDP on the same port": {
			egress: []config.EgressRule{toCIDR(
				sni(config.Port{Port: "443", Protocol: "TCP"}),
				ports(config.Port{Port: "443", Protocol: "UDP"}),
			)},
			want: map[string][]string{"cidr_0": {"accept UDP " + cidr + " 443"}},
		},
		"rule with serverNames before another CIDR rule": {
			egress: []config.EgressRule{
				toCIDR(sni(config.Port{Port: "443", Protocol: "TCP"})),
				{ToCIDR: []string{"198.51.100.0/24"}},
			},
			want: map[string][]string{"cidr_0": {"accept any 198.51.100.0/24"}},
		},
		// An entry with HTTP rules allows only HTTP requests over
		// TCP, so its port without a protocol does not add a rule
		// for UDP. The entry without HTTP rules for the same port
		// allows every connection of its own protocols to the port.
		"entry with HTTP rules beside an entry without them for TCP": {
			egress: []config.EgressRule{toCIDR(
				http(config.Port{Port: "80"}),
				ports(config.Port{Port: "80", Protocol: "TCP"}),
			)},
			want: map[string][]string{"cidr_0": {"accept TCP " + cidr + " 80"}},
		},
		"entry with HTTP rules after an entry without them for TCP": {
			egress: []config.EgressRule{toCIDR(
				ports(config.Port{Port: "80", Protocol: "TCP"}),
				http(config.Port{Port: "80"}),
			)},
			want: map[string][]string{"cidr_0": {"accept TCP " + cidr + " 80"}},
		},
		"entry with HTTP rules beside an entry without them for TCP with except": {
			egress: []config.EgressRule{{
				ToCIDRSet: []config.CIDRRule{{CIDR: cidr, Except: []string{"192.0.2.128/25"}}},
				ToPorts: []config.PortRule{
					http(config.Port{Port: "80"}),
					ports(config.Port{Port: "80", Protocol: "TCP"}),
				},
			}},
			want: map[string][]string{"cidr_0": {
				"return TCP 192.0.2.128/25 80",
				"accept TCP " + cidr + " 80",
			}},
		},
		"entry with HTTP rules beside an entry without them and without a protocol": {
			egress: []config.EgressRule{toCIDR(
				http(config.Port{Port: "80"}),
				ports(config.Port{Port: "80"}),
			)},
			want: map[string][]string{"cidr_0": {
				"accept TCP " + cidr + " 80",
				"accept UDP " + cidr + " 80",
			}},
		},
		// The HTTP rules of an entry apply only to TCP. Envoy applies
		// them, so the chain does not accept the TCP of the port.
		// An entry without HTTP rules that lists the same port for
		// UDP still allows UDP to the port.
		"entry with HTTP rules beside an entry for UDP on the same port": {
			egress: []config.EgressRule{toCIDR(
				http(config.Port{Port: "80", Protocol: "TCP"}),
				ports(config.Port{Port: "80", Protocol: "UDP"}),
			)},
			want: map[string][]string{"cidr_0": {"accept UDP " + cidr + " 80"}},
		},
		"entry with HTTP rules after an entry for UDP on the same port": {
			egress: []config.EgressRule{toCIDR(
				ports(config.Port{Port: "80", Protocol: "UDP"}),
				http(config.Port{Port: "80"}),
			)},
			want: map[string][]string{"cidr_0": {"accept UDP " + cidr + " 80"}},
		},
		"entry with HTTP rules beside an entry for UDP on the same port to an IPv6 CIDR": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"2001:db8::/32"},
				ToPorts: []config.PortRule{
					http(config.Port{Port: "80", Protocol: "TCP"}),
					ports(config.Port{Port: "80", Protocol: "UDP"}),
				},
			}},
			want: map[string][]string{"cidr_0": {"accept UDP 2001:db8::/32 80"}},
		},
		"entry with HTTP rules beside an entry for UDP on the same port and for TCP on another": {
			egress: []config.EgressRule{toCIDR(
				http(config.Port{Port: "80", Protocol: "TCP"}),
				ports(
					config.Port{Port: "80", Protocol: "UDP"},
					config.Port{Port: "22", Protocol: "TCP"},
				),
			)},
			want: map[string][]string{"cidr_0": {
				"accept TCP " + cidr + " 22",
				"accept UDP " + cidr + " 80",
			}},
		},
		"entry with HTTP rules beside an entry for a UDP port range from the same port": {
			egress: []config.EgressRule{toCIDR(
				http(config.Port{Port: "80", Protocol: "TCP"}),
				ports(config.Port{Port: "80", EndPort: 90, Protocol: "UDP"}),
			)},
			want: map[string][]string{"cidr_0": {"accept UDP " + cidr + " 80-90"}},
		},
		"each rule keeps its own protocols": {
			egress: []config.EgressRule{
				toCIDR(ports(config.Port{Port: "0", Protocol: "TCP"})),
				{ToCIDR: []string{"198.51.100.0/24"}},
				{
					ToCIDR:  []string{"203.0.113.0/24"},
					ToPorts: []config.PortRule{ports(config.Port{Port: "0", Protocol: "UDP"})},
				},
			},
			want: map[string][]string{
				"cidr_0": {"accept TCP " + cidr},
				"cidr_1": {"accept any 198.51.100.0/24"},
				"cidr_2": {"accept UDP 203.0.113.0/24"},
			},
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	for name, tc := range tests {
		for modeName, uids := range modes {
			t.Run(name+"/"+modeName, func(t *testing.T) {
				t.Parallel()

				rec := &ruleRecorder{}

				err := firewall.ApplyRules(t.Context(), rec, &config.Config{Egress: &tc.egress}, uids)
				require.NoError(t, err)

				got := map[string][]string{}

				for _, chain := range rec.chainNames() {
					if !strings.HasPrefix(chain, chainPrefix) || strings.HasPrefix(chain, natChainPrefix) {
						continue
					}

					for i, r := range rec.rulesForChain(chain) {
						if uids.VMMode {
							assert.False(t, ruleHasMetaKey(r, expr.MetaKeySKUID),
								"%s: rule %d must match every UID", chain, i)
						} else {
							assert.True(t, ruleMatchesUID(r, uids.Terrarium),
								"%s: rule %d must match the Terrarium UID", chain, i)
						}

						got[chain] = append(got[chain], cidrFilterRuleDesc(t, chain, i, r))
					}
				}

				assert.Equal(t, tc.want, got, "rules of the %sN chains of the filter", chainPrefix)

				// terrarium_output jumps to each chain. The filter
				// drops the packets that no chain accepts.
				var jumps []string

				for _, r := range rec.rulesForChain("terrarium_output") {
					if verdict, target := ruleVerdict(r); verdict == expr.VerdictJump &&
						strings.HasPrefix(target, chainPrefix) {
						jumps = append(jumps, target)
					}
				}

				assert.ElementsMatch(t, slices.Collect(maps.Keys(tc.want)), jumps,
					"jumps of terrarium_output to the %sN chains", chainPrefix)
			})
		}
	}
}

// denyRuleDesc describes rule i of a chain that holds the rules of
// egressDeny rules. The description holds "deny" for a rule with the
// deny verdict and "return" for a RETURN rule. It also holds the
// transport protocol that the rule matches, its destination CIDR when
// it matches one, and its destination port when it matches one. See
// [ruleL4ProtoDesc] for the protocol. Another verdict fails the test.
func denyRuleDesc(t *testing.T, chain string, i int, r *nftables.Rule, deny expr.VerdictKind) string {
	t.Helper()

	verdict, _ := ruleVerdict(r)

	var kind string

	switch verdict {
	case deny:
		kind = "deny"
	case expr.VerdictReturn:
		kind = "return"
	default:
		require.Failf(t, "unexpected verdict", "%s: rule %d has verdict %v", chain, i, verdict)
	}

	desc := kind + " " + ruleL4ProtoDesc(r)
	if cidr := ruleDstCIDR(r); cidr != "" {
		desc += " " + cidr
	}

	if ports := ruleDstPorts(r); ports != "" {
		desc += " " + ports
	}

	return desc
}

func TestApplyRules_DenyCIDR_Protocols(t *testing.T) {
	t.Parallel()

	const cidr = "10.1.0.0/16"

	toCIDR := func(toPorts ...config.PortRule) config.EgressDenyRule {
		return config.EgressDenyRule{ToCIDR: []string{cidr}, ToPorts: toPorts}
	}

	ports := func(ports ...config.Port) config.PortRule {
		return config.PortRule{Ports: ports}
	}

	// The rules that open each chain that nat_output jumps to.
	loopback := []string{"return any 127.0.0.0/8", "return any ::1/128"}

	tests := map[string]struct {
		deny config.EgressDenyRule
		// want holds the rules of each chain of the deny rule, in
		// rule order. See denyRuleDesc.
		want []string
	}{
		"rule without toPorts": {
			deny: toCIDR(),
			want: []string{"deny any " + cidr},
		},
		"toPorts entry without ports": {
			deny: toCIDR(config.PortRule{}),
			want: []string{"deny any " + cidr},
		},
		"TCP port": {
			deny: toCIDR(ports(config.Port{Port: "443", Protocol: "TCP"})),
			want: []string{"deny TCP " + cidr + " 443"},
		},
		"wildcard TCP port": {
			deny: toCIDR(ports(config.Port{Port: "0", Protocol: "TCP"})),
			want: []string{"deny TCP " + cidr},
		},
		"wildcard UDP port": {
			deny: toCIDR(ports(config.Port{Port: "0", Protocol: "UDP"})),
			want: []string{"deny UDP " + cidr},
		},
		"wildcard ANY port": {
			deny: toCIDR(ports(config.Port{Port: "0", Protocol: "ANY"})),
			want: []string{"deny TCP " + cidr, "deny UDP " + cidr},
		},
		"wildcard port without a protocol": {
			deny: toCIDR(ports(config.Port{Port: "0"})),
			want: []string{"deny TCP " + cidr, "deny UDP " + cidr},
		},
		"wildcard TCP port beside a UDP port": {
			deny: toCIDR(ports(
				config.Port{Port: "53", Protocol: "UDP"},
				config.Port{Port: "0", Protocol: "TCP"},
			)),
			want: []string{"deny TCP " + cidr, "deny UDP " + cidr + " 53"},
		},
		"wildcard TCP port before an entry without ports": {
			deny: toCIDR(ports(config.Port{Port: "0", Protocol: "TCP"}), config.PortRule{}),
			want: []string{"deny any " + cidr},
		},
		"wildcard TCP port with except": {
			deny: config.EgressDenyRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: cidr, Except: []string{"10.1.128.0/17"}}},
				ToPorts:   []config.PortRule{ports(config.Port{Port: "0", Protocol: "TCP"})},
			},
			want: []string{"return TCP 10.1.128.0/17", "deny TCP " + cidr},
		},
	}

	modes := map[string]struct {
		uids firewall.UIDs
		// chains holds the chains that the firewall creates for the
		// first deny rule with an IPv4 CIDR.
		chains []string
	}{
		"container": {
			uids:   testUIDs,
			chains: []string{"deny_cidr_0", "deny_cidr_nat_0"},
		},
		"VM": {
			uids:   testVMUIDs,
			chains: []string{"deny_cidr_0", "deny_cidr_nat_0", "deny_cidr_nat_pre_0", "deny_cidr_tproxy4_0"},
		},
	}

	for name, tc := range tests {
		for modeName, mode := range modes {
			t.Run(name+"/"+modeName, func(t *testing.T) {
				t.Parallel()

				// The allow rule opens every protocol to every IPv4
				// address, so only the deny rule stops a packet.
				cfg := &config.Config{
					Egress:     egressRules(config.EgressRule{ToCIDR: []string{"0.0.0.0/0"}}),
					EgressDeny: &[]config.EgressDenyRule{tc.deny},
				}

				rec := &ruleRecorder{}

				err := firewall.ApplyRules(t.Context(), rec, cfg, mode.uids)
				require.NoError(t, err)

				var chains []string

				for _, chain := range rec.chainNames() {
					if strings.HasPrefix(chain, "deny_cidr_") {
						chains = append(chains, chain)
					}
				}

				assert.ElementsMatch(t, mode.chains, chains, "chains of the deny rule")

				for _, chain := range chains {
					// The filter chain drops the denied packets. Each
					// other chain accepts them, so that they keep
					// their destination and reach the filter chain.
					deny := expr.VerdictAccept
					if chain == "deny_cidr_0" {
						deny = expr.VerdictDrop
					}

					var got []string

					for i, r := range rec.rulesForChain(chain) {
						got = append(got, denyRuleDesc(t, chain, i, r, deny))
					}

					want := tc.want
					if chain == "deny_cidr_nat_0" {
						want = slices.Concat(loopback, tc.want)
					}

					assert.Equal(t, want, got, "rules of %s", chain)
				}
			})
		}
	}
}

func TestApplyRules_DenyPortOnly_Protocols(t *testing.T) {
	t.Parallel()

	ports := func(ports ...config.Port) config.PortRule {
		return config.PortRule{Ports: ports}
	}

	tests := map[string]struct {
		toPorts []config.PortRule
		// want holds the DROP rules that terrarium_output holds for
		// the deny rule, in rule order. See denyRuleDesc.
		want []string
	}{
		"toPorts entry without ports": {
			toPorts: []config.PortRule{{}},
			want:    []string{"deny any"},
		},
		"TCP port": {
			toPorts: []config.PortRule{ports(config.Port{Port: "443", Protocol: "TCP"})},
			want:    []string{"deny TCP 443"},
		},
		"wildcard TCP port": {
			toPorts: []config.PortRule{ports(config.Port{Port: "0", Protocol: "TCP"})},
			want:    []string{"deny TCP"},
		},
		"wildcard UDP port": {
			toPorts: []config.PortRule{ports(config.Port{Port: "0", Protocol: "UDP"})},
			want:    []string{"deny UDP"},
		},
		"wildcard ANY port": {
			toPorts: []config.PortRule{ports(config.Port{Port: "0", Protocol: "ANY"})},
			want:    []string{"deny TCP", "deny UDP"},
		},
		"wildcard port without a protocol": {
			toPorts: []config.PortRule{ports(config.Port{Port: "0"})},
			want:    []string{"deny TCP", "deny UDP"},
		},
		"wildcard TCP port beside a UDP port": {
			toPorts: []config.PortRule{ports(
				config.Port{Port: "53", Protocol: "UDP"},
				config.Port{Port: "0", Protocol: "TCP"},
			)},
			want: []string{"deny TCP", "deny UDP 53"},
		},
		"wildcard TCP port before an entry without ports": {
			toPorts: []config.PortRule{ports(config.Port{Port: "0", Protocol: "TCP"}), {}},
			want:    []string{"deny any"},
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	for name, tc := range tests {
		for modeName, uids := range modes {
			t.Run(name+"/"+modeName, func(t *testing.T) {
				t.Parallel()

				// The allow rule opens every protocol to every IPv4
				// address, so only the deny rule stops a packet.
				cfg := &config.Config{
					Egress:     egressRules(config.EgressRule{ToCIDR: []string{"0.0.0.0/0"}}),
					EgressDeny: &[]config.EgressDenyRule{{ToPorts: tc.toPorts}},
				}

				rec := &ruleRecorder{}

				err := firewall.ApplyRules(t.Context(), rec, cfg, uids)
				require.NoError(t, err)

				var got []string

				rules := rec.rulesForChain("terrarium_output")
				for i, r := range rules {
					if verdict, _ := ruleVerdict(r); verdict != expr.VerdictDrop {
						continue
					}

					got = append(got, denyRuleDesc(t, "terrarium_output", i, r, expr.VerdictDrop))
				}

				// The last DROP of the chain is the terminal DROP for
				// the packets that no rule allows.
				require.NotEmpty(t, got, "terrarium_output must hold the terminal DROP")
				assert.Equal(t, tc.want, got[:len(got)-1], "DROP rules of the deny rule in terrarium_output")
			})
		}
	}
}

func TestApplyRules_CatchAllFQDN_NATRedirect(t *testing.T) {
	t.Parallel()

	const chainName = "fqdn_nat"

	fqdn := func(name string, ports ...config.Port) config.EgressRule {
		rule := config.EgressRule{ToFQDNs: []config.FQDNSelector{{MatchName: name}}}
		if len(ports) > 0 {
			rule.ToPorts = []config.PortRule{{Ports: ports}}
		}

		return rule
	}

	sets0 := []string{"terrarium_fqdnca4_0", "terrarium_fqdnca6_0"}

	tests := map[string]struct {
		egress []config.EgressRule
		deny   []config.EgressDenyRule
		// want holds the set of each REDIRECT rule that the fqdn_nat
		// chain must hold, in rule order. It is nil for a policy that
		// must not create the chain.
		want []string
		// jumps holds the target of each jump of nat_output, in rule
		// order.
		jumps []string
	}{
		"rule without toPorts": {
			egress: []config.EgressRule{fqdn("example.com")},
			want:   sets0,
			jumps:  []string{chainName},
		},
		"toPorts entry without ports": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{}},
			}},
			want:  sets0,
			jumps: []string{chainName},
		},
		"wildcard port": {
			egress: []config.EgressRule{fqdn("example.com", config.Port{Port: "0"})},
			want:   sets0,
			jumps:  []string{chainName},
		},
		"wildcard TCP port": {
			egress: []config.EgressRule{fqdn("example.com", config.Port{Port: "0", Protocol: "TCP"})},
			want:   sets0,
			jumps:  []string{chainName},
		},
		// The order of the toPorts entries and of the ports of an
		// entry does not change the traffic that the rule allows.
		"port before a toPorts entry without ports": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{
					{Ports: []config.Port{{Port: "9090"}}},
					{},
				},
			}},
			want:  sets0,
			jumps: []string{chainName},
		},
		"toPorts entry without ports before a port": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{
					{},
					{Ports: []config.Port{{Port: "9090"}}},
				},
			}},
			want:  sets0,
			jumps: []string{chainName},
		},
		"wildcard TCP port before a port": {
			egress: []config.EgressRule{fqdn("example.com",
				config.Port{Port: "0", Protocol: "TCP"},
				config.Port{Port: "8443", Protocol: "TCP"},
			)},
			want:  sets0,
			jumps: []string{chainName},
		},
		"wildcard TCP port after a port": {
			egress: []config.EgressRule{fqdn("example.com",
				config.Port{Port: "8443", Protocol: "TCP"},
				config.Port{Port: "0", Protocol: "TCP"},
			)},
			want:  sets0,
			jumps: []string{chainName},
		},
		"wildcard UDP port": {
			egress: []config.EgressRule{fqdn("example.com", config.Port{Port: "0", Protocol: "UDP"})},
		},
		"wildcard UDP port before a rule without toPorts": {
			egress: []config.EgressRule{
				fqdn("udp.example.com", config.Port{Port: "0", Protocol: "UDP"}),
				fqdn("example.com"),
			},
			want:  []string{"terrarium_fqdnca4_1", "terrarium_fqdnca6_1"},
			jumps: []string{chainName},
		},
		// The CIDR catch-all listener does not check the server name,
		// so an entry with serverNames does not get a REDIRECT to
		// it. See TestApplyRules_FQDNTLSListener for the rules that
		// send its TCP to the FQDN TLS listener.
		"wildcard port with serverNames": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "0"}},
					ServerNames: []string{"allowed.example.com"},
				}},
			}},
		},
		"serverNames without ports": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{ServerNames: []string{"allowed.example.com"}}},
			}},
		},
		"serverNames without ports before a port": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{
					{ServerNames: []string{"allowed.example.com"}},
					{Ports: []config.Port{{Port: "8080"}}},
				},
			}},
		},
		"serverNames beside a wildcard port": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "0"}},
						ServerNames: []string{"allowed.example.com"},
					},
					{Ports: []config.Port{{Port: "0"}}},
				},
			}},
			want:  sets0,
			jumps: []string{chainName},
		},
		"two rules without toPorts": {
			egress: []config.EgressRule{fqdn("a.example.com"), fqdn("b.example.com")},
			want: []string{
				"terrarium_fqdnca4_0", "terrarium_fqdnca6_0",
				"terrarium_fqdnca4_1", "terrarium_fqdnca6_1",
			},
			jumps: []string{chainName},
		},
		"beside deny rules, a CIDR rule, and a rule with a port": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.0.0.0/8"}},
				fqdn("api.example.com", config.Port{Port: "443", Protocol: "TCP"}),
				fqdn("example.com"),
			},
			deny: []config.EgressDenyRule{
				{ToCIDR: []string{"192.0.2.0/24"}},
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "23", Protocol: "TCP"}}}}},
			},
			want:  sets0,
			jumps: []string{"deny_cidr_nat_0", "deny_port_nat", "cidr_nat_0", chainName},
		},
		"beside a rule that opens every port": {
			egress: []config.EgressRule{
				fqdn("example.com"),
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}}},
			},
			want:  sets0,
			jumps: []string{chainName},
		},
		"rule with a port": {
			egress: []config.EgressRule{fqdn("example.com", config.Port{Port: "443", Protocol: "TCP"})},
		},
		"ICMP rule": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ICMPs:   []config.ICMPRule{{Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}}}},
			}},
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	for name, tc := range tests {
		for modeName, uids := range modes {
			t.Run(name+"/"+modeName, func(t *testing.T) {
				t.Parallel()

				cfg := &config.Config{Egress: &tc.egress}
				if tc.deny != nil {
					cfg.EgressDeny = &tc.deny
				}

				rec := &ruleRecorder{}

				err := firewall.ApplyRules(t.Context(), rec, cfg, uids)
				require.NoError(t, err)

				// nat_output jumps to fqdn_nat after its other jumps
				// and before its REDIRECT rules for TCP. Only the
				// REDIRECT rules for DNS precede the jumps.
				var (
					jumps        []string
					lastJump     = -1
					firstToEnvoy = -1
				)

				for i, r := range rec.rulesForChain("nat_output") {
					if verdict, target := ruleVerdict(r); verdict == expr.VerdictJump {
						jumps = append(jumps, target)
						lastJump = i
					}

					if firstToEnvoy == -1 && ruleHasRedir(r) && !ruleHasDstPort(r, 53) {
						firstToEnvoy = i
					}
				}

				assert.Equal(t, tc.jumps, jumps, "jumps of nat_output")
				require.NotEqual(t, -1, firstToEnvoy, "nat_output must hold a REDIRECT for TCP")
				assert.Less(t, lastJump, firstToEnvoy,
					"the jumps of nat_output must precede its REDIRECT rules for TCP")

				if tc.want == nil {
					assert.NotContains(t, rec.chainNames(), chainName)

					return
				}

				require.Contains(t, rec.chainNames(), chainName)

				rules := rec.rulesForChain(chainName)

				// The chain opens with "fib daddr type local return".
				// So a DNS answer with an address of the host does not
				// open a path through Envoy to a local service.
				const returns = 1

				require.Len(t, rules, returns+len(tc.want))
				assert.Equal(t, localDstReturn(), rules[0].Exprs,
					"%s: rule 0 must RETURN TCP to an address of the host", chainName)

				// Each rule has one REDIRECT for its IPv4 set and one
				// for its IPv6 set.
				var got []string

				for i, r := range rules[returns:] {
					port, ok := ruleRedirPort(r)
					require.True(t, ok, "%s: rule %d must REDIRECT", chainName, returns+i)
					assert.Equal(t, config.CIDRCatchAllPort, port,
						"%s: rule %d must REDIRECT to the CIDR catch-all listener", chainName, returns+i)
					assert.True(t, ruleMatchesL4Proto(r, unix.IPPROTO_TCP),
						"%s: rule %d must match TCP", chainName, returns+i)
					assert.Empty(t, ruleDstPorts(r),
						"%s: rule %d must match every port", chainName, returns+i)
					assert.False(t, ruleHasLog(r), "%s: rule %d must not log", chainName, returns+i)

					nfProto := byte(unix.NFPROTO_IPV4)
					if i%2 == 1 {
						nfProto = unix.NFPROTO_IPV6
					}

					assert.True(t, ruleMatchesNFProto(r, nfProto),
						"%s: rule %d must match address family %d", chainName, returns+i, nfProto)

					if uids.VMMode {
						assert.False(t, ruleHasMetaKey(r, expr.MetaKeySKUID),
							"%s: rule %d must match every UID", chainName, returns+i)
					} else {
						assert.True(t, ruleMatchesUID(r, uids.Terrarium),
							"%s: rule %d must match the Terrarium UID", chainName, returns+i)
					}

					got = append(got, ruleLookupSet(r))
				}

				assert.Equal(t, tc.want, got, "sets of the REDIRECT rules of %s", chainName)

				for _, set := range tc.want {
					assert.Contains(t, rec.setNames(), set)
				}
			})
		}
	}
}

// catchAllFilterRuleDesc describes an accept rule that a catch-all
// FQDN rule adds to the filter chain. The description opens with the
// transport protocol that the rule matches, or with "any" for a rule
// without a protocol match. It ends with "established" for a rule
// that matches the conntrack state, and with the set of every other
// rule.
func catchAllFilterRuleDesc(r *nftables.Rule) string {
	proto := ruleL4ProtoDesc(r)

	if ruleHasCtState(r) {
		return proto + " established"
	}

	return proto + " " + ruleLookupSet(r)
}

func TestApplyRules_CatchAllFQDN_FilterProtocols(t *testing.T) {
	t.Parallel()

	const chainName = "terrarium_output"

	fqdn := func(name string, toPorts ...config.PortRule) config.EgressRule {
		return config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: name}},
			ToPorts: toPorts,
		}
	}

	ports := func(ports ...config.Port) config.PortRule {
		return config.PortRule{Ports: ports}
	}

	// group returns the descriptions of the rules that accept one
	// protocol to the sets of the catch-all rule with a rule index.
	group := func(proto string, ruleIndex int) []string {
		return []string{
			proto + " established",
			proto + " " + config.CatchAllFQDNSetName(ruleIndex, false),
			proto + " " + config.CatchAllFQDNSetName(ruleIndex, true),
		}
	}

	tests := map[string]struct {
		egress []config.EgressRule
		// want describes each accept rule of terrarium_output, in
		// rule order. See catchAllFilterRuleDesc.
		want []string
	}{
		"rule without toPorts": {
			egress: []config.EgressRule{fqdn("example.com")},
			want:   group("any", 0),
		},
		"toPorts entry without ports": {
			egress: []config.EgressRule{fqdn("example.com", config.PortRule{})},
			want:   group("any", 0),
		},
		"wildcard TCP port": {
			egress: []config.EgressRule{
				fqdn("example.com", ports(config.Port{Port: "0", Protocol: "TCP"})),
			},
			want: group("TCP", 0),
		},
		"wildcard UDP port": {
			egress: []config.EgressRule{
				fqdn("example.com", ports(config.Port{Port: "0", Protocol: "UDP"})),
			},
			want: group("UDP", 0),
		},
		"wildcard ANY port": {
			egress: []config.EgressRule{
				fqdn("example.com", ports(config.Port{Port: "0", Protocol: "ANY"})),
			},
			want: slices.Concat(group("TCP", 0), group("UDP", 0)),
		},
		"wildcard port without a protocol": {
			egress: []config.EgressRule{fqdn("example.com", ports(config.Port{Port: "0"}))},
			want:   slices.Concat(group("TCP", 0), group("UDP", 0)),
		},
		"wildcard UDP port and wildcard TCP port in two entries": {
			egress: []config.EgressRule{fqdn("example.com",
				ports(config.Port{Port: "0", Protocol: "UDP"}),
				ports(config.Port{Port: "0", Protocol: "TCP"}),
			)},
			want: slices.Concat(group("TCP", 0), group("UDP", 0)),
		},
		"wildcard TCP port in two entries": {
			egress: []config.EgressRule{fqdn("example.com",
				ports(config.Port{Port: "0", Protocol: "TCP"}),
				ports(config.Port{Port: "0", Protocol: "TCP"}),
			)},
			want: group("TCP", 0),
		},
		"wildcard TCP port before an entry without ports": {
			egress: []config.EgressRule{fqdn("example.com",
				ports(config.Port{Port: "0", Protocol: "TCP"}),
				config.PortRule{},
			)},
			want: group("any", 0),
		},
		// The order of the toPorts entries and of the ports of an
		// entry does not change the protocols that the rule allows.
		"port before an entry without ports": {
			egress: []config.EgressRule{fqdn("example.com",
				ports(config.Port{Port: "443", Protocol: "TCP"}),
				config.PortRule{},
			)},
			want: group("any", 0),
		},
		"entry without ports before a port": {
			egress: []config.EgressRule{fqdn("example.com",
				config.PortRule{},
				ports(config.Port{Port: "443", Protocol: "TCP"}),
			)},
			want: group("any", 0),
		},
		"wildcard TCP port before a port": {
			egress: []config.EgressRule{fqdn("example.com", ports(
				config.Port{Port: "0", Protocol: "TCP"},
				config.Port{Port: "8443", Protocol: "TCP"},
			))},
			want: group("TCP", 0),
		},
		"wildcard TCP port after a port": {
			egress: []config.EgressRule{fqdn("example.com", ports(
				config.Port{Port: "8443", Protocol: "TCP"},
				config.Port{Port: "0", Protocol: "TCP"},
			))},
			want: group("TCP", 0),
		},
		"wildcard UDP port after a port": {
			egress: []config.EgressRule{fqdn("example.com",
				ports(config.Port{Port: "8443", Protocol: "TCP"}),
				ports(config.Port{Port: "0", Protocol: "UDP"}),
			)},
			want: group("UDP", 0),
		},
		// The firewall cannot read the server name of a connection.
		// So an entry with serverNames does not add an accept rule.
		// The filter chain then accepts neither UDP nor ICMP nor the
		// forwarded TCP of VM mode for it.
		"wildcard TCP port with serverNames": {
			egress: []config.EgressRule{fqdn("example.com", config.PortRule{
				Ports:       []config.Port{{Port: "0", Protocol: "TCP"}},
				ServerNames: []string{"allowed.example.com"},
			})},
		},
		"wildcard port without a protocol with serverNames": {
			egress: []config.EgressRule{fqdn("example.com", config.PortRule{
				Ports:       []config.Port{{Port: "0"}},
				ServerNames: []string{"allowed.example.com"},
			})},
		},
		"serverNames without ports": {
			egress: []config.EgressRule{fqdn("example.com", config.PortRule{
				ServerNames: []string{"allowed.example.com"},
			})},
		},
		"serverNames without ports beside a wildcard UDP port": {
			egress: []config.EgressRule{fqdn("example.com",
				config.PortRule{ServerNames: []string{"allowed.example.com"}},
				ports(config.Port{Port: "0", Protocol: "UDP"}),
			)},
			want: group("UDP", 0),
		},
		"serverNames without ports beside an entry without ports": {
			egress: []config.EgressRule{fqdn("example.com",
				config.PortRule{ServerNames: []string{"allowed.example.com"}},
				config.PortRule{},
			)},
			want: group("any", 0),
		},
		"rule with serverNames before a rule without toPorts": {
			egress: []config.EgressRule{
				fqdn("sni.example.com", config.PortRule{ServerNames: []string{"allowed.example.com"}}),
				fqdn("example.com"),
			},
			want: group("any", 1),
		},
		"each rule keeps its own protocols": {
			egress: []config.EgressRule{
				fqdn("tcp.example.com", ports(config.Port{Port: "0", Protocol: "TCP"})),
				fqdn("example.com"),
				fqdn("udp.example.com", ports(config.Port{Port: "0", Protocol: "UDP"})),
			},
			want: slices.Concat(group("TCP", 0), group("any", 1), group("UDP", 2)),
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"VM":        testVMUIDs,
	}

	for name, tc := range tests {
		for modeName, uids := range modes {
			t.Run(name+"/"+modeName, func(t *testing.T) {
				t.Parallel()

				rec := &ruleRecorder{}

				err := firewall.ApplyRules(t.Context(), rec, &config.Config{Egress: &tc.egress}, uids)
				require.NoError(t, err)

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
					assert.Empty(t, ruleDstPorts(r), "%s: rule %d must match every port", chainName, i)

					if uids.VMMode {
						assert.False(t, ruleHasMetaKey(r, expr.MetaKeySKUID),
							"%s: rule %d must match every UID", chainName, i)
					} else {
						assert.True(t, ruleMatchesUID(r, uids.Terrarium),
							"%s: rule %d must match the Terrarium UID", chainName, i)
					}

					// A set lookup matches one address family. The
					// ESTABLISHED accept matches both.
					switch set := ruleLookupSet(r); {
					case set == "":
						assert.False(t, ruleHasMetaKey(r, expr.MetaKeyNFPROTO),
							"%s: rule %d must match both address families", chainName, i)

					case strings.Contains(set, "fqdnca4"):
						assert.True(t, ruleMatchesNFProto(r, unix.NFPROTO_IPV4),
							"%s: rule %d must match IPv4", chainName, i)

					default:
						assert.True(t, ruleMatchesNFProto(r, unix.NFPROTO_IPV6),
							"%s: rule %d must match IPv6", chainName, i)
					}

					got = append(got, catchAllFilterRuleDesc(r))
				}

				assert.Equal(t, tc.want, got, "accept rules of %s", chainName)
			})
		}
	}
}

func TestApplyRules_VMMode_NATPreRouting_DenyCIDR(t *testing.T) {
	t.Parallel()

	const chainPrefix = "deny_cidr_nat_pre_"

	tcp443 := []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}}

	tests := map[string]struct {
		deny []config.EgressDenyRule
		// want holds the rules of each deny_cidr_nat_pre_N chain, in
		// chain order and in rule order. Each rule is its verdict,
		// its destination CIDR, and its destination port when it
		// matches one.
		want [][]string
	}{
		"CIDR": {
			deny: []config.EgressDenyRule{{ToCIDR: []string{"10.99.0.0/24"}}},
			want: [][]string{{"accept 10.99.0.0/24"}},
		},
		"CIDR with except": {
			deny: []config.EgressDenyRule{{
				ToCIDRSet: []config.CIDRRule{{CIDR: "10.99.0.0/24", Except: []string{"10.99.0.128/25"}}},
			}},
			want: [][]string{{"return 10.99.0.128/25", "accept 10.99.0.0/24"}},
		},
		"CIDR with a TCP port": {
			deny: []config.EgressDenyRule{{ToCIDR: []string{"10.99.0.0/24"}, ToPorts: tcp443}},
			want: [][]string{{"accept 10.99.0.0/24 443"}},
		},
		"two CIDRs in one rule": {
			deny: []config.EgressDenyRule{{ToCIDR: []string{"10.99.0.0/24", "10.98.0.0/16"}}},
			want: [][]string{{"accept 10.99.0.0/24", "accept 10.98.0.0/16"}},
		},
		"two rules": {
			deny: []config.EgressDenyRule{
				{ToCIDR: []string{"10.99.0.0/24"}},
				{ToCIDR: []string{"10.98.0.0/16"}},
			},
			want: [][]string{{"accept 10.99.0.0/24"}, {"accept 10.98.0.0/16"}},
		},
		"IPv6 CIDR": {
			deny: []config.EgressDenyRule{{ToCIDR: []string{"2001:db8::/32"}}},
		},
		"IPv4 and IPv6 CIDR in one rule": {
			deny: []config.EgressDenyRule{{ToCIDR: []string{"2001:db8::/32", "10.99.0.0/24"}}},
			want: [][]string{{"accept 10.99.0.0/24"}},
		},
		"IPv6 rule before IPv4 rule": {
			deny: []config.EgressDenyRule{
				{ToCIDR: []string{"2001:db8::/32"}},
				{ToCIDR: []string{"10.99.0.0/24"}},
			},
			want: [][]string{{"accept 10.99.0.0/24"}},
		},
		"port-only rule": {
			deny: []config.EgressDenyRule{{ToPorts: tcp443}},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: tcp443,
				}),
				EgressDeny:  &tc.deny,
				TCPForwards: []config.TCPForward{{Port: 22, Host: "github.com"}},
			}

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
			require.NoError(t, err)

			// The rules of each chain.
			var got [][]string

			for _, chain := range rec.chainNames() {
				if !strings.HasPrefix(chain, chainPrefix) {
					continue
				}

				var rules []string

				for i, r := range rec.rulesForChain(chain) {
					assert.False(t, ruleHasLog(r), "%s: rule %d must not log", chain, i)
					assert.False(t, ruleHasMetaKey(r, expr.MetaKeySKUID),
						"%s: rule %d must match every UID", chain, i)

					rules = append(rules, denyCIDRNATRuleDesc(t, chain, i, r))
				}

				got = append(got, rules)
			}

			assert.Equal(t, tc.want, got, "rules of the %sN chains", chainPrefix)

			// The jumps of nat_prerouting follow the DNS rules and
			// precede the DNAT rules that send TCP to Envoy.
			rules := rec.rulesForChain("nat_prerouting")

			firstToEnvoy := slices.IndexFunc(rules, natSendsTCPToEnvoy)
			require.NotEqual(t, -1, firstToEnvoy, "nat_prerouting must send TCP to Envoy")

			lastDNS := -1

			for i, r := range rules {
				if ruleHasNAT(r) && ruleHasDstPort(r, 53) {
					lastDNS = i
				}
			}

			require.NotEqual(t, -1, lastDNS, "nat_prerouting must send DNS to the DNS proxy")

			var jumps []string

			for i, r := range rules {
				verdict, target := ruleVerdict(r)
				if verdict != expr.VerdictJump {
					continue
				}

				jumps = append(jumps, target)

				assert.Greater(t, i, lastDNS, "jump to %s must follow the DNS rules", target)
				assert.Less(t, i, firstToEnvoy,
					"jump to %s must precede the rules that send TCP to Envoy", target)
				assert.True(t, ruleHasMetaKey(r, expr.MetaKeyIIFNAME),
					"jump to %s must match the input interface", target)
				assert.True(t, ruleMatchesNFProto(r, unix.NFPROTO_IPV4), "jump to %s must match IPv4", target)
				assert.True(t, ruleMatchesL4Proto(r, unix.IPPROTO_TCP), "jump to %s must match TCP", target)
				assert.True(t, ruleMatchesNotLocalDst(r),
					"jump to %s must not match TCP to an address of the host", target)
			}

			var wantJumps []string

			for i := range tc.want {
				wantJumps = append(wantJumps, chainPrefix+strconv.Itoa(i))
			}

			assert.Equal(t, wantJumps, jumps, "jumps of nat_prerouting")

			// Container mode has no nat_prerouting chain, so it has
			// no chain for that chain to jump to.
			rec = &ruleRecorder{}

			err = firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
			require.NoError(t, err)

			for _, chain := range rec.chainNames() {
				assert.False(t, strings.HasPrefix(chain, chainPrefix), "container mode must not create %s", chain)
			}
		})
	}
}

func TestApplyRules_VMMode_ForwardChain(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.Contains(t, names, "forward")

	rules := rec.rulesForChain("forward")
	require.NotEmpty(t, rules)

	// First rule should be established/related ACCEPT.
	v, _ := ruleVerdict(rules[0])
	assert.Equal(t, expr.VerdictAccept, v)
	assert.True(t, ruleHasCtState(rules[0]),
		"first forward rule should match CT state")

	// Should have jump to terrarium_output.
	var hasJump bool

	for _, r := range rules {
		vk, chain := ruleVerdict(r)
		if vk == expr.VerdictJump && chain == "terrarium_output" {
			hasJump = true
		}
	}

	assert.True(t, hasJump,
		"forward chain should jump to terrarium_output for policy evaluation")
}

func TestApplyRules_VMMode_ForwardChain_Unrestricted(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.Contains(t, names, "forward")

	rules := rec.rulesForChain("forward")
	require.NotEmpty(t, rules)

	// Should end with unconditional ACCEPT.
	lastV, _ := ruleVerdict(rules[len(rules)-1])
	assert.Equal(t, expr.VerdictAccept, lastV)
}

func TestApplyRules_VMMode_ForwardChain_Blocked(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(config.EgressRule{}),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	names := rec.chainNames()
	assert.Contains(t, names, "forward")

	rules := rec.rulesForChain("forward")
	require.NotEmpty(t, rules)

	// Should have established ACCEPT but no jump to terrarium_output.
	v, _ := ruleVerdict(rules[0])
	assert.Equal(t, expr.VerdictAccept, v)
	assert.True(t, ruleHasCtState(rules[0]))

	// No jump to terrarium_output (all new traffic dropped by policy).
	for _, r := range rules {
		vk, chain := ruleVerdict(r)
		assert.False(t, vk == expr.VerdictJump && chain == "terrarium_output",
			"blocked mode forward chain should not jump to terrarium_output")
	}
}

func TestApplyRules_VMMode_InputChain(t *testing.T) {
	t.Parallel()

	filtered := func() *[]config.EgressRule {
		return egressRules(config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
		})
	}

	tcs := map[string]struct {
		egress *[]config.EgressRule
		uids   firewall.UIDs
		want   bool
	}{
		"VM filtered": {egress: filtered(), uids: testVMUIDs, want: true},
		"VM CIDR rule": {
			egress: egressRules(config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}}),
			uids:   testVMUIDs,
			want:   true,
		},
		"VM FQDN rule without toPorts": {
			egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			}),
			uids: testVMUIDs,
			want: true,
		},
		"VM unrestricted":    {uids: testVMUIDs},
		"VM blocked":         {egress: egressRules(config.EgressRule{}), uids: testVMUIDs},
		"container filtered": {egress: filtered(), uids: testUIDs},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}
			cfg := &config.Config{Egress: tc.egress}

			err := firewall.ApplyRules(t.Context(), rec, cfg, tc.uids)
			require.NoError(t, err)

			if !tc.want {
				assert.NotContains(t, rec.chainNames(), "input")

				return
			}

			idx := slices.IndexFunc(rec.chains, func(c *nftables.Chain) bool {
				return c.Name == "input"
			})
			require.NotEqual(t, -1, idx, "VM filtered mode should create the input chain")

			// The chain accepts by default, so that inbound traffic
			// for the VM stays with the host firewall.
			chain := rec.chains[idx]
			assert.Equal(t, nftables.ChainTypeFilter, chain.Type)
			require.NotNil(t, chain.Hooknum)
			assert.Equal(t, *nftables.ChainHookInput, *chain.Hooknum)
			require.NotNil(t, chain.Priority)
			assert.Equal(t, *nftables.ChainPriorityFilter, *chain.Priority)
			require.NotNil(t, chain.Policy)
			assert.Equal(t, nftables.ChainPolicyAccept, *chain.Policy)

			// The first rule drops TCP to the port of the CIDR
			// catch-all listener that the NAT output chain did not
			// redirect. That listener forwards each connection to
			// its original destination, and it listens on its port
			// of every address. Without the rule, TCP to an address
			// of the VM on that port makes Envoy connect to itself
			// again and again.
			wantDrop := []expr.Any{
				// meta l4proto tcp
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
				// th dport 15003
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseTransportHeader,
					Offset:       2,
					Len:          2,
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     binaryutil.BigEndian.PutUint16(config.CIDRCatchAllPort),
				},
				// ct status & dnat == 0
				&expr.Ct{Key: expr.CtKeySTATUS, Register: 1},
				&expr.Bitwise{
					SourceRegister: 1,
					DestRegister:   1,
					Len:            4,
					Mask:           binaryutil.NativeEndian.PutUint32(0x20),
					Xor:            make([]byte, 4),
				},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
				// drop
				&expr.Verdict{Kind: expr.VerdictDrop},
			}

			// The second rule sends the forwarded UDP that TPROXY
			// delivers to Envoy through the policy chain.
			rules := rec.rulesForChain("input")
			require.Len(t, rules, 2)
			assert.Equal(t, wantDrop, rules[0].Exprs)

			lo := make([]byte, 16)
			copy(lo, "lo")

			want := []expr.Any{
				// iifname != "lo"
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: lo},
				// meta mark & 0x1 != 0
				&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
				&expr.Bitwise{
					SourceRegister: 1,
					DestRegister:   1,
					Len:            4,
					Mask:           binaryutil.NativeEndian.PutUint32(0x1),
					Xor:            make([]byte, 4),
				},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
				// meta l4proto udp
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
				// udp dport != 53
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseTransportHeader,
					Offset:       2,
					Len:          2,
				},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.BigEndian.PutUint16(53)},
				// jump terrarium_output
				&expr.Verdict{Kind: expr.VerdictJump, Chain: "terrarium_output"},
			}
			assert.Equal(t, want, rules[1].Exprs)
		})
	}
}

func TestApplyRules_VMMode_MangleForwarded(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	rules := rec.rulesForChain("mangle_prerouting")
	require.Greater(t, len(rules), 4)

	// The first rule accepts forwarded TCP to the port of the CIDR
	// catch-all listener without a mark.
	// [TestApplyRules_VMMode_MangleOriginalDstPort] checks its
	// expressions.
	v0, _ := ruleVerdict(rules[0])
	assert.Equal(t, expr.VerdictAccept, v0,
		"first mangle_prerouting rule should accept")
	assert.True(t, ruleHasDstPort(rules[0], config.CIDRCatchAllPort),
		"first mangle_prerouting rule should match the port of the CIDR catch-all listener")
	assert.False(t, ruleWritesMark(rules[0]),
		"first mangle_prerouting rule should not set a mark")

	// The second rule re-marks established TPROXY packets via
	// socket transparent match.
	assert.True(t, ruleHasSocketTransparent(rules[1]),
		"second mangle_prerouting rule should match socket transparent")
	assert.True(t, ruleWritesMark(rules[1]),
		"second mangle_prerouting rule should set tproxy mark")

	// The third and fourth rules accept established and related
	// forwarded traffic, so that TPROXY does not intercept replies.
	// [TestApplyRules_VMMode_MangleEstablishedAccept] checks their
	// expressions.
	for _, r := range rules[2:4] {
		v, _ := ruleVerdict(r)
		assert.Equal(t, expr.VerdictAccept, v,
			"mangle_prerouting rule should accept established/related")
		assert.True(t, ruleHasCtState(r),
			"mangle_prerouting rule should match the conntrack state")
	}

	// Should have marking rules (fwmark but no TPROXY) followed
	// by TPROXY dispatch rules.
	var hasMark, hasTProxy bool

	for _, r := range rules[4:] {
		if ruleHasMark(r) && !ruleHasTProxy(r) {
			hasMark = true
		}

		if ruleHasTProxy(r) {
			hasTProxy = true
		}
	}

	assert.True(t, hasMark, "should have forwarded marking rules")
	assert.True(t, hasTProxy, "should have TPROXY rules after forwarded marking")
}

// TestApplyRules_VMMode_MangleEstablishedAccept checks the rules of
// the mangle PREROUTING chain that accept established and related
// forwarded traffic before the marking rules. No rule accepts UDP in
// the original direction of its flow. So every datagram of a
// forwarded UDP flow reaches the marking rules.
func TestApplyRules_VMMode_MangleEstablishedAccept(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		egress *[]config.EgressRule
	}{
		"VM filtered": {
			egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			}),
		},
		"VM unrestricted": {},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}
			cfg := &config.Config{Egress: tc.egress}

			err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
			require.NoError(t, err)

			rules := rec.rulesForChain("mangle_prerouting")

			lo := make([]byte, 16)
			copy(lo, "lo")

			// iifname != "lo" fib daddr type != local
			forwarded := []expr.Any{
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: lo},
				&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
				&expr.Cmp{
					Op:       expr.CmpOpNeq,
					Register: 1,
					Data:     binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL),
				},
			}

			// ct state established,related
			ctState := []expr.Any{
				&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
				&expr.Bitwise{
					SourceRegister: 1,
					DestRegister:   1,
					Len:            4,
					Mask: binaryutil.NativeEndian.PutUint32(
						expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED,
					),
					Xor: make([]byte, 4),
				},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
			}

			accept := []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}

			// The first accept rule excludes UDP, so it accepts
			// no datagram of a forwarded UDP flow.
			wantNotUDP := slices.Concat(
				forwarded,
				[]expr.Any{
					// meta l4proto != udp
					&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
				},
				ctState,
				accept,
			)

			// The second accept rule matches only the reply
			// direction, so it accepts the UDP replies of a
			// forwarded flow.
			wantReply := slices.Concat(
				forwarded,
				ctState,
				[]expr.Any{
					// ct direction reply
					&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}},
				},
				accept,
			)

			// The accept rules come right after the socket
			// transparent rule and before the first marking rule.
			st := slices.IndexFunc(rules, ruleHasSocketTransparent)
			require.NotEqual(t, -1, st, "mangle_prerouting should hold a socket transparent rule")
			require.Greater(t, len(rules), st+3)
			assert.Equal(t, wantNotUDP, rules[st+1].Exprs)
			assert.Equal(t, wantReply, rules[st+2].Exprs)

			// Each rule of the chain that matches the conntrack
			// state and accepts is one of those two rules. Another
			// such rule can accept UDP in the original direction.
			for i, r := range rules {
				v, _ := ruleVerdict(r)
				if !ruleHasCtState(r) || v != expr.VerdictAccept {
					continue
				}

				assert.Contains(t, []int{st + 1, st + 2}, i,
					"rule %d accepts by conntrack state", i)
			}
		})
	}
}

// TestApplyRules_VMMode_MangleOriginalDstPort checks the rule of the
// mangle PREROUTING chain that accepts forwarded TCP to the port of
// the CIDR catch-all listener without a mark. That listener forwards
// each connection to its original destination. The rule comes before
// the socket transparent rule. Without it, the socket transparent
// rule marks forwarded TCP to that port of any address, and Envoy
// forwards the TCP past the FORWARD chain.
func TestApplyRules_VMMode_MangleOriginalDstPort(t *testing.T) {
	t.Parallel()

	lo := make([]byte, 16)
	copy(lo, "lo")

	want := []expr.Any{
		// meta mark & 0x2 == 0
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4,
			Mask:           binaryutil.NativeEndian.PutUint32(0x2),
			Xor:            make([]byte, 4),
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		// iifname != "lo"
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: lo},
		// meta l4proto tcp
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		// th dport 15003
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       2,
			Len:          2,
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.BigEndian.PutUint16(config.CIDRCatchAllPort),
		},
		// accept
		&expr.Verdict{Kind: expr.VerdictAccept},
	}

	tcs := map[string]struct {
		egress *[]config.EgressRule
		uids   firewall.UIDs
		// want reports whether the chain must hold the rule.
		want bool
	}{
		"VM CIDR rule": {
			egress: egressRules(config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}}),
			uids:   testVMUIDs,
			want:   true,
		},
		"VM FQDN rule without toPorts": {
			egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			}),
			uids: testVMUIDs,
			want: true,
		},
		"VM FQDN rule with a port": {
			egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			}),
			uids: testVMUIDs,
			want: true,
		},
		// The unrestricted policy has no CIDR catch-all listener.
		"VM unrestricted": {
			uids: testVMUIDs,
		},
		// The container mode has no forwarded traffic.
		"container CIDR rule": {
			egress: egressRules(config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}}),
			uids:   testUIDs,
		},
		"container FQDN rule without toPorts": {
			egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			}),
			uids: testUIDs,
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}
			cfg := &config.Config{Egress: tc.egress}

			err := firewall.ApplyRules(t.Context(), rec, cfg, tc.uids)
			require.NoError(t, err)

			rules := rec.rulesForChain("mangle_prerouting")
			require.NotEmpty(t, rules)

			if !tc.want {
				for i, r := range rules {
					assert.False(t, ruleHasDstPort(r, config.CIDRCatchAllPort),
						"rule %d should not match the port of the CIDR catch-all listener", i)
				}

				return
			}

			// The rule is the first rule of the chain, so no rule
			// marks the TCP before it.
			require.Greater(t, len(rules), 1)
			assert.Equal(t, want, rules[0].Exprs)
			assert.True(t, ruleHasSocketTransparent(rules[1]),
				"the socket transparent rule should come right after the rule")

			// No other rule matches the port.
			for i, r := range rules[1:] {
				assert.False(t, ruleHasDstPort(r, config.CIDRCatchAllPort),
					"rule %d should not match the port of the CIDR catch-all listener", i+1)
			}
		})
	}
}

// TestApplyRules_VMMode_OpenPortListenerPorts checks the rules that
// guard the listener of each TCP port that a rule with toPorts and no
// L3 selector opens. That listener forwards each connection to its
// original destination, as the CIDR catch-all listener does. So the
// mangle PREROUTING chain accepts forwarded TCP to the port of the
// listener without a mark. The INPUT chain drops the TCP to that port
// that no NAT chain rewrote. The two chains guard the listener on
// [config.CIDRHTTPPort], the listener on [config.CIDRTLSPort], and
// the listener on [config.FQDNTLSPort] the same way.
func TestApplyRules_VMMode_OpenPortListenerPorts(t *testing.T) {
	t.Parallel()

	lo := make([]byte, 16)
	copy(lo, "lo")

	// dport returns the expressions that match TCP to port.
	dport := func(port uint16) []expr.Any {
		return []expr.Any{
			// meta l4proto tcp
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			// th dport port
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseTransportHeader,
				Offset:       2,
				Len:          2,
			},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
		}
	}

	// wantAccept returns the expressions of the rule of the mangle
	// PREROUTING chain for port.
	wantAccept := func(port uint16) []expr.Any {
		return slices.Concat(
			[]expr.Any{
				// meta mark & 0x2 == 0
				&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
				&expr.Bitwise{
					SourceRegister: 1,
					DestRegister:   1,
					Len:            4,
					Mask:           binaryutil.NativeEndian.PutUint32(0x2),
					Xor:            make([]byte, 4),
				},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
				// iifname != "lo"
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: lo},
			},
			dport(port),
			[]expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
		)
	}

	// wantDrop returns the expressions of the rule of the INPUT
	// chain for port.
	wantDrop := func(port uint16) []expr.Any {
		return slices.Concat(
			dport(port),
			[]expr.Any{
				// ct status & dnat == 0
				&expr.Ct{Key: expr.CtKeySTATUS, Register: 1},
				&expr.Bitwise{
					SourceRegister: 1,
					DestRegister:   1,
					Len:            4,
					Mask:           binaryutil.NativeEndian.PutUint32(0x20),
					Xor:            make([]byte, 4),
				},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
				// drop
				&expr.Verdict{Kind: expr.VerdictDrop},
			},
		)
	}

	open := func(ports ...config.Port) *[]config.EgressRule {
		return egressRules(config.EgressRule{ToPorts: []config.PortRule{{Ports: ports}}})
	}

	const (
		cidrCatchAll = uint16(config.CIDRCatchAllPort)
		cidrHTTP     = uint16(config.CIDRHTTPPort)
		cidrTLS      = uint16(config.CIDRTLSPort)
		fqdnTLS      = uint16(config.FQDNTLSPort)
	)

	tcs := map[string]struct {
		egress *[]config.EgressRule
		uids   firewall.UIDs
		// want holds the ports that the chains must guard, in rule
		// order. The container mode has neither forwarded traffic
		// nor an INPUT chain, so it does not guard a port.
		want []uint16
		// notWant holds the ports that the rules of the two chains
		// must not match.
		notWant []uint16
	}{
		"VM TCP ports": {
			egress: open(
				config.Port{Port: "8080", Protocol: "TCP"},
				config.Port{Port: "2525", Protocol: "TCP"},
			),
			uids: testVMUIDs,
			want: []uint16{cidrCatchAll, 17525, 23080},
		},
		"VM port without a protocol": {
			egress: open(config.Port{Port: "8080"}),
			uids:   testVMUIDs,
			want:   []uint16{cidrCatchAll, 23080},
		},
		"VM port 443": {
			egress: open(config.Port{Port: "443", Protocol: "TCP"}),
			uids:   testVMUIDs,
			want:   []uint16{cidrCatchAll, 15443},
		},
		// The listener of port 80 reads HTTP and does not forward
		// to the original destination.
		"VM port 80": {
			egress:  open(config.Port{Port: "80", Protocol: "TCP"}),
			uids:    testVMUIDs,
			want:    []uint16{cidrCatchAll},
			notWant: []uint16{15080},
		},
		"VM UDP port": {
			egress:  open(config.Port{Port: "5353", Protocol: "UDP"}),
			uids:    testVMUIDs,
			want:    []uint16{cidrCatchAll},
			notWant: []uint16{20353},
		},
		"VM port range": {
			egress:  open(config.Port{Port: "9000", EndPort: 9010, Protocol: "TCP"}),
			uids:    testVMUIDs,
			want:    []uint16{cidrCatchAll},
			notWant: []uint16{24000},
		},
		// The listener of a port of an FQDN rule forwards by server
		// name and not to the original destination.
		"VM port of an FQDN rule": {
			egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
			}),
			uids:    testVMUIDs,
			want:    []uint16{cidrCatchAll},
			notWant: []uint16{23080},
		},
		// The listener on the CIDR HTTP port forwards each request
		// that passes its HTTP rules to the original destination.
		"VM CIDR rule with HTTP rules on port 80": {
			egress: egressRules(
				config.EgressRule{ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "8080", Protocol: "TCP"}},
				}}},
				config.EgressRule{
					ToCIDR: []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "80", Protocol: "TCP"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
			),
			uids:    testVMUIDs,
			want:    []uint16{cidrCatchAll, 23080, cidrHTTP},
			notWant: []uint16{15080},
		},
		// Without HTTP rules, the bootstrap does not hold that
		// listener.
		"VM CIDR rule without HTTP rules on port 80": {
			egress: egressRules(config.EgressRule{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}},
			}),
			uids:    testVMUIDs,
			want:    []uint16{cidrCatchAll},
			notWant: []uint16{cidrHTTP, 15080},
		},
		// The listener on the CIDR TLS port forwards each connection
		// that passes its serverNames to the original destination.
		// The listener of the port of the rule does not.
		"VM CIDR rule with serverNames": {
			egress: egressRules(
				config.EgressRule{ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "8080", Protocol: "TCP"}},
				}}},
				config.EgressRule{
					ToCIDR: []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}, {Port: "8443", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					}},
				},
			),
			uids:    testVMUIDs,
			want:    []uint16{cidrCatchAll, 23080, cidrTLS},
			notWant: []uint16{15443, 23443},
		},
		// Without serverNames, the bootstrap does not hold that
		// listener.
		"VM CIDR rule without serverNames": {
			egress: egressRules(config.EgressRule{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
			}),
			uids:    testVMUIDs,
			want:    []uint16{cidrCatchAll},
			notWant: []uint16{cidrTLS, 15443},
		},
		// The listener on the FQDN TLS port forwards each connection
		// that passes its serverNames to the original destination.
		"VM FQDN rule with serverNames on every port": {
			egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{ServerNames: []string{"allowed.example.com"}}},
			}),
			uids: testVMUIDs,
			want: []uint16{cidrCatchAll, fqdnTLS},
		},
		// The listener of the port applies the serverNames, so the
		// bootstrap does not hold the listener on the FQDN TLS port.
		"VM FQDN rule with serverNames on a port": {
			egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
					ServerNames: []string{"allowed.example.com"},
				}},
			}),
			uids:    testVMUIDs,
			want:    []uint16{cidrCatchAll},
			notWant: []uint16{fqdnTLS, 15443},
		},
		"container TCP ports": {
			egress: open(
				config.Port{Port: "8080", Protocol: "TCP"},
				config.Port{Port: "2525", Protocol: "TCP"},
			),
			uids:    testUIDs,
			notWant: []uint16{cidrCatchAll, 17525, 23080},
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}
			cfg := &config.Config{Egress: tc.egress}

			err := firewall.ApplyRules(t.Context(), rec, cfg, tc.uids)
			require.NoError(t, err)

			mangle := rec.rulesForChain("mangle_prerouting")
			require.Greater(t, len(mangle), len(tc.want))

			// The accept rules open the chain, so no rule marks the
			// TCP before them.
			for i, port := range tc.want {
				assert.Equal(t, wantAccept(port), mangle[i].Exprs,
					"mangle_prerouting: rule %d must accept forwarded TCP to port %d", i, port)
			}

			if tc.uids.VMMode {
				assert.True(t, ruleHasSocketTransparent(mangle[len(tc.want)]),
					"the socket transparent rule must come right after the accept rules")
			}

			input := rec.rulesForChain("input")
			if !tc.uids.VMMode {
				assert.NotContains(t, rec.chainNames(), "input")
			} else {
				// The last rule of the chain sends forwarded UDP
				// through the policy chain.
				require.Len(t, input, len(tc.want)+1)
			}

			for i, port := range tc.want {
				assert.Equal(t, wantDrop(port), input[i].Exprs,
					"input: rule %d must drop TCP to port %d that no NAT chain rewrote", i, port)
			}

			// No other rule of the two chains matches a port of
			// want, and no rule matches a port of notWant.
			for i, r := range mangle {
				for _, port := range slices.Concat(tc.want, tc.notWant) {
					if i < len(tc.want) && port == tc.want[i] {
						continue
					}

					assert.False(t, ruleHasDstPort(r, port),
						"mangle_prerouting: rule %d must not match port %d", i, port)
				}
			}

			for i, r := range input {
				for _, port := range slices.Concat(tc.want, tc.notWant) {
					if i < len(tc.want) && port == tc.want[i] {
						continue
					}

					assert.False(t, ruleHasDstPort(r, port),
						"input: rule %d must not match port %d", i, port)
				}
			}
		})
	}
}

// TestApplyRules_OpenPortListenerSkipsHostAddresses checks the NAT
// rules that send TCP to the listener of each TCP port that a rule
// with toPorts and no L3 selector opens. That listener forwards each
// connection to its original destination. So the REDIRECT rule and
// the DNAT rule of the port match only TCP to an address that the
// host does not own. The listener of a port of another kind does not
// forward to the original destination, so the rules of that port
// match every address.
func TestApplyRules_OpenPortListenerSkipsHostAddresses(t *testing.T) {
	t.Parallel()

	open := func(ports ...config.Port) config.EgressRule {
		return config.EgressRule{ToPorts: []config.PortRule{{Ports: ports}}}
	}

	fqdn := func(ports ...config.Port) config.EgressRule {
		return config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: []config.PortRule{{Ports: ports}},
		}
	}

	// natRule returns the one rule of rules that rewrites the
	// destination of TCP to port.
	natRule := func(t *testing.T, rules []*nftables.Rule, port uint16) *nftables.Rule {
		t.Helper()

		var found []*nftables.Rule

		for _, r := range rules {
			if ruleHasDstPort(r, port) && (ruleHasRedir(r) || ruleHasNAT(r)) {
				found = append(found, r)
			}
		}

		require.Len(t, found, 1, "one rule must rewrite the destination of TCP to port %d", port)

		return found[0]
	}

	// dnatPort returns the port of the DNAT of a rule.
	dnatPort := func(t *testing.T, r *nftables.Rule) int {
		t.Helper()

		for _, e := range r.Exprs {
			nat, ok := e.(*expr.NAT)
			if !ok {
				continue
			}

			for _, e := range r.Exprs {
				imm, ok := e.(*expr.Immediate)
				if ok && imm.Register == nat.RegProtoMin && len(imm.Data) == 2 {
					return int(binaryutil.BigEndian.Uint16(imm.Data))
				}
			}
		}

		require.Fail(t, "the rule has no DNAT to a port")

		return 0
	}

	tcs := map[string]struct {
		egress *[]config.EgressRule
		uids   firewall.UIDs
		// want maps each port to whether the NAT rules of the port
		// must match only an address that the host does not own.
		want map[uint16]bool
	}{
		"container TCP ports": {
			egress: egressRules(open(
				config.Port{Port: "8080", Protocol: "TCP"},
				config.Port{Port: "2525", Protocol: "TCP"},
			)),
			uids: testUIDs,
			want: map[uint16]bool{2525: true, 8080: true},
		},
		"VM TCP ports": {
			egress: egressRules(open(
				config.Port{Port: "8080", Protocol: "TCP"},
				config.Port{Port: "2525", Protocol: "TCP"},
			)),
			uids: testVMUIDs,
			want: map[uint16]bool{2525: true, 8080: true},
		},
		"container port without a protocol": {
			egress: egressRules(open(config.Port{Port: "8080"})),
			uids:   testUIDs,
			want:   map[uint16]bool{8080: true},
		},
		"VM port 443": {
			egress: egressRules(open(config.Port{Port: "443", Protocol: "TCP"})),
			uids:   testVMUIDs,
			want:   map[uint16]bool{443: true},
		},
		// The listener of port 80 reads HTTP and forwards each
		// request to the server that its Host header names.
		"VM port 80": {
			egress: egressRules(open(config.Port{Port: "80", Protocol: "TCP"})),
			uids:   testVMUIDs,
			want:   map[uint16]bool{80: false},
		},
		// The listener of a port of an FQDN rule forwards each
		// connection to the server that its server name names.
		"container port of an FQDN rule": {
			egress: egressRules(fqdn(config.Port{Port: "8080", Protocol: "TCP"})),
			uids:   testUIDs,
			want:   map[uint16]bool{8080: false},
		},
		"VM port of an FQDN rule": {
			egress: egressRules(fqdn(config.Port{Port: "8080", Protocol: "TCP"})),
			uids:   testVMUIDs,
			want:   map[uint16]bool{8080: false},
		},
		"VM port of an FQDN rule that another rule opens": {
			egress: egressRules(
				fqdn(config.Port{Port: "8080", Protocol: "TCP"}),
				open(config.Port{Port: "8080", Protocol: "TCP"}),
			),
			uids: testVMUIDs,
			want: map[uint16]bool{8080: true},
		},
		"VM open port and port of an FQDN rule": {
			egress: egressRules(
				fqdn(config.Port{Port: "8080", Protocol: "TCP"}),
				open(config.Port{Port: "2525", Protocol: "TCP"}),
			),
			uids: testVMUIDs,
			want: map[uint16]bool{2525: true, 8080: false},
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}
			cfg := &config.Config{Egress: tc.egress}

			err := firewall.ApplyRules(t.Context(), rec, cfg, tc.uids)
			require.NoError(t, err)

			if !tc.uids.VMMode {
				assert.NotContains(t, rec.chainNames(), "nat_prerouting")
			}

			for port, want := range tc.want {
				listener := config.ProxyPortBase + int(port)

				redirect := natRule(t, rec.rulesForChain("nat_output"), port)

				got, ok := ruleRedirPort(redirect)
				require.True(t, ok, "nat_output: the rule of port %d must be a REDIRECT", port)
				assert.Equal(t, listener, got, "nat_output: REDIRECT of port %d", port)
				assert.Equal(t, want, ruleMatchesNotLocalDst(redirect),
					"nat_output: REDIRECT of port %d and an address of the host", port)

				// The REDIRECT ends the rule, so every match of the
				// rule comes before it.
				assert.IsType(t, &expr.Redir{}, redirect.Exprs[len(redirect.Exprs)-1])

				if !tc.uids.VMMode {
					continue
				}

				dnat := natRule(t, rec.rulesForChain("nat_prerouting"), port)

				assert.Equal(t, listener, dnatPort(t, dnat), "nat_prerouting: DNAT of port %d", port)
				assert.Equal(t, want, ruleMatchesNotLocalDst(dnat),
					"nat_prerouting: DNAT of port %d and an address of the VM", port)
				assert.IsType(t, &expr.NAT{}, dnat.Exprs[len(dnat.Exprs)-1])
			}
		})
	}
}

// ruleHasNAT reports whether a rule contains a NAT expression.
func ruleHasNAT(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if _, ok := e.(*expr.NAT); ok {
			return true
		}
	}

	return false
}

// ruleHasDstPort reports whether a rule matches the given destination port.
func ruleHasDstPort(r *nftables.Rule, port uint16) bool {
	expected := binaryutil.BigEndian.PutUint16(port)

	for i, e := range r.Exprs {
		p, ok := e.(*expr.Payload)
		if !ok || p.Base != expr.PayloadBaseTransportHeader || p.Offset != 2 {
			continue
		}

		if i+1 >= len(r.Exprs) {
			continue
		}

		c, ok := r.Exprs[i+1].(*expr.Cmp)
		if ok && c.Op == expr.CmpOpEq && assert.ObjectsAreEqual(expected, c.Data) {
			return true
		}
	}

	return false
}

// ruleMatchesNFProto reports whether a rule matches a specific
// nfproto (address family) value.
func ruleMatchesNFProto(r *nftables.Rule, proto byte) bool {
	hasNFProto := false

	for _, e := range r.Exprs {
		if m, ok := e.(*expr.Meta); ok && m.Key == expr.MetaKeyNFPROTO {
			hasNFProto = true
		}

		if hasNFProto {
			if c, ok := e.(*expr.Cmp); ok && c.Op == expr.CmpOpEq {
				if len(c.Data) == 1 && c.Data[0] == proto {
					return true
				}
			}
		}
	}

	return false
}

// ruleMatchesL4Proto reports whether a rule matches a specific
// L4 protocol value.
func ruleMatchesL4Proto(r *nftables.Rule, proto byte) bool {
	hasL4Proto := false

	for _, e := range r.Exprs {
		if m, ok := e.(*expr.Meta); ok && m.Key == expr.MetaKeyL4PROTO {
			hasL4Proto = true
		}

		if hasL4Proto {
			if c, ok := e.(*expr.Cmp); ok && c.Op == expr.CmpOpEq {
				if len(c.Data) == 1 && c.Data[0] == proto {
					return true
				}
			}
		}
	}

	return false
}

func TestApplyRules_VMMode_IPv6TPROXY(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	rules := rec.rulesForChain("mangle_prerouting")
	require.NotEmpty(t, rules)

	// Count marking rules (have mark set but no TPROXY). Other rules
	// of the chain read the mark and do not set it.
	var markRules []*nftables.Rule

	for _, r := range rules {
		if ruleWritesMark(r) && !ruleHasTProxy(r) {
			markRules = append(markRules, r)
		}
	}

	// Should have 4 marking rules: socket transparent, IPv4 UDP, IPv6
	// UDP, and IPv6 TCP DNS. Forwarded IPv4 TCP to the ports of Envoy
	// uses DNAT in NAT PREROUTING, not TPROXY marking.
	require.Len(t, markRules, 4,
		"VM mode should have 4 marking rules (socket transparent, IPv4 UDP, IPv6 UDP, IPv6 TCP DNS)")

	// First marking rule: socket transparent re-mark.
	assert.True(t, ruleHasSocketTransparent(markRules[0]),
		"first mark rule should match socket transparent")

	// Second marking rule: IPv4 forwarded UDP (excludes DNS port 53).
	assert.True(t, ruleMatchesNFProto(markRules[1], 2),
		"second mark rule should be IPv4")
	assert.True(t, ruleMatchesL4Proto(markRules[1], 17),
		"second mark rule should be UDP")

	// Third marking rule: IPv6 forwarded UDP (includes DNS).
	assert.True(t, ruleMatchesNFProto(markRules[2], 10),
		"third mark rule should be IPv6")
	assert.True(t, ruleMatchesL4Proto(markRules[2], 17),
		"third mark rule should be UDP")

	// Fourth marking rule: IPv6 forwarded TCP DNS.
	assert.True(t, ruleMatchesNFProto(markRules[3], 10),
		"fourth mark rule should be IPv6")
	assert.True(t, ruleMatchesL4Proto(markRules[3], 6),
		"fourth mark rule should be TCP")
	assert.True(t, ruleHasDstPort(markRules[3], 53),
		"fourth mark rule should match port 53")

	// Should have IPv6 TPROXY dispatch rules.
	var ipv6TProxyCount int

	for _, r := range rules {
		if ruleHasTProxy(r) && ruleMatchesNFProto(r, 10) {
			ipv6TProxyCount++
		}
	}

	// The UDP DNS TPROXY, the TCP DNS TPROXY, and the generic IPv6
	// UDP TPROXY.
	assert.Equal(t, 3, ipv6TProxyCount,
		"should have IPv6 TPROXY dispatch rules for UDP DNS, TCP DNS, and UDP catch-all")
}

func TestApplyRules_VMMode_IPv6TPROXY_NotInContainerMode(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	rules := rec.rulesForChain("mangle_prerouting")
	require.NotEmpty(t, rules)

	// Container mode: only 2 TPROXY rules (IPv4 UDP, IPv6 UDP).
	var tproxyCount int

	for _, r := range rules {
		if ruleHasTProxy(r) {
			tproxyCount++
		}
	}

	assert.Equal(t, 2, tproxyCount,
		"container mode should only have IPv4+IPv6 UDP TPROXY rules")

	// No marking rules in container mode (no forwarded traffic).
	for _, r := range rules {
		if ruleHasMark(r) && !ruleHasTProxy(r) {
			t.Error("container mode should not have marking rules in mangle_prerouting")
		}
	}
}

func TestApplyRules_VMMode_IPv6TPROXY_DenyCIDR(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	denyRules := []config.EgressDenyRule{{
		ToCIDRSet: []config.CIDRRule{{CIDR: "2001:db8::/32", Except: []string{"2001:db8:1::/48"}}},
	}}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
		EgressDeny: &denyRules,
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	// Should have a deny_cidr_tproxy6 chain with per-rule structure.
	names := rec.chainNames()
	assert.Contains(t, names, "deny_cidr_tproxy6_0",
		"should create per-rule deny CIDR TPROXY chain")

	chainRules := rec.rulesForChain("deny_cidr_tproxy6_0")
	require.NotEmpty(t, chainRules)

	// Chain should have except RETURN before CIDR ACCEPT.
	var hasReturn, hasAccept bool

	returnIdx, acceptIdx := -1, -1

	for i, r := range chainRules {
		v, _ := ruleVerdict(r)
		if v == expr.VerdictReturn && !hasReturn {
			hasReturn = true
			returnIdx = i
		}

		if v == expr.VerdictAccept && !hasAccept {
			hasAccept = true
			acceptIdx = i
		}
	}

	assert.True(t, hasReturn, "deny CIDR TPROXY chain should have except RETURN")
	assert.True(t, hasAccept, "deny CIDR TPROXY chain should have CIDR ACCEPT")
	assert.Less(t, returnIdx, acceptIdx,
		"except RETURN should come before CIDR ACCEPT")
}

// TestApplyRules_VMMode_AllowCIDRKeepsTPROXY checks that no rule of
// the mangle PREROUTING chain takes forwarded UDP to an allowed CIDR
// off the TPROXY path. That UDP keeps its mark, so the INPUT chain
// evaluates it and Envoy receives it.
func TestApplyRules_VMMode_AllowCIDRKeepsTPROXY(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		rule config.EgressRule
	}{
		"ipv4 cidr": {
			rule: config.EgressRule{ToCIDR: []string{"0.0.0.0/0"}},
		},
		"ipv4 cidr with tcp port": {
			rule: config.EgressRule{
				ToCIDR:  []string{"10.99.0.0/24"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
			},
		},
		"ipv4 cidr with udp port": {
			rule: config.EgressRule{
				ToCIDR:  []string{"10.99.0.0/24"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "5000", Protocol: "UDP"}}}},
			},
		},
		"ipv6 cidr with except": {
			rule: config.EgressRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "2001:db8::/32", Except: []string{"2001:db8:1::/48"}}},
			},
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}
			cfg := &config.Config{Egress: egressRules(tc.rule)}

			err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
			require.NoError(t, err)

			rules := rec.rulesForChain("mangle_prerouting")
			require.NotEmpty(t, rules)

			// The policy has no deny rule, so the chain does not
			// need a jump. Each jump is a branch that can end the
			// chain before the TPROXY rules.
			udpTProxy := map[byte]int{}

			for _, r := range rules {
				v, target := ruleVerdict(r)
				assert.NotEqual(t, expr.VerdictJump, v,
					"mangle_prerouting should not jump to %s", target)

				if !ruleHasTProxy(r) || !ruleMatchesL4Proto(r, unix.IPPROTO_UDP) || ruleHasDstPort(r, 53) {
					continue
				}

				for _, nfProto := range []byte{unix.NFPROTO_IPV4, unix.NFPROTO_IPV6} {
					if ruleMatchesNFProto(r, nfProto) {
						udpTProxy[nfProto]++
					}
				}
			}

			assert.Equal(t, map[byte]int{unix.NFPROTO_IPV4: 1, unix.NFPROTO_IPV6: 1}, udpTProxy,
				"each address family should have one UDP TPROXY rule for Envoy")

			// The policy creates no chain that exempts an allowed
			// CIDR from TPROXY.
			for _, chain := range rec.chainNames() {
				assert.NotContains(t, chain, "cidr_tproxy",
					"allow CIDRs should not create a TPROXY skip chain")
			}
		})
	}
}

func TestApplyRules_VMMode_Unrestricted_IPv6TPROXY(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{} // nil Egress = unrestricted

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	rules := rec.rulesForChain("mangle_prerouting")
	require.NotEmpty(t, rules)

	// VM unrestricted mode should have IPv6 marking and TPROXY dispatch.
	var (
		ipv6TCPMarkCount int
		ipv6UDPMarkCount int
		ipv6TCPTProxy    int
		ipv6DNSTProxy    int
	)

	for _, r := range rules {
		isMark := ruleHasMark(r) && !ruleHasTProxy(r)
		isIPv6 := ruleMatchesNFProto(r, 10) // NFPROTO_IPV6
		isTCP := ruleMatchesL4Proto(r, 6)

		if isTCP {
			assert.True(t, ruleHasDstPort(r, 53),
				"the chain should match forwarded TCP only on port 53")
		}

		if isMark && isIPv6 && isTCP {
			ipv6TCPMarkCount++
		}

		if isMark && isIPv6 && ruleMatchesL4Proto(r, 17) {
			ipv6UDPMarkCount++
		}

		if ruleHasTProxy(r) && isIPv6 && isTCP {
			ipv6TCPTProxy++
		}

		if ruleHasTProxy(r) && isIPv6 && ruleHasDstPort(r, 53) {
			ipv6DNSTProxy++
		}
	}

	assert.Equal(t, 1, ipv6TCPMarkCount,
		"unrestricted VM mode should mark IPv6 forwarded TCP DNS")
	assert.Equal(t, 1, ipv6UDPMarkCount,
		"unrestricted VM mode should mark IPv6 forwarded UDP")
	assert.Equal(t, 1, ipv6TCPTProxy,
		"unrestricted VM mode should have one IPv6 TCP DNS TPROXY rule")
	assert.Equal(t, 2, ipv6DNSTProxy,
		"unrestricted VM mode should have IPv6 DNS TPROXY dispatch for UDP and TCP")
}

func TestApplyRules_VMMode_IPv6TCPDNS(t *testing.T) {
	t.Parallel()

	filtered := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToCIDR:  []string{"2001:db8::/32"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "53", Protocol: "TCP"}}}},
			},
		),
	}

	tests := map[string]struct {
		cfg  *config.Config
		uids firewall.UIDs
		want bool
	}{
		"vm unrestricted": {
			cfg:  &config.Config{},
			uids: testVMUIDs,
			want: true,
		},
		// The DNS proxy receives the TCP even when an allow rule
		// names port 53 of the destination.
		"vm filtered": {
			cfg:  filtered,
			uids: testVMUIDs,
			want: true,
		},
		"container unrestricted": {
			cfg:  &config.Config{},
			uids: testUIDs,
		},
		"container filtered": {
			cfg:  filtered,
			uids: testUIDs,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, tc.cfg, tc.uids)
			require.NoError(t, err)

			rules := rec.rulesForChain("mangle_prerouting")
			require.NotEmpty(t, rules)

			// Indexes of the rules for IPv6 TCP to port 53, and of
			// the first TPROXY rule for another destination.
			markIdx, tproxyIdx, otherTProxyIdx := -1, -1, -1

			for i, r := range rules {
				isDNS := ruleMatchesNFProto(r, unix.NFPROTO_IPV6) &&
					ruleMatchesL4Proto(r, unix.IPPROTO_TCP) && ruleHasDstPort(r, 53)

				switch {
				case isDNS && ruleHasTProxy(r):
					require.Equal(t, -1, tproxyIdx, "should have one IPv6 TCP DNS TPROXY rule")

					tproxyIdx = i

				case isDNS && ruleWritesMark(r):
					require.Equal(t, -1, markIdx, "should have one IPv6 TCP DNS mark rule")

					markIdx = i

				case ruleHasTProxy(r) && !ruleHasDstPort(r, 53) && otherTProxyIdx == -1:
					otherTProxyIdx = i
				}
			}

			if !tc.want {
				assert.Equal(t, -1, markIdx, "container mode should not mark TCP DNS")
				assert.Equal(t, -1, tproxyIdx, "container mode should not TPROXY TCP DNS")

				return
			}

			require.NotEqual(t, -1, markIdx, "should mark forwarded IPv6 TCP DNS")
			require.NotEqual(t, -1, tproxyIdx, "should TPROXY forwarded IPv6 TCP DNS")
			require.NotEqual(t, -1, otherTProxyIdx, "should have a generic TPROXY rule")

			// The mark rule matches only forwarded packets, and it
			// matches them whether or not a socket listens.
			mark := rules[markIdx]
			assert.True(t, ruleMatchesNotLocalDst(mark),
				"mark rule should match only a destination that the host does not own")
			assert.True(t, ruleExcludesIIFName(mark, "lo"),
				"mark rule should exclude the loopback interface")
			assert.True(t, ruleExcludesMark(mark, 0x2),
				"mark rule should skip locally generated packets")
			assert.False(t, ruleHasSocketTransparent(mark),
				"mark rule should not depend on a transparent socket")

			// The TPROXY rule sends the TCP to port 53, which is the
			// port of the DNS proxy and the port that the sender
			// chose.
			assert.Equal(t, uint16(53), ruleTProxyPort(t, rules[tproxyIdx]),
				"TPROXY rule should send TCP DNS to port 53")

			assert.Less(t, markIdx, tproxyIdx,
				"mark rule should come before the TPROXY rule")
			assert.Less(t, tproxyIdx, otherTProxyIdx,
				"DNS TPROXY rule should come before the generic TPROXY rules")
		})
	}
}

// ruleExcludesIIFName reports whether a rule skips packets from the
// named input interface: a Meta load of IIFNAME followed by a Cmp Neq
// against the name padded to IFNAMSIZ.
//
//nolint:unparam // name is a parameter as in matchNotIIFName, which the function checks.
func ruleExcludesIIFName(r *nftables.Rule, name string) bool {
	want := make([]byte, 16)
	copy(want, name)

	for i := 0; i+1 < len(r.Exprs); i++ {
		m, ok := r.Exprs[i].(*expr.Meta)
		if !ok || m.Key != expr.MetaKeyIIFNAME || m.SourceRegister {
			continue
		}

		c, ok := r.Exprs[i+1].(*expr.Cmp)
		if ok && c.Op == expr.CmpOpNeq && c.Register == m.Register && bytes.Equal(c.Data, want) {
			return true
		}
	}

	return false
}

// ruleExcludesMark reports whether a rule skips packets that carry the
// given fwmark bits: a Meta load of MARK, a Bitwise with the bits as
// its mask, and a Cmp Eq against 0.
func ruleExcludesMark(r *nftables.Rule, bits uint32) bool {
	mask := binaryutil.NativeEndian.PutUint32(bits)
	zero := binaryutil.NativeEndian.PutUint32(0)

	for i := 0; i+2 < len(r.Exprs); i++ {
		m, ok := r.Exprs[i].(*expr.Meta)
		if !ok || m.Key != expr.MetaKeyMARK || m.SourceRegister {
			continue
		}

		b, ok := r.Exprs[i+1].(*expr.Bitwise)
		if !ok || b.SourceRegister != m.Register || !bytes.Equal(b.Mask, mask) {
			continue
		}

		c, ok := r.Exprs[i+2].(*expr.Cmp)
		if ok && c.Op == expr.CmpOpEq && c.Register == b.DestRegister && bytes.Equal(c.Data, zero) {
			return true
		}
	}

	return false
}

// ruleTProxyPort returns the port that the TPROXY expression of a rule
// sends packets to. The port is the value that the rule loads into the
// port register of the expression.
func ruleTProxyPort(t *testing.T, r *nftables.Rule) uint16 {
	t.Helper()

	for i, e := range r.Exprs {
		tp, ok := e.(*expr.TProxy)
		if !ok {
			continue
		}

		for _, prev := range r.Exprs[:i] {
			imm, ok := prev.(*expr.Immediate)
			if ok && imm.Register == tp.RegPort {
				return binaryutil.BigEndian.Uint16(imm.Data)
			}
		}
	}

	require.Fail(t, "rule has no TPROXY port")

	return 0
}

// ruleWritesMark reports whether a rule contains a Meta expression that
// writes the fwmark (SourceRegister: true with MetaKeyMARK).
func ruleWritesMark(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if m, ok := e.(*expr.Meta); ok && m.Key == expr.MetaKeyMARK && m.SourceRegister {
			return true
		}
	}

	return false
}

// ruleHasBitwise reports whether a rule contains a Bitwise expression.
func ruleHasBitwise(r *nftables.Rule) bool {
	for _, e := range r.Exprs {
		if _, ok := e.(*expr.Bitwise); ok {
			return true
		}
	}

	return false
}

func TestOutputChain_GuardMark(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		uids firewall.UIDs
		// Guard mark is always the first rule (index 0) in the output
		// chain across all modes.
		wantIndex int
	}{
		"unrestricted": {
			cfg:       &config.Config{},
			uids:      testUIDs,
			wantIndex: 0,
		},
		"blocked": {
			cfg:       &config.Config{Egress: egressRules(config.EgressRule{})},
			uids:      testUIDs,
			wantIndex: 0,
		},
		"filtered": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
				),
			},
			uids:      testUIDs,
			wantIndex: 0,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, tc.cfg, tc.uids)
			require.NoError(t, err)

			outputRules := rec.rulesForChain("output")
			require.Greater(t, len(outputRules), tc.wantIndex,
				"output chain should have enough rules for guard mark")

			guardRule := outputRules[tc.wantIndex]
			assert.True(t, ruleWritesMark(guardRule),
				"rule at index %d should write the guard mark", tc.wantIndex)
		})
	}
}

func TestMatchMark_Bitmask(t *testing.T) {
	t.Parallel()

	rec := &ruleRecorder{}
	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToCIDR: []string{"10.0.0.0/8"},
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "443", Protocol: "TCP"},
				}}},
			},
		),
	}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testVMUIDs)
	require.NoError(t, err)

	// Verify bitmask matching is used in mangle_prerouting for TPROXY
	// mark rules. TPROXY rules should use Bitwise for bitmask matching,
	// not exact equality.
	mangleRules := rec.rulesForChain("mangle_prerouting")
	require.NotEmpty(t, mangleRules)

	var foundBitmaskMark bool

	for _, r := range mangleRules {
		if !ruleHasMark(r) {
			continue
		}

		// Should use Bitwise for bitmask matching.
		if ruleHasBitwise(r) {
			foundBitmaskMark = true
		}
	}

	assert.True(t, foundBitmaskMark,
		"mangle_prerouting chain should have a bitmask mark match rule")
}

func TestApplyRules_LogRules_GateOnCtStateNew(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg *config.Config
	}{
		"unrestricted with logging": {
			cfg: &config.Config{
				Logging: &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}},
			},
		},
		"blocked with logging": {
			cfg: &config.Config{
				Egress:  egressRules(config.EgressRule{}),
				Logging: &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}},
			},
		},
		"filtered with logging": {
			cfg: &config.Config{
				Logging: &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}},
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, tt.cfg, testUIDs)
			require.NoError(t, err)

			var logRules []*nftables.Rule

			for _, r := range rec.rules {
				if ruleHasLog(r) {
					logRules = append(logRules, r)
				}
			}

			require.NotEmpty(t, logRules,
				"logging-enabled config must produce at least one log rule")

			for i, r := range logRules {
				assert.True(t, ruleHasCtState(r),
					"log rule %d must gate on ct state new", i)
			}
		})
	}
}

// TestApplyRules_LogRules_SyslogVsNFLog checks the destination of the
// log rules. The rules write to the nfnetlink_log group of
// [firewall.WithNFLogGroup], and to the kernel log without that
// option. The stats block of the config does not select the
// destination, because the caller knows whether a reader of the group
// runs.
func TestApplyRules_LogRules_SyslogVsNFLog(t *testing.T) {
	t.Parallel()

	loggingOn := &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}}

	tests := map[string]struct {
		cfg          *config.Config
		opts         []firewall.Option
		wantUseGroup bool
		wantGroup    uint16
	}{
		"logging only -> syslog": {
			cfg:          &config.Config{Logging: loggingOn},
			wantUseGroup: false,
		},
		"stats + logging without the option -> syslog": {
			cfg: &config.Config{
				Logging: loggingOn,
				Stats: &config.Stats{
					Enabled:  true,
					Firewall: &config.StatsFirewall{NFLogGroup: 9999},
				},
			},
			wantUseGroup: false,
		},
		"logging with the option -> group of the option": {
			cfg:          &config.Config{Logging: loggingOn},
			opts:         []firewall.Option{firewall.WithNFLogGroup(config.DefaultStatsFirewallNFLogGroup)},
			wantUseGroup: true,
			wantGroup:    config.DefaultStatsFirewallNFLogGroup,
		},
		"stats disabled + logging with the option -> group of the option": {
			cfg: &config.Config{
				Logging: loggingOn,
				Stats:   &config.Stats{Enabled: false},
			},
			opts:         []firewall.Option{firewall.WithNFLogGroup(config.DefaultStatsFirewallNFLogGroup)},
			wantUseGroup: true,
			wantGroup:    config.DefaultStatsFirewallNFLogGroup,
		},
		"stats + logging with the option -> group of the option, not of the config": {
			cfg: &config.Config{
				Logging: loggingOn,
				Stats: &config.Stats{
					Enabled:  true,
					Firewall: &config.StatsFirewall{NFLogGroup: 9999},
				},
			},
			opts:         []firewall.Option{firewall.WithNFLogGroup(1234)},
			wantUseGroup: true,
			wantGroup:    1234,
		},
		"stats only without firewall logging -> no log rules": {
			cfg:          &config.Config{Stats: &config.Stats{Enabled: true}},
			wantUseGroup: false,
		},
		"the option without firewall logging -> no log rules": {
			cfg:  &config.Config{Stats: &config.Stats{Enabled: true}},
			opts: []firewall.Option{firewall.WithNFLogGroup(config.DefaultStatsFirewallNFLogGroup)},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, tt.cfg, testUIDs, tt.opts...)
			require.NoError(t, err)

			var found bool

			for _, r := range rec.rules {
				log := findLog(r)
				if log == nil {
					continue
				}

				found = true

				if tt.wantUseGroup {
					assert.NotZero(t, log.Key&(1<<unix.NFTA_LOG_GROUP),
						"NFLog mode must set NFTA_LOG_GROUP")
					assert.Equal(t, tt.wantGroup, log.Group)
				} else {
					assert.Zero(t, log.Key&(1<<unix.NFTA_LOG_GROUP),
						"syslog mode must not set NFTA_LOG_GROUP")
					assert.Zero(t, log.Group)
				}
			}

			if tt.cfg.FirewallLoggingEnabled() {
				assert.True(t, found, "logging-enabled config must emit log rules")
			} else {
				assert.False(t, found, "logging-disabled config must not emit log rules")
			}
		})
	}
}

// allowLogIndices returns the egress index in the prefix of each
// allow log rule of rules. It fails the test when an allow log rule
// does not precede an ACCEPT that matches the same packets.
func allowLogIndices(t *testing.T, rules []*nftables.Rule) []int {
	t.Helper()

	var indices []int

	for i, r := range rules {
		log := findLog(r)
		if log == nil {
			continue
		}

		kind, idx, ok := logprefix.Decode(string(log.Data))
		require.True(t, ok, "log prefix %q must decode", log.Data)

		if kind != logprefix.KindAllow {
			continue
		}

		require.Less(t, i+1, len(rules), "allow log rule must precede a rule")

		next := rules[i+1]
		verdict, _ := ruleVerdict(next)
		require.Equal(t, expr.VerdictAccept, verdict, "allow log rule must precede an ACCEPT")

		// The log rule holds the matches of the ACCEPT, then the
		// ct state match and the log expression.
		matches := next.Exprs[:len(next.Exprs)-1]
		require.Greater(t, len(r.Exprs), len(matches))
		assert.Equal(t, matches, r.Exprs[:len(matches)],
			"allow log rule must match the packets of its ACCEPT")

		indices = append(indices, idx)
	}

	return indices
}

// denyLogIndices returns the index in the prefix of each deny log
// rule of rules. The index of a catch-all deny log rule is negative.
// Every other index names a rule of egressDeny. The helper fails the
// test when the log rule of such an index does not precede a DROP
// that matches the same packets.
func denyLogIndices(t *testing.T, rules []*nftables.Rule) []int {
	t.Helper()

	var indices []int

	for i, r := range rules {
		log := findLog(r)
		if log == nil {
			continue
		}

		kind, idx, ok := logprefix.Decode(string(log.Data))
		require.True(t, ok, "log prefix %q must decode", log.Data)

		if kind != logprefix.KindDeny {
			continue
		}

		indices = append(indices, idx)

		if idx < 0 {
			continue
		}

		require.Less(t, i+1, len(rules), "deny log rule must precede a rule")

		next := rules[i+1]
		verdict, _ := ruleVerdict(next)
		require.Equal(t, expr.VerdictDrop, verdict, "deny log rule must precede a DROP")

		// The log rule holds the matches of the DROP, then the
		// ct state match and the log expression.
		matches := next.Exprs[:len(next.Exprs)-1]
		require.Greater(t, len(r.Exprs), len(matches))
		assert.Equal(t, matches, r.Exprs[:len(matches)],
			"deny log rule must match the packets of its DROP")
		assert.True(t, ruleHasCtState(r), "deny log rule must gate on ct state new")
	}

	return indices
}

// logIndicesByChain returns the indices in the prefixes of the log
// rules of rec, by chain name and in rule order: the allow log rules
// in allow and the deny log rules in deny. It fails the test in each
// of these cases:
//
//   - An allow log rule does not precede an ACCEPT that matches the
//     same packets.
//   - A deny log rule with an egressDeny index does not precede a DROP
//     that matches the same packets.
//   - An ACCEPT of a per-rule allow chain (cidr_N or icmp_N) or a
//     DROP of a per-rule deny chain (deny_cidr_N or deny_icmp_N) has
//     no log rule in front of it.
//   - A NAT chain of a deny rule (deny_cidr_nat_N) or of an allow
//     rule (cidr_nat_N) holds a log rule.
func logIndicesByChain(t *testing.T, rec *ruleRecorder) (map[string][]int, map[string][]int) {
	t.Helper()

	allow := make(map[string][]int)
	deny := make(map[string][]int)

	for _, c := range rec.chains {
		var rules []*nftables.Rule

		for _, r := range rec.rules {
			if r.Chain == c {
				rules = append(rules, r)
			}
		}

		if indices := allowLogIndices(t, rules); len(indices) > 0 {
			allow[c.Name] = append(allow[c.Name], indices...)
		}

		if indices := denyLogIndices(t, rules); len(indices) > 0 {
			deny[c.Name] = append(deny[c.Name], indices...)
		}

		// The verdict that every rule of a per-rule chain logs.
		var logged expr.VerdictKind

		switch {
		case strings.HasPrefix(c.Name, "deny_cidr_nat_"), strings.HasPrefix(c.Name, "cidr_nat_"):
			for _, r := range rules {
				assert.False(t, ruleHasLog(r), "NAT chain %s must not log", c.Name)
			}

			continue

		case strings.HasPrefix(c.Name, "cidr_"), strings.HasPrefix(c.Name, "icmp_"):
			logged = expr.VerdictAccept
		case strings.HasPrefix(c.Name, "deny_cidr_"), strings.HasPrefix(c.Name, "deny_icmp_"):
			logged = expr.VerdictDrop
		default:
			continue
		}

		for i, r := range rules {
			if ruleHasLog(r) {
				continue
			}

			if verdict, _ := ruleVerdict(r); verdict != logged {
				continue
			}

			require.Positive(t, i, "verdict rule %d of chain %s must follow a log rule", i, c.Name)
			require.NotNil(t, findLog(rules[i-1]),
				"verdict rule %d of chain %s must follow a log rule", i, c.Name)
		}
	}

	return allow, deny
}

func TestApplyRules_LogRules_PerRuleAllowIndex(t *testing.T) {
	t.Parallel()

	udp := func(port string) config.PortRule {
		return config.PortRule{Ports: []config.Port{{Port: port, Protocol: "UDP"}}}
	}

	tests := map[string]struct {
		egress     []config.EgressRule
		egressDeny []config.EgressDenyRule
		// want maps each chain with allow log rules to the egress
		// indices in their prefixes, in rule order.
		want map[string][]int
		// wantDeny maps each chain with deny log rules to the
		// egressDeny indices in their prefixes, in rule order. The
		// index of the catch-all before a terminal DROP is -1.
		wantDeny map[string][]int
	}{
		"each kind of rule": {
			egress: []config.EgressRule{
				// 0: TCP to an FQDN goes to Envoy, so the firewall
				// accepts none of it.
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "envoy.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
				},
				// 1: CIDR rule.
				{ToCIDR: []string{"10.0.0.0/8"}},
				// 2: open UDP port.
				{ToPorts: []config.PortRule{udp("5353")}},
				// 3: FQDN rule with a UDP port.
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "udp.example.com"}},
					ToPorts: []config.PortRule{udp("443")},
				},
				// 4: catch-all FQDN rule.
				{ToFQDNs: []config.FQDNSelector{{MatchName: "any.example.com"}}},
				// 5: ICMP rule.
				{ICMPs: []config.ICMPRule{{Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}}}}},
				// 6: second CIDR rule.
				{ToCIDR: []string{"192.0.2.0/24"}},
			},
			egressDeny: []config.EgressDenyRule{
				{ToCIDR: []string{"10.1.0.0/16"}},
				{ICMPs: []config.ICMPRule{{Fields: []config.ICMPField{{Family: "IPv4", Type: "13"}}}}},
			},
			want: map[string][]int{
				"cidr_0": {1},
				"cidr_1": {6},
				// Open port, FQDN UDP v4 and v6, catch-all v4 and
				// v6, and ICMP.
				"terrarium_output": {5, 2, 3, 3, 4, 4},
			},
			wantDeny: map[string][]int{
				"output":      {-1},
				"deny_cidr_0": {0},
				// Deny ICMP, then the catch-all.
				"terrarium_output": {1, -1},
			},
		},
		"port-scoped CIDR, port range, and scoped ICMP": {
			egress: []config.EgressRule{
				// 0: TCP to an FQDN goes to Envoy.
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "envoy.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
				},
				// 1: CIDR rule with a UDP port and an L7 TCP port.
				// Envoy handles the L7 port, so only the UDP port
				// has an ACCEPT.
				{
					ToCIDR: []string{"198.51.100.0/24"},
					ToPorts: []config.PortRule{
						udp("53"),
						{
							Ports: []config.Port{{Port: "80", Protocol: "TCP"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						},
					},
				},
				// 2: CIDR rule with serverNames. Envoy handles all
				// of it, so the rule has no chain.
				{
					ToCIDR: []string{"192.0.2.0/24"},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"sni.example.com"},
					}},
				},
				// 3: open TCP port range.
				{ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "8000", EndPort: 9000, Protocol: "TCP"}},
				}}},
				// 4: ICMP rule scoped to an FQDN.
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "icmp.example.com"}},
					ICMPs:   []config.ICMPRule{{Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}}}},
				},
				// 5: ICMP rule scoped to a CIDR.
				{
					ToCIDR: []string{"203.0.113.0/24"},
					ICMPs:  []config.ICMPRule{{Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}}}},
				},
			},
			egressDeny: []config.EgressDenyRule{
				{ToPorts: []config.PortRule{udp("9999")}},
			},
			// Every ACCEPT of a per-rule chain has a log rule, so
			// cidr_0 holds one ACCEPT, for UDP 53.
			// The ICMP rules accept only ICMP, so they resolve
			// neither as a CIDR rule nor as a catch-all FQDN rule.
			want: map[string][]int{
				"cidr_0": {1},
				"icmp_0": {5},
				// ICMP set lookup, TCP range.
				"terrarium_output": {4, 3},
			},
			wantDeny: map[string][]int{
				"output": {-1},
				// Deny port, then the catch-all.
				"terrarium_output": {0, -1},
			},
		},
		"port-only rule that opens every port": {
			egress: []config.EgressRule{
				// 0: CIDR rule. The accept of rule 3 covers it, so
				// it has no chain.
				{ToCIDR: []string{"10.0.0.0/8"}},
				// 1: open UDP port. The accept of rule 3 covers it.
				{ToPorts: []config.PortRule{udp("5353")}},
				// 2: ICMP rule.
				{ICMPs: []config.ICMPRule{{Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}}}}},
				// 3: a rule that lists port 0. The accept of rule 4
				// covers it.
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}}},
				// 4: the first rule that opens every port of every
				// protocol.
				{ToPorts: []config.PortRule{{}}},
				// 5: a second rule that opens every port of every
				// protocol.
				{ToPorts: []config.PortRule{{}}},
			},
			want: map[string][]int{
				// ICMP, then the accept of all filtered traffic.
				"terrarium_output": {2, 4},
			},
			wantDeny: map[string][]int{
				"output":           {-1},
				"terrarium_output": {-1},
			},
		},
		"port-only rules that list port 0": {
			egress: []config.EgressRule{
				// 0: CIDR rule.
				{ToCIDR: []string{"10.0.0.0/8"}},
				// 1: open UDP port.
				{ToPorts: []config.PortRule{udp("5353")}},
				// 2: ICMP rule.
				{ICMPs: []config.ICMPRule{{Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}}}}},
				// 3: every TCP port.
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}}},
				// 4: every UDP port.
				{ToPorts: []config.PortRule{udp("0")}},
				// 5: every TCP port and every UDP port. Rules 3 and
				// 4 already hold both accepts.
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}}},
			},
			want: map[string][]int{
				"cidr_0": {0},
				// ICMP, every TCP port, every UDP port, and the
				// open UDP port.
				"terrarium_output": {2, 3, 4, 1},
			},
			wantDeny: map[string][]int{
				"output":           {-1},
				"terrarium_output": {-1},
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{
				Logging:    &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}},
				Stats:      &config.Stats{Enabled: true},
				Egress:     &tc.egress,
				EgressDeny: &tc.egressDeny,
			}
			require.NoError(t, cfg.Validate(t.Context()))

			rec := &ruleRecorder{}

			err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
			require.NoError(t, err)

			allow, deny := logIndicesByChain(t, rec)
			assert.Equal(t, tc.want, allow)
			assert.Equal(t, tc.wantDeny, deny)
		})
	}
}

func TestApplyRules_LogRules_DenyRuleIndex(t *testing.T) {
	t.Parallel()

	udp := func(port string) config.PortRule {
		return config.PortRule{Ports: []config.Port{{Port: port, Protocol: "UDP"}}}
	}

	echo := []config.ICMPRule{{Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}}}}

	tests := map[string]struct {
		egressDeny []config.EgressDenyRule
		// want maps each chain with deny log rules to the
		// egressDeny indices in their prefixes, in rule order. The
		// index of the catch-all before a terminal DROP is -1.
		want map[string][]int
	}{
		"each kind of deny rule": {
			egressDeny: []config.EgressDenyRule{
				// 0: port-only rule.
				{ToPorts: []config.PortRule{udp("9999")}},
				// 1: CIDR rule. Its chain is deny_cidr_0, so the
				// chain number differs from the index of the rule.
				{ToCIDR: []string{"10.1.0.0/16"}},
				// 2: ICMP rule for every destination.
				{ICMPs: echo},
				// 3: CIDR rule with two ports and an except range.
				// The RETURN of the except range logs nothing.
				{
					ToCIDRSet: []config.CIDRRule{{CIDR: "172.16.0.0/12", Except: []string{"172.16.1.0/24"}}},
					ToPorts:   []config.PortRule{udp("53"), udp("123")},
				},
				// 4: IPv6 CIDR rule.
				{ToCIDR: []string{"2001:db8::/32"}},
			},
			want: map[string][]int{
				"output":      {-1},
				"deny_cidr_0": {1},
				"deny_cidr_1": {3, 3},
				"deny_cidr_2": {4},
				// Deny port, deny ICMP, then the catch-all.
				"terrarium_output": {0, 2, -1},
			},
		},
		"ICMP rule scoped to a CIDR": {
			egressDeny: []config.EgressDenyRule{
				// 0: ICMP rule for every destination.
				{ICMPs: echo},
				// 1: ICMP rule scoped to a CIDR with an except
				// range. The RETURN of the except range logs
				// nothing.
				{
					ToCIDRSet: []config.CIDRRule{{CIDR: "203.0.113.0/24", Except: []string{"203.0.113.128/25"}}},
					ICMPs:     echo,
				},
			},
			want: map[string][]int{
				"output": {-1},
				// Rule 1 drops only ICMP, so it does not resolve
				// as a CIDR rule.
				"deny_icmp_0": {1},
				// Deny ICMP of rule 0, then the catch-all.
				"terrarium_output": {0, -1},
			},
		},
		"port-only rules": {
			egressDeny: []config.EgressDenyRule{
				// 0: a CIDR rule, so the first port-only rule is not
				// at index 0.
				{ToCIDR: []string{"10.1.0.0/16"}},
				// 1: the first rule that denies UDP 9999.
				{ToPorts: []config.PortRule{udp("9999")}},
				// 2: denies UDP 9999 again, and UDP 53 for the
				// first time.
				{ToPorts: []config.PortRule{udp("9999"), udp("53")}},
				// 3: denies every port.
				{ToPorts: []config.PortRule{{}}},
			},
			want: map[string][]int{
				"output":      {-1},
				"deny_cidr_0": {0},
				// Every port, UDP 53, UDP 9999, then the catch-all.
				"terrarium_output": {3, 2, 1, -1},
			},
		},
	}

	modes := map[string]firewall.UIDs{
		"container": testUIDs,
		"vm":        testVMUIDs,
	}

	for name, tc := range tests {
		// Validate normalizes the rules in place, so it runs one
		// time for each case, before the parallel subtests read the
		// config.
		cfg := &config.Config{
			Logging: &config.LoggingConfig{Firewall: &config.FirewallLogging{Enabled: true}},
			Stats:   &config.Stats{Enabled: true},
			Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
			}),
			EgressDeny: &tc.egressDeny,
		}
		require.NoError(t, cfg.Validate(t.Context()))

		for mode, uids := range modes {
			t.Run(name+" in "+mode+" mode", func(t *testing.T) {
				t.Parallel()

				rec := &ruleRecorder{}

				err := firewall.ApplyRules(t.Context(), rec, cfg, uids)
				require.NoError(t, err)

				// logIndicesByChain checks that every deny log rule
				// with an index precedes a DROP of the same packets.
				// It also checks that every DROP of a per-rule deny
				// chain has a log rule.
				allow, deny := logIndicesByChain(t, rec)
				assert.Empty(t, allow)
				assert.Equal(t, tc.want, deny)

				// The deny rules of terrarium_output run before
				// every allow rule, so their DROPs are the DROPs
				// before the catch-all. Each one has a log rule.
				rules := rec.rulesForChain("terrarium_output")
				for i, r := range rules[:len(rules)-1] {
					if verdict, _ := ruleVerdict(r); verdict != expr.VerdictDrop {
						continue
					}

					require.Positive(t, i)
					assert.True(t, ruleHasLog(rules[i-1]),
						"DROP %d of terrarium_output must follow a deny log rule", i)
				}
			})
		}
	}
}

func TestApplyRules_LogRules_PerRuleAllowOff(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
			config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "5353", Protocol: "UDP"}}}},
			},
		),
		EgressDeny: &[]config.EgressDenyRule{
			{ToCIDR: []string{"10.1.0.0/16"}},
			{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "9999", Protocol: "UDP"}}}}},
			{ICMPs: []config.ICMPRule{{Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}}}}},
		},
	}
	require.NoError(t, cfg.Validate(t.Context()))

	rec := &ruleRecorder{}

	err := firewall.ApplyRules(t.Context(), rec, cfg, testUIDs)
	require.NoError(t, err)

	for _, r := range rec.rules {
		assert.False(t, ruleHasLog(r), "logging-disabled config must not emit log rules")
	}
}
