//go:build linux

package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/firewall/logprefix"
)

// logEmitter selects the destination for a firewall log expression:
// syslog via `log prefix "..."`, or nfnetlink_log group N via
// `log group N prefix "..."` (consumed by [nflog.Reader] in userspace).
//
// [ApplyRules] builds it one time from the parsed [*config.Config]
// and from its [Option] values, and passes it to the rule helpers of
// each mode.
type logEmitter struct {
	enabled  bool
	useGroup bool
	group    uint16
}

// Option configures [ApplyRules].
//
// The following options are available:
//
//   - [WithNFLogGroup]
type Option func(*logEmitter)

// WithNFLogGroup sends the firewall log to the nfnetlink_log group
// with the number group, as `log group N prefix "..."` rules do.
// Without this option, the log rules of [ApplyRules] write to the
// kernel log.
//
// The kernel does not write the entries of a group to the kernel log.
// It drops each entry of a group that no process reads. Pass the
// option only while a reader of the group runs, such as an
// [nflog.Reader]. An [Option].
func WithNFLogGroup(group uint16) Option {
	return func(le *logEmitter) {
		le.useGroup = true
		le.group = group
	}
}

// expr returns the nftables log expressions for prefix. Callers gate
// emission on [logEmitter.enabled] before calling.
func (le logEmitter) expr(prefix string) []expr.Any {
	if le.useGroup {
		return logGroupPrefix(le.group, prefix)
	}

	return logPrefix(prefix)
}

// emit appends a `ct state new` log rule for kind+ruleIdx to chain
// when the emitter is enabled. The extra match expressions are
// prepended for rules that need extra scoping (e.g. the postrouting
// guard's UID and non-loopback predicates). No-op when the emitter is
// disabled. A negative ruleIdx encodes a catch-all, which is a
// [logprefix] payload without a rule segment.
func (le logEmitter) emit(
	conn Conn, table *nftables.Table, chain *nftables.Chain,
	kind logprefix.Kind, ruleIdx int, extra ...[]expr.Any,
) {
	if !le.enabled {
		return
	}

	groups := append([][]expr.Any{}, extra...)
	groups = append(groups,
		matchCtState(expr.CtStateBitNEW),
		le.expr(logprefix.Encode(kind, ruleIdx)),
	)

	conn.AddRule(&nftables.Rule{
		Table: table, Chain: chain,
		Exprs: flatExprs(groups...),
	})
}

// accept appends to chain a rule that accepts the packets that match
// every group of matches. When the emitter is enabled, a log rule
// with the same matches precedes the accept, so the first packet of
// each new flow logs as allowed by the egress rule at egressIdx.
func (le logEmitter) accept(
	conn Conn, table *nftables.Table, chain *nftables.Chain,
	egressIdx int, matches ...[]expr.Any,
) {
	le.verdict(conn, table, chain, expr.VerdictAccept, egressIdx, matches...)
}

// drop appends to chain a rule that drops the packets that match
// every group of matches. When the emitter is enabled, a log rule
// with the same matches precedes the drop, so the first packet of
// each new flow logs as denied by the egressDeny rule at denyIdx.
func (le logEmitter) drop(
	conn Conn, table *nftables.Table, chain *nftables.Chain,
	denyIdx int, matches ...[]expr.Any,
) {
	le.verdict(conn, table, chain, expr.VerdictDrop, denyIdx, matches...)
}

// verdict appends to chain a rule that applies verdict to the packets
// that match every group of matches. When the emitter is enabled, a
// log rule with the same matches precedes it, so the first packet of
// each new flow logs with ruleIdx. An accept logs as
// [logprefix.KindAllow], and its ruleIdx is an index into egress.
// Every other verdict logs as [logprefix.KindDeny], and its ruleIdx
// is an index into egressDeny.
func (le logEmitter) verdict(
	conn Conn, table *nftables.Table, chain *nftables.Chain,
	verdict expr.VerdictKind, ruleIdx int, matches ...[]expr.Any,
) {
	kind := logprefix.KindDeny
	if verdict == expr.VerdictAccept {
		kind = logprefix.KindAllow
	}

	le.emit(conn, table, chain, kind, ruleIdx, matches...)

	conn.AddRule(&nftables.Rule{
		Table: table, Chain: chain,
		Exprs: flatExprs(append(slices.Clone(matches), verdictExprs(verdict))...),
	})
}

// CheckBootTables verifies that both boot-time nftables tables exist
// before the daemon replaces them with policy rules. In VM mode, the
// host is expected to create these tables at boot (e.g., via NixOS
// networking.nftables.tables). If either table is missing, egress may
// escape unfiltered during restart gaps. This is purely diagnostic:
// warnings are logged but startup is not blocked.
func CheckBootTables(ctx context.Context, conn *nftables.Conn) {
	for _, name := range []string{TableName, GuardTableName} {
		_, err := conn.ListTableOfFamily(name, nftables.TableFamilyINet)
		if err != nil {
			slog.WarnContext(ctx,
				"boot-time nftables table missing, host may be misconfigured",
				slog.String("table", name),
				slog.Any("err", err),
			)
		}
	}
}

// ApplyRules deletes the existing terrarium tables, builds the full
// nftables ruleset (tables, chains, sets, rules), and applies it
// atomically via Flush. A single inet-family table replaces all four
// iptables tables (nat/filter x IPv4/IPv6). In VM mode, when the
// policy does not block all egress, a bridge-family table of the same
// name holds the chain that takes forwarded UDP away from Linux
// bridges. That chain needs a kernel of version 6.4 or later. It
// leaves the frames of each port in [config.Config.BridgeUplinks] with
// the bridge.
//
// The ruleset holds log rules only when cfg enables the firewall log
// with [config.Config.FirewallLoggingEnabled]. The log rules write to
// the kernel log, or to the group of [WithNFLogGroup]. The stats block
// of cfg does not select the destination, because only the caller
// knows whether a reader of the group runs.
func ApplyRules(ctx context.Context, conn Conn, cfg *config.Config, uids UIDs, opts ...Option) error {
	deleteTables(ctx, conn)

	table := conn.AddTable(&nftables.Table{
		Name:   TableName,
		Family: nftables.TableFamilyINet,
	})

	emitter := logEmitter{enabled: cfg.FirewallLoggingEnabled()}
	for _, opt := range opts {
		opt(&emitter)
	}

	switch {
	case cfg.IsEgressUnrestricted():
		addUnrestrictedRules(conn, table, cfg, uids, emitter)
	case cfg.IsEgressBlocked():
		addBlockedRules(conn, table, cfg, uids, emitter)
	default:
		err := addFilterRules(ctx, conn, table, cfg, uids, emitter)
		if err != nil {
			return err
		}
	}

	err := conn.Flush()
	if err != nil {
		return fmt.Errorf("applying nftables rules: %w", err)
	}

	return nil
}

// Cleanup removes the terrarium tables of the inet family and of the
// bridge family, with all their chains, rules, and sets.
func Cleanup(ctx context.Context, conn Conn) error {
	deleteTables(ctx, conn)

	return nil
}

// deleteTables deletes the terrarium table of each family. A table
// that does not exist is not an error. Each table has its own batch,
// because the kernel rejects a whole batch when one table of the
// batch does not exist.
func deleteTables(ctx context.Context, conn Conn) {
	for _, family := range []nftables.TableFamily{
		nftables.TableFamilyINet,
		nftables.TableFamilyBridge,
	} {
		conn.DelTable(&nftables.Table{
			Name:   TableName,
			Family: family,
		})

		err := conn.Flush()
		if err != nil {
			slog.DebugContext(ctx, "deleting terrarium table (may not exist)",
				slog.Any("family", family),
				slog.Any("err", err),
			)
		}
	}
}

// UpdateFQDNSet adds IP addresses to an nftables set with per-element
// timeouts. Replaces the previous ipset restore approach. Uses its
// own [*nftables.Conn] to avoid batching conflicts with rule setup.
func UpdateFQDNSet(conn *nftables.Conn, setName string, ips []net.IP, ttl time.Duration) error {
	table := &nftables.Table{
		Name:   TableName,
		Family: nftables.TableFamilyINet,
	}

	set, err := conn.GetSetByName(table, setName)
	if err != nil {
		return fmt.Errorf("getting set %s: %w", setName, err)
	}

	var elements []nftables.SetElement

	for _, ip := range ips {
		key := ip.To4()
		if key == nil {
			key = ip.To16()
		}

		elements = append(elements, nftables.SetElement{
			Key:     key,
			Timeout: ttl,
		})
	}

	if len(elements) > 0 {
		err = conn.SetAddElements(set, elements)
		if err != nil {
			return fmt.Errorf("adding elements to %s: %w", setName, err)
		}
	}

	err = conn.Flush()
	if err != nil {
		return fmt.Errorf("flushing FQDN set update: %w", err)
	}

	return nil
}

func addUnrestrictedRules(conn Conn, table *nftables.Table, cfg *config.Config, uids UIDs, emitter logEmitter) {
	policy := nftables.ChainPolicyDrop
	outputChain := conn.AddChain(&nftables.Chain{
		Name:     chainOutput,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	})

	// The catch-all TCP listener of Envoy and its listeners of ports
	// 80 and 443 forward a connection to its original destination.
	// The reject rules keep Envoy from those listeners, and they go
	// before the rules that accept loopback traffic.
	addOutputGuardMark(conn, table, outputChain)
	addEnvoyOriginalDstReject(conn, table, outputChain, uids, unrestrictedOriginalDstPorts(cfg))
	addOutputLoopbackAccepts(conn, table, outputChain, 0)
	addOutputEstablishedAndICMP(conn, table, outputChain, uids)

	emitter.emit(conn, table, outputChain, logprefix.KindAllow, -1)

	conn.AddRule(&nftables.Rule{
		Table: table, Chain: outputChain,
		Exprs: flatExprs(verdictExprs(expr.VerdictAccept)),
	})

	// NAT: 80, 443, TCPForwards, and catch-all TCP.
	addUnrestrictedNAT(conn, table, cfg, uids)

	// VM mode: NAT PREROUTING for DNS and FORWARD for forwarded traffic.
	if uids.VMMode {
		addUnrestrictedNATPreRouting(conn, table, cfg.TCPForwards)
		addForwardChainUnrestricted(conn, table)
	}

	// Mangle chains for TPROXY of UDP and of forwarded IPv6 TCP DNS.
	// Forwarded IPv4 TCP to the ports of Envoy uses DNAT in NAT PREROUTING.
	addMangleOutputChain(conn, table, uids)
	addManglePreRoutingChain(conn, table, port16(config.CatchAllUDPProxyPort), nil,
		nil, nil, uids)

	// VM mode: take forwarded UDP away from Linux bridges, so that
	// the TPROXY rules of the mangle PREROUTING chain deliver it.
	if uids.VMMode {
		addBridgePreRoutingChain(conn, cfg.BridgeUplinks)
	}

	// Belt-and-suspenders: drop terrarium traffic that escapes
	// NAT REDIRECT / TPROXY and leaves on non-loopback interfaces.
	addPostroutingGuard(conn, table, emitter, uids)
}

func addBlockedRules(conn Conn, table *nftables.Table, _ *config.Config, uids UIDs, emitter logEmitter) {
	// VM mode: FORWARD chain with only established/related ACCEPT
	// (all new forwarded traffic is dropped for fail-closed semantics).
	if uids.VMMode {
		addForwardChainBlocked(conn, table)
	}

	policy := nftables.ChainPolicyDrop
	outputChain := conn.AddChain(&nftables.Chain{
		Name:     chainOutput,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	})

	addOutputBaseRules(conn, table, outputChain, 0)

	// VM mode: accept Envoy UID before terminal DROP so Envoy
	// can drain connections during shutdown.
	if uids.VMMode {
		conn.AddRule(&nftables.Rule{
			Table: table, Chain: outputChain,
			Exprs: flatExprs(
				matchUID(uids.Envoy),
				verdictExprs(expr.VerdictAccept),
			),
		})
	}

	addOutputEstablishedAndICMP(conn, table, outputChain, uids)

	emitter.emit(conn, table, outputChain, logprefix.KindDeny, -1)

	conn.AddRule(&nftables.Rule{
		Table: table, Chain: outputChain,
		Exprs: flatExprs(verdictExprs(expr.VerdictDrop)),
	})

	// NAT: redirect DNS to local proxy even in blocked mode so the
	// proxy can return REFUSED instead of leaking to external DNS.
	natChain := conn.AddChain(&nftables.Chain{
		Name:     chainNATOutput,
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityNATDest,
	})

	if uids.VMMode {
		for _, uid := range []uint32{uids.Envoy, uids.Root} {
			conn.AddRule(&nftables.Rule{
				Table: table, Chain: natChain,
				Exprs: flatExprs(
					matchUID(uid),
					verdictExprs(expr.VerdictAccept),
				),
			})
		}
	}

	addDNSRedirect(conn, table, natChain, uids)
}

// setRef holds the v4 and v6 set objects for a single FQDN rule.
type setRef struct {
	set4, set6 *nftables.Set
}

func addFilterRules(
	ctx context.Context, conn Conn, table *nftables.Table,
	cfg *config.Config, uids UIDs, emitter logEmitter,
) error {
	resolvedPorts := cfg.ResolvePorts(ctx)
	cidr4, cidr6 := cfg.ResolveCIDRRules(ctx)
	allCIDRs := slices.Concat(cidr4, cidr6)
	deny4, deny6 := cfg.ResolveDenyCIDRRules(ctx)
	allDenyCIDRs := slices.Concat(deny4, deny6)
	denyPortOnly := cfg.ResolveDenyPortOnlyRules(ctx)
	openPortRules := cfg.ResolveOpenPortRules(ctx)
	fqdnRulePorts := cfg.ResolveFQDNNonTCPPorts(ctx)
	catchAllFQDNRules := cfg.ResolveCatchAllFQDNRules()
	icmpFQDNRules := cfg.ResolveICMPFQDNRules()
	unrestrictedIdx, unrestricted := cfg.UnrestrictedOpenPortsIndex()

	// Create FQDN sets before rules reference them.
	fqdnSets := make(map[int]setRef)

	for _, frp := range fqdnRulePorts {
		s4 := &nftables.Set{
			Table:      table,
			Name:       config.FQDNSetName(frp.RuleIndex, false),
			KeyType:    nftables.TypeIPAddr,
			HasTimeout: true,
		}
		err := conn.AddSet(s4, nil)
		if err != nil {
			return fmt.Errorf("creating set %s: %w", s4.Name, err)
		}

		s6 := &nftables.Set{
			Table:      table,
			Name:       config.FQDNSetName(frp.RuleIndex, true),
			KeyType:    nftables.TypeIP6Addr,
			HasTimeout: true,
		}

		err = conn.AddSet(s6, nil)
		if err != nil {
			return fmt.Errorf("creating set %s: %w", s6.Name, err)
		}

		fqdnSets[frp.RuleIndex] = setRef{set4: s4, set6: s6}
	}

	// Create catch-all FQDN sets (all-port ipset enforcement).
	catchAllSets := make(map[int]setRef)

	for _, rule := range catchAllFQDNRules {
		s4 := &nftables.Set{
			Table:      table,
			Name:       config.CatchAllFQDNSetName(rule.RuleIndex, false),
			KeyType:    nftables.TypeIPAddr,
			HasTimeout: true,
		}

		err := conn.AddSet(s4, nil)
		if err != nil {
			return fmt.Errorf("creating set %s: %w", s4.Name, err)
		}

		s6 := &nftables.Set{
			Table:      table,
			Name:       config.CatchAllFQDNSetName(rule.RuleIndex, true),
			KeyType:    nftables.TypeIP6Addr,
			HasTimeout: true,
		}

		err = conn.AddSet(s6, nil)
		if err != nil {
			return fmt.Errorf("creating set %s: %w", s6.Name, err)
		}

		catchAllSets[rule.RuleIndex] = setRef{set4: s4, set6: s6}
	}

	// Create ICMP FQDN sets (ICMP+toFQDNs rules).
	icmpFQDNSets := make(map[int]setRef)

	for _, ruleIdx := range icmpFQDNRules {
		s4 := &nftables.Set{
			Table:      table,
			Name:       config.ICMPFQDNSetName(ruleIdx, false),
			KeyType:    nftables.TypeIPAddr,
			HasTimeout: true,
		}

		err := conn.AddSet(s4, nil)
		if err != nil {
			return fmt.Errorf("creating set %s: %w", s4.Name, err)
		}

		s6 := &nftables.Set{
			Table:      table,
			Name:       config.ICMPFQDNSetName(ruleIdx, true),
			KeyType:    nftables.TypeIP6Addr,
			HasTimeout: true,
		}

		err = conn.AddSet(s6, nil)
		if err != nil {
			return fmt.Errorf("creating set %s: %w", s6.Name, err)
		}

		icmpFQDNSets[ruleIdx] = setRef{set4: s4, set6: s6}
	}

	// OUTPUT chain (filter).
	policy := nftables.ChainPolicyDrop
	outputChain := conn.AddChain(&nftables.Chain{
		Name:     chainOutput,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	})

	addOutputBaseRules(conn, table, outputChain, tproxyMark)

	terrariumChain := conn.AddChain(&nftables.Chain{
		Name:  "terrarium_output",
		Table: table,
	})

	// Envoy ACCEPT: Envoy can reach any IP (domain allowlist
	// in Envoy config provides security).
	conn.AddRule(&nftables.Rule{
		Table: table, Chain: outputChain,
		Exprs: flatExprs(
			matchUID(uids.Envoy),
			verdictExprs(expr.VerdictAccept),
		),
	})

	if uids.VMMode {
		// VM mode: established connections, ICMP, and root DNS must
		// be accepted before the unconditional jump into policy
		// evaluation, otherwise the jump catches all traffic and
		// these rules become unreachable.
		addOutputEstablishedAndICMP(conn, table, outputChain, uids)

		// All remaining non-Envoy traffic enters policy evaluation.
		conn.AddRule(&nftables.Rule{
			Table: table, Chain: outputChain,
			Exprs: flatExprs(
				verdictExprs(expr.VerdictJump, "terrarium_output"),
			),
		})
	} else {
		// Container mode: only the Terrarium UID is dispatched.
		// This avoids the `! --uid-owner` negation pattern and its
		// ownerless-packet problem with meta skuid.
		conn.AddRule(&nftables.Rule{
			Table: table, Chain: outputChain,
			Exprs: flatExprs(
				matchUID(uids.Terrarium),
				verdictExprs(expr.VerdictJump, "terrarium_output"),
			),
		})

		addOutputEstablishedAndICMP(conn, table, outputChain, uids)
	}

	emitter.emit(conn, table, outputChain, logprefix.KindDeny, -1)

	conn.AddRule(&nftables.Rule{
		Table: table, Chain: outputChain,
		Exprs: flatExprs(verdictExprs(expr.VerdictDrop)),
	})

	// Resolve ICMP rules.
	allowICMPs := cfg.ResolveICMPRules()
	denyICMPs := cfg.ResolveDenyICMPRules()

	// Rules for the terrarium_output chain.
	// Deny chains first: deny takes precedence over allow.
	addDenyCIDRChains(conn, table, terrariumChain, allDenyCIDRs, uids, emitter)
	addDenyPortRules(conn, table, terrariumChain, denyPortOnly, uids, emitter)
	addDenyICMPRules(conn, table, terrariumChain, denyICMPs, uids, emitter)

	if !unrestricted {
		addCIDRChains(conn, table, terrariumChain, allCIDRs, uids, emitter)
	}

	// Allow ICMP rules (after deny, after CIDR).
	addICMPRules(conn, table, terrariumChain, allowICMPs, icmpFQDNSets, uids, emitter)

	if unrestricted {
		// Unrestricted open ports: a rule with toPorts and no L3
		// selector has a toPorts entry without ports, which allows
		// every protocol on every port. ACCEPT all user traffic, and
		// log it with the index of the first such rule. The NAT
		// REDIRECT rules still send the TCP of the FQDN ports to
		// Envoy. On port 80, the HTTP forward listener allows every
		// request, see [config.Config.OpensTCPPort]. The listeners of
		// the other ports keep their L7 filtering.
		emitter.accept(conn, table, terrariumChain, unrestrictedIdx,
			matchFilteredTraffic(uids))
	} else {
		// Open port rules. A rule that lists port 0 opens every
		// port of the protocol of that entry, and no other protocol.
		for _, op := range openPortRules {
			addOpenPortRule(conn, table, terrariumChain, op, uids, emitter)
		}

		// FQDN non-TCP port rules.
		for _, frp := range fqdnRulePorts {
			ref := fqdnSets[frp.RuleIndex]
			addFQDNPortRules(conn, table, terrariumChain, frp, ref, uids, emitter)
		}

		// Catch-all FQDN rules (all ports via ipset).
		addCatchAllFQDNRules(conn, table, terrariumChain,
			catchAllFQDNRules, catchAllSets, uids, emitter)
	}

	emitter.emit(conn, table, terrariumChain, logprefix.KindDeny, -1)

	conn.AddRule(&nftables.Rule{
		Table: table, Chain: terrariumChain,
		Exprs: flatExprs(verdictExprs(expr.VerdictDrop)),
	})

	// The TCP ports whose per-port listener of Envoy forwards each
	// connection to its original destination.
	openPortListeners := cfg.ResolveOpenPortListeners(ctx)

	// Whether the bootstrap holds the listener on
	// [config.CIDRHTTPPort], which applies the HTTP rules of the
	// rules with toCIDR or toCIDRSet on port 80.
	cidrHTTP := len(cfg.ResolveCIDRHTTPRegions(ctx)) > 0

	// The TCP ports whose non-local TCP goes to the listener on
	// [config.CIDRTLSPort], which applies the serverNames of the
	// rules with toCIDR or toCIDRSet.
	cidrTLSPorts := cfg.ResolveCIDRServerNamePorts(ctx)

	// NAT chain.
	addNATRules(conn, table, cfg, resolvedPorts, openPortListeners, cidrHTTP, cidrTLSPorts, cidr4, cidr6,
		allDenyCIDRs, denyPortOnly, catchAllFQDNRules, catchAllSets, uids)

	// The CIDR catch-all listener of Envoy forwards each connection
	// to its original destination. So does the listener of each TCP
	// port that a rule with toPorts and no L3 selector opens. The
	// listener on [config.CIDRHTTPPort] does the same for each
	// request that passes its HTTP rules, and the listener on
	// [config.CIDRTLSPort] for each connection that passes its
	// serverNames. The listener on [config.FQDNTLSPort] does the same
	// for each connection that passes the serverNames that the rules
	// with toFQDNs apply on every port. In VM mode each of these
	// listeners listens on its port of every address. Forwarded TCP
	// to that port keeps its destination, so the FORWARD chain
	// evaluates it. The INPUT chain drops the TCP to the port that
	// the NAT chains did not redirect. Envoy forwards such TCP to an
	// address of the VM back to itself.
	originalDstPorts := []uint16{port16(config.CIDRCatchAllPort)}
	for _, p := range openPortListeners {
		originalDstPorts = append(originalDstPorts, port16(config.ProxyPortBase+p))
	}

	if cidrHTTP {
		originalDstPorts = append(originalDstPorts, port16(config.CIDRHTTPPort))
	}

	if len(cidrTLSPorts) > 0 {
		originalDstPorts = append(originalDstPorts, port16(config.CIDRTLSPort))
	}

	if len(cfg.ResolveCatchAllFQDNServerNames()) > 0 {
		originalDstPorts = append(originalDstPorts, port16(config.FQDNTLSPort))
	}

	// VM mode: NAT PREROUTING, FORWARD, and INPUT for forwarded
	// container traffic.
	if uids.VMMode {
		natPreRouting := addNATPreRouting(conn, table, resolvedPorts, openPortListeners, cidrHTTP, cidrTLSPorts,
			cfg.TCPForwards, deny4, denyPortOnly, cidr4, catchAllFQDNRules, catchAllSets, uids)
		addFQDNTLSPreRouting(conn, table, natPreRouting, catchAllFQDNRules, catchAllSets,
			openPortRules, cfg.OpensEveryTCPPort(ctx))
		addForwardChain(conn, table, terrariumChain)
		addInputChain(conn, table, terrariumChain, originalDstPorts)
	}

	// Mangle chains for TPROXY of UDP and of forwarded IPv6 TCP DNS.
	// Forwarded IPv4 TCP to the ports of Envoy uses DNAT in NAT PREROUTING.
	addMangleOutputChain(conn, table, uids)
	addManglePreRoutingChain(conn, table, port16(config.CatchAllUDPProxyPort),
		originalDstPorts, deny4, deny6, uids)

	// VM mode: take forwarded UDP away from Linux bridges, so that
	// the TPROXY rules of the mangle PREROUTING chain deliver it.
	if uids.VMMode {
		addBridgePreRoutingChain(conn, cfg.BridgeUplinks)
	}

	// Belt-and-suspenders: drop terrarium traffic that escapes
	// NAT REDIRECT / TPROXY and leaves on non-loopback interfaces.
	addPostroutingGuard(conn, table, emitter, uids)

	return nil
}
