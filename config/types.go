// Package config provides configuration types and parsing for the
// terrarium firewall. It reads a YAML config file and produces
// structured rule sets consumed by Envoy, nftables, and DNS proxy
// generators.
package config

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Config is the top-level YAML configuration for terrarium firewall.
//
// The Egress and EgressDeny fields use CiliumNetworkPolicy semantics:
//
//   - nil (absent from YAML, or egress: null): no egress enforcement
//     (unrestricted), unless EgressDeny is non-nil.
//
//   - empty slice (egress: []): deny-all. The non-nil pointer activates
//     default-deny, and the empty list contains zero allow rules. This
//     matches Cilium's behavior: applying any CNP to an endpoint activates
//     default-deny for that direction, so egress: [] denies all egress.
//
//   - non-empty slice: rules apply; non-matching traffic is dropped
//     (default-deny is always active when rules are present).
//
//   - a slice containing an empty EgressRule{}: deny-all; empty selectors
//     match nothing. This matches Cilium's canonical deny-all pattern
//     described in the "Ingress/Egress Default Deny" section of the policy
//     language docs. An empty EgressRule{} has no L3 selectors (toEndpoints,
//     toCIDR, toCIDRSet, toFQDNs) and no L4/L7 selectors (toPorts), so it
//     whitelists zero traffic. The allow-all pattern in Cilium is structurally
//     different: it requires toEndpoints: [{}], where the empty
//     EndpointSelector is the wildcard that matches all endpoints.
//     See [Ingress/Egress Default Deny].
//
// A non-nil EgressDeny pointer (including an empty list) also activates
// default-deny, consistent with Cilium's EnableDefaultDeny.Egress logic
// (pkg/policy/api/rule_validation.go). When EgressDeny is present but
// Egress is absent, there are no allow rules, so all egress is blocked.
//
// [Ingress/Egress Default Deny]: https://docs.cilium.io/en/stable/security/policy/language/#ingress-egress-default-deny
type Config struct {
	// Egress lists egress rules with FQDN, port, and CIDR selectors.
	// A nil pointer means the field was absent from YAML (unrestricted).
	// A non-nil pointer to an empty slice (egress: []) activates
	// default-deny with zero allow rules, matching Cilium semantics.
	Egress *[]EgressRule `yaml:"egress,omitempty"`
	// EgressDeny lists egress deny rules with CIDR and port selectors.
	// Deny rules take precedence over allow rules (evaluated first in
	// nftables). Only L3 (toCIDR, toCIDRSet) and L4 (toPorts) are
	// supported; L7 rules and toFQDNs are not valid on deny rules.
	// A nil pointer means the field was absent from YAML.
	EgressDeny *[]EgressDenyRule `yaml:"egressDeny,omitempty"`
	// Envoy configures Envoy proxy runtime behavior (timeouts,
	// connection limits) and names the Envoy binary of proxy mode. A
	// nil pointer means the field was absent from YAML; all defaults
	// apply. See [EnvoySettings].
	Envoy *EnvoySettings `yaml:"envoy,omitempty"`
	// Logging controls per-service logging behavior. See [LoggingConfig].
	Logging *LoggingConfig `yaml:"logging,omitempty"`
	// Stats configures the embedded SQLite event store and gRPC ALS
	// surface that feeds it. A nil pointer means stats ingestion is
	// disabled. See [Stats].
	Stats *Stats `yaml:"stats,omitempty"`
	// TCPForwards lists non-TLS TCP port-to-host mappings. Each entry
	// creates a plain TCP proxy listener forwarding to the specified host.
	TCPForwards []TCPForward `yaml:"tcpForwards,omitempty"`
	// BridgeUplinks names the ports of Linux bridges that connect a
	// bridge to the network of the VM. Only daemon mode reads the
	// field.
	//
	// The daemon sends the forwarded UDP of each container port of a
	// bridge to Envoy. It treats a bridge port as a container port
	// when the port is a veth or TAP device and the field does not
	// name the port. Ports of every other device, such as a physical
	// network interface, a bond, or a VLAN device, do not need an
	// entry.
	//
	// Name each uplink that is a veth or TAP device. UDP for the VM
	// that arrives on an unnamed uplink of that sort does not reach a
	// socket that is bound to the bridge.
	BridgeUplinks []string `yaml:"bridgeUplinks,omitempty"`
}

// EgressRules returns the egress rules slice, or nil when Egress is absent.
func (c *Config) EgressRules() []EgressRule {
	if c.Egress == nil {
		return nil
	}

	return *c.Egress
}

// IsDefaultDenyEnabled reports whether default-deny is active for egress.
// Returns true when Egress or EgressDeny is non-nil, including an empty
// slice. This matches Cilium's EnableDefaultDeny.Egress logic, which
// activates default-deny when either egress or egressDeny rules are
// present on a CiliumNetworkPolicy.
func (c *Config) IsDefaultDenyEnabled() bool {
	return c.Egress != nil || c.EgressDeny != nil
}

// IsEgressUnrestricted reports whether egress is unrestricted,
// meaning no egress filtering should be applied. Returns true only
// when both Egress and EgressDeny are nil (absent from YAML).
func (c *Config) IsEgressUnrestricted() bool {
	return !c.IsDefaultDenyEnabled()
}

// IsEgressBlocked reports whether all egress is blocked: default-deny
// is active and every rule has empty selectors (matching nothing).
// This is the deny-all pattern (e.g. egress: [{}]).
//
// An empty EgressRule{} contains no L3 selectors (ToFQDNs, ToCIDR, ToCIDRSet)
// and no L4 selectors (ToPorts). With no selectors present, the rule
// whitelists nothing -- it does not act as a wildcard. Cilium's own
// documentation uses egress: [{}] as the canonical deny-all example
// in the [Ingress/Egress Default Deny] section.
//
// The allow-all pattern in Cilium is structurally different and
// requires a toEndpoints selector with an empty EndpointSelector:
//
//	egress:
//	  - toEndpoints:
//	      - {}
//
// The empty EndpointSelector{} (matchLabels: {}) is the actual
// wildcard -- it matches all endpoints. This lives in Cilium's
// EgressCommonRule.ToEndpoints field (pkg/policy/api/egress.go),
// which terrarium does not implement. The validation logic in
// pkg/policy/api/rule_validation.go (sanitize methods) confirms
// that an EgressRule with zero selectors is valid but matches no
// traffic.
//
// This method checks that every rule in the egress list has all
// selector fields empty, which is the structural equivalent of
// Cilium's deny-all.
//
// [Ingress/Egress Default Deny]: https://docs.cilium.io/en/stable/security/policy/language/#ingress-egress-default-deny
func (c *Config) IsEgressBlocked() bool {
	if !c.IsDefaultDenyEnabled() {
		return false
	}

	rules := c.EgressRules()
	for i := range rules {
		// Unsupported selectors (ToEndpoints, ToEntities, etc.) are not
		// checked here because Validate() rejects them before this point.
		if len(rules[i].ToFQDNs) > 0 || len(rules[i].ToPorts) > 0 ||
			len(rules[i].ToCIDR) > 0 || len(rules[i].ToCIDRSet) > 0 ||
			len(rules[i].ICMPs) > 0 {
			return false
		}
	}

	return true
}

// HasCIDRRules reports whether any non-deny egress rule has CIDR
// selectors (toCIDR or toCIDRSet) and no icmps. When true, the CIDR
// catch-all Envoy listener and its NAT redirect rules are needed. A
// rule with icmps allows only ICMP to its CIDRs, which Envoy does not
// handle.
func (c *Config) HasCIDRRules() bool {
	rules := c.EgressRules()
	for i := range rules {
		if ruleHasICMPs(rules[i]) {
			continue
		}

		if len(rules[i].ToCIDR) > 0 || len(rules[i].ToCIDRSet) > 0 {
			return true
		}
	}

	return false
}

// EgressRule defines an egress policy with optional FQDN, port, and CIDR
// selectors. Under CiliumNetworkPolicy semantics, ToFQDNs is mutually
// exclusive with ToCIDR and ToCIDRSet within a single rule; split them
// into separate rules in the egress array. ToCIDR and ToCIDRSet are
// mutually exclusive within a single rule; split them into separate
// rules. L4 selectors (ToPorts) are AND'd with the L3 result. L7 rules
// (HTTP inspection) require ToFQDNs. MatchName and MatchPattern values
// in ToFQDNs are normalized to lowercase with trailing dots stripped.
//
// An EgressRule with no selectors set (all fields empty/nil) whitelists
// nothing, because there is no L3/L4/L7 predicate to match against.
// This is a common source of confusion: an empty rule is not a wildcard.
// In Cilium, the allow-all pattern is an EgressRule containing a
// toEndpoints selector with an empty EndpointSelector (i.e.,
// toEndpoints: [{}]), which acts as a wildcard matching all endpoints.
// Terrarium does not implement toEndpoints; using it produces an
// [ErrUnsupportedSelector] validation error. The distinction matters
// for understanding why egress: [{}] means deny-all rather than
// allow-all. See Cilium's EgressRule and EgressCommonRule structs in
// pkg/policy/api/egress.go.
//
// Unsupported Cilium selectors (toEndpoints, toEntities, toServices,
// toNodes, toGroups, toRequires, authentication) are parsed into stub
// fields and rejected during [Config.Validate]. Additionally,
// [parseConfigRaw] enables [yaml.DisallowUnknownField] so that any
// field not present in the struct (including future Cilium additions)
// produces a parse error rather than silent data loss.
type EgressRule struct {
	// ToFQDNs selects traffic by destination hostname.
	ToFQDNs []FQDNSelector `yaml:"toFQDNs,omitempty"`
	// ToPorts restricts allowed destination ports and optional L7 rules.
	ToPorts []PortRule `yaml:"toPorts,omitempty"`
	// ToCIDR allows traffic to simple IP ranges in CIDR notation.
	ToCIDR []string `yaml:"toCIDR,omitempty"`
	// ToCIDRSet allows traffic to IP ranges with optional exceptions.
	ToCIDRSet []CIDRRule `yaml:"toCIDRSet,omitempty"`

	// Unsupported Cilium selectors. These fields exist so that the YAML
	// decoder captures them instead of relying solely on strict mode.
	// [Config.Validate] rejects any rule where these are populated, producing
	// an actionable error message. The types are []any or any to avoid
	// replicating Cilium's full type hierarchy.
	//
	// See Cilium's EgressCommonRule and EgressRule in
	// pkg/policy/api/egress.go for the canonical definitions.

	// Authentication is a Cilium field for mutual authentication.
	// Terrarium does not support authentication policy.
	Authentication any `yaml:"authentication,omitempty"`
	// ToEndpoints is a Cilium L3 selector matching endpoints by label.
	// Terrarium has no endpoint identity system; all forms (including
	// the wildcard empty selector {}) are rejected with
	// [ErrUnsupportedSelector].
	ToEndpoints []any `yaml:"toEndpoints,omitempty"`
	// ToEntities is a Cilium L3 selector matching special entities.
	// Only "world" is supported (expanded to 0.0.0.0/0 and ::/0
	// during validation); other values (host, cluster, etc.) are
	// rejected with [ErrUnsupportedEntity].
	ToEntities []string `yaml:"toEntities,omitempty"`
	// ToServices is a Cilium L3 selector matching Kubernetes services.
	// Terrarium has no service discovery.
	ToServices []any `yaml:"toServices,omitempty"`
	// ToNodes is a Cilium L3 selector matching nodes by label.
	// Terrarium has no node identity system.
	ToNodes []any `yaml:"toNodes,omitempty"`
	// ToGroups is a Cilium L3 selector matching cloud provider groups.
	// Terrarium has no cloud provider integration.
	ToGroups []any `yaml:"toGroups,omitempty"`
	// ToRequires is a deprecated Cilium field. Rejected unconditionally.
	ToRequires []any `yaml:"toRequires,omitempty"`
	// ICMPs specifies ICMP type filtering rules. Each [ICMPRule]
	// contains a list of allowed ICMP type fields, scoped by address
	// family. ICMPs is mutually exclusive with ToPorts on the same
	// rule (Cilium: rule_validation.go:328-330). A rule with ICMPs
	// allows only those ICMP types to its L3 destinations, and no TCP
	// or UDP port.
	ICMPs []ICMPRule `yaml:"icmps,omitempty"`
}

// EgressDenyRules returns the egress deny rules slice, or nil when
// EgressDeny is absent.
func (c *Config) EgressDenyRules() []EgressDenyRule {
	if c.EgressDeny == nil {
		return nil
	}

	return *c.EgressDeny
}

// EgressDenyRule defines an egress deny policy with CIDR, port, and
// ICMP selectors. Deny rules support L3 (ToCIDR, ToCIDRSet), L4
// (ToPorts), and ICMP (ICMPs) selectors. L7 rules and toFQDNs are
// not permitted on deny rules, matching Cilium's EgressDenyRule
// semantics. Deny rules take precedence over allow rules.
type EgressDenyRule struct {
	// ToCIDR denies traffic to IP ranges in CIDR notation.
	ToCIDR []string `yaml:"toCIDR,omitempty"`
	// ToCIDRSet denies traffic to IP ranges with optional exceptions.
	ToCIDRSet []CIDRRule `yaml:"toCIDRSet,omitempty"`
	// ToPorts restricts denied destination ports.
	ToPorts []PortRule `yaml:"toPorts,omitempty"`
	// ToEntities denies traffic to special entities. Only "world"
	// and "all" are supported, expanded to dual-stack CIDRs
	// (0.0.0.0/0 and ::/0) during validation.
	ToEntities []string `yaml:"toEntities,omitempty"`
	// ICMPs specifies ICMP type filtering for deny rules. Mutually
	// exclusive with ToPorts on the same rule. A rule with ICMPs
	// denies only those ICMP types to its L3 destinations, and no
	// TCP or UDP port.
	ICMPs []ICMPRule `yaml:"icmps,omitempty"`

	// Unsupported Cilium selectors. These fields exist so that the
	// YAML decoder captures them instead of relying solely on strict
	// mode. [Config.Validate] rejects any rule where these are
	// populated, producing an actionable error message.

	// ToFQDNs is a Cilium L3 selector matching FQDNs. Cilium's
	// EgressDenyRule type structurally lacks a ToFQDNs field; deny
	// rules cannot target FQDNs. This stub field exists so the YAML
	// decoder produces an actionable [ErrDenyRuleToFQDNs] error
	// instead of a generic "unknown field" parse error.
	ToFQDNs []any `yaml:"toFQDNs,omitempty"`
	// Authentication is a Cilium field for mutual authentication.
	// Terrarium does not support authentication policy.
	Authentication any `yaml:"authentication,omitempty"`
	// ToEndpoints is a Cilium L3 selector matching endpoints by label.
	// Terrarium has no endpoint identity system; all forms (including
	// the wildcard empty selector {}) are rejected with
	// [ErrUnsupportedSelector].
	ToEndpoints []any `yaml:"toEndpoints,omitempty"`
	// ToServices is a Cilium L3 selector matching Kubernetes services.
	// Terrarium has no service discovery.
	ToServices []any `yaml:"toServices,omitempty"`
	// ToNodes is a Cilium L3 selector matching nodes by label.
	// Terrarium has no node identity system.
	ToNodes []any `yaml:"toNodes,omitempty"`
	// ToGroups is a Cilium L3 selector matching cloud provider groups.
	// Terrarium has no cloud provider integration.
	ToGroups []any `yaml:"toGroups,omitempty"`
	// ToRequires is a deprecated Cilium field. Rejected unconditionally.
	ToRequires []any `yaml:"toRequires,omitempty"`
}

// ICMPRule specifies ICMP type filtering constraints. Each rule
// contains a list of [ICMPField] entries that are OR'd together.
// Matches Cilium's ICMPRule in pkg/policy/api/icmp.go.
type ICMPRule struct {
	// Fields lists allowed ICMP type entries.
	Fields []ICMPField `yaml:"fields,omitempty"`
}

// ICMPField specifies a single ICMP type with optional address family.
// Matches Cilium's ICMPField in pkg/policy/api/icmp.go.
type ICMPField struct {
	// Family is the address family: [FamilyIPv4] (default) or
	// [FamilyIPv6]. Must use canonical casing to match Cilium's
	// strict CRD enum.
	Family string `yaml:"family,omitempty"`
	// Type is the ICMP type as a numeric string (0-255) or a
	// CamelCase name (e.g. "EchoRequest"). Resolved to numeric
	// during normalization.
	Type string `yaml:"type"`
}

// ResolvedICMP is a resolved ICMP type entry ready for nftables
// rule generation. Type codes are resolved from names during
// normalization; Family is normalized to "IPv4" or "IPv6".
//
// When CIDRs is non-nil, the ICMP rule is scoped to those
// destinations (AND'd with L3 selectors from the parent rule,
// matching Cilium's BPF datapath behavior). When CIDRs is nil,
// the rule applies to all destinations (standalone ICMP rule
// without L3 selectors). A parent rule whose CIDRs all have the
// other address family produces no entry for the ICMP type.
type ResolvedICMP struct {
	Family string // "IPv4" or "IPv6"
	// CIDRs restricts the ICMP rule to specific destination
	// ranges. Nil means all destinations (no L3 scope). Only
	// CIDRs matching this entry's address family are included.
	CIDRs []CIDRRule
	// RuleIndex is the index of the rule that this entry came from,
	// in the egress list for [Config.ResolveICMPRules] and in the
	// egressDeny list for [Config.ResolveDenyICMPRules].
	RuleIndex int
	// FQDNRuleIndex is the index into the ICMP-FQDN rule index
	// space, used for set lookups. Only meaningful when UseFQDNSet
	// is true.
	FQDNRuleIndex int
	// Type is the numeric ICMP type code (0-255), resolved from
	// name or literal during normalization.
	Type uint8
	// UseFQDNSet indicates that the parent rule has toFQDNs and
	// this ICMP entry should match destinations via FQDN ipset
	// lookup instead of CIDR matching.
	UseFQDNSet bool
}

// ICMPFamilyMismatch identifies an egress or egressDeny rule whose
// ICMP fields all have an address family that none of the CIDRs of the
// rule has. The fields match no destination of the rule, so the rule
// has no effect. See [Config.ICMPFamilyMismatches].
type ICMPFamilyMismatch struct {
	// Family is the address family of every ICMP field of the rule,
	// [FamilyIPv4] or [FamilyIPv6].
	Family string
	// CIDRFamily is the address family of every CIDR of the rule.
	// It differs from Family.
	CIDRFamily string
	// RuleIndex is the index of the rule in the egress list, or in
	// the egressDeny list when Deny is true.
	RuleIndex int
	// Deny reports whether the rule is an egressDeny rule.
	Deny bool
}

// CIDRRule specifies an IP range to allow, with optional exceptions.
type CIDRRule struct {
	// CIDRGroupSelector is a Cilium field for label-based CIDR group
	// selection. Terrarium has no CRD-based CIDR group resolution.
	CIDRGroupSelector any `yaml:"cidrGroupSelector,omitempty"`
	// CIDR is the IP range in CIDR notation (e.g. "10.0.0.0/8").
	CIDR string `yaml:"cidr"`
	// CIDRGroupRef is a Cilium field referencing a CiliumCIDRGroup.
	// Terrarium has no CRD-based CIDR group resolution.
	CIDRGroupRef string `yaml:"cidrGroupRef,omitempty"`
	// Except lists sub-ranges of CIDR to exclude.
	Except []string `yaml:"except,omitempty"`
}

// FQDNSelector matches traffic by destination hostname. Exactly one of
// MatchName or MatchPattern should be set.
type FQDNSelector struct {
	// MatchName matches an exact hostname.
	MatchName string `yaml:"matchName,omitempty"`
	// MatchPattern matches hostnames using wildcard patterns (e.g. "*.example.com").
	MatchPattern string `yaml:"matchPattern,omitempty"`
}

// PortRule restricts traffic to specific ports with optional L7 rules.
type PortRule struct {
	// Unsupported Cilium fields. These exist so the YAML decoder
	// captures them instead of producing opaque parse errors.
	// [Config.Validate] rejects any rule where these are populated.
	// See Cilium's PortRule in pkg/policy/api/rule.go.

	// TerminatingTLS is a Cilium field for TLS termination context.
	// Terrarium does not support TLS policy contexts.
	TerminatingTLS any `yaml:"terminatingTLS,omitempty"`
	// OriginatingTLS is a Cilium field for TLS origination context.
	// Terrarium does not support TLS policy contexts.
	OriginatingTLS any `yaml:"originatingTLS,omitempty"`
	// Listener is a Cilium field for Envoy listener references.
	// Terrarium manages its own Envoy config and does not support
	// user-specified listeners.
	Listener any `yaml:"listener,omitempty"`
	// Rules specifies optional L7 inspection rules. HTTP rules
	// require each port to have the protocol TCP or no protocol.
	// A port without a protocol stands for TCP beside HTTP rules,
	// so the entry does not allow UDP to the port.
	Rules *L7Rules `yaml:"rules,omitempty"`
	// Ports lists allowed destination ports.
	Ports []Port `yaml:"ports,omitempty"`
	// ServerNames restricts TLS destinations by SNI. Requires an L3
	// selector (toCIDR, toCIDRSet, or toFQDNs) and TCP protocol on
	// all ports. A port without a protocol stands for TCP, so the
	// entry does not allow UDP. With toCIDR or toCIDRSet, Envoy
	// passes only the TLS connections to an address of the CIDRs
	// whose SNI matches an entry. With toFQDNs, serverNames replaces
	// the FQDN domains as the Envoy SNI allowlist. The listener of
	// [PlainHTTPPort] reads plain HTTP, so the serverNames do not
	// allow a connection through that listener.
	//
	// With toFQDNs, an entry with port 0 or without ports applies
	// its serverNames on every TCP port. On a port without a
	// listener of its own, Envoy passes only the TLS connections to
	// an address of a domain of the rule whose SNI is a listed
	// server name. Envoy accepts the server names of such entries of
	// every rule with toFQDNs, because it does not learn which rule
	// resolved the address. See
	// [Config.ResolveCatchAllFQDNServerNames].
	ServerNames []string `yaml:"serverNames,omitempty"`
}

// Port specifies a destination port number with optional protocol and range.
type Port struct {
	// Port is the port number or IANA service name (e.g. "443", "https").
	// The number is decimal, and leading zeros do not change it. Port
	// 0 stands for every port in each of its spellings, such as "0"
	// and "00".
	Port string `yaml:"port"`
	// Protocol is the transport protocol: "TCP", "UDP", "ANY",
	// or empty (defaults to ANY when omitted). "ANY" matches TCP
	// and UDP.
	Protocol string `yaml:"protocol,omitempty"`
	// EndPort specifies the upper bound of a port range. When set, the
	// rule matches ports from Port to EndPort inclusive. Valid with CIDR
	// and open-port rules (toPorts without L3 selectors); not supported
	// with toFQDNs (Envoy needs individual listeners). Open-port TCP
	// ranges bypass Envoy via direct iptables ACCEPT.
	EndPort int `yaml:"endPort,omitempty"`
}

// L7Rules contains protocol-specific inspection rules. HTTP rules
// provide MITM-based request filtering; DNS rules restrict which
// queries the DNS proxy forwards, merging into the same domain
// allowlist as toFQDNs.
type L7Rules struct {
	// HTTP specifies HTTP-level rules for MITM inspection.
	HTTP []HTTPRule `yaml:"http,omitempty"`
	// DNS specifies DNS-level rules restricting which queries the
	// DNS proxy forwards. Each entry's matchName/matchPattern is
	// merged into the domain allowlist alongside toFQDNs entries.
	// DNS rules must appear on port-53 toPorts entries only.
	DNS []DNSRule `yaml:"dns,omitempty"`

	// Unsupported Cilium L7 protocol fields. See Cilium's L7Rules
	// in pkg/policy/api/l7.go.

	// Kafka is a Cilium field for Kafka protocol rules (deprecated).
	// Terrarium only supports HTTP and DNS L7 inspection.
	Kafka []any `yaml:"kafka,omitempty"`
	// L7Proto is a Cilium field specifying a custom L7 protocol parser.
	// Terrarium does not support custom L7 protocol parsers.
	L7Proto string `yaml:"l7proto,omitempty"`
	// L7 is a Cilium field for generic key-value L7 rules.
	// Terrarium does not support custom L7 protocol rules.
	L7 []any `yaml:"l7,omitempty"`
}

// DNSRule restricts which DNS queries the DNS proxy forwards.
// Exactly one of MatchName or MatchPattern should be set, using
// the same syntax as [FQDNSelector]. DNS rules merge into the
// domain allowlist alongside toFQDNs entries via
// [dnsproxy.CollectDomains].
type DNSRule struct {
	// MatchName matches an exact DNS query name.
	MatchName string `yaml:"matchName,omitempty"`
	// MatchPattern matches DNS query names using wildcard patterns
	// (e.g. "*.example.com").
	MatchPattern string `yaml:"matchPattern,omitempty"`
}

// HTTPRule specifies an allowed HTTP method, path, host, and/or
// header constraints.
type HTTPRule struct {
	// Method restricts the allowed HTTP method as an extended POSIX
	// regex that must match the whole method, such as "GET" or
	// "GET|POST".
	Method string `yaml:"method,omitempty"`
	// Path restricts the allowed URL path as an extended POSIX regex
	// matched against the full path (e.g. "/v1/.*", "/api/v[12]/.*").
	Path string `yaml:"path,omitempty"`
	// Host restricts the allowed HTTP host as an extended POSIX regex
	// matched against the Host header (e.g. "api\\.example\\.com",
	// ".*\\.example\\.com").
	Host string `yaml:"host,omitempty"`
	// Headers is a list of headers that the request must hold. Each
	// entry has one of two forms, as in Cilium.
	//
	// An entry without a space is a header name, such as "X-A". The
	// request must hold that header, with any value.
	//
	// An entry with a space holds a header name before its first space
	// and a header value after that space, such as "X-A: 1". The name
	// loses each ":" at its end. The request must hold the header with
	// exactly that value. Such an entry compares the header as a
	// [HeaderMatch] with the same Name and Value and without a Mismatch
	// action does.
	//
	// Validation returns [ErrHeaderNameInvalid] for an entry whose name
	// is not a valid header name, such as an empty entry. It returns
	// [ErrHeaderValueInvalid] for an entry whose value is not a valid
	// header value, such as a value that starts with a second space.
	// It returns [ErrHeaderValueEmpty] for an entry that ends with its
	// first space.
	Headers []string `yaml:"headers,omitempty"`
	// HeaderMatches specifies header name/value constraints. The
	// request must contain the named header with the specified value
	// or it is denied.
	HeaderMatches []HeaderMatch `yaml:"headerMatches,omitempty"`
}

// HeaderMatch specifies a header name/value constraint. When Mismatch
// is empty, the request header must have the specified value or the
// request is denied. When Mismatch is set, a mismatch triggers the
// specified action instead of denial: LOG logs via Envoy access log,
// ADD adds Value as one more value of the header, DELETE removes the
// header, and REPLACE overwrites it.
//
// A request can hold the header more than one time. The entry then
// compares Value with all the values of the header, joined with commas
// in the order of the request, as in Cilium. The request "X-A: 1" and
// "X-A: 2" therefore matches the Value "1,2", and it mismatches the
// Value "1".
//
// An entry without a Value matches each request that holds the header,
// with any value, as in Cilium. Only a request that lacks the header
// mismatches. ADD and REPLACE give that request the header with an
// empty value, and DELETE changes no request.
//
// An entry must not change the Host header or a header whose name
// starts with ":", such as ":authority" or ":path". Validation returns
// [ErrHeaderMatchMismatchReservedHeader] when such an entry uses ADD,
// REPLACE, or DELETE with a Value.
//
// Validation checks each name and each value. It returns
// [ErrHeaderNameInvalid] for a Name that is not an HTTP token after an
// optional ":", or that is longer than 16384 bytes. It returns
// [ErrHeaderValueInvalid] for a Value that is not valid UTF-8 or
// that is longer than 16384 bytes. Each "%" of the Value of an ADD or
// REPLACE entry counts as two bytes. Validation also returns
// [ErrHeaderValueInvalid] for a Value that holds a control
// character other than a tab, or that starts or ends with a space or a
// tab.
//
// Each entry compares the request that the client sent, whatever the
// entries before it change. Cilium applies the entries that have a
// Mismatch action in their order, so an entry compares the header as
// the entries before it left it. Validation therefore returns
// [ErrHeaderMatchMismatchAfterChange] for an entry that logs or changes
// a header that an earlier entry of the same [HTTPRule] changes. ADD,
// REPLACE, and DELETE with a Value change the header, and LOG logs it.
//
// A request gets the Mismatch actions of every [HTTPRule] that it
// matches, as in Cilium. Each rule compares the request that the client
// sent, whatever the other rules change. Validation therefore returns
// [ErrHeaderMatchMismatchAcrossRules] when one rule changes a header
// that another rule with a Mismatch action reads, and one request can
// match both rules. [MismatchRuleSets] describes the rules that one
// request can match.
type HeaderMatch struct {
	// Secret is a Cilium field for referencing Kubernetes Secrets
	// to populate the header value. Terrarium does not run inside
	// Kubernetes and cannot resolve Secret references. This stub
	// field exists so the YAML parser does not produce a generic
	// unknown-field error; instead, validation returns
	// [ErrHeaderMatchSecret].
	Secret any `yaml:"secret,omitempty"`

	// Mismatch defines the action when the header value does not
	// match. Valid values are LOG, ADD, DELETE, and REPLACE.
	Mismatch MismatchAction `yaml:"mismatch,omitempty"`
	// Name is the header field name to match. [ErrHeaderNameInvalid]
	// describes a valid name.
	Name string `yaml:"name"`
	// Value is the expected header value. When Value is empty, the
	// entry matches on the presence of the header.
	// [ErrHeaderValueInvalid] describes a valid value.
	Value string `yaml:"value,omitempty"`
}

// MismatchAction defines what happens when a [HeaderMatch] value does
// not match. Supported actions are [MismatchLOG], [MismatchADD],
// [MismatchDELETE], and [MismatchREPLACE].
type MismatchAction string

const (
	// MismatchLOG logs the request when the header value does not
	// match. Envoy writes a HEADER_MISMATCH line for the request to
	// its stderr. Envoy rejects some requests before it reads their
	// header values, such as a request for an upgrade other than
	// WebSocket. Envoy might write no line for such a request.
	MismatchLOG MismatchAction = "LOG"
	// MismatchADD adds the value to the header when the value does not
	// match. The header keeps each value that the request already
	// holds, as in Cilium.
	MismatchADD MismatchAction = "ADD"
	// MismatchDELETE deletes the header when it does not match.
	MismatchDELETE MismatchAction = "DELETE"
	// MismatchREPLACE replaces the header value on mismatch.
	MismatchREPLACE MismatchAction = "REPLACE"
)

// TCPForward maps a TCP port to a specific upstream host. Unlike egress
// rules (which use TLS SNI or HTTP Host filtering against the domain
// allowlist), TCP forwards create plain TCP proxy listeners with
// STRICT_DNS routing to a single host.
type TCPForward struct {
	// Host is the upstream hostname to forward traffic to.
	Host string `yaml:"host"`
	// Port is the TCP port to forward. The listener of a forward on
	// port 443 or on port 80 replaces the listener of that port of
	// the Envoy bootstrap.
	Port int `yaml:"port"`
}

// ResolvedHTTPRule is a single HTTP match pattern with an optional
// method and path. Under CiliumNetworkPolicy semantics, a request that
// matches any HTTP rule of a toPorts entry passes. It gets the
// mismatch actions of every rule that it matches. See
// [MismatchRuleSets] for the sets of rules that one request can match.
//
// Headers holds the entries of the Headers list of the [HTTPRule] that
// are header names. HeaderMatches holds each entry of that list that
// has a value, as a [HeaderMatch] without a Mismatch action. The
// HeaderMatches entries of the [HTTPRule] follow them.
type ResolvedHTTPRule struct {
	Method        string        // empty = any method
	Path          string        // empty = any path
	Host          string        // empty = any host
	Headers       []string      // presence-check header names
	HeaderMatches []HeaderMatch // name/value constraints with optional mismatch actions
}

// HostRegex returns the regular expression that the Envoy route of the
// rule matches against the :authority header. It returns an empty
// string when the rule has no Host.
//
// The expression is "^", the Host pattern in a group that does not
// capture, an optional port, and "$". For the Host pattern "a|b", it
// is "^(?:a|b)(:[0-9]+)?$". The group makes the port and the "$" apply
// to each alternative of the Host pattern. Without the group, the port
// follows only the last alternative, and the expression does not match
// "a:8443".
//
// The port is optional because HTTP/1.1 clients can send it in the
// Host header. Cilium removes the port before it matches the Host
// pattern. A "$" anchor before the port keeps the port from matching.
// The expression therefore leaves out each "$" anchor at the end of
// each top-level alternative of the Host pattern. For the Host pattern
// "a$|b$", it is "^(?:a|b)(:[0-9]+)?$". A "$" that a backslash escapes
// is a literal dollar sign, and so is a "$" in a character class or in
// a quote. Each of these dollar signs stays. A "$" anchor in a group
// of the Host pattern also stays, so for the Host pattern "(a$|b)",
// the expression does not match "a:8443".
//
// Envoy matches the expression against the whole :authority value, so
// each top-level alternative of the Host pattern starts at the start of
// the value. A "^" or "\A" anchor at the start of such an alternative
// does not change the match, so the expression leaves it out. For the
// Host pattern "^a|\Ab", it is "^(?:a|b)(:[0-9]+)?$". Flag groups such
// as "(?i)" and empty quotes "\Q\E" can come before these anchors, and
// they stay. An anchor in a group of the Host pattern also stays, as in
// "a|(?:^b)".
//
// Without the anchors, RE2 compiles a smaller program for alternatives
// that start with the same text, such as
// "api\.example\.com|^api\.example\.org". An anchor in a group keeps RE2
// from sharing the text, so the program for
// "api\.example\.com|(?:^api\.example\.org)" is larger than the program
// for "api\.example\.com|^api\.example\.org". Each instruction of the
// program counts toward [MaxRegexProgramSize].
//
// A repetition operator after the anchors at the start of an
// alternative, as in "^*a", "\A+a", or "^(?m)?a", repeats the last of
// them. Without that anchor, the operator has no operand, and
// [regexp.Compile] rejects the expression. The expression therefore
// keeps that anchor.
//
// When the first alternative starts with a "^" that it keeps, that "^"
// takes the place of the "^" before the group. For the Host pattern
// "^^*a", the expression is "(?:^*a)(:[0-9]+)?$". A second "^" before
// the group adds an instruction to the RE2 program of some patterns,
// such as "^{2}a", and that instruction counts toward
// [MaxRegexProgramSize]. The "^" before the group stays when the first
// alternative drops a "\A" before the "^" that it keeps. For the Host
// pattern "\A^*a", the expression is "^(?:^*a)(:[0-9]+)?$", whose RE2
// program is smaller than the program of "(?:^*a)(:[0-9]+)?$".
//
// A Host pattern can end inside a quote, which starts with "\Q" and
// ends with the next "\E". Each "$" at the end of such a pattern is a
// literal dollar sign, so it stays. The expression then holds "\E"
// after the Host pattern, because an open quote also quotes the ")"
// that closes the group.
//
// [regexp.Compile] accepts the expression when it accepts the Host
// pattern.
func (r ResolvedHTTPRule) HostRegex() string {
	return r.hostRegex(true)
}

// hostRegex returns the expression of [ResolvedHTTPRule.HostRegex] when
// port is true. Otherwise, the expression leaves out the optional port,
// so it matches only the :authority values that the Host pattern
// matches. For the Host pattern "a|b", it is then "^(?:a|b)$".
func (r ResolvedHTTPRule) hostRegex(port bool) string {
	if r.Host == "" {
		return ""
	}

	start := "^(?:"

	alts, quoted := splitAlternatives(r.Host)
	for i, alt := range alts {
		alt, caret := trimStartAnchors(alt)
		if i == 0 && caret {
			start = "(?:"
		}

		// The last alternative of a pattern that ends inside a quote
		// ends with literals.
		if !quoted || i < len(alts)-1 {
			alt = trimEndAnchors(alt)
		}

		alts[i] = alt
	}

	end := `)$`
	if port {
		end = `)(:[0-9]+)?$`
	}

	if quoted {
		end = `\E` + end
	}

	return start + strings.Join(alts, "|") + end
}

// splitAlternatives splits the regular expression pattern into its
// top-level alternatives. It also reports whether the pattern ends
// inside a quote. A quote starts with "\Q" and ends with the next "\E",
// and each character between them is a literal. Outside a quote, a
// backslash escapes the character after it, so the "\Q" in "\\Q" does
// not start a quote. Each "|" and parenthesis in a character class is a
// literal.
func splitAlternatives(pattern string) ([]string, bool) {
	var (
		alts   []string
		depth  int
		quoted bool
		// The start variable holds the index of the first character of
		// the alternative that the loop reads.
		start int
	)

	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; {
		case quoted:
			if strings.HasPrefix(pattern[i:], `\E`) {
				quoted = false
				i++
			}

		case c == '\\' && i+1 < len(pattern):
			// The backslash and the next character are one sequence.
			quoted = pattern[i+1] == 'Q'
			i++

		case c == '[':
			i = classEnd(pattern, i) - 1

		case c == '(':
			depth++

		case c == ')':
			depth--

		case c == '|' && depth == 0:
			alts = append(alts, pattern[start:i])
			start = i + 1
		}
	}

	return append(alts, pattern[start:]), quoted
}

// trimStartAnchors returns the alternative of a regular expression
// without the "^" and "\A" anchors at its start. Flag groups such as
// "(?i)" and empty quotes "\Q\E" can come before and between these
// anchors, and they stay. Flag groups and empty quotes do not hold an
// operand, so a repetition operator after them repeats the last anchor.
// That anchor then stays as the operand of the operator.
//
// It also reports whether the alternative that it returns starts with a
// "^" that takes the place of the "^" before the group of the host
// regex. That holds when it keeps a "^" with nothing before it, and when
// the anchors that it drops before that "^" do not include a "\A".
func trimStartAnchors(alt string) (string, bool) {
	var (
		// The kept variable holds the flag groups and the empty quotes
		// at the start of the alternative.
		kept string
		// The anchor variable holds the last anchor, and the at
		// variable holds its index in kept, or -1 before the first
		// anchor.
		anchor string
		at     = -1
		// The beginText variable reports whether the loop read a "\A".
		beginText bool
		rest      = alt
	)

	for {
		var n int

		switch {
		case strings.HasPrefix(rest, "^"):
			n = len("^")

		case strings.HasPrefix(rest, `\A`):
			n = len(`\A`)
			beginText = true
		}

		if n > 0 {
			anchor, at = rest[:n], len(kept)
			rest = rest[n:]

			continue
		}

		n = emptyTokenLen(rest)
		if n == 0 {
			break
		}

		kept += rest[:n]
		rest = rest[n:]
	}

	if at >= 0 && startsRepeat(rest) {
		// Without a "\A", the anchor that stays is a "^".
		return kept[:at] + anchor + kept[at:] + rest, at == 0 && !beginText
	}

	return kept + rest, false
}

// emptyTokenLen returns the length of the flag group, such as "(?i)" or
// "(?-m)", or of the empty quote "\Q\E" at the start of the regular
// expression pattern. It returns 0 when the pattern starts with neither.
// A group with flags and an expression, such as "(?i:a)", is not a flag
// group.
func emptyTokenLen(pattern string) int {
	if strings.HasPrefix(pattern, `\Q\E`) {
		return len(`\Q\E`)
	}

	if !strings.HasPrefix(pattern, "(?") {
		return 0
	}

	rest := strings.TrimLeft(pattern[len("(?"):], "imsU-")
	if !strings.HasPrefix(rest, ")") {
		return 0
	}

	return len(pattern) - len(rest) + len(")")
}

// startsRepeat reports whether a repetition operator can start the
// regular expression pattern. A "{" that a digit follows can start a
// repetition such as "{2}". Each other "{" is a literal.
func startsRepeat(pattern string) bool {
	if strings.HasPrefix(pattern, "{") {
		return len(pattern) > 1 && '0' <= pattern[1] && pattern[1] <= '9'
	}

	return pattern != "" && strings.IndexByte("*+?", pattern[0]) >= 0
}

// trimEndAnchors returns the alternative of a regular expression
// without the "$" anchors at its end. A "$" after an odd number of
// backslashes is a literal dollar sign, so it stays. The alternative
// must not end inside a quote. A character class ends with "]", so a
// "$" at the end of the alternative is outside any class.
func trimEndAnchors(alt string) string {
	for strings.HasSuffix(alt, "$") {
		rest := alt[:len(alt)-1]

		backslashes := len(rest) - len(strings.TrimRight(rest, `\`))
		if backslashes%2 == 1 {
			break
		}

		alt = rest
	}

	return alt
}

// classEnd returns the index after the "]" that ends the character
// class that starts at pattern[i], or the length of the pattern when
// the class does not end. It reads the class item by item, as
// [regexp/syntax] and RE2 do. Each item is one of these:
//
//   - A POSIX class name, such as "[:alpha:]".
//   - A class escape, such as "\d" or "\p{Greek}".
//   - A character.
//   - A range of two characters, such as "a-z".
//
// A "]" ends the class only at the start of an item other than the
// first. So a "]" right after the "[" or the "[^" that starts the class
// is a literal. The second character of a range is always a character,
// so the "[" in "[A-[:]" is a literal, and the class ends at the first
// "]".
func classEnd(pattern string, i int) int {
	i++
	if strings.HasPrefix(pattern[i:], "^") {
		i++
	}

	for first := true; i < len(pattern); first = false {
		item := pattern[i:]
		if item[0] == ']' && !first {
			return i + 1
		}

		if n := classSetLen(item); n > 0 {
			i += n

			continue
		}

		n := classCharLen(item)

		// A "-" before the "]" that ends the class is a literal, as in
		// "[a-]".
		if rest := item[n:]; len(rest) >= 2 && rest[0] == '-' && rest[1] != ']' {
			n += len("-") + classCharLen(rest[1:])
		}

		i += n
	}

	return len(pattern)
}

// classSetLen returns the length of the POSIX class name or of the
// class escape at the start of the item of a character class. A POSIX
// class name looks like "[:alpha:]", and a class escape looks like
// "\d", "\pL", or "\p{Greek}". It returns 0 when the item starts with
// neither. [regexp.Compile] reads the text up to the next ":]" as the
// name of a POSIX class. It rejects the pattern when the name is not
// valid. Without a ":]", the "[" of a "[:" is a character.
func classSetLen(item string) int {
	if strings.HasPrefix(item, "[:") {
		end := strings.Index(item[len("[:"):], ":]")
		if end < 0 {
			return 0
		}

		return len("[:") + end + len(":]")
	}

	if len(item) < len(`\d`) || item[0] != '\\' {
		return 0
	}

	switch item[1] {
	case 'd', 'D', 's', 'S', 'w', 'W':
		return len(`\d`)

	case 'p', 'P':
		if strings.HasPrefix(item[2:], "{") {
			return strings.IndexByte(item, '}') + 1
		}

		_, size := utf8.DecodeRuneInString(item[2:])

		return len(`\p`) + size
	}

	return 0
}

// classCharLen returns the length of the character at the start of the
// item of a character class. The character is a rune or an escape,
// such as "\]", "\x5D", "\x{5D}", or the octal "\135".
func classCharLen(item string) int {
	if len(item) < len(`\]`) || item[0] != '\\' {
		_, size := utf8.DecodeRuneInString(item)

		return size
	}

	switch c := item[1]; {
	case c == 'x' && strings.HasPrefix(item[2:], "{"):
		end := strings.IndexByte(item, '}')
		if end < 0 {
			return len(item)
		}

		return end + 1

	case c == 'x':
		return min(len(`\x5D`), len(item))

	case '0' <= c && c <= '7':
		// An octal escape holds up to three digits.
		n := len(`\1`)
		for n < len(`\135`) && n < len(item) && '0' <= item[n] && item[n] <= '7' {
			n++
		}

		return n
	}

	_, size := utf8.DecodeRuneInString(item[1:])

	return len(`\`) + size
}

// ResolvedRule bridges between the Cilium-shaped config and Envoy-shaped
// output. Each ResolvedRule represents a single domain with optional
// HTTP-level restrictions.
type ResolvedRule struct {
	Domain    string
	HTTPRules []ResolvedHTTPRule // nil = unrestricted (no L7 filtering)
}

// IsRestricted reports whether this rule requires HTTP-level inspection
// (MITM on TLS). A rule is restricted when it has non-nil HTTPRules,
// meaning L7 filtering is active.
func (r ResolvedRule) IsRestricted() bool {
	return r.HTTPRules != nil
}

// ResolvedPortProto is a resolved port with protocol and optional range.
// Port 0 stands for every port of the protocol.
type ResolvedPortProto struct {
	Protocol string // "TCP", "UDP", or "ANY"
	Port     int    // 0 = every port of Protocol
	EndPort  int    // 0 = no range
}

// ResolvedCIDR is a port-aware resolved CIDR entry. Ports are
// inherited from the parent [EgressRule]'s toPorts. An empty Ports
// slice means every port of every protocol (no L4 restriction). An
// entry with Port 0 means every port of the protocol of that entry
// and no other protocol.
//
// RuleIndex is the index of the rule that this CIDR came from, in
// the egress list for [Config.ResolveCIDRRules] and in the egressDeny
// list for [Config.ResolveDenyCIDRRules]. It enables per-rule iptables
// chains that preserve Cilium's OR semantics across rules.
//
// For a result of [Config.ResolveCIDRRules], Ports leaves out the
// ports of the toPorts entries with serverNames. The firewall does not
// accept the traffic of those ports directly. The listener on
// [CIDRTLSPort] applies the serverNames, see
// [Config.ResolveCIDRServerNameRegions]. A port that a toPorts entry
// with HTTP rules lists without a protocol is in Ports for TCP alone.
//
// L7Ports holds the ports on which the rule applies HTTP rules. The
// firewall does not accept the TCP of those ports directly and does
// not redirect it to the listener on [CIDRCatchAllPort]. On port 80,
// the listener on [CIDRHTTPPort] applies the HTTP rules, see
// [Config.ResolveCIDRHTTPRegions]. HTTP rules apply only to TCP, so
// the firewall accepts the UDP of a port in L7Ports when Ports holds
// the port for UDP. L7Ports leaves out a port when another toPorts
// entry of the rule allows every connection to the port. Such an
// entry has no HTTP rules and no serverNames. It has no ports, or it
// covers the port for TCP, for ANY, or without a protocol, as a single
// port, inside a range, or as port 0.
type ResolvedCIDR struct {
	L7Ports   map[int]bool
	CIDR      string
	Except    []string
	Ports     []ResolvedPortProto
	RuleIndex int
}

// ResolvedDenyPort is a port that an egressDeny rule without an L3
// selector denies to every destination. A [ResolvedPortProto] with
// Port 0 and a protocol denies every port of that protocol and no
// other protocol. The zero [ResolvedPortProto] denies every port of
// every protocol.
type ResolvedDenyPort struct {
	ResolvedPortProto

	// DenyIndex is the index in the egressDeny list of the first
	// rule that denies the port.
	DenyIndex int
}

// ResolvedOpenPort is a resolved open port with its normalized protocol.
// In a result of [Config.ResolveOpenPortRules], Port 0 stands for every
// port of the protocol.
type ResolvedOpenPort struct {
	Protocol string
	Port     int // 0 = every port of Protocol
	EndPort  int // 0 = no range
	// EgressIndex is the index in the egress list of the rule that
	// allows the port.
	EgressIndex int
}

// FQDNRulePorts groups resolved non-TCP ports for a single FQDN
// egress rule. Each rule gets its own ipset pair, matching Cilium's
// per-selector isolation semantics.
type FQDNRulePorts struct {
	Ports []ResolvedOpenPort
	// RuleIndex counts the FQDN rules with non-TCP ports and names
	// the ipset pair of the rule. See [FQDNSetName].
	RuleIndex int
	// EgressIndex is the index of the rule in the egress list.
	EgressIndex int
}

// CatchAllFQDNRule is an FQDN egress rule that the firewall enforces
// on every port with an ipset pair. A rule with toFQDNs and without
// icmps is such a rule when it has no toPorts, a toPorts entry without
// ports, or a toPorts entry that lists port 0. The rule can list
// other ports beside port 0, in any order.
//
// A toPorts entry of the rule with serverNames allows only TLS
// connections over TCP. It adds its server names to ServerNames, and
// it does not count for AllProtocols, Protocols, or TCP.
type CatchAllFQDNRule struct {
	// Protocols lists the transport protocols that the firewall
	// accepts to the domains of the rule when AllProtocols is false.
	// It holds [ProtoTCP], [ProtoUDP], or both in that order, by the
	// port 0 entries of the rule. Port 0 with protocol ANY or without
	// a protocol counts as both. Protocols is nil when AllProtocols
	// is true, and when each toPorts entry of the rule has
	// serverNames.
	Protocols []string
	// ServerNames holds the server names of the toPorts entries with
	// serverNames that have no ports or have port 0. It holds each
	// name one time, in sorted order. The firewall sends the TCP to
	// the domains of the rule that no other NAT rule takes to the
	// Envoy listener on [FQDNTLSPort]. That listener forwards only
	// the TLS connections whose server name matches a name of
	// [Config.ResolveCatchAllFQDNServerNames]. ServerNames is nil
	// when TCP is true, because the rule then allows every TCP
	// connection to its domains.
	ServerNames []string
	// RuleIndex counts the catch-all FQDN rules and names the ipset
	// pair of the rule. See [CatchAllFQDNSetName].
	RuleIndex int
	// EgressIndex is the index of the rule in the egress list.
	EgressIndex int
	// AllProtocols reports whether the firewall accepts every IP
	// protocol to the domains of the rule, such as ICMP. It is true
	// for a rule without toPorts, and for a rule with a toPorts entry
	// that has no ports.
	AllProtocols bool
	// TCP reports whether the rule allows TCP on every port without
	// a serverNames restriction. It is true for a rule without
	// toPorts. It is also true when a toPorts entry has no ports or
	// has port 0 with a protocol other than UDP. The firewall
	// redirects the TCP of a rule with TCP set to the Envoy listener
	// on [CIDRCatchAllPort]. That listener forwards the TCP and does
	// not check the server name.
	TCP bool
}

// LoggingConfig controls per-service logging behavior.
//
// All sub-sections are optional; omitting any section uses defaults.
// The entire logging block can be omitted from YAML.
type LoggingConfig struct {
	DNS      *DNSLogging      `yaml:"dns,omitempty"`
	Envoy    *EnvoyLogging    `yaml:"envoy,omitempty"`
	Firewall *FirewallLogging `yaml:"firewall,omitempty"`
}

// DNSLogging controls DNS proxy query/response logging.
type DNSLogging struct {
	Format  string `yaml:"format,omitempty"`
	Path    string `yaml:"path,omitempty"`
	Enabled bool   `yaml:"enabled"`
}

// EnvoyLogging controls Envoy process logging. Access events are
// captured by the [Stats] event store. The legacy accessLog nested
// block was removed and now produces a migration error pointing at
// the top-level `stats` block.
type EnvoyLogging struct {
	Level string `yaml:"level,omitempty"`
	Path  string `yaml:"path,omitempty"`
}

// UnmarshalYAML implements custom decoding so legacy
// `logging.envoy.accessLog` values fail loudly with a pointer to the
// new top-level `stats` block.
func (e *EnvoyLogging) UnmarshalYAML(unmarshal func(any) error) error {
	var raw map[string]any

	err := unmarshal(&raw)
	if err != nil {
		return err
	}

	if _, ok := raw["accessLog"]; ok {
		return ErrEnvoyAccessLogRemoved
	}

	type alias EnvoyLogging

	var a alias

	err = unmarshal(&a)
	if err != nil {
		return err
	}

	*e = EnvoyLogging(a)

	return nil
}

// FirewallLogging controls nftables LOG target generation.
type FirewallLogging struct {
	Enabled bool `yaml:"enabled"`
}

// Stats configures the embedded SQLite event store. The store is
// opened by `terrarium init` or `terrarium daemon` when Enabled is
// true; `terrarium stats` reads the same DB.
//
// Two transports feed the store: the in-process DNS proxy (one
// [eventstore.Event] per terminal branch) and Envoy via a gRPC
// AccessLog Service over a Unix domain socket at Socket.
type Stats struct {
	// Retention bounds the size of the events table, of the policy
	// snapshots, and of the instances. A nil pointer applies the
	// built-in defaults.
	// An explicit empty value (`retention: {}`) opts out of every
	// bound.
	Retention *StatsRetention `yaml:"retention,omitempty"`
	// Firewall configures the nfnetlink_log ingestion path. A nil
	// pointer applies the built-in defaults.
	Firewall *StatsFirewall `yaml:"firewall,omitempty"`
	// Path is the SQLite database file. When empty, the default
	// resolves via the user data dir (`$XDG_DATA_HOME/terrarium/stats.db`).
	Path string `yaml:"path,omitempty"`
	// Socket is the Unix domain socket path Envoy connects to for
	// the gRPC AccessLog Service. When empty, container mode uses
	// [DefaultStatsSocket] and proxy mode uses the path that
	// [ProxyStatsSocketDefault] returns.
	Socket string `yaml:"socket,omitempty"`
	// BufferBytes is the Envoy gRPC ALS client buffer; events past
	// the watermark are dropped client-side. Defaults to
	// [DefaultStatsBufferBytes] when zero.
	BufferBytes uint32 `yaml:"bufferBytes,omitempty"`
	// FlushIntervalMs is the Envoy gRPC ALS flush interval. Defaults
	// to [DefaultStatsFlushIntervalMs] when zero. Before terrarium
	// stops an Envoy that sends events, it keeps that Envoy running
	// for this interval and a short margin, so that Envoy sends its
	// last events.
	FlushIntervalMs uint32 `yaml:"flushIntervalMs,omitempty"`
	// Enabled gates DNS emission, the access loggers of the Envoy
	// bootstrap, and the nflog group of the firewall log. When it is
	// false at the start of a process, the process does not record
	// access events. A reload of the daemon keeps the event store, the
	// access log server, and the nflog reader of its start. A change to
	// Enabled therefore takes effect at the next restart.
	Enabled bool `yaml:"enabled"`
}

// StatsFirewall configures nfnetlink_log emission and ingestion. The
// kernel emits log events via `log group N prefix "..."` rules; the
// userspace reader binds to the same group `N`.
type StatsFirewall struct {
	// NFLogGroup is the nfnetlink_log group number used by both the
	// `log group N` rule directive and the userspace reader's bind.
	// Defaults to [DefaultStatsFirewallNFLogGroup] when zero.
	NFLogGroup uint16 `yaml:"nflogGroup,omitempty"`
}

// StatsRetention bounds the events table, the policy snapshots, and
// the instances. MaxAge bounds the three, and MaxRows and PerSource
// bound only the events. A zero MaxAge or MaxRows disables that
// bound.
type StatsRetention struct {
	// PerSource caps individual event sources before the global
	// MaxRows bound. A nil pointer applies the built-in defaults
	// (firewall=200000, dns=0, envoy=0). An explicit empty value
	// (`perSource: {}`) opts every source out of per-source pruning.
	PerSource *PerSourceRetention `yaml:"perSource,omitempty"`
	// MaxAge prunes events older than time.Now()-MaxAge. It also
	// prunes each policy snapshot that a later snapshot of the same
	// instance replaced before that time, and each instance that
	// holds no events and stopped before that time. See
	// [eventstore.Retention]. Defaults to 720h (30 days)
	// when the parent [Stats] is enabled and this field is unset via
	// a nil [*StatsRetention].
	MaxAge Duration `yaml:"maxAge,omitempty"`
	// MaxRows caps the events row count. It does not count policy
	// snapshots or instances. Defaults to 1,000,000
	// when the parent [Stats] is enabled and this field is unset
	// via a nil [*StatsRetention].
	MaxRows int64 `yaml:"maxRows,omitempty"`
}

// PerSourceRetention caps the row count contributed by each event
// source. Zero on a field means that source has no per-source cap and
// only the global [StatsRetention.MaxRows] applies.
type PerSourceRetention struct {
	// Firewall caps rows where `source='firewall'`. Defaults to
	// [DefaultStatsRetentionFirewall] when [StatsRetention.PerSource]
	// is nil; explicit zero opts out.
	Firewall int64 `yaml:"firewall,omitempty"`
	// DNS caps rows where `source='dns'`. Defaults to 0 (uncapped).
	DNS int64 `yaml:"dns,omitempty"`
	// Envoy caps rows where `source='envoy'`. Defaults to 0 (uncapped).
	Envoy int64 `yaml:"envoy,omitempty"`
}

// Stats default constants.
const (
	// DefaultStatsSocket is the gRPC ALS UDS path that container
	// mode uses when [Stats.Socket] is empty. Proxy mode uses the
	// path that [ProxyStatsSocketDefault] returns, because an
	// unprivileged user cannot create a directory under /run.
	DefaultStatsSocket = "/run/terrarium/accesslog.sock"

	// DefaultStatsBufferBytes is the Envoy gRPC ALS client buffer
	// size used when [Stats.BufferBytes] is zero.
	DefaultStatsBufferBytes uint32 = 16384

	// DefaultStatsFlushIntervalMs is the Envoy gRPC ALS flush
	// interval used when [Stats.FlushIntervalMs] is zero.
	DefaultStatsFlushIntervalMs uint32 = 1000

	// DefaultStatsRetentionMaxAge is the default events maximum
	// age used when [Stats.Retention] is nil.
	DefaultStatsRetentionMaxAge = 720 * time.Hour

	// DefaultStatsRetentionMaxRows is the default events row cap
	// used when [Stats.Retention] is nil.
	DefaultStatsRetentionMaxRows int64 = 1_000_000

	// DefaultStatsRetentionFirewall is the default per-source row
	// cap on `source='firewall'` when [StatsRetention.PerSource] is
	// nil. Bounds the chatty firewall stream so it cannot evict DNS
	// or Envoy events under the shared [DefaultStatsRetentionMaxRows]
	// bound.
	DefaultStatsRetentionFirewall int64 = 200_000

	// DefaultStatsFirewallNFLogGroup is the nfnetlink_log group
	// number used when [StatsFirewall.NFLogGroup] is zero.
	DefaultStatsFirewallNFLogGroup uint16 = 5000
)

// UserFlags holds the CLI flag names for each [User] field. Override
// individual names before calling [User.RegisterFlags] to customize
// the flag interface. Create instances with [NewUser].
type UserFlags struct {
	UID             string
	GID             string
	EnvoyUID        string
	ExcludeDNSUIDs  string
	ConfigPath      string
	CertsDir        string
	CADir           string
	EnvoyConfigPath string
	EnvoyLogPath    string
	ReadyFile       string
}

// User holds identity and path values for the terrarium container user.
// These values are passed from the CLI entrypoint so library packages
// have no baked-in assumptions. Create instances with [NewUser].
type User struct {
	Flags           UserFlags
	ConfigPath      string
	GID             string
	EnvoyUID        string
	CertsDir        string
	CADir           string
	EnvoyConfigPath string
	EnvoyLogPath    string
	ReadyFile       string
	UID             string
	ExcludeDNSUIDs  []uint
}

// NewUser creates a new [*User] with default flag names.
func NewUser() *User {
	return &User{
		Flags: UserFlags{
			UID:             "uid",
			GID:             "gid",
			EnvoyUID:        "envoy-uid",
			ExcludeDNSUIDs:  "exclude-dns-uids",
			ConfigPath:      "config",
			CertsDir:        "certs-dir",
			CADir:           "ca-dir",
			EnvoyConfigPath: "envoy-config",
			EnvoyLogPath:    "envoy-log",
			ReadyFile:       "ready-file",
		},
	}
}

// RegisterFlags registers CLI flags for [User] fields on the given flag
// set. Default values follow XDG Base Directory conventions with
// container-appropriate fallbacks.
//
// With no names, RegisterFlags registers every flag. With names, it
// registers only the flags that have those names, so each command of a
// CLI can offer only the flags that it reads. Take the names from
// [User.Flags]. RegisterFlags panics when a name matches no flag.
//
// Every [User] field receives its default value, including the fields
// of the flags that RegisterFlags does not register.
func (u *User) RegisterFlags(flags *pflag.FlagSet, names ...string) {
	all := pflag.NewFlagSet("user", pflag.ContinueOnError)

	all.StringVar(&u.UID, u.Flags.UID, "1000", "terrarium user UID")
	all.StringVar(&u.GID, u.Flags.GID, "1000", "terrarium user GID")
	all.StringVar(&u.EnvoyUID, u.Flags.EnvoyUID, "1001", "Envoy process UID")
	all.UintSliceVar(&u.ExcludeDNSUIDs, u.Flags.ExcludeDNSUIDs, nil,
		"exclude these UIDs from DNS interception, such as the UID of a local DNS forwarder")
	all.StringVar(&u.ConfigPath, u.Flags.ConfigPath,
		filepath.Join(userConfigDir(), "terrarium", "config.yaml"), "terrarium config file path")
	all.StringVar(&u.CertsDir, u.Flags.CertsDir,
		filepath.Join(userDataDir(), "terrarium", "certs"), "directory of the MITM leaf certificates")
	all.StringVar(&u.CADir, u.Flags.CADir,
		filepath.Join(userDataDir(), "terrarium", "ca"), "directory of the CA cert and key")
	all.StringVar(&u.EnvoyConfigPath, u.Flags.EnvoyConfigPath,
		envoyConfigDefault(),
		"Envoy config output path (proxy writes envoy-proxy-<bind-address>-<http-port>.yaml in the same directory)")
	all.StringVar(&u.EnvoyLogPath, u.Flags.EnvoyLogPath,
		envoyLogDefault(), "Envoy process log file path")
	all.StringVar(&u.ReadyFile, u.Flags.ReadyFile,
		"", "path to create when init or proxy is ready")

	if len(names) == 0 {
		all.VisitAll(flags.AddFlag)

		return
	}

	for _, name := range names {
		f := all.Lookup(name)
		if f == nil {
			panic(fmt.Sprintf("unknown user flag %q", name))
		}

		flags.AddFlag(f)
	}
}

// RegisterCompletions registers shell completions for [User] flags.
// Currently a no-op since none of the user flags have enumerable values.
func (u *User) RegisterCompletions(_ *cobra.Command) error {
	return nil
}

// Default constants for logging and Envoy settings.
const (
	// DefaultLogFormat is the default log output format for DNS
	// and Envoy access logs.
	DefaultLogFormat = "logfmt"

	// DefaultPIDFile is the path where the `terrarium daemon` process
	// records its PID. The daemon writes and removes this file;
	// `terrarium daemon reload` and `terrarium status` read it to
	// locate the running process. The daemon records the outcome of
	// each reload in a second file, whose path is this path with
	// `.reload` at its end.
	DefaultPIDFile = "/run/terrarium/terrarium.pid"

	// DefaultEnvoyLogLevel is the Envoy --log-level flag value used
	// when [Config.EnvoyLogLevel] returns a default.
	DefaultEnvoyLogLevel = "warning"

	// DefaultEnvoyDrainTimeout is the maximum time to wait for Envoy
	// to exit after SIGTERM when [EnvoySettings.DrainTimeout] is zero.
	DefaultEnvoyDrainTimeout = 5 * time.Second

	// DefaultEnvoyStartupTimeout is the maximum time to wait for
	// Envoy to begin accepting connections when
	// [EnvoySettings.StartupTimeout] is zero.
	DefaultEnvoyStartupTimeout = 10 * time.Second

	// DefaultEnvoyMaxDownstreamConnections is the Envoy overload
	// manager connection limit when
	// [EnvoySettings.MaxDownstreamConnections] is zero.
	DefaultEnvoyMaxDownstreamConnections = 65535

	// DefaultEnvoyUDPIdleTimeout is the idle timeout for UDP proxy
	// sessions in Envoy when [EnvoySettings.UDPIdleTimeout] is zero.
	DefaultEnvoyUDPIdleTimeout = 60 * time.Second
)

// validEnvoyLogLevels lists the log levels accepted by Envoy's
// --log-level flag.
var validEnvoyLogLevels = map[string]bool{
	"trace": true, "debug": true, "info": true, "warning": true,
	"error": true, "critical": true, "off": true,
}

// ValidEnvoyLogLevels returns the set of accepted Envoy log level
// strings, suitable for help text and error messages.
func ValidEnvoyLogLevels() []string {
	return []string{"trace", "debug", "info", "warning", "error", "critical", "off"}
}

// EnvoySettings controls Envoy proxy runtime behavior (timeouts,
// connection limits) and names the Envoy binary of proxy mode. All
// fields are optional; zero values mean "use default." Use
// [Config.EnvoyDefaults] to obtain a fully populated copy with
// defaults applied.
type EnvoySettings struct {
	// Path names the Envoy binary that `terrarium proxy` runs in place
	// of the managed build. A value without a path separator is a
	// command name, which the proxy looks up on PATH. The proxy does
	// not check the hash of this binary. An empty value selects the
	// managed build. The container modes do not read Path.
	Path string `yaml:"path,omitempty"`
	// DrainTimeout is the maximum duration to wait for Envoy to exit
	// after SIGTERM. Terrarium kills an Envoy that still runs after
	// that duration. DrainTimeout is also the longest time that
	// terrarium keeps Envoy running for its last stats events before
	// it sends SIGTERM.
	DrainTimeout Duration `yaml:"drainTimeout,omitempty"`
	// StartupTimeout is the maximum duration to wait for Envoy to
	// begin accepting connections after launch.
	StartupTimeout Duration `yaml:"startupTimeout,omitempty"`
	// MaxDownstreamConnections limits the number of active downstream
	// connections Envoy will accept. Zero means use the default (65535).
	MaxDownstreamConnections int `yaml:"maxDownstreamConnections,omitempty"`
	// UDPIdleTimeout is the idle timeout for UDP proxy sessions.
	// Sessions with no traffic for this duration are closed.
	UDPIdleTimeout Duration `yaml:"udpIdleTimeout,omitempty"`
}

// EnvoyDefaults returns an [EnvoySettings] with defaults applied for
// any fields not set in the YAML config. When [Config.Envoy] is nil,
// all defaults apply.
func (c *Config) EnvoyDefaults() EnvoySettings {
	s := EnvoySettings{
		DrainTimeout:             Duration{DefaultEnvoyDrainTimeout},
		StartupTimeout:           Duration{DefaultEnvoyStartupTimeout},
		MaxDownstreamConnections: DefaultEnvoyMaxDownstreamConnections,
		UDPIdleTimeout:           Duration{DefaultEnvoyUDPIdleTimeout},
	}

	if c.Envoy == nil {
		return s
	}

	s.Path = c.Envoy.Path

	if c.Envoy.DrainTimeout.Duration != 0 {
		s.DrainTimeout = c.Envoy.DrainTimeout
	}

	if c.Envoy.StartupTimeout.Duration != 0 {
		s.StartupTimeout = c.Envoy.StartupTimeout
	}

	if c.Envoy.MaxDownstreamConnections != 0 {
		s.MaxDownstreamConnections = c.Envoy.MaxDownstreamConnections
	}

	if c.Envoy.UDPIdleTimeout.Duration != 0 {
		s.UDPIdleTimeout = c.Envoy.UDPIdleTimeout
	}

	return s
}

// FirewallLoggingEnabled reports whether nftables LOG targets are enabled.
func (c *Config) FirewallLoggingEnabled() bool {
	return c.Logging != nil && c.Logging.Firewall != nil && c.Logging.Firewall.Enabled
}

// DNSLoggingEnabled reports whether DNS proxy query logging is enabled.
func (c *Config) DNSLoggingEnabled() bool {
	return c.Logging != nil && c.Logging.DNS != nil && c.Logging.DNS.Enabled
}

// DNSLogFormat returns the DNS log format, defaulting to "logfmt".
func (c *Config) DNSLogFormat() string {
	if c.Logging != nil && c.Logging.DNS != nil && c.Logging.DNS.Format != "" {
		return c.Logging.DNS.Format
	}

	return DefaultLogFormat
}

// DNSLogPath returns the DNS log file path, defaulting to "/dev/stderr".
func (c *Config) DNSLogPath() string {
	if c.Logging != nil && c.Logging.DNS != nil && c.Logging.DNS.Path != "" {
		return c.Logging.DNS.Path
	}

	return "/dev/stderr"
}

// EnvoyLogLevel returns the Envoy process log level, defaulting to "warning".
func (c *Config) EnvoyLogLevel() string {
	if c.Logging != nil && c.Logging.Envoy != nil && c.Logging.Envoy.Level != "" {
		return c.Logging.Envoy.Level
	}

	return DefaultEnvoyLogLevel
}

// EnvoyLogPath returns the Envoy process log path. When the YAML config
// specifies a path, it takes priority; otherwise fallback (typically from
// CLI flags via [User]) is used.
func (c *Config) EnvoyLogPath(fallback string) string {
	if c.Logging != nil && c.Logging.Envoy != nil && c.Logging.Envoy.Path != "" {
		return c.Logging.Envoy.Path
	}

	return fallback
}

// StatsEnabled reports whether stats ingestion is enabled.
func (c *Config) StatsEnabled() bool {
	return c.Stats != nil && c.Stats.Enabled
}

// StatsPath returns the configured SQLite path, or fallback when
// the YAML omits it. Use [StatsDBDefault] to compute the operational
// fallback.
func (c *Config) StatsPath(fallback string) string {
	if c.Stats != nil && c.Stats.Path != "" {
		return c.Stats.Path
	}

	return fallback
}

// StatsSocket returns the configured Envoy gRPC ALS socket path, or
// fallback when the YAML omits it. Pass [DefaultStatsSocket] in
// container mode and the path that [ProxyStatsSocketDefault] returns
// in proxy mode.
func (c *Config) StatsSocket(fallback string) string {
	if c.Stats != nil && c.Stats.Socket != "" {
		return c.Stats.Socket
	}

	return fallback
}

// StatsBufferBytes returns the Envoy gRPC ALS client buffer size,
// or [DefaultStatsBufferBytes] when unset.
func (c *Config) StatsBufferBytes() uint32 {
	if c.Stats != nil && c.Stats.BufferBytes > 0 {
		return c.Stats.BufferBytes
	}

	return DefaultStatsBufferBytes
}

// StatsFlushIntervalMs returns the Envoy gRPC ALS flush interval,
// or [DefaultStatsFlushIntervalMs] when unset.
func (c *Config) StatsFlushIntervalMs() uint32 {
	if c.Stats != nil && c.Stats.FlushIntervalMs > 0 {
		return c.Stats.FlushIntervalMs
	}

	return DefaultStatsFlushIntervalMs
}

// StatsRetentionMaxAge returns the events MaxAge bound, applying
// [DefaultStatsRetentionMaxAge] when [Stats.Retention] is nil. When
// the user sets `retention: {}` (non-nil empty struct), zero is
// returned to opt out of age-based pruning.
func (c *Config) StatsRetentionMaxAge() time.Duration {
	if c.Stats == nil {
		return 0
	}

	if c.Stats.Retention == nil {
		return DefaultStatsRetentionMaxAge
	}

	return c.Stats.Retention.MaxAge.Duration
}

// StatsRetentionMaxRows returns the events MaxRows bound, applying
// [DefaultStatsRetentionMaxRows] when [Stats.Retention] is nil. When
// the user sets `retention: {}` (non-nil empty struct), zero is
// returned to opt out of row-based pruning.
func (c *Config) StatsRetentionMaxRows() int64 {
	if c.Stats == nil {
		return 0
	}

	if c.Stats.Retention == nil {
		return DefaultStatsRetentionMaxRows
	}

	return c.Stats.Retention.MaxRows
}

// StatsRetentionPerSource returns the per-source row caps, applying
// the built-in defaults when [StatsRetention.PerSource] is nil. A
// non-nil empty struct (`perSource: {}` in YAML) returns zero on
// every field, leaving each source uncapped under the global
// [StatsRetentionMaxRows].
func (c *Config) StatsRetentionPerSource() PerSourceRetention {
	if c.Stats == nil || c.Stats.Retention == nil {
		return PerSourceRetention{Firewall: DefaultStatsRetentionFirewall}
	}

	if c.Stats.Retention.PerSource == nil {
		return PerSourceRetention{Firewall: DefaultStatsRetentionFirewall}
	}

	return *c.Stats.Retention.PerSource
}

// StatsFirewallNFLogGroup returns the nfnetlink_log group, applying
// [DefaultStatsFirewallNFLogGroup] when [Stats.Firewall] is nil or
// [StatsFirewall.NFLogGroup] is zero. The kernel rule emitter and the
// userspace reader bind to the same value.
func (c *Config) StatsFirewallNFLogGroup() uint16 {
	if c.Stats == nil || c.Stats.Firewall == nil || c.Stats.Firewall.NFLogGroup == 0 {
		return DefaultStatsFirewallNFLogGroup
	}

	return c.Stats.Firewall.NFLogGroup
}

// Duration wraps [time.Duration] with YAML string unmarshaling.
// Values are parsed with [time.ParseDuration] (e.g. "5s", "1m30s").
type Duration struct {
	time.Duration
}

// UnmarshalYAML implements the goccy/go-yaml InterfaceUnmarshaler
// interface to parse duration strings.
func (d *Duration) UnmarshalYAML(unmarshal func(any) error) error {
	var s string

	err := unmarshal(&s)
	if err != nil {
		return err
	}

	dur, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("parsing duration %q: %w", s, err)
	}

	d.Duration = dur

	return nil
}

// MarshalYAML returns the duration as a Go duration string.
// Returns an empty string for zero durations.
func (d Duration) MarshalYAML() (any, error) {
	if d.Duration == 0 {
		return "", nil
	}

	return d.Duration.String(), nil
}

// String returns the duration as a Go duration string.
func (d Duration) String() string {
	return d.Duration.String()
}

// normalizeLogging lowercases format and level strings in the logging
// config so users can write "Warning", "JSON", etc.
func normalizeLogging(c *Config) {
	if c.Logging == nil {
		return
	}

	if c.Logging.DNS != nil && c.Logging.DNS.Format != "" {
		c.Logging.DNS.Format = strings.ToLower(c.Logging.DNS.Format)
	}

	if c.Logging.Envoy != nil && c.Logging.Envoy.Level != "" {
		c.Logging.Envoy.Level = strings.ToLower(c.Logging.Envoy.Level)
	}
}

// FQDNPattern pairs an FQDN selector with its compiled regex for DNS
// response filtering. Patterns follow Cilium's matchpattern semantics:
// [FQDNSelector.MatchName] compiles to an exact match, single "*"
// matches one DNS label, "**." prefix matches one or more labels.
//
// For FQDN-form regexes (with trailing dot). For SNI/Host regexes
// without trailing dot, see wildcardToSNIRegex and wildcardToHostRegex
// in the envoy package.
type FQDNPattern struct {
	Regex     *regexp.Regexp
	Original  string
	RuleIndex int
}
