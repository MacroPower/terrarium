package config

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.jacobcolvin.com/terrarium/internal/re2"
)

const maxFQDNLength = 255

// maxPorts is the maximum number of port entries allowed in a single
// [PortRule]. Matches Cilium's +kubebuilder:validation:MaxItems=40
// on PortRule.Ports.
const maxPorts = 40

// plainHTTPPort is the only port on which Envoy reads plain HTTP. It
// handles every other port with a TLS listener, or with a listener
// that forwards every connection when a rule opens the port. See
// [Config.ResolveOpenPortListeners].
const plainHTTPPort = 80

// maxFQDNEndPortRange is the maximum number of ports in an endPort
// range for toFQDNs rules. Each port requires a separate Envoy
// listener, and large ranges risk exhausting the proxy port space.
const maxFQDNEndPortRange = 100

// maxRegexLen is the maximum length in bytes of the path pattern, of
// the method pattern, and of the host pattern of an HTTP rule. The
// length does not limit the RE2 program that Envoy compiles from a
// pattern, because a repetition such as "a{1000}" is short.
// [MaxRegexProgramSize] limits that program.
const maxRegexLen = 1000

// maxHeaderLen is the maximum length in bytes of a header name and of
// a header value. Envoy does not load a route that adds a header with
// a longer name or a longer value.
const maxHeaderLen = 16384

// headerNameSymbols holds the characters of an HTTP token other than
// the ASCII letters and digits, see RFC 9110 section 5.6.2.
const headerNameSymbols = "!#$%&'*+-.^_`|~"

// maxMismatchCombinedHeaders is the maximum number of headerMatches
// that the Envoy routes of one set of HTTP rules combine, see
// [combinesMismatchRoutes] and [MismatchRuleSets]. The number of Envoy
// routes for the set doubles with each of these headerMatches.
const maxMismatchCombinedHeaders = 8

// cidrAllIPv4 and cidrAllIPv6 are the default routes matching every
// IPv4 / IPv6 address, used to expand the world/all entity selectors.
const (
	cidrAllIPv4 = "0.0.0.0/0"
	cidrAllIPv6 = "::/0"
)

var (
	// Validates that a matchName contains only
	// DNS-safe characters. Matches Cilium's allowedMatchNameChars
	// (pkg/policy/api/fqdn.go:18). Includes uppercase letters to match
	// Cilium's definition; normalizeEgressRule lowercases as a
	// convenience, but these regexes do not depend on that ordering.
	allowedMatchNameChars = regexp.MustCompile(`^[-a-zA-Z0-9_.]+$`)

	// Validates that a matchPattern contains
	// only DNS-safe characters plus the wildcard '*'. Matches Cilium's
	// allowedPatternChars (pkg/fqdn/matchpattern/matchpattern.go:33).
	// Includes uppercase letters to match Cilium's definition;
	// normalization lowercases as a convenience, not a prerequisite.
	allowedMatchPatternChars = regexp.MustCompile(`^[-a-zA-Z0-9_.*]+$`)

	// Validates serverNames entries against the
	// Cilium CRD kubebuilder pattern for ServerName fields:
	// ^([-a-zA-Z0-9_*]+[.]?)+$. This disallows leading dots and
	// consecutive dots, unlike the more permissive
	// allowedMatchPatternChars used for FQDN matchPattern.
	allowedServerNameChars = regexp.MustCompile(`^([-a-zA-Z0-9_*]+\.?)+$`)

	// Lists the supported transport protocols. Cilium
	// also supports ICMP, ICMPv6, VRRP, and IGMP, but these are
	// IP-layer protocols without ports and cannot be expressed in the
	// terrarium's port-based model.
	validProtocols = map[string]bool{
		"": true, ProtoTCP: true, ProtoUDP: true, ProtoAny: true,
	}

	// Maps each supported toEntities value to the CIDRs
	// it expands into. "world" and "all" expand to dual-stack CIDRs
	// (0.0.0.0/0 and ::/0). "world-ipv4" and "world-ipv6" expand to
	// a single address family. Cilium's "all" also selects the host,
	// so Terrarium's result for "all" differs from Cilium's on the
	// addresses of the host. See "Addresses of the host" in
	// docs/cnp-compatibility.md.
	entityCIDRs = map[string][]string{
		"world":      {cidrAllIPv4, cidrAllIPv6},
		"all":        {cidrAllIPv4, cidrAllIPv6},
		"world-ipv4": {cidrAllIPv4},
		"world-ipv6": {cidrAllIPv6},
	}
)

// Validate checks that the config is internally consistent.
func (c *Config) Validate(ctx context.Context) error {
	for i := range c.EgressRules() {
		// Expand supported entities (e.g. "world" -> dual-stack
		// CIDRs) before rejecting unsupported selectors.
		err := expandAndValidateEntities(&(*c.Egress)[i], i)
		if err != nil {
			return err
		}

		// Reject unsupported Cilium selectors before any other
		// processing. This prevents silent data loss from fields
		// like toEndpoints being ignored.
		// The unsupported fields don't need normalization, so this
		// can safely run first.
		err = validateUnsupportedSelectors((*c.Egress)[i], i)
		if err != nil {
			return err
		}

		// Normalize before validation so that e.g. "tcp" passes
		// the uppercase protocol check and "GitHub.COM." passes
		// FQDN validation as "github.com".
		err = normalizeEgressRule(c, i)
		if err != nil {
			return err
		}

		rule := (*c.Egress)[i]

		// An empty EgressRule{} is valid: it triggers default-deny
		// with empty selectors (deny-all pattern).
		err = validateFQDNSelectors(rule, i)
		if err != nil {
			return err
		}

		hasFQDNs := len(rule.ToFQDNs) > 0

		err = validateFQDNConstraints(ctx, rule, i, hasFQDNs)
		if err != nil {
			return err
		}

		// L3 mutual exclusivity: Cilium's EgressCommonRule.sanitize()
		// rejects any rule combining two different L3 selector fields.
		// ToEntities is checked in expandAndValidateEntities (before
		// expansion), and ToFQDNs in validateFQDNConstraints. The
		// remaining pair is ToCIDR + ToCIDRSet.
		if len(rule.ToCIDR) > 0 && len(rule.ToCIDRSet) > 0 {
			return fmt.Errorf("%w: rule %d", ErrCIDRAndCIDRSetMixed, i)
		}

		err = validatePorts(ctx, rule, i)
		if err != nil {
			return err
		}

		for _, cidr := range rule.ToCIDR {
			_, _, parseErr := net.ParseCIDR(cidr)
			if parseErr != nil {
				return fmt.Errorf("%w: rule %d cidr %q", ErrCIDRInvalid, i, cidr)
			}
		}

		err = validateL7Rules(rule, i, hasFQDNs)
		if err != nil {
			return err
		}

		err = validateDNSRules(ctx, rule, i)
		if err != nil {
			return err
		}

		err = validateCIDRSets(rule, i)
		if err != nil {
			return err
		}

		err = validateICMPRules(rule.ICMPs, rule.ToPorts, "rule", i)
		if err != nil {
			return err
		}
	}

	// The check of the ports of CIDR HTTP rules merges the rules of
	// each port, so it runs after every rule is normalized.
	err := c.validateCIDRL7Ports(ctx)
	if err != nil {
		return err
	}

	// Validate egressDeny rules.
	err = c.validateEgressDenyRules(ctx)
	if err != nil {
		return err
	}

	// TCPForwards require egress rules to route traffic. If egress is
	// blocked, forwards would silently do nothing.
	if c.IsEgressBlocked() && len(c.TCPForwards) > 0 {
		return ErrTCPForwardRequiresEgress
	}

	resolvedPorts := c.ResolvePorts(ctx)

	portsSet := make(map[int]bool, len(resolvedPorts))
	for _, p := range resolvedPorts {
		if p > MaxProxyablePort {
			return fmt.Errorf("%w: %d", ErrPortExceedsProxyRange, p)
		}

		if collidesWithBuiltinListener(p) {
			return fmt.Errorf("%w: %d", ErrPortCollidesWithProxyListener, p)
		}

		portsSet[p] = true
	}

	err = c.validateMismatchRuleSets(ctx, resolvedPorts)
	if err != nil {
		return err
	}

	seen := make(map[int]bool)
	for _, fwd := range c.TCPForwards {
		if fwd.Port <= 0 || fwd.Host == "" {
			return fmt.Errorf("%w: port=%d host=%q", ErrInvalidTCPForward, fwd.Port, fwd.Host)
		}

		if fwd.Port > MaxProxyablePort {
			return fmt.Errorf("%w: %d", ErrPortExceedsProxyRange, fwd.Port)
		}

		if collidesWithBuiltinListener(fwd.Port) {
			return fmt.Errorf("%w: %d", ErrPortCollidesWithProxyListener, fwd.Port)
		}

		if seen[fwd.Port] {
			return fmt.Errorf("%w: %d", ErrDuplicateTCPForwardPort, fwd.Port)
		}

		seen[fwd.Port] = true
		if portsSet[fwd.Port] {
			return fmt.Errorf("%w: %d", ErrTCPForwardPortConflict, fwd.Port)
		}
	}

	err = validateBridgeUplinks(c.BridgeUplinks)
	if err != nil {
		return err
	}

	normalizeLogging(c)

	err = validateLogging(c.Logging)
	if err != nil {
		return err
	}

	err = validateStats(c.Stats)
	if err != nil {
		return err
	}

	return c.validateEnvoySettings()
}

// maxInterfaceNameLen is the number of bytes in the longest name that
// the kernel accepts for a network interface (IFNAMSIZ less the
// terminating NUL byte).
const maxInterfaceNameLen = 15

// validateBridgeUplinks checks that each entry of
// [Config.BridgeUplinks] is a name that the kernel accepts for a
// network interface, and that no two entries are equal.
func validateBridgeUplinks(uplinks []string) error {
	seen := make(map[string]bool, len(uplinks))
	for _, name := range uplinks {
		if !validInterfaceName(name) {
			return fmt.Errorf("%w: %q", ErrInvalidBridgeUplink, name)
		}

		if seen[name] {
			return fmt.Errorf("%w: %q", ErrDuplicateBridgeUplink, name)
		}

		seen[name] = true
	}

	return nil
}

// interfaceNameBadBytes holds the bytes that the kernel rejects in
// the name of a network interface. They are the slash, the colon, and
// each byte that the isspace function of the kernel treats as
// whitespace, which includes the byte 0xA0. The NUL byte ends the
// name in the kernel, so a name that holds it never matches a device.
const interfaceNameBadBytes = "/: \t\n\v\f\r\x00\xa0"

// validInterfaceName reports whether name can name a network
// interface. It rejects the empty name, a name of more than
// [maxInterfaceNameLen] bytes, the names "." and "..", and a name
// that holds a byte of [interfaceNameBadBytes].
func validInterfaceName(name string) bool {
	if name == "" || len(name) > maxInterfaceNameLen || name == "." || name == ".." {
		return false
	}

	for i := range len(name) {
		if strings.IndexByte(interfaceNameBadBytes, name[i]) >= 0 {
			return false
		}
	}

	return true
}

// validateStats checks that the stats block is internally consistent:
// the socket path is absolute, the path (when set) is absolute, and
// retention values are non-negative. The Duration parser already
// validates [StatsRetention.MaxAge] format.
func validateStats(s *Stats) error {
	if s == nil {
		return nil
	}

	if s.Path != "" && !filepath.IsAbs(s.Path) {
		return fmt.Errorf("%w: stats.path %q", ErrStatsPathNotAbsolute, s.Path)
	}

	if s.Socket != "" && !filepath.IsAbs(s.Socket) {
		return fmt.Errorf("%w: stats.socket %q", ErrStatsSocketNotAbsolute, s.Socket)
	}

	if s.Retention != nil {
		if s.Retention.MaxAge.Duration < 0 {
			return fmt.Errorf("%w: %v", ErrStatsRetentionInvalid, s.Retention.MaxAge)
		}

		if s.Retention.MaxRows < 0 {
			return fmt.Errorf("%w: %d", ErrStatsRetentionInvalid, s.Retention.MaxRows)
		}
	}

	return nil
}

// validateEnvoySettings checks that envoy settings contain valid values.
func (c *Config) validateEnvoySettings() error {
	if c.Envoy == nil {
		return nil
	}

	if c.Envoy.DrainTimeout.Duration < 0 {
		return fmt.Errorf("%w: %v", ErrInvalidEnvoyDrainTimeout, c.Envoy.DrainTimeout)
	}

	if c.Envoy.StartupTimeout.Duration < 0 {
		return fmt.Errorf("%w: %v", ErrInvalidEnvoyStartupTimeout, c.Envoy.StartupTimeout)
	}

	if c.Envoy.MaxDownstreamConnections < 0 {
		return fmt.Errorf("%w: %d", ErrInvalidEnvoyMaxConnections, c.Envoy.MaxDownstreamConnections)
	}

	return nil
}

// validateLogging checks that logging config values are valid.
func validateLogging(l *LoggingConfig) error {
	if l == nil {
		return nil
	}

	if l.DNS != nil && l.DNS.Format != "" {
		if l.DNS.Format != DefaultLogFormat && l.DNS.Format != "json" {
			return fmt.Errorf("%w: dns format %q", ErrInvalidLogFormat, l.DNS.Format)
		}
	}

	if l.Envoy != nil && l.Envoy.Level != "" && !validEnvoyLogLevels[l.Envoy.Level] {
		return fmt.Errorf("%w: %q", ErrInvalidEnvoyLogLevel, l.Envoy.Level)
	}

	return nil
}

// validateUnsupportedSelectors checks whether any Cilium selectors that
// terrarium does not implement are present in the rule. Returns an
// error for the first unsupported selector found, with the rule index
// and field name for diagnostics.
func validateUnsupportedSelectors(rule EgressRule, ruleIdx int) error {
	type field struct {
		name string
		set  bool
	}

	fields := []field{
		{"toEndpoints", len(rule.ToEndpoints) > 0},
		{"toServices", len(rule.ToServices) > 0},
		{"toNodes", len(rule.ToNodes) > 0},
		{"toGroups", len(rule.ToGroups) > 0},
		{"toRequires", len(rule.ToRequires) > 0},
		{"authentication", rule.Authentication != nil},
	}

	for _, f := range fields {
		if f.set {
			return fmt.Errorf(
				"%w: rule %d has %s, which is not implemented by terrarium",
				ErrUnsupportedSelector, ruleIdx, f.name,
			)
		}
	}

	return nil
}

// maxICMPFields is the maximum number of field entries allowed in a
// single [ICMPRule]. Matches Cilium's +kubebuilder:validation:MaxItems=40
// on ICMPRule.Fields.
const maxICMPFields = 40

// validateICMPRules checks that ICMP rules are well-formed: valid
// families, valid type names or codes, no mixing with toPorts, and
// field count limits.
func validateICMPRules(icmps []ICMPRule, toPorts []PortRule, prefix string, ruleIdx int) error {
	if len(icmps) == 0 {
		return nil
	}

	// Cilium rejects combining icmps with toPorts on the same rule
	// (rule_validation.go:328-330).
	if len(toPorts) > 0 {
		return fmt.Errorf("%w: %s %d", ErrICMPWithToPorts, prefix, ruleIdx)
	}

	for i, icmp := range icmps {
		if len(icmp.Fields) > maxICMPFields {
			return fmt.Errorf("%w: %s %d icmps[%d] has %d fields",
				ErrICMPFieldsTooMany, prefix, ruleIdx, i, len(icmp.Fields))
		}

		for j, f := range icmp.Fields {
			if f.Type == "" {
				return fmt.Errorf("%w: %s %d icmps[%d] fields[%d]",
					ErrICMPTypeRequired, prefix, ruleIdx, i, j)
			}

			family, err := normalizeICMPFamily(f.Family)
			if err != nil {
				return fmt.Errorf("%w: %s %d icmps[%d] fields[%d] family %q",
					ErrICMPInvalidFamily, prefix, ruleIdx, i, j, f.Family)
			}

			_, err = resolveICMPType(family, f.Type)
			if err != nil {
				return fmt.Errorf("%w: %s %d icmps[%d] fields[%d] type %q",
					ErrICMPInvalidType, prefix, ruleIdx, i, j, f.Type)
			}
		}
	}

	return nil
}

// validateUnsupportedDenySelectors checks whether any Cilium selectors
// that terrarium does not implement are present in an egress deny rule.
// The toFQDNs selector is checked separately with a targeted error
// because Cilium's EgressDenyRule type structurally lacks a ToFQDNs
// field (unlike the generic unsupported selectors which exist in
// Cilium but require cluster infrastructure).
func validateUnsupportedDenySelectors(rule EgressDenyRule, ruleIdx int) error {
	// The toFQDNs selector gets a targeted error distinct from the
	// generic unsupported-selector message, because the structural
	// absence of ToFQDNs on Cilium's EgressDenyRule is a deliberate
	// design constraint, not a terrarium limitation.
	if len(rule.ToFQDNs) > 0 {
		return fmt.Errorf(
			"%w: egressDeny rule %d",
			ErrDenyRuleToFQDNs, ruleIdx,
		)
	}

	type field struct {
		name string
		set  bool
	}

	fields := []field{
		{"toEndpoints", len(rule.ToEndpoints) > 0},
		{"toServices", len(rule.ToServices) > 0},
		{"toNodes", len(rule.ToNodes) > 0},
		{"toGroups", len(rule.ToGroups) > 0},
		{"toRequires", len(rule.ToRequires) > 0},
		{"authentication", rule.Authentication != nil},
	}

	for _, f := range fields {
		if f.set {
			return fmt.Errorf(
				"%w: egressDeny rule %d has %s, which is not implemented by terrarium",
				ErrUnsupportedSelector, ruleIdx, f.name,
			)
		}
	}

	return nil
}

// validateUnsupportedPortRuleFeatures checks for Cilium-only fields on
// a [PortRule] that terrarium does not implement.
func validateUnsupportedPortRuleFeatures(pr PortRule, ruleIdx int) error {
	type field struct {
		name string
		set  bool
	}

	fields := []field{
		{"terminatingTLS", pr.TerminatingTLS != nil},
		{"originatingTLS", pr.OriginatingTLS != nil},
		{"listener", pr.Listener != nil},
	}

	for _, f := range fields {
		if f.set {
			return fmt.Errorf(
				"%w: rule %d toPorts has %s, which is not supported by terrarium",
				ErrUnsupportedFeature, ruleIdx, f.name,
			)
		}
	}

	return nil
}

// validateUnsupportedL7Features checks for Cilium-only L7 protocol
// fields on [L7Rules] that terrarium does not implement.
func validateUnsupportedL7Features(rules *L7Rules, ruleIdx int) error {
	if rules == nil {
		return nil
	}

	type field struct {
		name string
		set  bool
	}

	fields := []field{
		{"kafka", len(rules.Kafka) > 0},
		{"l7proto", rules.L7Proto != ""},
		{"l7", len(rules.L7) > 0},
	}

	for _, f := range fields {
		if f.set {
			return fmt.Errorf(
				"%w: rule %d toPorts rules has %s, which is not supported by terrarium",
				ErrUnsupportedFeature, ruleIdx, f.name,
			)
		}
	}

	// Cilium's L7Rules.sanitize() counts HTTP, DNS, and L7Proto rule
	// types and rejects any PortRule with more than one L7 type.
	if len(rules.HTTP) > 0 && len(rules.DNS) > 0 {
		return fmt.Errorf("%w: rule %d", ErrL7MutualExclusivity, ruleIdx)
	}

	return nil
}

// validateUnsupportedCIDRRuleFeatures checks for Cilium-only fields on
// a [CIDRRule] that terrarium does not implement.
func validateUnsupportedCIDRRuleFeatures(cr CIDRRule, ruleIdx int) error {
	if cr.CIDRGroupRef != "" {
		return fmt.Errorf(
			"%w: rule %d toCIDRSet has cidrGroupRef, which is not supported by terrarium",
			ErrUnsupportedFeature, ruleIdx,
		)
	}

	if cr.CIDRGroupSelector != nil {
		return fmt.Errorf(
			"%w: rule %d toCIDRSet has cidrGroupSelector, which is not supported by terrarium",
			ErrUnsupportedFeature, ruleIdx,
		)
	}

	return nil
}

// validateFQDNSelectors checks that each FQDN selector in a rule has
// exactly one of matchName or matchPattern, and that patterns use only
// leading wildcards. Cilium supports three wildcard forms:
//
//   - "*"        -- match all FQDNs
//   - "*.suffix" -- single-label wildcard (one subdomain level)
//   - "**.suffix" -- multi-label wildcard (arbitrary subdomain depth)
//
// Cilium treats 2+ stars identically ([*]{2,} in its regex), so runs
// of 3+ stars are normalized to ** before validation.
func validateFQDNSelectors(rule EgressRule, ruleIdx int) error {
	for j, fqdn := range rule.ToFQDNs {
		if fqdn.MatchName == "" && fqdn.MatchPattern == "" {
			return fmt.Errorf("%w: rule %d selector %d", ErrFQDNSelectorEmpty, ruleIdx, j)
		}

		if fqdn.MatchName != "" && fqdn.MatchPattern != "" {
			return fmt.Errorf("%w: rule %d selector %d", ErrFQDNSelectorAmbiguous, ruleIdx, j)
		}

		// Character and length validation, matching Cilium's
		// FQDNSelector.sanitize() and matchpattern.prevalidate().
		if fqdn.MatchName != "" {
			if len(fqdn.MatchName) > maxFQDNLength {
				return fmt.Errorf("%w: rule %d selector %d name %q (%d chars)",
					ErrFQDNTooLong, ruleIdx, j, fqdn.MatchName, len(fqdn.MatchName))
			}

			if !allowedMatchNameChars.MatchString(fqdn.MatchName) {
				return fmt.Errorf("%w: rule %d selector %d name %q",
					ErrFQDNNameInvalidChars, ruleIdx, j, fqdn.MatchName)
			}
		}

		if fqdn.MatchPattern != "" {
			if len(fqdn.MatchPattern) > maxFQDNLength {
				return fmt.Errorf("%w: rule %d selector %d pattern %q (%d chars)",
					ErrFQDNTooLong, ruleIdx, j, fqdn.MatchPattern, len(fqdn.MatchPattern))
			}

			if !allowedMatchPatternChars.MatchString(fqdn.MatchPattern) {
				return fmt.Errorf("%w: rule %d selector %d pattern %q",
					ErrFQDNPatternInvalidChars, ruleIdx, j, fqdn.MatchPattern)
			}
		}

		// Compile the anchored regex as defense-in-depth. The
		// character allowlist makes failure extremely unlikely, but
		// catching it here avoids a panic from regexp.MustCompile
		// in CompileFQDNPatterns during resolution.
		var (
			value       string
			isMatchName bool
		)

		if fqdn.MatchName != "" {
			value = fqdn.MatchName
			isMatchName = true
		} else {
			value = fqdn.MatchPattern
		}

		regex := patternToAnchoredRegex(value, isMatchName)
		_, err := regexp.Compile(regex)
		if err != nil {
			return fmt.Errorf("%w: rule %d selector %d: %w", ErrFQDNPatternCompile, ruleIdx, j, err)
		}
	}

	return nil
}

// validateFQDNConstraints checks cross-selector constraints when a rule
// has toFQDNs: no CIDR mixing, and port constraints for L7 rules.
// FQDN rules without toPorts are allowed (catch-all IP-level
// enforcement via ipsets, matching Cilium's default behavior).
// FQDN rules with L7 HTTP rules still require explicit ports because
// Envoy needs per-port listeners for HTTP inspection.
func validateFQDNConstraints(ctx context.Context, rule EgressRule, ruleIdx int, hasFQDNs bool) error {
	if !hasFQDNs {
		return nil
	}

	if len(rule.ToCIDR) > 0 || len(rule.ToCIDRSet) > 0 {
		return fmt.Errorf("%w: rule %d", ErrFQDNWithCIDR, ruleIdx)
	}

	hasL7 := ruleHasL7(rule)

	hasExplicitPorts := false
	for _, pr := range rule.ToPorts {
		if len(pr.Ports) > 0 {
			hasExplicitPorts = true

			break
		}
	}

	// L7 rules require explicit ports for Envoy listeners.
	if hasL7 && !hasExplicitPorts {
		return fmt.Errorf("%w: rule %d", ErrFQDNRequiresPorts, ruleIdx)
	}

	// Without toPorts (or only L7-only toPorts with empty Ports),
	// the rule is a catch-all: allow all ports via FQDN ipsets.
	if !hasExplicitPorts {
		return nil
	}

	for _, pr := range rule.ToPorts {
		for _, p := range pr.Ports {
			if p.Port == "0" {
				// Wildcard port 0 with L7 is rejected (Envoy
				// needs concrete ports). Without L7, port 0 is
				// treated as catch-all.
				if hasL7 {
					return fmt.Errorf("%w: rule %d", ErrFQDNWildcardPort, ruleIdx)
				}

				return nil
			}

			// Limit FQDN port ranges to prevent creating thousands
			// of Envoy listeners and exhausting proxy port space.
			if p.EndPort > 0 {
				n, err := ResolvePort(ctx, p.Port)
				if err == nil && p.EndPort-int(n) > maxFQDNEndPortRange {
					return fmt.Errorf(
						"%w: rule %d port %s endPort %d (range %d)",
						ErrFQDNPortRangeTooLarge, ruleIdx,
						p.Port, p.EndPort, p.EndPort-int(n),
					)
				}
			}
		}
	}

	return nil
}

// validatePorts checks that each port entry has a valid port number,
// protocol, and endPort configuration.
func validatePorts(ctx context.Context, rule EgressRule, ruleIdx int) error {
	for _, pr := range rule.ToPorts {
		err := validateUnsupportedPortRuleFeatures(pr, ruleIdx)
		if err != nil {
			return err
		}

		err = validateUnsupportedL7Features(pr.Rules, ruleIdx)
		if err != nil {
			return err
		}

		err = validateServerNames(pr, rule, ruleIdx)
		if err != nil {
			return err
		}

		if len(pr.Ports) > maxPorts {
			return fmt.Errorf("%w: rule %d has %d ports",
				ErrPortsTooMany, ruleIdx, len(pr.Ports))
		}

		hasWildcardPort := false

		for _, p := range pr.Ports {
			if p.Port == "" {
				return fmt.Errorf("%w: rule %d", ErrPortEmpty, ruleIdx)
			}

			n, err := ResolvePort(ctx, p.Port)
			if err != nil {
				return fmt.Errorf("%w: rule %d port %q", ErrPortInvalid, ruleIdx, p.Port)
			}

			if n == 0 {
				hasWildcardPort = true
			}

			if !validProtocols[p.Protocol] {
				return fmt.Errorf("%w: rule %d port %q protocol %q", ErrProtocolInvalid, ruleIdx, p.Port, p.Protocol)
			}

			err = validateEndPort(p, int(n), ruleIdx)
			if err != nil {
				return err
			}
		}

		err = validateHTTPRules(pr, ruleIdx)
		if err != nil {
			return err
		}

		// Cilium's PortRule.sanitize() rejects L7 rules with port 0:
		// "L7 rules can not be used when a port is 0". This applies
		// to all L7 rule types (DNS, HTTP).
		hasL7 := pr.Rules != nil &&
			(len(pr.Rules.HTTP) > 0 || len(pr.Rules.DNS) > 0)
		if hasL7 && hasWildcardPort {
			return fmt.Errorf("%w: rule %d", ErrL7WithWildcardPort, ruleIdx)
		}

		if pr.Rules != nil && len(pr.Rules.HTTP) > 0 {
			if len(pr.Ports) == 0 {
				return fmt.Errorf("%w: rule %d", ErrL7WithWildcardPort, ruleIdx)
			}

			for _, p := range pr.Ports {
				if p.Protocol != "" && p.Protocol != ProtoTCP {
					return fmt.Errorf("%w: rule %d port %s protocol %s",
						ErrL7RequiresTCP, ruleIdx, p.Port, p.Protocol)
				}
			}
		}
	}

	return nil
}

// validateEndPort checks endPort constraints for a single port entry.
// EndPort with named ports or wildcard port 0 is silently ignored,
// matching Cilium's behavior.
func validateEndPort(p Port, portNum, ruleIdx int) error {
	if p.EndPort == 0 {
		return nil
	}

	if p.EndPort < 0 {
		return fmt.Errorf("%w: rule %d endPort %d", ErrEndPortNegative, ruleIdx, p.EndPort)
	}

	// Cilium silently ignores endPort with named ports and wildcard
	// port 0. Match that behavior rather than rejecting.
	if isSvcName(p.Port) || portNum == 0 {
		return nil
	}

	if p.EndPort > 65535 {
		return fmt.Errorf("%w: rule %d endPort %d exceeds 65535", ErrEndPortInvalid, ruleIdx, p.EndPort)
	}

	if p.EndPort < portNum {
		return fmt.Errorf("%w: rule %d port %q endPort %d", ErrEndPortInvalid, ruleIdx, p.Port, p.EndPort)
	}

	return nil
}

// combinesMismatchRoutes reports whether hm doubles the Envoy routes of
// its [HTTPRule]. An entry with the [MismatchADD] or [MismatchLOG]
// action does, and so does an entry with the [MismatchDELETE] action
// and a value. Envoy must apply each of these actions only to a
// request whose header mismatches. The rules that one request can
// match therefore get one route for each combination of these headers
// that hold their value, see [MismatchRuleSets].
//
// A [MismatchDELETE] entry without a value changes no request. A
// [MismatchREPLACE] entry leaves a header that holds its value as it
// is. These entries therefore add no route combination.
func combinesMismatchRoutes(hm HeaderMatch) bool {
	switch hm.Mismatch {
	case MismatchADD, MismatchLOG:
		return true
	case MismatchDELETE:
		return hm.Value != ""
	default:
		return false
	}
}

// changesHeader reports whether the mismatch action of hm changes the
// header of a request that mismatches. The [MismatchADD] and
// [MismatchREPLACE] actions add the header, and the [MismatchDELETE]
// action with a value removes it. A [MismatchDELETE] entry without a
// value, a [MismatchLOG] entry, and an entry without a mismatch action
// change no request.
func changesHeader(hm HeaderMatch) bool {
	switch hm.Mismatch {
	case MismatchADD, MismatchREPLACE:
		return true
	case MismatchDELETE:
		return hm.Value != ""
	default:
		return false
	}
}

// changesReservedHeader reports whether hm asks for a change to a
// header that an Envoy route cannot change, see [changesHeader]. Envoy
// does not load a route that adds or removes the Host header or a
// header whose name starts with ":", such as ":authority" and ":path".
func changesReservedHeader(hm HeaderMatch) bool {
	if !changesHeader(hm) {
		return false
	}

	// Envoy compares the name with "host" without regard to case.
	return strings.HasPrefix(hm.Name, ":") || strings.EqualFold(hm.Name, "host")
}

// headerChangedBefore returns the index of the first entry of matches
// that changes the header of matches[i] and comes before matches[i],
// see [changesHeader]. The result is false when no earlier entry
// changes that header, and when the outcome of matches[i] does not
// depend on such a change.
//
// Cilium applies the entries that have a mismatch action in their
// order, so each one compares the header as the entries before it left
// it. The Envoy routes of terrarium compare every entry with the
// request that the client sent. The two results can differ only for an
// entry that logs or changes a header that an earlier entry changes.
//
// An entry without a mismatch action does not depend on the order.
// Cilium compares it with the request before it applies an action of
// the rule. A [MismatchDELETE] entry without a value does not depend
// on the order either, because it changes no request and logs none.
// Header names do not depend on case.
func headerChangedBefore(matches []HeaderMatch, i int) (int, bool) {
	hm := matches[i]
	if hm.Mismatch != MismatchLOG && !changesHeader(hm) {
		return 0, false
	}

	for j, earlier := range matches[:i] {
		if changesHeader(earlier) && strings.EqualFold(earlier.Name, hm.Name) {
			return j, true
		}
	}

	return 0, false
}

// headerNameFault describes why name is not a valid header name, as
// the detail of an [ErrHeaderNameInvalid] message. It returns the empty
// string for a valid name.
//
// A valid name is an HTTP token of at most [maxHeaderLen] bytes: one or
// more ASCII letters, digits, and characters of [headerNameSymbols].
// One ":" can come before the token, as in the pseudo-header
// ":authority". Envoy applies the same rule to the header names of a
// request, so no request holds a header with another name.
//
// The detail names the first character that is not valid and its
// offset, and it quotes only the part of name before that character.
// A headerMatches name in the form "Authorization: Bearer abc"
// therefore gives a detail without the header value, which can be a
// credential.
func headerNameFault(name string) string {
	if len(name) > maxHeaderLen {
		return fmt.Sprintf("too long (%d > %d)", len(name), maxHeaderLen)
	}

	start := len(name) - len(strings.TrimPrefix(name, ":"))
	if start == len(name) {
		return strconv.Quote(name)
	}

	for i := start; i < len(name); i++ {
		c := name[i]

		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte(headerNameSymbols, c) >= 0:
		case i == 0:
			return fmt.Sprintf("holds the character 0x%02x at byte offset 0", c)
		default:
			return fmt.Sprintf("holds the character 0x%02x at byte offset %d after %q", c, i, name[:i])
		}
	}

	return ""
}

// headerValueFault describes why the Value of hm is not a valid header
// value, as the detail of an [ErrHeaderValueInvalid] message. It
// returns the empty string for a valid value.
//
// A valid value is valid UTF-8 and does not hold a control character
// other than a tab. The control characters are the bytes from 0x00 to
// 0x1F and the byte 0x7F. Envoy rejects each request with such a
// character in a header value, except that it removes a carriage return
// from a header value of an HTTP/1 request. So no request holds such a
// value. The Envoy bootstrap holds only UTF-8 text, so it cannot hold a
// value that is not valid UTF-8.
//
// A valid value also does not start or end with a space or a tab. HTTP
// does not allow a space or a tab at either end of a header value.
// Envoy removes them from each header value of an HTTP/1 request, but
// it keeps them in an HTTP/2 request. So no HTTP/1 request holds such a
// value, and an HTTP/2 request can hold it.
//
// A valid value is also at most [maxHeaderLen] bytes long, and each "%"
// counts as two bytes when hm uses [MismatchADD] or [MismatchREPLACE].
// The route of such an entry adds the value as an Envoy format string,
// which holds each "%" twice. Envoy does not load a route that adds a
// longer format string.
//
// The detail gives the length, or it gives the offset of the first byte
// that is not valid UTF-8 or of the first control character. It names
// the control character. For a value that is otherwise valid, it names
// the space or the tab at the start or at the end. It does not hold the
// value, because a header value can be a credential.
func headerValueFault(hm HeaderMatch) string {
	value := hm.Value

	size := len(value)
	if hm.Mismatch == MismatchADD || hm.Mismatch == MismatchREPLACE {
		size += strings.Count(value, "%")
	}

	if size > maxHeaderLen {
		if size > len(value) {
			return fmt.Sprintf(`too long (%d > %d, each "%%" counts as two bytes)`, size, maxHeaderLen)
		}

		return fmt.Sprintf("too long (%d > %d)", size, maxHeaderLen)
	}

	for i := 0; i < len(value); {
		r, size := utf8.DecodeRuneInString(value[i:])

		switch {
		case r == utf8.RuneError && size == 1:
			return fmt.Sprintf("holds a byte that is not valid UTF-8 at byte offset %d", i)
		case r != '\t' && (r < 0x20 || r == 0x7f):
			return fmt.Sprintf("holds the control character 0x%02x at byte offset %d", r, i)
		}

		i += size
	}

	if value == "" {
		return ""
	}

	if ws := headerValueWhitespace(value[0]); ws != "" {
		return "starts with " + ws
	}

	if ws := headerValueWhitespace(value[len(value)-1]); ws != "" {
		return "ends with " + ws
	}

	return ""
}

// headerValueWhitespace names c for the detail of [headerValueFault]
// when c is a space or a tab. It returns the empty string for each
// other byte.
func headerValueWhitespace(c byte) string {
	switch c {
	case ' ':
		return "a space"
	case '\t':
		return "a tab"
	default:
		return ""
	}
}

// validateHTTPRules checks the HTTP rules of a port rule. Each header
// name and each header value must be one that Envoy accepts, see
// [headerNameFault] and [headerValueFault]. A headers entry holds a
// name, or a name and a value, see [splitHeadersEntry]. The value of
// such an entry must not be empty. The function also checks the
// Mismatch actions of the headerMatches. Each path pattern, each
// method pattern, and each host pattern must be a valid regular
// expression of at most [maxRegexLen] bytes. The RE2 program of each
// pattern must fit in [MaxRegexProgramSize], see
// [validateHTTPPattern].
func validateHTTPRules(pr PortRule, ruleIdx int) error {
	if pr.Rules == nil {
		return nil
	}

	for _, h := range pr.Rules.HTTP {
		for i, entry := range h.Headers {
			name, value, hasValue := splitHeadersEntry(entry)

			if fault := headerNameFault(name); fault != "" {
				return fmt.Errorf("%w: rule %d headers[%d] name %s", ErrHeaderNameInvalid, ruleIdx, i, fault)
			}

			if !hasValue {
				continue
			}

			if value == "" {
				return fmt.Errorf("%w: rule %d headers[%d] name %q", ErrHeaderValueEmpty, ruleIdx, i, name)
			}

			if fault := headerValueFault(HeaderMatch{Name: name, Value: value}); fault != "" {
				return fmt.Errorf(
					"%w: rule %d headers[%d] name %q value %s",
					ErrHeaderValueInvalid, ruleIdx, i, name, fault,
				)
			}
		}

		combined := 0

		for i, hm := range h.HeaderMatches {
			if hm.Name == "" {
				return fmt.Errorf("%w: rule %d headerMatches[%d]", ErrHeaderMatchNameEmpty, ruleIdx, i)
			}

			if fault := headerNameFault(hm.Name); fault != "" {
				return fmt.Errorf(
					"%w: rule %d headerMatches[%d] name %s",
					ErrHeaderNameInvalid, ruleIdx, i, fault,
				)
			}

			if fault := headerValueFault(hm); fault != "" {
				return fmt.Errorf(
					"%w: rule %d headerMatches[%d] name %q value %s",
					ErrHeaderValueInvalid, ruleIdx, i, hm.Name, fault,
				)
			}

			if combinesMismatchRoutes(hm) {
				combined++
			}

			if hm.Mismatch != "" {
				switch hm.Mismatch {
				case MismatchLOG, MismatchADD, MismatchDELETE, MismatchREPLACE:
				default:
					return fmt.Errorf(
						"%w: rule %d headerMatches[%d] mismatch %q",
						ErrHeaderMatchMismatchInvalid, ruleIdx, i, hm.Mismatch,
					)
				}
			}

			if changesReservedHeader(hm) {
				return fmt.Errorf(
					"%w: rule %d headerMatches[%d] name %q mismatch %q",
					ErrHeaderMatchMismatchReservedHeader, ruleIdx, i, hm.Name, hm.Mismatch,
				)
			}

			if hm.Secret != nil {
				return fmt.Errorf(
					"%w: rule %d headerMatches[%d]",
					ErrHeaderMatchSecret, ruleIdx, i,
				)
			}

			if j, ok := headerChangedBefore(h.HeaderMatches, i); ok {
				return fmt.Errorf(
					"%w: rule %d headerMatches[%d] name %q mismatch %q follows headerMatches[%d] mismatch %q",
					ErrHeaderMatchMismatchAfterChange, ruleIdx, i, hm.Name, hm.Mismatch,
					j, h.HeaderMatches[j].Mismatch,
				)
			}
		}

		if combined > maxMismatchCombinedHeaders {
			return fmt.Errorf(
				"%w: rule %d has %d",
				ErrHeaderMatchMismatchTooMany, ruleIdx, combined,
			)
		}

		// The bootstrap holds the path as it is, and it holds the
		// method and the host inside the expressions of these methods.
		generated := ResolvedHTTPRule{Method: h.Method, Host: h.Host}

		err := validateHTTPPattern(h.Path, h.Path, "path", ErrPathInvalidRegex, ruleIdx)
		if err != nil {
			return err
		}

		err = validateHTTPPattern(h.Method, generated.MethodRegex(), "method", ErrMethodInvalidRegex, ruleIdx)
		if err != nil {
			return err
		}

		err = validateHTTPPattern(h.Host, generated.HostRegex(), "host", ErrHostInvalidRegex, ruleIdx)
		if err != nil {
			return err
		}
	}

	return nil
}

// validateHTTPPattern checks one regular expression of an HTTP rule,
// which is its path, its method, or its host. The pattern must compile
// with [regexp.Compile], and it must not be longer than [maxRegexLen]
// bytes. An empty pattern stands for a field that the rule does not
// set.
//
// The generated argument is the regular expression that the bootstrap
// holds for the pattern. RE2 must parse it in the Latin-1 mode of
// Envoy, and its RE2 program must fit in [MaxRegexProgramSize], see
// [re2.ProgramSize].
//
// The error of a pattern that does not compile or that is too long
// wraps invalid, and so does the error of a pattern that RE2 does not
// parse. Its message names the rule and the field. The error of a
// larger program wraps [ErrRegexTooLarge], and its message names the
// rule, the field, the size, and the limit. The error of a program that
// [re2.ProgramSize] rejects with [re2.ErrTooLarge] also wraps
// ErrRegexTooLarge. Its message names the rule, the field, and the
// reason of re2.ProgramSize instead of the size.
func validateHTTPPattern(pattern, generated, field string, invalid error, ruleIdx int) error {
	if pattern == "" {
		return nil
	}

	if len(pattern) > maxRegexLen {
		return fmt.Errorf(
			"%w: rule %d %s too long (%d > %d)",
			invalid, ruleIdx, field, len(pattern), maxRegexLen,
		)
	}

	_, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("%w: rule %d %s %q", invalid, ruleIdx, field, pattern)
	}

	size, err := re2.ProgramSize(generated)
	if errors.Is(err, re2.ErrTooLarge) {
		return fmt.Errorf("%w: rule %d %s: %w", ErrRegexTooLarge, ruleIdx, field, err)
	}

	if err != nil {
		return fmt.Errorf("%w: rule %d %s %q: %w", invalid, ruleIdx, field, pattern, err)
	}

	if size > MaxRegexProgramSize {
		return fmt.Errorf(
			"%w: rule %d %s (%d > %d)",
			ErrRegexTooLarge, ruleIdx, field, size, MaxRegexProgramSize,
		)
	}

	return nil
}

// validateL7Rules checks that L7 rules have an appropriate L3 selector
// and that wildcard matchPatterns are not combined with L7 rules.
// L7 HTTP rules are allowed with:
//   - toFQDNs: MITM-based HTTP inspection (existing behavior).
//   - toCIDR/toCIDRSet: plain HTTP filtering via catch-all Envoy
//     virtual hosts. ServerNames must not be present (implies TLS,
//     and MITM without known domains is not feasible). See
//     [Config.validateCIDRL7Ports] for the ports of the HTTP rules.
func validateL7Rules(rule EgressRule, ruleIdx int, hasFQDNs bool) error {
	hasCIDR := len(rule.ToCIDR) > 0 || len(rule.ToCIDRSet) > 0
	hasL7 := false

	for _, pr := range rule.ToPorts {
		if pr.Rules != nil && len(pr.Rules.HTTP) > 0 {
			if !hasFQDNs && !hasCIDR {
				return fmt.Errorf("%w: rule %d", ErrL7RequiresL3, ruleIdx)
			}

			hasL7 = true
		}
	}

	if !hasL7 {
		return nil
	}

	// Cilium rejects serverNames with L7 rules unless terminatingTLS
	// is set. Terrarium does not support terminatingTLS, so reject
	// unconditionally.
	// DNS+serverNames is rejected in validateServerNames.
	for _, pr := range rule.ToPorts {
		if len(pr.ServerNames) > 0 {
			return fmt.Errorf("%w: rule %d", ErrL7WithServerNames, ruleIdx)
		}
	}

	// MITM cert generation requires a wildcard-free suffix. Patterns
	// are L7-incompatible if, after stripping any leading "*." or
	// "**." prefix, the remainder still contains "*". This catches:
	//   - bare wildcards: "*", "**"
	//   - non-leading wildcards: "api.*.example.com"
	//   - suffix wildcards: "*.ci*.io", "*.*.cilium.io"
	// Simple prefix wildcards ("*.example.com", "**.example.com")
	// are allowed: Go x509 supports wildcard SANs.
	if hasFQDNs {
		for j, fqdn := range rule.ToFQDNs {
			if fqdn.MatchPattern != "" && isL7IncompatibleWildcard(fqdn.MatchPattern) {
				return fmt.Errorf("%w: rule %d selector %d pattern %q",
					ErrPartialWildcardWithL7, ruleIdx, j, fqdn.MatchPattern)
			}
		}
	}

	return nil
}

// validateCIDRL7Ports checks the ports of the L7 HTTP rules of each
// rule with toCIDR or toCIDRSet. [Config.ResolveRulesForPort] gives
// such HTTP rules the domain "*". Envoy reads plain HTTP only on port
// 80 and handles every other port of these rules with a TLS listener.
// That listener terminates TLS only for a server name of the policy,
// so it cannot apply HTTP rules with the domain "*".
//
// It returns [ErrCIDRL7RequiresHTTPPort] for the first port other than 80
// where the domain "*" keeps its HTTP rules. A port keeps them unless
// another rule allows every connection to it. A rule with toPorts and
// no L3 selector opens the port, and terrarium then drops the HTTP
// rules of the port. A toFQDNs rule with matchPattern "*" and without
// HTTP rules on the port also allows every connection.
func (c *Config) validateCIDRL7Ports(ctx context.Context) error {
	if c.HasUnrestrictedOpenPorts(ctx) {
		return nil
	}

	open := make(map[int]bool)
	for _, p := range c.ResolveOpenPorts(ctx) {
		open[p] = true
	}

	keepsHTTPRules := func(port int) bool {
		if port == plainHTTPPort || open[port] {
			return false
		}

		for _, r := range c.ResolveRulesForPort(ctx, port) {
			if r.Domain == "*" {
				return r.IsRestricted()
			}
		}

		return false
	}

	rules := c.EgressRules()
	for i := range rules {
		if len(rules[i].ToFQDNs) > 0 || (len(rules[i].ToCIDR) == 0 && len(rules[i].ToCIDRSet) == 0) {
			continue
		}

		for _, pr := range rules[i].ToPorts {
			if pr.Rules == nil || len(pr.Rules.HTTP) == 0 {
				continue
			}

			for _, p := range pr.Ports {
				// The rule check rejects a port that does not
				// resolve, and the HTTP rules of port 0.
				n, err := ResolvePort(ctx, p.Port)
				if err != nil {
					continue
				}

				for port := int(n); port <= max(int(n), p.EndPort); port++ {
					if keepsHTTPRules(port) {
						return fmt.Errorf("%w: rule %d port %d",
							ErrCIDRL7RequiresHTTPPort, i, port)
					}
				}
			}
		}
	}

	return nil
}

// validateCIDRSets checks that each CIDR set entry is valid and that
// except entries are subnets of the parent CIDR.
func validateCIDRSets(rule EgressRule, ruleIdx int) error {
	return validateCIDRSetEntries(rule.ToCIDRSet, "rule", ruleIdx)
}

// validateCIDRSetEntries validates a list of [CIDRRule] entries,
// checking unsupported features, CIDR format, address family
// consistency, and except subnet containment. The prefix parameter
// (e.g. "rule" or "egressDeny rule") is used in error messages.
func validateCIDRSetEntries(cidrs []CIDRRule, prefix string, idx int) error {
	for _, cidr := range cidrs {
		if cidr.CIDR == "" {
			return fmt.Errorf("%w: %s %d", ErrCIDREmpty, prefix, idx)
		}

		err := validateUnsupportedCIDRRuleFeatures(cidr, idx)
		if err != nil {
			return err
		}

		_, parentNet, err := net.ParseCIDR(cidr.CIDR)
		if err != nil {
			return fmt.Errorf("%w: %s %d cidr %q", ErrCIDRInvalid, prefix, idx, cidr.CIDR)
		}

		parentIsV6 := cidrIsIPv6(cidr.CIDR)
		parentOnes, _ := parentNet.Mask.Size()

		for _, exc := range cidr.Except {
			_, excNet, excErr := net.ParseCIDR(exc)
			if excErr != nil {
				return fmt.Errorf("%w: %s %d except %q", ErrCIDRInvalid, prefix, idx, exc)
			}

			if cidrIsIPv6(exc) != parentIsV6 {
				return fmt.Errorf(
					"%w: %s %d except %q (%s) does not match parent %q (%s)",
					ErrExceptAddressFamilyMismatch,
					prefix, idx,
					exc, familyLabel(cidrIsIPv6(exc)),
					cidr.CIDR, familyLabel(parentIsV6),
				)
			}

			excOnes, _ := excNet.Mask.Size()
			if !parentNet.Contains(excNet.IP) || excOnes < parentOnes {
				return fmt.Errorf(
					"%w: %s %d except %q not in %q",
					ErrExceptNotSubnet, prefix, idx, exc, cidr.CIDR,
				)
			}
		}
	}

	return nil
}

// familyLabel returns "IPv6" or "IPv4" for use in error messages.
func familyLabel(isV6 bool) string {
	if isV6 {
		return "IPv6"
	}

	return "IPv4"
}

// validateDNSRules checks that DNS L7 rules are well-formed and appear
// only on port-53 toPorts entries. Each DNS rule must have at least one
// of matchName or matchPattern, using the same character and wildcard
// constraints as [FQDNSelector]. When both are set they are evaluated
// with OR semantics.
func validateDNSRules(ctx context.Context, rule EgressRule, ruleIdx int) error {
	for _, pr := range rule.ToPorts {
		if pr.Rules == nil || len(pr.Rules.DNS) == 0 {
			continue
		}

		// DNS rules must be on a toPorts entry that includes port 53.
		if !portRuleIncludesPort53(ctx, pr) {
			return fmt.Errorf("%w: rule %d", ErrDNSRuleRequiresPort53, ruleIdx)
		}

		// Cilium's PortProtocol.sanitize() rejects port ranges on
		// DNS rules ("DNS rules do not support port ranges").
		for _, p := range pr.Ports {
			if p.EndPort == 0 {
				continue
			}

			n, err := ResolvePort(ctx, p.Port)
			if err != nil {
				continue
			}

			if p.EndPort > int(n) {
				return fmt.Errorf("%w: rule %d port %s endPort %d",
					ErrDNSRulePortRange, ruleIdx, p.Port, p.EndPort)
			}
		}

		for j, dns := range pr.Rules.DNS {
			if dns.MatchName == "" && dns.MatchPattern == "" {
				return fmt.Errorf("%w: rule %d dns %d", ErrDNSRuleSelectorEmpty, ruleIdx, j)
			}

			if dns.MatchName != "" {
				if len(dns.MatchName) > maxFQDNLength {
					return fmt.Errorf("%w: rule %d dns %d name %q (%d chars)",
						ErrFQDNTooLong, ruleIdx, j, dns.MatchName, len(dns.MatchName))
				}

				if !allowedMatchNameChars.MatchString(dns.MatchName) {
					return fmt.Errorf("%w: rule %d dns %d name %q",
						ErrFQDNNameInvalidChars, ruleIdx, j, dns.MatchName)
				}
			}

			if dns.MatchPattern != "" {
				if len(dns.MatchPattern) > maxFQDNLength {
					return fmt.Errorf("%w: rule %d dns %d pattern %q (%d chars)",
						ErrFQDNTooLong, ruleIdx, j, dns.MatchPattern, len(dns.MatchPattern))
				}

				if !allowedMatchPatternChars.MatchString(dns.MatchPattern) {
					return fmt.Errorf("%w: rule %d dns %d pattern %q",
						ErrFQDNPatternInvalidChars, ruleIdx, j, dns.MatchPattern)
				}

				err := validateDNSWildcardPattern(dns.MatchPattern, ruleIdx, j)
				if err != nil {
					return err
				}
			}

			// Compile anchored regexes as defense-in-depth. The
			// character allowlist makes failure extremely unlikely, but
			// catching it here avoids a downstream failure during
			// resolution.
			if dns.MatchName != "" {
				regex := patternToAnchoredRegex(dns.MatchName, true)
				_, err := regexp.Compile(regex)
				if err != nil {
					return fmt.Errorf(
						"%w: rule %d dns %d: %w",
						ErrDNSPatternCompile, ruleIdx, j, err,
					)
				}
			}

			if dns.MatchPattern != "" {
				regex := patternToAnchoredRegex(dns.MatchPattern, false)
				_, err := regexp.Compile(regex)
				if err != nil {
					return fmt.Errorf(
						"%w: rule %d dns %d: %w",
						ErrDNSPatternCompile, ruleIdx, j, err,
					)
				}
			}
		}
	}

	return nil
}

// validateDNSWildcardPattern validates wildcard patterns in DNS rules.
// All wildcard positions are valid; the character allowlist already
// ensures only valid DNS and wildcard characters, and
// patternToAnchoredRegex handles any position correctly.
func validateDNSWildcardPattern(_ string, _, _ int) error {
	return nil
}

// validateServerNames checks that serverNames entries are valid
// hostnames and that the containing rule uses an L3 selector with
// TCP protocol. ServerNames with toFQDNs replaces FQDN domains as
// the Envoy SNI allowlist while DNS resolution continues to use the
// FQDN matchName/matchPattern values.
func validateServerNames(pr PortRule, rule EgressRule, ruleIdx int) error {
	if len(pr.ServerNames) == 0 {
		return nil
	}

	// The serverNames field requires an L3 selector.
	hasL3 := len(rule.ToCIDR) > 0 || len(rule.ToCIDRSet) > 0 || len(rule.ToFQDNs) > 0
	if !hasL3 {
		return fmt.Errorf("%w: rule %d", ErrServerNamesRequiresL3, ruleIdx)
	}

	// All ports must be TCP.
	for _, p := range pr.Ports {
		if p.Protocol != "" && p.Protocol != ProtoTCP {
			return fmt.Errorf("%w: rule %d port %s protocol %s",
				ErrServerNamesRequiresTCP, ruleIdx, p.Port, p.Protocol)
		}
	}

	// Reject serverNames with DNS L7 rules. SNI filtering has no
	// effect on unencrypted DNS traffic. Cilium rejects serverNames
	// with any L7 rule type unless terminatingTLS is set.
	// HTTP+serverNames is rejected in validateL7Rules.
	if pr.Rules != nil && len(pr.Rules.DNS) > 0 {
		return fmt.Errorf("%w: rule %d", ErrL7WithServerNames, ruleIdx)
	}

	// Validate hostname length and characters. The Cilium CRD enforces
	// a 255-character maximum and the pattern ^([-a-zA-Z0-9_*]+[.]?)+$,
	// which disallows leading and consecutive dots. All wildcard
	// positions are valid, because the TLS listeners match a server
	// name against a regex that handles a wildcard in each position.
	// Bare wildcards are already filtered during normalization
	// (treated as omitting serverNames).
	for _, name := range pr.ServerNames {
		if len(name) > maxFQDNLength {
			return fmt.Errorf("%w: rule %d name %q (%d chars)",
				ErrServerNamesTooLong, ruleIdx, name, len(name))
		}

		if !allowedServerNameChars.MatchString(name) {
			return fmt.Errorf("%w: rule %d name %q",
				ErrServerNamesInvalidHostname, ruleIdx, name)
		}
	}

	return nil
}

// validateEgressDenyRules checks that all egress deny rules are
// well-formed: valid CIDRs, valid ports, and no L7 rules. Empty deny
// rules (no selectors) are accepted and silently ignored during
// resolution, matching Cilium where an empty [EgressDenyRule] is a
// no-op.
func (c *Config) validateEgressDenyRules(ctx context.Context) error {
	denyRules := c.EgressDenyRules()
	for i := range denyRules {
		// Reject unsupported Cilium selectors before any other
		// processing.
		err := validateUnsupportedDenySelectors(denyRules[i], i)
		if err != nil {
			return err
		}

		// Expand entities before normalization and the empty-rule
		// check so expanded CIDRs satisfy selectors.
		err = expandAndValidateDenyEntities(&(*c.EgressDeny)[i], i)
		if err != nil {
			return err
		}

		normalizeEgressDenyRule(c, i)

		rule := denyRules[i]

		if len(rule.ToCIDR) > 0 && len(rule.ToCIDRSet) > 0 {
			return fmt.Errorf("%w: egressDeny rule %d", ErrCIDRAndCIDRSetMixed, i)
		}

		for _, cidr := range rule.ToCIDR {
			_, _, parseErr := net.ParseCIDR(cidr)
			if parseErr != nil {
				return fmt.Errorf("%w: egressDeny rule %d cidr %q", ErrCIDRInvalid, i, cidr)
			}
		}

		for _, pr := range rule.ToPorts {
			if pr.Rules != nil {
				return fmt.Errorf("%w: egressDeny rule %d", ErrDenyRuleL7, i)
			}

			if len(pr.ServerNames) > 0 {
				return fmt.Errorf("%w: egressDeny rule %d", ErrDenyRuleServerNames, i)
			}

			err = validateUnsupportedPortRuleFeatures(pr, i)
			if err != nil {
				return err
			}

			if len(pr.Ports) > maxPorts {
				return fmt.Errorf("%w: egressDeny rule %d has %d ports",
					ErrPortsTooMany, i, len(pr.Ports))
			}

			for _, p := range pr.Ports {
				if p.Port == "" {
					return fmt.Errorf("%w: egressDeny rule %d", ErrPortEmpty, i)
				}

				n, err := ResolvePort(ctx, p.Port)
				if err != nil {
					return fmt.Errorf(
						"%w: egressDeny rule %d port %q",
						ErrPortInvalid, i, p.Port,
					)
				}

				if !validProtocols[p.Protocol] {
					return fmt.Errorf(
						"%w: egressDeny rule %d port %q protocol %q",
						ErrProtocolInvalid, i, p.Port, p.Protocol,
					)
				}

				err = validateEndPort(p, int(n), i)
				if err != nil {
					return err
				}
			}
		}

		err = validateCIDRSetEntries(rule.ToCIDRSet, "egressDeny rule", i)
		if err != nil {
			return err
		}

		err = validateICMPRules(rule.ICMPs, rule.ToPorts, "egressDeny rule", i)
		if err != nil {
			return err
		}
	}

	return nil
}

// expandAndValidateEntities processes toEntities on an egress rule.
// Supported entities are expanded into CIDRs appended to ToCIDR:
// "world" and "all" expand to dual-stack (0.0.0.0/0 and ::/0),
// "world-ipv4" to 0.0.0.0/0 only, and "world-ipv6" to ::/0 only.
// Unsupported values are rejected with [ErrUnsupportedEntity]. After
// processing, ToEntities is cleared so downstream L3 mutual-exclusivity
// checks operate on the expanded CIDRs.
func expandAndValidateEntities(rule *EgressRule, ruleIdx int) error {
	if len(rule.ToEntities) == 0 {
		return nil
	}

	// L3 mutual exclusivity: Cilium rejects any rule combining two
	// different L3 selector fields. Check before expansion so the
	// original user intent is visible in the error.
	if len(rule.ToCIDR) > 0 || len(rule.ToCIDRSet) > 0 || len(rule.ToFQDNs) > 0 {
		return fmt.Errorf("%w: rule %d", ErrEntitiesMixedL3, ruleIdx)
	}

	for _, entity := range rule.ToEntities {
		cidrs, ok := entityCIDRs[entity]
		if !ok {
			return fmt.Errorf("%w: rule %d has %q", ErrUnsupportedEntity, ruleIdx, entity)
		}

		rule.ToCIDR = append(rule.ToCIDR, cidrs...)
	}

	rule.ToEntities = nil

	return nil
}

// expandAndValidateDenyEntities processes toEntities on an egress deny
// rule. Supported entities are expanded into CIDRs appended to ToCIDR.
// Unsupported values are rejected with [ErrUnsupportedEntity]. After
// processing, ToEntities is cleared.
func expandAndValidateDenyEntities(rule *EgressDenyRule, ruleIdx int) error {
	if len(rule.ToEntities) == 0 {
		return nil
	}

	// L3 mutual exclusivity: deny rules with entities cannot also
	// have toCIDR or toCIDRSet.
	if len(rule.ToCIDR) > 0 || len(rule.ToCIDRSet) > 0 {
		return fmt.Errorf("%w: egressDeny rule %d", ErrDenyEntitiesMixedL3, ruleIdx)
	}

	for _, entity := range rule.ToEntities {
		cidrs, ok := entityCIDRs[entity]
		if !ok {
			return fmt.Errorf("%w: egressDeny rule %d has %q", ErrUnsupportedEntity, ruleIdx, entity)
		}

		rule.ToCIDR = append(rule.ToCIDR, cidrs...)
	}

	rule.ToEntities = nil

	return nil
}

// isL7IncompatibleWildcard reports whether a matchPattern cannot be
// used with L7 HTTP rules. MITM cert generation requires a
// wildcard-free suffix (RFC 6125 only supports *.suffix form). A
// pattern is incompatible if, after stripping any leading "*." or
// "**." prefix, the remainder still contains "*".
func isL7IncompatibleWildcard(pattern string) bool {
	suffix := pattern
	if strings.HasPrefix(suffix, "**.") {
		suffix = suffix[3:]
	} else if strings.HasPrefix(suffix, "*.") {
		suffix = suffix[2:]
	}

	return strings.Contains(suffix, "*")
}

// portRuleIncludesPort53 reports whether a [PortRule] includes port 53.
// An empty Ports list does not match; Cilium requires an explicit port
// 53 entry for DNS rules.
func portRuleIncludesPort53(ctx context.Context, pr PortRule) bool {
	for _, p := range pr.Ports {
		resolved, err := ResolvePort(ctx, p.Port)
		if err != nil {
			continue
		}

		n := int(resolved)

		if n == 53 {
			return true
		}

		if p.EndPort > 0 && 53 >= n && 53 <= p.EndPort {
			return true
		}
	}

	return false
}
