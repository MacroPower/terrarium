package config_test

import (
	"regexp"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
)

func TestEmptyRuleWithFQDNSemantics(t *testing.T) {
	t.Parallel()

	// Empty rule + FQDN rule under default-deny: the empty rule
	// contributes nothing (no selectors), but the FQDN rule applies.
	cfg := &config.Config{Egress: egressRules(
		config.EgressRule{},
		config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
			ToPorts: []config.PortRule{{
				Ports: []config.Port{{Port: "443"}},
				Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
			}},
		},
	)}

	assert.False(t, cfg.IsEgressUnrestricted(), "empty rule triggers default-deny, not unrestricted")
	assert.False(t, cfg.IsEgressBlocked(), "FQDN sibling prevents blocked state")
	assert.Equal(t, []int{443}, cfg.ResolvePorts(t.Context()), "FQDN rule contributes ports")
	assert.Equal(t, []string{"api.example.com"}, cfg.ResolveDomains(t.Context()), "FQDN rule contributes domains")
}

func TestIsDefaultDenyEnabled(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want bool
	}{
		"nil egress": {
			cfg: &config.Config{},
		},
		"empty egress": {
			cfg:  &config.Config{Egress: egressRules()},
			want: true,
		},
		"rules present": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			want: true,
		},
		"deny rules only": {
			cfg: &config.Config{
				EgressDeny: egressDenyRules(config.EgressDenyRule{
					ToCIDR: []string{"10.0.0.0/8"},
				}),
			},
			want: true,
		},
		"empty deny list only": {
			cfg:  &config.Config{EgressDeny: egressDenyRules()},
			want: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.cfg.IsDefaultDenyEnabled())
		})
	}
}

func TestDenyOnlySemantics(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		EgressDeny: egressDenyRules(config.EgressDenyRule{
			ToCIDR: []string{"10.0.0.0/8"},
		}),
	}

	assert.True(t, cfg.IsDefaultDenyEnabled(), "deny rules activate default-deny")
	assert.False(t, cfg.IsEgressUnrestricted(), "deny rules are not unrestricted")
	assert.True(t, cfg.IsEgressBlocked(), "deny-only config with no allow rules is blocked")
}

func TestHasCIDRRules(t *testing.T) {
	t.Parallel()

	icmps := []config.ICMPRule{{
		Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}},
	}}

	tests := map[string]struct {
		cfg  *config.Config
		want bool
	}{
		"toCIDR rule": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDR: []string{"10.0.0.0/8"},
			})},
			want: true,
		},
		"toCIDRSet rule": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
			})},
			want: true,
		},
		"FQDN rule": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			})},
		},
		"deny CIDR rule": {
			cfg: &config.Config{EgressDeny: egressDenyRules(config.EgressDenyRule{
				ToCIDR: []string{"10.0.0.0/8"},
			})},
		},
		"ICMP rule scoped to toCIDR": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDR: []string{"10.0.0.0/8"},
				ICMPs:  icmps,
			})},
		},
		"ICMP rule scoped to toCIDRSet": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
				ICMPs:     icmps,
			})},
		},
		"ICMP rule scoped to a CIDR, then a CIDR rule": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}, ICMPs: icmps},
				config.EgressRule{ToCIDR: []string{"192.0.2.0/24"}},
			)},
			want: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, tt.cfg.HasCIDRRules())
		})
	}
}

// TestResolvedHTTPRuleMethodRegex checks the regular expression that the
// Envoy route of an HTTP rule matches against the :method header. The
// expression holds the Method pattern between "^" and "$".
func TestResolvedHTTPRuleMethodRegex(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		method string
		want   string
	}{
		"no method": {},
		"one method": {
			method: "GET",
			want:   "^GET$",
		},
		"alternation": {
			method: "GET|HEAD",
			want:   "^GET|HEAD$",
		},
		"anchors at both ends": {
			method: "^GET$",
			want:   "^^GET$$",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := config.ResolvedHTTPRule{Method: tt.method}.MethodRegex()
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestResolvedHTTPRuleHostRegex checks the regular expression that the
// Envoy route of an HTTP rule matches against the :authority header.
// The expression holds the Host pattern in a group, so it accepts a
// port after each alternative of the pattern. The expression drops each
// "^" and "\A" anchor at the start of each top-level alternative of the
// Host pattern. It keeps the last anchor before a repetition operator,
// because the operator repeats that anchor. When the first alternative
// starts with a "^" that it keeps, the "^" takes the place of the "^"
// before the group, unless the expression drops a "\A" before it. The
// expression drops each "$" anchor at the end of each top-level
// alternative of the Host pattern. It keeps each "$" that a backslash
// escapes or that a character class, a quote, or a group holds. It
// reads each character class as [regexp.Compile] does, so a "[" at the
// end of a range does not start a POSIX class name. It ends a quote
// that the Host pattern leaves open. Envoy does not load a route whose
// expression escapes or quotes the ")" of the group, as in
// "^(?:a\)(:[0-9]+)?$".
func TestResolvedHTTPRuleHostRegex(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		host string
		want string
		// match holds :authority values that the expression must
		// match.
		match []string
		// reject holds :authority values that the expression must
		// not match.
		reject []string
	}{
		"no host": {},
		"no anchors": {
			host:   `api\.example\.com`,
			want:   `^(?:api\.example\.com)(:[0-9]+)?$`,
			match:  []string{"api.example.com", "api.example.com:8443"},
			reject: []string{"api-example.com", "api.example.com:", "api.example.com:8443:1", "xapi.example.com"},
		},
		"anchors at both ends": {
			host:  `^api\.example\.com$`,
			want:  `^(?:api\.example\.com)(:[0-9]+)?$`,
			match: []string{"api.example.com", "api.example.com:8443"},
		},
		"two anchors at each end": {
			host:   `^^a$$`,
			want:   `^(?:a)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443"},
			reject: []string{"", "aa"},
		},
		// Two "^" anchors add an instruction to the RE2 program of
		// this expression, so the expression holds only the one before
		// the group.
		"anchor and a class": {
			host:   `^[a-z]+\.example\.com`,
			want:   `^(?:[a-z]+\.example\.com)(:[0-9]+)?$`,
			match:  []string{"api.example.com", "api.example.com:8443"},
			reject: []string{".example.com", "x.api.example.com"},
		},
		// The "*" repeats the "^" that the expression keeps.
		"repeated anchor": {
			host:   `^*a`,
			want:   `(?:^*a)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443"},
			reject: []string{"", "aa", "^a"},
		},
		"repeated second anchor": {
			host:   `^^{2}a`,
			want:   `(?:^{2}a)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443"},
			reject: []string{"", "aa"},
		},
		// A flag group is not an operand, so the "?" repeats the "^".
		"optional anchor before a flag": {
			host:   `^(?m)?a`,
			want:   `(?:^(?m)?a)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443"},
			reject: []string{"", "ba", "a\n"},
		},
		"only an anchor": {
			host:   `$`,
			want:   `^(?:)(:[0-9]+)?$`,
			match:  []string{"", ":8443"},
			reject: []string{"a"},
		},
		"two alternatives": {
			host: `a\.example\.com|b\.example\.com`,
			want: `^(?:a\.example\.com|b\.example\.com)(:[0-9]+)?$`,
			match: []string{
				"a.example.com", "a.example.com:8443",
				"b.example.com", "b.example.com:8443",
			},
			reject: []string{
				"c.example.com", "a.example.com:", "a.example.com:https", "a.example.com:8443:1",
				"xa.example.com", "xb.example.com:8443", "b.example.comx", "a.example.comb.example.com",
			},
		},
		"three alternatives": {
			host: `a\.example\.com|b\.example\.com|c\.example\.com`,
			want: `^(?:a\.example\.com|b\.example\.com|c\.example\.com)(:[0-9]+)?$`,
			match: []string{
				"a.example.com", "a.example.com:8443",
				"b.example.com", "b.example.com:8443",
				"c.example.com", "c.example.com:8443",
			},
			reject: []string{"d.example.com", "b.example.com:", "xb.example.com", "b.example.comx"},
		},
		"alternatives between anchors": {
			host:   `^a\.example\.com|b\.example\.com$`,
			want:   `^(?:a\.example\.com|b\.example\.com)(:[0-9]+)?$`,
			match:  []string{"a.example.com:8443", "b.example.com:8443"},
			reject: []string{"c.example.com"},
		},
		// The flag applies to each alternative.
		"alternatives after a flag": {
			host: `(?i)a\.example\.com|b\.example\.com`,
			want: `^(?:(?i)a\.example\.com|b\.example\.com)(:[0-9]+)?$`,
			match: []string{
				"a.example.com", "A.Example.Com:8443",
				"b.example.com", "B.Example.Com:8443",
			},
			reject: []string{"c.example.com", "a.example.com:"},
		},
		"anchors at both ends of each alternative": {
			host: `^a\.example\.com$|^b\.example\.com$`,
			want: `^(?:a\.example\.com|b\.example\.com)(:[0-9]+)?$`,
			match: []string{
				"a.example.com", "a.example.com:8443",
				"b.example.com", "b.example.com:8443",
			},
			reject: []string{"c.example.com", "a.example.com:", "a.example.com$"},
		},
		// RE2 compiles a smaller program for alternatives that start
		// with the same text when no "^" comes before that text.
		"anchor at the start of a later alternative": {
			host: `api\.example\.com|^api\.example\.org`,
			want: `^(?:api\.example\.com|api\.example\.org)(:[0-9]+)?$`,
			match: []string{
				"api.example.com", "api.example.com:8443",
				"api.example.org", "api.example.org:8443",
			},
			reject: []string{"api.example.net", "^api.example.org"},
		},
		// The "+" repeats the "^" that the expression keeps.
		"repeated anchor in a later alternative": {
			host:   `a|^^+b`,
			want:   `^(?:a|^+b)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443", "b", "b:8443"},
			reject: []string{"", "ab", "^b"},
		},
		"begin text anchor at the start of a later alternative": {
			host: `api\.example\.com|\Aapi\.example\.org`,
			want: `^(?:api\.example\.com|api\.example\.org)(:[0-9]+)?$`,
			match: []string{
				"api.example.com", "api.example.com:8443",
				"api.example.org", "api.example.org:8443",
			},
			reject: []string{"api.example.net", "Aapi.example.org"},
		},
		// The "*" repeats the "\A" that the expression keeps.
		"repeated begin text anchor": {
			host:   `\A*a`,
			want:   `^(?:\A*a)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443"},
			reject: []string{"", "aa", "Aa"},
		},
		"repeated begin text anchor after an anchor": {
			host:   `^\A+a`,
			want:   `^(?:\A+a)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443"},
			reject: []string{"", "aa", "Aa"},
		},
		// The "^" before the group stays, because the expression drops
		// the "\A" before the "^" that the "*" repeats.
		"repeated anchor after a begin text anchor": {
			host:   `\A^*a`,
			want:   `^(?:^*a)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443"},
			reject: []string{"", "aa", "^a"},
		},
		// A "^" anchor in a group stays.
		"start anchor in a group": {
			host:   `a|(?:^b)`,
			want:   `^(?:a|(?:^b))(:[0-9]+)?$`,
			match:  []string{"a", "a:8443", "b", "b:8443"},
			reject: []string{"", "ab", "^b"},
		},
		// The flag group stays, and the "^" after it goes.
		"anchors after a flag": {
			host: `(?i)^a\.example\.com$|^b\.example\.com$`,
			want: `^(?:(?i)a\.example\.com|b\.example\.com)(:[0-9]+)?$`,
			match: []string{
				"a.example.com", "A.Example.Com:8443",
				"b.example.com", "B.Example.Com:8443",
			},
			reject: []string{"c.example.com", "a.example.com:"},
		},
		// Flag groups and empty quotes do not hold an operand, so the
		// "?" repeats the "^".
		"optional anchor after flags and an empty quote": {
			host:   `(?m)^(?-i)\Q\E?a`,
			want:   `^(?:(?m)^(?-i)\Q\E?a)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443"},
			reject: []string{"", "ba", "A"},
		},
		"repeated anchor after an empty quote": {
			host:   `^\Q\E*a`,
			want:   `(?:^\Q\E*a)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443"},
			reject: []string{"", "aa"},
		},
		// A group with flags holds an operand, so the "*" repeats the
		// group.
		"anchor before a group with flags": {
			host:   `^(?i:a)*`,
			want:   `^(?:(?i:a)*)(:[0-9]+)?$`,
			match:  []string{"", "aA", "A:8443"},
			reject: []string{"b"},
		},
		// A "{" that a letter follows is a literal.
		"anchor before a brace": {
			host:   `^{a}`,
			want:   `^(?:{a})(:[0-9]+)?$`,
			match:  []string{"{a}", "{a}:8443"},
			reject: []string{"a", "^{a}"},
		},
		"anchors at the end of each alternative": {
			host:   `a\.example\.com$$|b\.example\.com$|c\.example\.com`,
			want:   `^(?:a\.example\.com|b\.example\.com|c\.example\.com)(:[0-9]+)?$`,
			match:  []string{"a.example.com:8443", "b.example.com:8443", "c.example.com:8443"},
			reject: []string{"d.example.com", "b.example.com:"},
		},
		"only an anchor in an alternative": {
			host:   `a|$`,
			want:   `^(?:a|)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443", "", ":8443"},
			reject: []string{"b"},
		},
		"escaped dollar sign before an alternative": {
			host:   `a\$|b`,
			want:   `^(?:a\$|b)(:[0-9]+)?$`,
			match:  []string{"a$", "a$:8443", "b:8443"},
			reject: []string{"a", "a:8443"},
		},
		"escaped backslash and an anchor before an alternative": {
			host:   `a\\$|b`,
			want:   `^(?:a\\|b)(:[0-9]+)?$`,
			match:  []string{`a\`, `a\:8443`, "b:8443"},
			reject: []string{"a"},
		},
		// An escaped parenthesis does not open a group.
		"escaped parenthesis": {
			host:   `\(a$|b`,
			want:   `^(?:\(a|b)(:[0-9]+)?$`,
			match:  []string{"(a", "(a:8443", "b:8443"},
			reject: []string{"a"},
		},
		// The "$", the "|", and the "(" of a character class are
		// literals.
		"class that holds a dollar sign and a bar": {
			host:   `[$|]`,
			want:   `^(?:[$|])(:[0-9]+)?$`,
			match:  []string{"$", "|", "$:8443"},
			reject: []string{"", "a"},
		},
		"class that holds a parenthesis": {
			host:   `[(]a$|b`,
			want:   `^(?:[(]a|b)(:[0-9]+)?$`,
			match:  []string{"(a", "(a:8443", "b:8443"},
			reject: []string{"a"},
		},
		// A "]" right after the "[" or the "[^" of a class is a
		// literal, so the class ends at the second "]".
		"class that starts with a bracket": {
			host:   `[]$|]$|b`,
			want:   `^(?:[]$|]|b)(:[0-9]+)?$`,
			match:  []string{"]", "$", "|", "]:8443", "b:8443"},
			reject: []string{"]$", "a"},
		},
		"negated class that starts with a bracket": {
			host:   `[^]$|]$|b`,
			want:   `^(?:[^]$|]|b)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443", "b:8443"},
			reject: []string{"]", "$", "|", "ab"},
		},
		"class that holds an escaped bracket": {
			host:   `[\]$|]$|b`,
			want:   `^(?:[\]$|]|b)(:[0-9]+)?$`,
			match:  []string{"]", "$", "|", "]:8443", "b:8443"},
			reject: []string{"a"},
		},
		// The "]" at the end of the POSIX class name does not end the
		// class.
		"class that holds a POSIX class": {
			host:   `[[:alpha:]$|]`,
			want:   `^(?:[[:alpha:]$|])(:[0-9]+)?$`,
			match:  []string{"a", "$", "|", "a:8443"},
			reject: []string{"", "ab", "1"},
		},
		// A "[:" without a ":]" after it is a "[" and a ":", so the
		// class ends at the first "]".
		"class that holds a bracket and a colon": {
			host:   `[[:]$|]$|b`,
			want:   `^(?:[[:]|]|b)(:[0-9]+)?$`,
			match:  []string{"[", ":", "[:8443", "]:8443", "b:8443"},
			reject: []string{"[$", "a"},
		},
		// A "-" before the "]" that ends a class is a literal.
		"class that ends with a dash": {
			host:   `[a-]$|b`,
			want:   `^(?:[a-]|b)(:[0-9]+)?$`,
			match:  []string{"a", "-", "-:8443", "b:8443"},
			reject: []string{"]", "c"},
		},
		// The "[" at the end of a range is a literal and does not start
		// a POSIX class name, so the class ends at the first "]". The
		// "(" after the class opens a group, and the "$" in the group
		// stays.
		"class with a range that ends with a bracket": {
			host:   `[A-[:]([^:][^]]x$|y)z`,
			want:   `^(?:[A-[:]([^:][^]]x$|y)z)(:[0-9]+)?$`,
			match:  []string{"Ayz", "Ayz:8443", ":yz"},
			reject: []string{"Aabxz", "Aabx", "ayz"},
		},
		// The "\Q" after the class starts a quote that holds the "|".
		"quote after a range that ends with a bracket": {
			host:   `[A-[:]\Q:]]|x`,
			want:   `^(?:[A-[:]\Q:]]|x\E)(:[0-9]+)?$`,
			match:  []string{"A:]]|x", "A:]]|x:8443"},
			reject: []string{"x", "x:8443", "A"},
		},
		// A class escape does not start a range, so the "-" after it
		// is a literal, and a POSIX class name follows.
		"class escape before a dash": {
			host:   `[\d-[:alpha:]$|]`,
			want:   `^(?:[\d-[:alpha:]$|])(:[0-9]+)?$`,
			match:  []string{"1", "-", "a", "$", "|", "$:8443"},
			reject: []string{"", "ab", "1:"},
		},
		"Unicode class before a dash": {
			host:   `[\pL-[:alpha:]$|]`,
			want:   `^(?:[\pL-[:alpha:]$|])(:[0-9]+)?$`,
			match:  []string{"é", "-", "a", "$", "|", "é:8443"},
			reject: []string{"", "1", "ab"},
		},
		"Unicode class with a name in braces before a dash": {
			host:   `[\p{L}-[:alpha:]$|]`,
			want:   `^(?:[\p{L}-[:alpha:]$|])(:[0-9]+)?$`,
			match:  []string{"é", "-", "a", "$", "|", "é:8443"},
			reject: []string{"", "1", "ab"},
		},
		// The range ends after the whole escape or character, so the
		// "-" after the range is a literal, and a POSIX class name
		// follows.
		"range that ends with a hex escape": {
			host:   `[0-\x41-[:alpha:]$|]`,
			want:   `^(?:[0-\x41-[:alpha:]$|])(:[0-9]+)?$`,
			match:  []string{"5", "A", "-", "z", "$", "|", "$:8443"},
			reject: []string{"", "[", "5A"},
		},
		"range that ends with a hex escape in braces": {
			host:   `[0-\x{41}-[:alpha:]$|]`,
			want:   `^(?:[0-\x{41}-[:alpha:]$|])(:[0-9]+)?$`,
			match:  []string{"5", "A", "-", "z", "$", "|", "$:8443"},
			reject: []string{"", "[", "5A"},
		},
		"range that ends with an octal escape": {
			host:   `[0-\101-[:alpha:]$|]`,
			want:   `^(?:[0-\101-[:alpha:]$|])(:[0-9]+)?$`,
			match:  []string{"5", "A", "-", "z", "$", "|", "$:8443"},
			reject: []string{"", "[", "5A"},
		},
		"range that ends with a character of two bytes": {
			host:   `[a-é-[:digit:]$|]`,
			want:   `^(?:[a-é-[:digit:]$|])(:[0-9]+)?$`,
			match:  []string{"a", "é", "-", "5", "$", "|", "é:8443"},
			reject: []string{"", "A", "ab"},
		},
		// The "$" anchor after the group is at the end of the
		// alternative.
		"anchor after a group": {
			host:   `(a|b)$|c`,
			want:   `^(?:(a|b)|c)(:[0-9]+)?$`,
			match:  []string{"a:8443", "b:8443", "c:8443"},
			reject: []string{"d"},
		},
		// The expression keeps each "$" anchor in a group, so the port
		// does not match after the alternative of that anchor.
		"anchor in a group": {
			host:   `(a$|b)`,
			want:   `^(?:(a$|b))(:[0-9]+)?$`,
			match:  []string{"a", "b", "b:8443"},
			reject: []string{"a:8443"},
		},
		"escaped dollar sign": {
			host:  `a\$`,
			want:  `^(?:a\$)(:[0-9]+)?$`,
			match: []string{"a$:8443"},
		},
		"escaped dollar sign and an anchor": {
			host:  `a\$$`,
			want:  `^(?:a\$)(:[0-9]+)?$`,
			match: []string{"a$"},
		},
		"only an escaped dollar sign and an anchor": {
			host:  `\$$`,
			want:  `^(?:\$)(:[0-9]+)?$`,
			match: []string{"$"},
		},
		"escaped backslash and an anchor": {
			host:  `a\\$`,
			want:  `^(?:a\\)(:[0-9]+)?$`,
			match: []string{`a\:8443`},
		},
		"escaped backslash and an escaped dollar sign": {
			host:  `a\\\$`,
			want:  `^(?:a\\\$)(:[0-9]+)?$`,
			match: []string{`a\$`},
		},
		// Each character of a quote is a literal, so the "." matches
		// only a dot.
		"open quote": {
			host:   `\Qa.b`,
			want:   `^(?:\Qa.b\E)(:[0-9]+)?$`,
			match:  []string{"a.b", "a.b:8443"},
			reject: []string{"axb", "a.b)(:[0-9]+)?$"},
		},
		"open quote after an anchor": {
			host:   `^\Qa.b`,
			want:   `^(?:\Qa.b\E)(:[0-9]+)?$`,
			match:  []string{"a.b", "a.b:8443"},
			reject: []string{"axb", "^a.b"},
		},
		"open quote that ends with a dollar sign": {
			host:   `\Qa$`,
			want:   `^(?:\Qa$\E)(:[0-9]+)?$`,
			match:  []string{"a$", "a$:8443"},
			reject: []string{"a", "a:8443"},
		},
		"open quote that ends with a backslash": {
			host:   `\Qa\`,
			want:   `^(?:\Qa\\E)(:[0-9]+)?$`,
			match:  []string{`a\`, `a\:8443`},
			reject: []string{"a"},
		},
		"open quote without a character": {
			host:   `a\Q`,
			want:   `^(?:a\Q\E)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443"},
			reject: []string{`a\Q`},
		},
		"open quote after a quote": {
			host:   `\Qa\E\Q.b`,
			want:   `^(?:\Qa\E\Q.b\E)(:[0-9]+)?$`,
			match:  []string{"a.b", "a.b:8443"},
			reject: []string{"axb"},
		},
		"quote and an anchor": {
			host:   `\Qa.b\E$`,
			want:   `^(?:\Qa.b\E)(:[0-9]+)?$`,
			match:  []string{"a.b", "a.b:8443"},
			reject: []string{"axb"},
		},
		// The "$" and the "|" of a quote are literals.
		"open quote that holds a dollar sign and a bar": {
			host:   `\Qa$|b`,
			want:   `^(?:\Qa$|b\E)(:[0-9]+)?$`,
			match:  []string{"a$|b", "a$|b:8443"},
			reject: []string{"a", "b", "a:8443"},
		},
		"quote that holds a bar": {
			host:   `\Qa|b\E$|c`,
			want:   `^(?:\Qa|b\E|c)(:[0-9]+)?$`,
			match:  []string{"a|b", "a|b:8443", "c:8443"},
			reject: []string{"a", "b"},
		},
		"anchor before an open quote": {
			host:   `a$|\Qb.c`,
			want:   `^(?:a|\Qb.c\E)(:[0-9]+)?$`,
			match:  []string{"a", "a:8443", "b.c", "b.c:8443"},
			reject: []string{"bxc"},
		},
		// The first backslash of the quote is a literal, and the
		// second one starts the "\E" that ends the quote.
		"quote that ends after a backslash": {
			host:   `\Qa\\Eb`,
			want:   `^(?:\Qa\\Eb)(:[0-9]+)?$`,
			match:  []string{`a\b`, `a\b:8443`},
			reject: []string{`a\\Eb`},
		},
		// The first backslash escapes the second one, so the "Q" is a
		// literal and does not start a quote.
		"escaped backslash before a Q": {
			host:   `a\\Q`,
			want:   `^(?:a\\Q)(:[0-9]+)?$`,
			match:  []string{`a\Q`, `a\Q:8443`},
			reject: []string{"a"},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := config.ResolvedHTTPRule{Host: tt.host}.HostRegex()
			assert.Equal(t, tt.want, got)

			if tt.host == "" {
				return
			}

			// The Host pattern compiles, so the expression must
			// compile.
			_, err := regexp.Compile(tt.host)
			require.NoError(t, err)

			// Envoy matches the whole header value against the
			// expression, as this expression between "^(?:" and
			// ")$" does.
			re, err := regexp.Compile("^(?:" + got + ")$")
			require.NoError(t, err)

			for _, authority := range tt.match {
				assert.Truef(t, re.MatchString(authority), "%q does not match %q", got, authority)
			}

			for _, authority := range tt.reject {
				assert.Falsef(t, re.MatchString(authority), "%q matches %q", got, authority)
			}
		})
	}
}

func TestEnvoyDefaults(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want config.EnvoySettings
	}{
		"nil envoy returns all defaults": {
			cfg: &config.Config{},
			want: config.EnvoySettings{
				DrainTimeout:             config.Duration{Duration: config.DefaultEnvoyDrainTimeout},
				StartupTimeout:           config.Duration{Duration: config.DefaultEnvoyStartupTimeout},
				MaxDownstreamConnections: config.DefaultEnvoyMaxDownstreamConnections,
				UDPIdleTimeout:           config.Duration{Duration: config.DefaultEnvoyUDPIdleTimeout},
			},
		},
		"partial override fills remaining defaults": {
			cfg: &config.Config{
				Envoy: &config.EnvoySettings{
					DrainTimeout: config.Duration{Duration: 15 * time.Second},
				},
			},
			want: config.EnvoySettings{
				DrainTimeout:             config.Duration{Duration: 15 * time.Second},
				StartupTimeout:           config.Duration{Duration: config.DefaultEnvoyStartupTimeout},
				MaxDownstreamConnections: config.DefaultEnvoyMaxDownstreamConnections,
				UDPIdleTimeout:           config.Duration{Duration: config.DefaultEnvoyUDPIdleTimeout},
			},
		},
		"full override returns user values": {
			cfg: &config.Config{
				Envoy: &config.EnvoySettings{
					Path:                     "envoy",
					DrainTimeout:             config.Duration{Duration: 30 * time.Second},
					StartupTimeout:           config.Duration{Duration: 20 * time.Second},
					MaxDownstreamConnections: 1024,
					UDPIdleTimeout:           config.Duration{Duration: 120 * time.Second},
				},
			},
			want: config.EnvoySettings{
				Path:                     "envoy",
				DrainTimeout:             config.Duration{Duration: 30 * time.Second},
				StartupTimeout:           config.Duration{Duration: 20 * time.Second},
				MaxDownstreamConnections: 1024,
				UDPIdleTimeout:           config.Duration{Duration: 120 * time.Second},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.cfg.EnvoyDefaults())
		})
	}
}

func TestLoggingConvenienceMethods(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg               *config.Config
		wantFirewall      bool
		wantDNS           bool
		wantDNSFormat     string
		wantDNSPath       string
		wantEnvoyLevel    string
		wantEnvoyPath     string
		envoyPathFallback string
	}{
		"nil logging": {
			cfg:               &config.Config{},
			wantDNSFormat:     "logfmt",
			wantDNSPath:       "/dev/stderr",
			wantEnvoyLevel:    "warning",
			wantEnvoyPath:     "/fallback/envoy.log",
			envoyPathFallback: "/fallback/envoy.log",
		},
		"empty logging": {
			cfg:               &config.Config{Logging: &config.LoggingConfig{}},
			wantDNSFormat:     "logfmt",
			wantDNSPath:       "/dev/stderr",
			wantEnvoyLevel:    "warning",
			wantEnvoyPath:     "/fallback/envoy.log",
			envoyPathFallback: "/fallback/envoy.log",
		},
		"fully populated": {
			cfg: &config.Config{Logging: &config.LoggingConfig{
				DNS: &config.DNSLogging{
					Enabled: true, Format: "json", Path: "/var/log/dns.log",
				},
				Envoy: &config.EnvoyLogging{
					Level: "debug",
					Path:  "/var/log/envoy.log",
				},
				Firewall: &config.FirewallLogging{Enabled: true},
			}},
			wantFirewall:      true,
			wantDNS:           true,
			wantDNSFormat:     "json",
			wantDNSPath:       "/var/log/dns.log",
			wantEnvoyLevel:    "debug",
			wantEnvoyPath:     "/var/log/envoy.log",
			envoyPathFallback: "/ignored",
		},
		"yaml path overrides fallback": {
			cfg: &config.Config{Logging: &config.LoggingConfig{
				Envoy: &config.EnvoyLogging{
					Path: "/yaml/envoy.log",
				},
			}},
			wantDNSFormat:     "logfmt",
			wantDNSPath:       "/dev/stderr",
			wantEnvoyLevel:    "warning",
			wantEnvoyPath:     "/yaml/envoy.log",
			envoyPathFallback: "/cli/envoy.log",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.wantFirewall, tt.cfg.FirewallLoggingEnabled())
			assert.Equal(t, tt.wantDNS, tt.cfg.DNSLoggingEnabled())
			assert.Equal(t, tt.wantDNSFormat, tt.cfg.DNSLogFormat())
			assert.Equal(t, tt.wantDNSPath, tt.cfg.DNSLogPath())
			assert.Equal(t, tt.wantEnvoyLevel, tt.cfg.EnvoyLogLevel())
			assert.Equal(t, tt.wantEnvoyPath, tt.cfg.EnvoyLogPath(tt.envoyPathFallback))
		})
	}
}

func TestDurationUnmarshalYAML(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		input string
		want  time.Duration
		err   bool
	}{
		"seconds":      {input: "5s", want: 5 * time.Second},
		"minutes":      {input: "1m30s", want: 90 * time.Second},
		"milliseconds": {input: "100ms", want: 100 * time.Millisecond},
		"invalid":      {input: "not-a-duration", err: true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var d config.Duration

			err := d.UnmarshalYAML(func(v any) error {
				ptr, ok := v.(*string)
				require.True(t, ok)

				*ptr = tt.input

				return nil
			})
			if tt.err {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, d.Duration)
		})
	}
}

func TestUserRegisterFlags(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		names []string
		want  []string
	}{
		"no names registers every flag": {
			want: []string{
				"ca-dir", "certs-dir", "config", "envoy-config", "envoy-log",
				"envoy-uid", "exclude-dns-uids", "gid", "ready-file", "uid",
			},
		},
		"one name": {
			names: []string{"config"},
			want:  []string{"config"},
		},
		"several names": {
			names: []string{"envoy-log", "ca-dir", "ready-file"},
			want:  []string{"ca-dir", "envoy-log", "ready-file"},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			u := config.NewUser()
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			u.RegisterFlags(fs, tt.names...)

			var got []string

			fs.VisitAll(func(f *pflag.Flag) {
				got = append(got, f.Name)
			})

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestUserRegisterFlagsBindsFields(t *testing.T) {
	t.Parallel()

	u := config.NewUser()
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	u.RegisterFlags(fs, u.Flags.CADir)

	require.NoError(t, fs.Parse([]string{"--ca-dir", "/custom/ca"}))

	assert.Equal(t, "/custom/ca", u.CADir)
	assert.Equal(t, "1000", u.UID, "the field of an unregistered flag keeps its default")

	err := fs.Parse([]string{"--uid", "0"})
	require.ErrorContains(t, err, "unknown flag: --uid")
}

func TestUserRegisterFlagsCustomName(t *testing.T) {
	t.Parallel()

	u := config.NewUser()
	u.Flags.ConfigPath = "policy"

	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	u.RegisterFlags(fs, u.Flags.ConfigPath)

	require.NoError(t, fs.Parse([]string{"--policy", "/etc/policy.yaml"}))
	assert.Equal(t, "/etc/policy.yaml", u.ConfigPath)
}

func TestUserRegisterFlagsUnknownName(t *testing.T) {
	t.Parallel()

	u := config.NewUser()
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)

	assert.PanicsWithValue(t, `unknown user flag "no-such-flag"`, func() {
		u.RegisterFlags(fs, "no-such-flag")
	})
}
