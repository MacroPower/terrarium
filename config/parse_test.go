package config_test

import (
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
)

func TestParseConfig(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml           string
		wantRules      int
		wantDomains    []string
		notWantDomains []string
		err            error
	}{
		"FQDN and CIDR rules": {
			yaml: `
egress:
  - toCIDRSet:
      - cidr: 0.0.0.0/0
        except:
          - 10.0.0.0/8
  - toFQDNs:
      - matchName: "github.com"
      - matchPattern: "*.github.com"
    toPorts:
      - ports:
          - port: "443"
          - port: "80"
  - toFQDNs:
      - matchName: api.company.com
      - matchPattern: "*.internal.company.com"
    toPorts:
      - ports:
          - port: "443"
          - port: "80"
`,
			wantRules:   3,
			wantDomains: []string{"github.com", "*.github.com", "api.company.com", "*.internal.company.com"},
		},
		"single FQDN rule": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: custom.example.com
    toPorts:
      - ports:
          - port: "443"
`,
			wantRules:   1,
			wantDomains: []string{"custom.example.com"},
		},
		"FQDN with L7 path restrictions": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: api.example.com
    toPorts:
      - ports:
          - port: "443"
        rules:
          http:
            - path: /v1/completions
            - path: /v1/models
  - toFQDNs:
      - matchName: cdn.example.com
    toPorts:
      - ports:
          - port: "443"
`,
			wantRules:   2,
			wantDomains: []string{"api.example.com", "cdn.example.com"},
		},
		"FQDN with L7 method restrictions": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: api.example.com
    toPorts:
      - ports:
          - port: "443"
        rules:
          http:
            - method: GET
            - method: POST
  - toFQDNs:
      - matchName: cdn.example.com
    toPorts:
      - ports:
          - port: "443"
`,
			wantRules:   2,
			wantDomains: []string{"api.example.com", "cdn.example.com"},
		},
		"FQDN without toPorts accepted": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
`,
			wantRules: 1,
		},
		"FQDN with wildcard port 0 accepted": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "0"
`,
			wantRules: 1,
		},
		"FQDN selector empty": {
			yaml: `
egress:
  - toFQDNs:
      - {}
`,
			err: config.ErrFQDNSelectorEmpty,
		},
		"empty egress rule is valid (deny-all)": {
			yaml: `
egress:
  - {}
`,
			wantRules: 1,
		},
		"absent egress means unrestricted": {
			yaml:      `{}`,
			wantRules: 0,
		},
		"empty egress list parses as blocked": {
			yaml:      `egress: []`,
			wantRules: 0,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				return
			}

			require.NoError(t, err)

			if tt.wantRules > 0 {
				assert.Len(t, cfg.EgressRules(), tt.wantRules)
			}

			domains := cfg.ResolveDomains(t.Context())

			for _, d := range tt.wantDomains {
				assert.Contains(t, domains, d)
			}

			for _, d := range tt.notWantDomains {
				assert.NotContains(t, domains, d)
			}
		})
	}
}

func TestParseConfigEgressSemantics(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml             string
		wantUnrestricted bool
		wantBlocked      bool
	}{
		"absent egress": {
			yaml:             `{}`,
			wantUnrestricted: true,
		},
		"null egress": {
			yaml:             `egress: null`,
			wantUnrestricted: true,
		},
		"empty egress list is blocked": {
			yaml:        `egress: []`,
			wantBlocked: true,
		},
		"empty rule is deny-all": {
			yaml: `
egress:
  - {}
`,
			wantBlocked: true,
		},
		"rules with selectors": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
`,
		},
		"egressDeny only activates default-deny": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.0.0.0/8
`,
			wantBlocked: true,
		},
		"empty egressDeny list is blocked": {
			yaml:        `egressDeny: []`,
			wantBlocked: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			require.NoError(t, err)
			assert.Equal(t, tt.wantUnrestricted, cfg.IsEgressUnrestricted())
			assert.Equal(t, tt.wantBlocked, cfg.IsEgressBlocked())
		})
	}
}

func TestParseTCPForwards(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml string
		want []config.TCPForward
	}{
		"single forward": {
			yaml: `
tcpForwards:
  - port: 22
    host: github.com
`,
			want: []config.TCPForward{{Port: 22, Host: "github.com"}},
		},
		"multiple forwards": {
			yaml: `
tcpForwards:
  - port: 22
    host: github.com
  - port: 3306
    host: db.internal.com
`,
			want: []config.TCPForward{
				{Port: 22, Host: "github.com"},
				{Port: 3306, Host: "db.internal.com"},
			},
		},
		"no forwards": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.TCPForwards)
		})
	}
}

func TestParseBridgeUplinks(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  error
		yaml string
		want []string
	}{
		"absent": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
`,
		},
		"one uplink": {
			yaml: `
bridgeUplinks:
  - veth-up
`,
			want: []string{"veth-up"},
		},
		"several uplinks": {
			yaml: `
bridgeUplinks:
  - bond0
  - eth1.100
`,
			want: []string{"bond0", "eth1.100"},
		},
		"invalid name": {
			yaml: `
bridgeUplinks:
  - "not a name"
`,
			err: config.ErrInvalidBridgeUplink,
		},
		"duplicate name": {
			yaml: `
bridgeUplinks:
  - bond0
  - bond0
`,
			err: config.ErrDuplicateBridgeUplink,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.BridgeUplinks)
		})
	}
}

func TestDefaultConfig(t *testing.T) {
	t.Parallel()

	cfg := config.DefaultConfig()

	rules := cfg.EgressRules()
	// Single egress rule with FQDNs only (no CIDRs).
	require.Len(t, rules, 1)
	assert.Empty(t, rules[0].ToCIDRSet)
	assert.NotEmpty(t, rules[0].ToFQDNs)

	// Check some expected domains.
	domains := cfg.ResolveDomains(t.Context())

	for _, want := range []string{"github.com", "golang.org", "anthropic.com"} {
		assert.Contains(t, domains, want)
	}

	assert.Nil(t, cfg.TCPForwards)
}

func TestMarshalConfigRoundtrip(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg              *config.Config
		wantUnrestricted bool
		wantBlocked      bool
	}{
		"nil egress roundtrips as unrestricted": {
			cfg:              &config.Config{},
			wantUnrestricted: true,
		},
		"empty egress roundtrips as blocked": {
			cfg:         &config.Config{Egress: egressRules()},
			wantBlocked: true,
		},
		"empty rule roundtrips as blocked": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{}),
			},
			wantBlocked: true,
		},
		"rules roundtrip": {
			cfg: &config.Config{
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

			data, err := config.MarshalConfig(tt.cfg)
			require.NoError(t, err)

			cfg2, err := config.ParseConfig(t.Context(), data)
			require.NoError(t, err)
			assert.Equal(t, tt.wantUnrestricted, cfg2.IsEgressUnrestricted())
			assert.Equal(t, tt.wantBlocked, cfg2.IsEgressBlocked())
		})
	}
}

// httpRuleConfig returns a config whose one egress rule holds rule as
// its one HTTP rule.
func httpRuleConfig(rule config.HTTPRule) *config.Config {
	return &config.Config{
		Egress: egressRules(config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: []config.PortRule{{
				Ports: []config.Port{{Port: "443", Protocol: "TCP"}},
				Rules: &config.L7Rules{HTTP: []config.HTTPRule{rule}},
			}},
		}),
	}
}

// TestMarshalConfigStrings checks the scalar that
// [config.MarshalConfig] writes for one string of a config. It also
// checks that [config.ParseConfig] reads the config back from the
// document.
func TestMarshalConfigStrings(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg *config.Config
		// want is one line of the document without its indentation.
		want string
	}{
		"tabs in a host": {
			cfg:  httpRuleConfig(config.HTTPRule{Host: "a\tb\tc"}),
			want: `host: "a\tb\tc"`,
		},
		"tab at the end of a path": {
			cfg:  httpRuleConfig(config.HTTPRule{Path: "/a\t"}),
			want: `path: "/a\t"`,
		},
		"NUL and tab in a path": {
			cfg:  httpRuleConfig(config.HTTPRule{Path: "/a\x00b\t"}),
			want: `path: "/a\x00b\t"`,
		},
		"carriage return at the end of a path": {
			cfg:  httpRuleConfig(config.HTTPRule{Path: "/a\r"}),
			want: `path: "/a\r"`,
		},
		"carriage return in a path": {
			cfg:  httpRuleConfig(config.HTTPRule{Path: "/a\rb"}),
			want: `path: "/a\rb"`,
		},
		"carriage return and line feed in a path": {
			cfg:  httpRuleConfig(config.HTTPRule{Path: "/a\r\nb"}),
			want: `path: "/a\r\nb"`,
		},
		"line feed in a path": {
			cfg:  httpRuleConfig(config.HTTPRule{Path: "/a\nb"}),
			want: `path: "/a\nb"`,
		},
		"line feed as a method": {
			cfg:  httpRuleConfig(config.HTTPRule{Method: "\n"}),
			want: `method: "\n"`,
		},
		"line feed before a space in a method": {
			cfg:  httpRuleConfig(config.HTTPRule{Method: "\n a"}),
			want: `method: "\n a"`,
		},
		"tab in a headers entry": {
			cfg:  httpRuleConfig(config.HTTPRule{Headers: []string{"X-A a\tb"}}),
			want: `- "X-A a\tb"`,
		},
		"tab in a header match value": {
			cfg: httpRuleConfig(config.HTTPRule{
				HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: "a\tb"}},
			}),
			want: `value: "a\tb"`,
		},
		"tab in a TCP forward host": {
			cfg:  &config.Config{TCPForwards: []config.TCPForward{{Port: 1234, Host: "a\tb"}}},
			want: `host: "a\tb"`,
		},
		"tab in a stats path": {
			cfg:  &config.Config{Stats: &config.Stats{Path: "/a\tb"}},
			want: `path: "/a\tb"`,
		},
		"DEL in a host": {
			cfg:  httpRuleConfig(config.HTTPRule{Host: "a\x7fb"}),
			want: `host: "a\x7fb"`,
		},
		"next line character in a host": {
			cfg:  httpRuleConfig(config.HTTPRule{Host: "a\u0085b"}),
			want: `host: "a\u0085b"`,
		},
		"no-break space in a host": {
			cfg:  httpRuleConfig(config.HTTPRule{Host: "a\u00a0b"}),
			want: `host: "a\u00a0b"`,
		},
		"line separator in a host": {
			cfg:  httpRuleConfig(config.HTTPRule{Host: "a\u2028b"}),
			want: `host: "a\u2028b"`,
		},
		"byte order mark in a host": {
			cfg:  httpRuleConfig(config.HTTPRule{Host: "\ufeffa"}),
			want: `host: "\ufeffa"`,
		},
		"question mark and space at the start of a header match value": {
			cfg: httpRuleConfig(config.HTTPRule{
				HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: "? a"}},
			}),
			want: `value: "? a"`,
		},
		"question mark and space at the start of a TCP forward host": {
			cfg:  &config.Config{TCPForwards: []config.TCPForward{{Port: 1234, Host: "? a"}}},
			want: `host: "? a"`,
		},
		"infinity keyword as a host": {
			cfg:  httpRuleConfig(config.HTTPRule{Host: ".inf"}),
			want: `host: ".inf"`,
		},
		"negative infinity keyword as a TCP forward host": {
			cfg:  &config.Config{TCPForwards: []config.TCPForward{{Port: 1234, Host: "-.INF"}}},
			want: `host: "-.INF"`,
		},
		"not a number keyword as a header match value": {
			cfg: httpRuleConfig(config.HTTPRule{
				HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: ".NaN"}},
			}),
			want: `value: ".NaN"`,
		},
		"printable path stays a plain scalar": {
			cfg:  httpRuleConfig(config.HTTPRule{Path: "/v1/[a-z]+"}),
			want: `path: /v1/[a-z]+`,
		},
		"question mark alone stays a plain scalar": {
			cfg:  &config.Config{TCPForwards: []config.TCPForward{{Port: 1234, Host: "?"}}},
			want: `host: ?`,
		},
		"tab in a path that the YAML encoder quotes": {
			cfg:  httpRuleConfig(config.HTTPRule{Path: "/a\t#"}),
			want: `path: "/a\t#"`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Validate normalizes the config, as ParseConfig does.
			require.NoError(t, tt.cfg.Validate(t.Context()))

			data, err := config.MarshalConfig(tt.cfg)
			require.NoError(t, err)
			assert.Contains(t, string(data), tt.want+"\n")

			got, err := config.ParseConfig(t.Context(), data)
			require.NoError(t, err, "document:\n%s", data)
			assert.Equal(t, tt.cfg, got)
		})
	}
}

// TestMarshalConfigUnprintableCharacters checks that
// [config.ParseConfig] reads a config back from the document of
// [config.MarshalConfig] when a string of the config holds a control
// character or another character that [strconv.IsPrint] rejects.
func TestMarshalConfigUnprintableCharacters(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// cfg returns a config that holds s and that validation
		// accepts for every s of the test.
		cfg func(s string) *config.Config
	}{
		"path": {
			cfg: func(s string) *config.Config { return httpRuleConfig(config.HTTPRule{Path: s}) },
		},
		"method": {
			cfg: func(s string) *config.Config { return httpRuleConfig(config.HTTPRule{Method: s}) },
		},
		"host": {
			cfg: func(s string) *config.Config { return httpRuleConfig(config.HTTPRule{Host: s}) },
		},
		"TCP forward host": {
			cfg: func(s string) *config.Config {
				return &config.Config{TCPForwards: []config.TCPForward{{Port: 1234, Host: s}}}
			},
		},
		"stats path": {
			cfg: func(s string) *config.Config {
				return &config.Config{Stats: &config.Stats{Path: "/" + s}}
			},
		},
	}

	chars := []rune{
		0x00a0,  // No-break space.
		0x00ad,  // Soft hyphen.
		0x200b,  // Zero width space.
		0x2028,  // Line separator.
		0x2029,  // Paragraph separator.
		0x3000,  // Ideographic space.
		0xe000,  // Private use.
		0xfeff,  // Byte order mark.
		0xe0001, // Language tag.
	}

	for r := range rune(unicode.MaxLatin1) {
		if unicode.IsControl(r) {
			chars = append(chars, r)
		}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for _, r := range chars {
				c := string(r)

				for _, s := range []string{c, c + "a", "a" + c, "a" + c + "b", "a" + c + c + "b", "a" + c + "\nb", "a\n" + c} {
					cfg := tt.cfg(s)
					require.NoError(t, cfg.Validate(t.Context()), "string %q", s)

					data, err := config.MarshalConfig(cfg)
					require.NoError(t, err, "string %q", s)

					got, err := config.ParseConfig(t.Context(), data)
					require.NoError(t, err, "string %q", s)
					require.Equal(t, cfg, got, "string %q", s)
				}
			}
		})
	}
}

func TestEnvoyAccessLogMigration(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml string
		err  error
	}{
		"legacy accessLog block surfaced as migration error": {
			yaml: `
logging:
  envoy:
    accessLog:
      enabled: true
`,
			err: config.ErrEnvoyAccessLogRemoved,
		},
		"plain envoy logging block parses": {
			yaml: `
logging:
  envoy:
    level: warning
`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestParseStats(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml            string
		err             error
		want            *config.Stats
		wantMaxAge      time.Duration
		wantMaxRows     int64
		wantEnabled     bool
		wantDBPath      string
		wantSocket      string
		wantBufBytes    uint32
		wantFlushMs     uint32
		retentionWasSet bool
	}{
		"absent": {
			yaml:        `{}`,
			wantEnabled: false,
		},
		"enabled with all defaults": {
			yaml: `
stats:
  enabled: true
`,
			wantEnabled:  true,
			wantMaxAge:   720 * time.Hour,
			wantMaxRows:  1_000_000,
			wantSocket:   "/run/terrarium/accesslog.sock",
			wantBufBytes: 16384,
			wantFlushMs:  1000,
		},
		"explicit retention values": {
			yaml: `
stats:
  enabled: true
  path: /var/lib/terrarium/stats.db
  socket: /tmp/als.sock
  retention:
    maxAge: 24h
    maxRows: 5000
  bufferBytes: 4096
  flushIntervalMs: 500
`,
			wantEnabled:     true,
			wantMaxAge:      24 * time.Hour,
			wantMaxRows:     5000,
			wantDBPath:      "/var/lib/terrarium/stats.db",
			wantSocket:      "/tmp/als.sock",
			wantBufBytes:    4096,
			wantFlushMs:     500,
			retentionWasSet: true,
		},
		"empty retention opts out": {
			yaml: `
stats:
  enabled: true
  retention: {}
`,
			wantEnabled:     true,
			wantMaxAge:      0,
			wantMaxRows:     0,
			wantSocket:      "/run/terrarium/accesslog.sock",
			wantBufBytes:    16384,
			wantFlushMs:     1000,
			retentionWasSet: true,
		},
		"relative path rejected": {
			yaml: `
stats:
  enabled: true
  path: stats.db
`,
			err: config.ErrStatsPathNotAbsolute,
		},
		"relative socket rejected": {
			yaml: `
stats:
  enabled: true
  socket: als.sock
`,
			err: config.ErrStatsSocketNotAbsolute,
		},
		"negative maxAge rejected": {
			yaml: `
stats:
  enabled: true
  retention:
    maxAge: -1h
`,
			err: config.ErrStatsRetentionInvalid,
		},
		"negative maxRows rejected": {
			yaml: `
stats:
  enabled: true
  retention:
    maxRows: -1
`,
			err: config.ErrStatsRetentionInvalid,
		},
		"firewall nflogGroup explicit": {
			yaml: `
stats:
  enabled: true
  firewall:
    nflogGroup: 9999
`,
			wantEnabled:  true,
			wantMaxAge:   720 * time.Hour,
			wantMaxRows:  1_000_000,
			wantSocket:   "/run/terrarium/accesslog.sock",
			wantBufBytes: 16384,
			wantFlushMs:  1000,
		},
		"perSource explicit caps": {
			yaml: `
stats:
  enabled: true
  retention:
    perSource:
      firewall: 50000
      dns: 100
      envoy: 200
`,
			wantEnabled:     true,
			wantMaxAge:      0,
			wantMaxRows:     0,
			wantSocket:      "/run/terrarium/accesslog.sock",
			wantBufBytes:    16384,
			wantFlushMs:     1000,
			retentionWasSet: true,
		},
		"explicit empty perSource opts out": {
			yaml: `
stats:
  enabled: true
  retention:
    perSource: {}
`,
			wantEnabled:     true,
			wantSocket:      "/run/terrarium/accesslog.sock",
			wantBufBytes:    16384,
			wantFlushMs:     1000,
			retentionWasSet: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantEnabled, cfg.StatsEnabled())

			if tt.wantEnabled {
				assert.Equal(t, tt.wantMaxAge, cfg.StatsRetentionMaxAge())
				assert.Equal(t, tt.wantMaxRows, cfg.StatsRetentionMaxRows())
				assert.Equal(t, tt.wantSocket, cfg.StatsSocket(config.DefaultStatsSocket))
				assert.Equal(t, tt.wantBufBytes, cfg.StatsBufferBytes())
				assert.Equal(t, tt.wantFlushMs, cfg.StatsFlushIntervalMs())

				if tt.wantDBPath != "" {
					assert.Equal(t, tt.wantDBPath, cfg.StatsPath("/fallback"))
				} else {
					assert.Equal(t, "/fallback", cfg.StatsPath("/fallback"))
				}
			}

			_ = tt.want
		})
	}
}

func TestStatsFirewallNFLogGroup(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml string
		want uint16
	}{
		"absent stats -> default": {
			yaml: `{}`,
			want: config.DefaultStatsFirewallNFLogGroup,
		},
		"absent firewall -> default": {
			yaml: `
stats:
  enabled: true
`,
			want: config.DefaultStatsFirewallNFLogGroup,
		},
		"explicit zero falls back to default": {
			yaml: `
stats:
  enabled: true
  firewall:
    nflogGroup: 0
`,
			want: config.DefaultStatsFirewallNFLogGroup,
		},
		"explicit value": {
			yaml: `
stats:
  enabled: true
  firewall:
    nflogGroup: 12345
`,
			want: 12345,
		},
		"max uint16": {
			yaml: `
stats:
  enabled: true
  firewall:
    nflogGroup: 65535
`,
			want: 65535,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.StatsFirewallNFLogGroup())
		})
	}
}

func TestStatsFirewallNFLogGroupOverflowRejected(t *testing.T) {
	t.Parallel()

	yaml := `
stats:
  enabled: true
  firewall:
    nflogGroup: 65536
`

	_, err := config.ParseConfig(t.Context(), []byte(yaml))
	require.Error(t, err, "uint16 overflow must be rejected at parse time")
}

func TestStatsRetentionPerSource(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml string
		want config.PerSourceRetention
	}{
		"absent retention defaults firewall=200000": {
			yaml: `
stats:
  enabled: true
`,
			want: config.PerSourceRetention{Firewall: config.DefaultStatsRetentionFirewall},
		},
		"retention without perSource defaults firewall=200000": {
			yaml: `
stats:
  enabled: true
  retention:
    maxAge: 24h
`,
			want: config.PerSourceRetention{Firewall: config.DefaultStatsRetentionFirewall},
		},
		"explicit empty perSource opts out": {
			yaml: `
stats:
  enabled: true
  retention:
    perSource: {}
`,
			want: config.PerSourceRetention{},
		},
		"explicit firewall=0 opts firewall out": {
			yaml: `
stats:
  enabled: true
  retention:
    perSource:
      firewall: 0
      dns: 100
`,
			want: config.PerSourceRetention{DNS: 100},
		},
		"all sources set": {
			yaml: `
stats:
  enabled: true
  retention:
    perSource:
      firewall: 1000
      dns: 2000
      envoy: 3000
`,
			want: config.PerSourceRetention{Firewall: 1000, DNS: 2000, Envoy: 3000},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.StatsRetentionPerSource())
		})
	}
}

func TestParseEnvoySettings(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml string
		want config.EnvoySettings
	}{
		"all fields": {
			yaml: `
envoy:
  path: /opt/envoy/bin/envoy
  drainTimeout: "10s"
  startupTimeout: "30s"
  maxDownstreamConnections: 1024
`,
			want: config.EnvoySettings{
				Path:                     "/opt/envoy/bin/envoy",
				DrainTimeout:             config.Duration{Duration: 10 * time.Second},
				StartupTimeout:           config.Duration{Duration: 30 * time.Second},
				MaxDownstreamConnections: 1024,
				UDPIdleTimeout:           config.Duration{Duration: config.DefaultEnvoyUDPIdleTimeout},
			},
		},
		"partial fields use defaults": {
			yaml: `
envoy:
  drainTimeout: "5s"
`,
			want: config.EnvoySettings{
				DrainTimeout:             config.Duration{Duration: 5 * time.Second},
				StartupTimeout:           config.Duration{Duration: config.DefaultEnvoyStartupTimeout},
				MaxDownstreamConnections: config.DefaultEnvoyMaxDownstreamConnections,
				UDPIdleTimeout:           config.Duration{Duration: config.DefaultEnvoyUDPIdleTimeout},
			},
		},
		"absent envoy uses all defaults": {
			yaml: `{}`,
			want: config.EnvoySettings{
				DrainTimeout:             config.Duration{Duration: config.DefaultEnvoyDrainTimeout},
				StartupTimeout:           config.Duration{Duration: config.DefaultEnvoyStartupTimeout},
				MaxDownstreamConnections: config.DefaultEnvoyMaxDownstreamConnections,
				UDPIdleTimeout:           config.Duration{Duration: config.DefaultEnvoyUDPIdleTimeout},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.EnvoyDefaults())
		})
	}
}
