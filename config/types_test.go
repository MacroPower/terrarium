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

// TestResolvedHTTPRuleHostRegex checks the regular expression that the
// Envoy route of an HTTP rule matches against the :authority header.
// The expression drops the "^" and "$" anchors of the Host pattern and
// keeps each "$" that a backslash escapes. Envoy does not load a route
// whose expression ends the pattern with a lone backslash, as in
// "^a\(:[0-9]+)?$".
func TestResolvedHTTPRuleHostRegex(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		host string
		want string
		// match is an :authority value that the expression must match.
		match string
	}{
		"no host": {},
		"no anchors": {
			host:  `api\.example\.com`,
			want:  `^api\.example\.com(:[0-9]+)?$`,
			match: "api.example.com:8443",
		},
		"anchors at both ends": {
			host:  `^api\.example\.com$`,
			want:  `^api\.example\.com(:[0-9]+)?$`,
			match: "api.example.com:8443",
		},
		"two anchors at each end": {
			host: `^^a$$`,
			want: `^a(:[0-9]+)?$`,
		},
		"only an anchor": {
			host: `$`,
			want: `^(:[0-9]+)?$`,
		},
		"escaped dollar sign": {
			host:  `a\$`,
			want:  `^a\$(:[0-9]+)?$`,
			match: "a$:8443",
		},
		"escaped dollar sign and an anchor": {
			host:  `a\$$`,
			want:  `^a\$(:[0-9]+)?$`,
			match: "a$",
		},
		"only an escaped dollar sign and an anchor": {
			host:  `\$$`,
			want:  `^\$(:[0-9]+)?$`,
			match: "$",
		},
		"escaped backslash and an anchor": {
			host:  `a\\$`,
			want:  `^a\\(:[0-9]+)?$`,
			match: `a\:8443`,
		},
		"escaped backslash and an escaped dollar sign": {
			host:  `a\\\$`,
			want:  `^a\\\$(:[0-9]+)?$`,
			match: `a\$`,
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

			re, err := regexp.Compile(got)
			require.NoError(t, err)

			if tt.match != "" {
				assert.True(t, re.MatchString(tt.match), "%q does not match %q", got, tt.match)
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
