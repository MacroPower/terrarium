package config_test

import (
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
)

func TestTCPForwardHosts(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		forwards []config.TCPForward
		want     []string
	}{
		"deduplicated and sorted": {
			forwards: []config.TCPForward{
				{Port: 22, Host: "github.com"},
				{Port: 3306, Host: "db.example.com"},
				{Port: 5432, Host: "github.com"},
			},
			want: []string{"db.example.com", "github.com"},
		},
		"empty": {},
		"single": {
			forwards: []config.TCPForward{{Port: 22, Host: "gitlab.com"}},
			want:     []string{"gitlab.com"},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{TCPForwards: tt.forwards}
			assert.Equal(t, tt.want, cfg.TCPForwardHosts())
		})
	}
}

func TestResolveDomains(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{
					{MatchName: "github.com"},
					{MatchName: "extra.com"},
				},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{
					{MatchName: "github.com"},
				},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			},
		),
	}

	domains := cfg.ResolveDomains(t.Context())

	// Github.com appears in both rules but should be deduplicated.
	count := 0
	for _, d := range domains {
		if d == "github.com" {
			count++
		}
	}

	assert.Equal(t, 1, count, "github.com should appear exactly once")
	assert.True(t, sort.StringsAreSorted(domains))
}

func TestResolveRules(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg      *config.Config
		want     []config.ResolvedRule
		wantNone bool
	}{
		"simple FQDN rule": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "registry.npmjs.org"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			want: []config.ResolvedRule{{Domain: "registry.npmjs.org"}},
		},
		"FQDN with L7 paths": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{
						{MatchName: "api.example.com"},
						{MatchName: "cdn.example.com"},
					},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "/v1/"},
							{Path: "/v2/"},
						}},
					}},
				}),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v1/"}, {Path: "/v2/"}}},
				{Domain: "cdn.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v1/"}, {Path: "/v2/"}}},
			},
		},
		"merge L7 across rules": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v2/"}}},
						}},
					},
				),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v1/"}, {Path: "/v2/"}}},
			},
		},
		"plain L4 wins over L7 paths": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com"},
			},
		},
		"deduplicate paths": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "/v1/"},
							{Path: "/v1/"},
						}},
					}},
				}),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v1/"}}},
			},
		},
		"methods merge across rules": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "POST"}}},
						}},
					},
				),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Method: "GET"}, {Method: "POST"}}},
			},
		},
		"plain L4 wins over methods": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com"},
			},
		},
		"dedup methods": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Method: "GET"},
							{Method: "GET"},
						}},
					}},
				}),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Method: "GET"}}},
			},
		},
		"paths and methods paired": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "/v1/", Method: "GET"},
							{Path: "/v1/", Method: "POST"},
						}},
					}},
				}),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{
					{Method: "GET", Path: "/v1/"},
					{Method: "POST", Path: "/v1/"},
				}},
			},
		},
		"HTTP rules are paired not cross-producted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Method: "GET", Path: "/api"},
							{Method: "POST", Path: "/submit"},
						}},
					}},
				}),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{
					{Method: "GET", Path: "/api"},
					{Method: "POST", Path: "/submit"},
				}},
			},
		},
		"same method/path/host with different headers not deduped": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{
								{Method: "GET", Path: "/api", Headers: []string{"X-Token"}},
							}},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{
								{Method: "GET", Path: "/api"},
							}},
						}},
					},
				),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{
					{Method: "GET", Path: "/api"},
					{Method: "GET", Path: "/api", Headers: []string{"X-Token"}},
				}},
			},
		},
		"CIDR-only rule skipped": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}}},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			want: []config.ResolvedRule{{Domain: "example.com"}},
		},
		"matchPattern used as domain": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			want: []config.ResolvedRule{{Domain: "*.example.com"}},
		},
		"nil egress returns empty": {
			cfg:      &config.Config{},
			wantNone: true,
		},
		"empty egress returns empty": {
			cfg:      &config.Config{Egress: egressRules()},
			wantNone: true,
		},
		"empty HTTP propagates as unrestricted through ResolveRules": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{}},
					}},
				}),
			},
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"cross-domain L7 isolation": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{
								{Method: "GET", Path: "/v1/"},
							}},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "cdn.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{
					{Method: "GET", Path: "/v1/"},
				}},
				{Domain: "cdn.example.com"},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rules := tt.cfg.ResolveRules(t.Context())
			if tt.wantNone {
				assert.Empty(t, rules)
			} else {
				assert.Equal(t, tt.want, rules)
			}
		})
	}
}

func TestResolveRulesForPort(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg      *config.Config
		want     []config.ResolvedRule
		port     int
		wantNone bool
	}{
		"domain scoped to port 443 only - matching": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "github.com"}},
		},
		"domain scoped to port 443 only - non-matching": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			})},
			port:     80,
			wantNone: true,
		},
		"domain with multiple ports matches each": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}, {Port: "8080"}}}},
			})},
			port: 8080,
			want: []config.ResolvedRule{{Domain: "github.com"}},
		},
		"per-port L7 scoping": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8080"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v2/"}}},
					}},
				},
			)},
			port: 443,
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v1/"}}},
			},
		},
		"per-port L7 scoping - other port": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8080"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v2/"}}},
					}},
				},
			)},
			port: 8080,
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v2/"}}},
			},
		},
		"same domain same port merges L7": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v2/"}}},
					}},
				},
			)},
			port: 443,
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v1/"}, {Path: "/v2/"}}},
			},
		},
		"empty Ports list matches all ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{
					{Ports: []config.Port{{Port: "443"}}},
					{Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}}},
				},
			})},
			port: 9999,
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v1/"}}},
			},
		},
		"plain L4 nullifies sibling L7 on same port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{
					{Ports: []config.Port{{Port: "443"}}},
					{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"ANY plain L4 nullifies TCP L7 on same port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{
					{Ports: []config.Port{{Port: "443"}}},
					{
						Ports: []config.Port{{Port: "443", Protocol: "TCP"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/api"}}},
					},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"UDP plain L4 does not nullify TCP L7 on same port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{
					{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}},
					{
						Ports: []config.Port{{Port: "443", Protocol: "TCP"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/api"}}},
					},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{
				{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/api"}}},
			},
		},
		"UDP-only entry does not allow the TCP of the port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "UDP"}}}},
			})},
			port:     80,
			wantNone: true,
		},
		"ANY entry allows the TCP of the port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "ANY"}}}},
			})},
			port: 80,
			want: []config.ResolvedRule{{Domain: "example.com"}},
		},
		"TCP plain L4 still nullifies TCP L7 on same port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{
					{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}},
					{
						Ports: []config.Port{{Port: "443", Protocol: "TCP"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/api"}}},
					},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"toPorts-only rule excluded": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
			})},
			port:     8080,
			wantNone: true,
		},
		"mixed rules per port": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "always.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}, {Port: "443"}}}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "only443.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				},
			)},
			port: 80,
			want: []config.ResolvedRule{{Domain: "always.com"}},
		},
		"empty HTTP list produces unrestricted rule": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{}},
				}},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"empty HTTP merged with L7 rules is unrestricted": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				},
			)},
			port: 443,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"empty HTTP plus plain L4 is unrestricted": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				},
			)},
			port: 443,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"rules nil HTTP is plain L4": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}},
					Rules: &config.L7Rules{},
				}},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"separate FQDN and CIDR rules contribute domains": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				},
				config.EgressRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				},
			)},
			port: 443,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"endPort range matches port within range": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "400", EndPort: 500}}}},
			})},
			port: 450,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"endPort range does not match port outside range": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "400", EndPort: 500}}}},
			})},
			port:     501,
			wantNone: true,
		},
		"endPort range matches start port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "400", EndPort: 500}}}},
			})},
			port: 400,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"endPort range matches end port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "400", EndPort: 500}}}},
			})},
			port: 500,
			want: []config.ResolvedRule{{Domain: "api.example.com"}},
		},
		"deep wildcard preserves double-star domain": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "**.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "**.example.com"}},
		},
		"bare double star resolves as single star": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "**"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "*"}},
		},
		"port 0 matches all target ports": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "wildcard.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "specific.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				},
			)},
			port: 443,
			want: []config.ResolvedRule{
				{Domain: "specific.example.com"},
				{Domain: "wildcard.example.com"},
			},
		},
		"port 0 matches non-standard ports": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "wildcard.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "specific.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
				},
			)},
			port: 8080,
			want: []config.ResolvedRule{
				{Domain: "specific.example.com"},
				{Domain: "wildcard.example.com"},
			},
		},
		"toFQDNs with serverNames replaces FQDN domains": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.internal.example.com"}},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
					ServerNames: []string{"db.internal.example.com"},
				}},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "db.internal.example.com"}},
		},
		"toFQDNs with serverNames wildcard pattern": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
					ServerNames: []string{"*.internal.example.com"},
				}},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "*.internal.example.com"}},
		},
		"toFQDNs with serverNames and plain L4 on same port skips serverNames": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					},
					{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "backend.example.com"}},
		},
		"toFQDNs with serverNames and ANY plain L4 on same port skips serverNames": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					},
					{Ports: []config.Port{{Port: "443", Protocol: "ANY"}}},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "backend.example.com"}},
		},
		"toFQDNs with serverNames and plain L4 without a protocol on same port skips serverNames": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					},
					{Ports: []config.Port{{Port: "443"}}},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "backend.example.com"}},
		},
		"toFQDNs with serverNames and plain L4 without ports skips serverNames": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					},
					{},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "backend.example.com"}},
		},
		"toFQDNs with serverNames and plain L4 port range on same port skips serverNames": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					},
					{Ports: []config.Port{{Port: "400", EndPort: 500, Protocol: "TCP"}}},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "backend.example.com"}},
		},
		"toFQDNs with serverNames and plain L4 port 0 skips serverNames": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					},
					{Ports: []config.Port{{Port: "0"}}},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "backend.example.com"}},
		},
		// The UDP entry allows only UDP, so the serverNames still
		// apply to the TCP of the port.
		"toFQDNs with serverNames and UDP plain L4 on same port keeps serverNames": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					},
					{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{{Domain: "db.example.com"}},
		},
		"toFQDNs with multiple serverNames on same port accumulates": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					},
					{
						Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
						ServerNames: []string{"cache.example.com", "queue.example.com"},
					},
				},
			})},
			port: 443,
			want: []config.ResolvedRule{
				{Domain: "cache.example.com"},
				{Domain: "db.example.com"},
				{Domain: "queue.example.com"},
			},
		},
		// Envoy reads plain HTTP on port 80, and an entry with
		// serverNames allows only TLS. So the entry adds neither its
		// server names nor the domains of its rule on port 80.
		"toFQDNs with serverNames on port 80 adds no domain": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "80", Protocol: "TCP"}},
					ServerNames: []string{"db.example.com"},
				}},
			})},
			port:     80,
			wantNone: true,
		},
		"toFQDNs with serverNames on a port range adds no domain on port 80": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "79", EndPort: 81, Protocol: "TCP"}},
					ServerNames: []string{"db.example.com"},
				}},
			})},
			port:     80,
			wantNone: true,
		},
		"toFQDNs with serverNames on a port range adds them beside port 80": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "79", EndPort: 81, Protocol: "TCP"}},
					ServerNames: []string{"db.example.com"},
				}},
			})},
			port: 81,
			want: []config.ResolvedRule{{Domain: "db.example.com"}},
		},
		"toFQDNs with serverNames without ports adds no domain on port 80": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
					ToPorts: []config.PortRule{{ServerNames: []string{"db.example.com"}}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "plain.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}},
				},
			)},
			port: 80,
			want: []config.ResolvedRule{{Domain: "plain.example.com"}},
		},
		"toFQDNs with serverNames on port 0 adds no domain on port 80": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "0", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "plain.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}},
				},
			)},
			port: 80,
			want: []config.ResolvedRule{{Domain: "plain.example.com"}},
		},
		// The entry without serverNames allows every connection to
		// port 80 of the domain of the rule.
		"toFQDNs with serverNames and plain L4 on port 80 adds the domain": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "backend.example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "80", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					},
					{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}},
				},
			})},
			port: 80,
			want: []config.ResolvedRule{{Domain: "backend.example.com"}},
		},
		"ICMP rule scoped to an FQDN matches no port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "ping.example.com"}},
				ICMPs: []config.ICMPRule{{
					Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}},
				}},
			})},
			port:     443,
			wantNone: true,
		},
		"ICMP rule adds no domain to the port of another rule": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "ping.example.com"}},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}},
					}},
				},
			)},
			port: 443,
			want: []config.ResolvedRule{{Domain: "github.com"}},
		},
		"CIDR rule with HTTP rules adds no domain": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
				},
				config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
			)},
			port: 80,
			want: []config.ResolvedRule{{Domain: "github.com"}},
		},
		"CIDR rule with HTTP rules alone": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
				}},
			})},
			port:     80,
			wantNone: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rules := tt.cfg.ResolveRulesForPort(t.Context(), tt.port)
			if tt.wantNone {
				assert.Empty(t, rules)
			} else {
				assert.Equal(t, tt.want, rules)
			}
		})
	}
}

// TestResolveRulesHTTPRuleDedup checks which HTTP rules of one domain
// the resolver merges into one rule. Two rules merge only when they
// hold the same Method, Path, and Host, the same Headers, and the same
// HeaderMatches. The order of the Headers and of the HeaderMatches of a
// rule does not count. The merged rule is the first of the two.
func TestResolveRulesHTTPRuleDedup(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		rules []config.HTTPRule
		// merged is true when the resolver keeps only the first rule.
		merged bool
	}{
		"equals sign in the header name or in the value": {
			rules: []config.HTTPRule{
				{HeaderMatches: []config.HeaderMatch{{Name: "a", Value: "b=c"}}},
				{HeaderMatches: []config.HeaderMatch{{Name: "a=b", Value: "c"}}},
			},
		},
		"colon in the value or before the mismatch action": {
			rules: []config.HTTPRule{
				{HeaderMatches: []config.HeaderMatch{{Name: "a", Value: "b:"}}},
				{HeaderMatches: []config.HeaderMatch{{Name: "a", Value: "b", Mismatch: ":"}}},
			},
		},
		"one headerMatch whose value reads as a second headerMatch": {
			rules: []config.HTTPRule{
				{HeaderMatches: []config.HeaderMatch{{Name: "a", Value: "b:\x01c=d"}}},
				{HeaderMatches: []config.HeaderMatch{{Name: "a", Value: "b"}, {Name: "c", Value: "d"}}},
			},
		},
		"one header whose name reads as two headers": {
			rules: []config.HTTPRule{
				{Headers: []string{"a\x00b"}},
				{Headers: []string{"a", "b"}},
			},
		},
		"host that reads as a host and a header": {
			rules: []config.HTTPRule{
				{Host: "h\x00x"},
				{Host: "h", Headers: []string{"x"}},
			},
		},
		"path that reads as a path and a host": {
			rules: []config.HTTPRule{
				{Path: "/p\x00h", Host: "x"},
				{Path: "/p", Host: "h\x00x"},
			},
		},
		"method that reads as a method and a path": {
			rules: []config.HTTPRule{
				{Method: "GET\x00/p", Path: "/q"},
				{Method: "GET", Path: "/p\x00/q"},
			},
		},
		"header that reads as a headerMatch": {
			rules: []config.HTTPRule{
				{Headers: []string{"x\x01a=b:"}},
				{Headers: []string{"x"}, HeaderMatches: []config.HeaderMatch{{Name: "a", Value: "b"}}},
			},
		},
		"headerMatches with different mismatch actions": {
			rules: []config.HTTPRule{
				{HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: "1", Mismatch: config.MismatchLOG}}},
				{HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: "1", Mismatch: config.MismatchADD}}},
			},
		},
		"header one time and two times": {
			rules: []config.HTTPRule{
				{Headers: []string{"X-A"}},
				{Headers: []string{"X-A", "X-A"}},
			},
		},
		"same fields": {
			rules: []config.HTTPRule{
				{
					Method: "GET", Path: "/v1/", Host: "api.example.com",
					Headers:       []string{"X-A"},
					HeaderMatches: []config.HeaderMatch{{Name: "X-B", Value: "1", Mismatch: config.MismatchLOG}},
				},
				{
					Method: "GET", Path: "/v1/", Host: "api.example.com",
					Headers:       []string{"X-A"},
					HeaderMatches: []config.HeaderMatch{{Name: "X-B", Value: "1", Mismatch: config.MismatchLOG}},
				},
			},
			merged: true,
		},
		"same headers in another order": {
			rules: []config.HTTPRule{
				{Headers: []string{"X-A", "X-B"}},
				{Headers: []string{"X-B", "X-A"}},
			},
			merged: true,
		},
		"same headerMatches in another order": {
			rules: []config.HTTPRule{
				{HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: "1"}, {Name: "X-B", Value: "2"}}},
				{HeaderMatches: []config.HeaderMatch{{Name: "X-B", Value: "2"}, {Name: "X-A", Value: "1"}}},
			},
			merged: true,
		},
		"same headerMatches of one header and one value in another order": {
			rules: []config.HTTPRule{
				{HeaderMatches: []config.HeaderMatch{
					{Name: "X-A", Value: "1", Mismatch: config.MismatchLOG},
					{Name: "X-A", Value: "1"},
				}},
				{HeaderMatches: []config.HeaderMatch{
					{Name: "X-A", Value: "1"},
					{Name: "X-A", Value: "1", Mismatch: config.MismatchLOG},
				}},
			},
			merged: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.Len(t, tt.rules, 2)

			// resolve returns the HTTP rules of the domain for port 80,
			// and checks that the rules of all ports are the same.
			resolve := func(rules ...config.HTTPRule) []config.ResolvedHTTPRule {
				cfg := &config.Config{Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "80"}},
						Rules: &config.L7Rules{HTTP: rules},
					}},
				})}

				forPort := cfg.ResolveRulesForPort(t.Context(), 80)
				require.Len(t, forPort, 1)
				assert.Equal(t, forPort, cfg.ResolveRules(t.Context()))

				return forPort[0].HTTPRules
			}

			first := config.ResolvedHTTPRule(tt.rules[0])
			second := config.ResolvedHTTPRule(tt.rules[1])

			got := resolve(tt.rules[0], tt.rules[1])
			reversed := resolve(tt.rules[1], tt.rules[0])

			if tt.merged {
				assert.Equal(t, []config.ResolvedHTTPRule{first}, got)
				assert.Equal(t, []config.ResolvedHTTPRule{second}, reversed)

				return
			}

			assert.ElementsMatch(t, []config.ResolvedHTTPRule{first, second}, got)
			// The order of the result does not depend on the order
			// of the rules in the config.
			assert.Equal(t, got, reversed)
		})
	}
}

// TestResolveRulesHeadersEntries checks how the resolver reads the
// headers entries of an HTTP rule. An entry without a space is a header
// name, and the resolved rule keeps it in Headers. An entry with a
// space holds a name before its first space and a value after that
// space, as in Cilium. The name loses each ":" at its end. The resolved
// rule holds such an entry in HeaderMatches, before the headerMatches
// entries of the rule.
func TestResolveRulesHeadersEntries(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		rules []config.HTTPRule
		want  []config.ResolvedHTTPRule
	}{
		"name": {
			rules: []config.HTTPRule{{Headers: []string{"X-My-Header"}}},
			want:  []config.ResolvedHTTPRule{{Headers: []string{"X-My-Header"}}},
		},
		"name and value": {
			rules: []config.HTTPRule{{Headers: []string{"X-My-Header: true"}}},
			want: []config.ResolvedHTTPRule{{
				HeaderMatches: []config.HeaderMatch{{Name: "X-My-Header", Value: "true"}},
			}},
		},
		"name and value without a colon": {
			rules: []config.HTTPRule{{Headers: []string{"X-My-Header true"}}},
			want: []config.ResolvedHTTPRule{{
				HeaderMatches: []config.HeaderMatch{{Name: "X-My-Header", Value: "true"}},
			}},
		},
		"two colons before the value": {
			rules: []config.HTTPRule{{Headers: []string{"X-My-Header:: true"}}},
			want: []config.ResolvedHTTPRule{{
				HeaderMatches: []config.HeaderMatch{{Name: "X-My-Header", Value: "true"}},
			}},
		},
		"leading colon of the name": {
			rules: []config.HTTPRule{{Headers: []string{":authority: api.example.com"}}},
			want: []config.ResolvedHTTPRule{{
				HeaderMatches: []config.HeaderMatch{{Name: ":authority", Value: "api.example.com"}},
			}},
		},
		// The entry splits at its first space only, so the value keeps
		// each later space and each colon.
		"value with spaces and a colon": {
			rules: []config.HTTPRule{{Headers: []string{"Authorization: Bearer a:b  c"}}},
			want: []config.ResolvedHTTPRule{{
				HeaderMatches: []config.HeaderMatch{{Name: "Authorization", Value: "Bearer a:b  c"}},
			}},
		},
		"names and values before the headerMatches": {
			rules: []config.HTTPRule{{
				Method:  "GET",
				Path:    "/v1/",
				Host:    "api.example.com",
				Headers: []string{"X-A", "X-B: 1", "X-C", "X-D: 2"},
				HeaderMatches: []config.HeaderMatch{
					{Name: "X-E", Value: "3", Mismatch: config.MismatchLOG},
					{Name: "X-F", Value: "4"},
				},
			}},
			want: []config.ResolvedHTTPRule{{
				Method:  "GET",
				Path:    "/v1/",
				Host:    "api.example.com",
				Headers: []string{"X-A", "X-C"},
				HeaderMatches: []config.HeaderMatch{
					{Name: "X-B", Value: "1"},
					{Name: "X-D", Value: "2"},
					{Name: "X-E", Value: "3", Mismatch: config.MismatchLOG},
					{Name: "X-F", Value: "4"},
				},
			}},
		},
		"one header as a name and with a value": {
			rules: []config.HTTPRule{{Headers: []string{"X-A", "X-A: 1"}}},
			want: []config.ResolvedHTTPRule{{
				Headers:       []string{"X-A"},
				HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: "1"}},
			}},
		},
		// A headers entry with a value and a headerMatches entry with
		// that name and that value are the same condition, so the two
		// rules merge.
		"rule with a headers entry and rule with the same headerMatches entry": {
			rules: []config.HTTPRule{
				{Headers: []string{"X-A: 1"}},
				{HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: "1"}}},
			},
			want: []config.ResolvedHTTPRule{{
				HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: "1"}},
			}},
		},
		"rule with a name and rule with that name and a value": {
			rules: []config.HTTPRule{
				{Path: "/a", Headers: []string{"X-A"}},
				{Path: "/b", Headers: []string{"X-A: 1"}},
			},
			want: []config.ResolvedHTTPRule{
				{Path: "/a", Headers: []string{"X-A"}},
				{Path: "/b", HeaderMatches: []config.HeaderMatch{{Name: "X-A", Value: "1"}}},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "80"}},
					Rules: &config.L7Rules{HTTP: tt.rules},
				}},
			})}
			require.NoError(t, cfg.Validate(t.Context()))

			want := []config.ResolvedRule{{Domain: "api.example.com", HTTPRules: tt.want}}

			assert.Equal(t, want, cfg.ResolveRulesForPort(t.Context(), 80))
			assert.Equal(t, want, cfg.ResolveRules(t.Context()))
		})
	}
}

func TestResolveOpenTCPPorts(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want []int
	}{
		"toPorts-only rule produces open ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
			})},
			want: []int{8080},
		},
		"rule with toFQDNs not open": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
			})},
		},
		"rule with toCIDRSet not open": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
				ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
			})},
		},
		"rule with toCIDR not open": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDR:  []string{"0.0.0.0/0"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
			})},
		},
		"no toPorts-only rules": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			})},
		},
		"multiple open ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}, {Port: "9090"}}}},
			})},
			want: []int{8080, 9090},
		},
		"mixed open and domain rules": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				},
				config.EgressRule{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "3000"}}}}},
			)},
			want: []int{3000},
		},
		"UDP entry not open": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "443", Protocol: config.ProtoUDP},
					{Port: "8443", Protocol: config.ProtoTCP},
				}}},
			})},
			want: []int{8443},
		},
		"ANY entry open": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: config.ProtoAny}}}},
			})},
			want: []int{443},
		},
		"TCP range opens its first port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "8000", EndPort: 8100, Protocol: config.ProtoTCP},
					{Port: "9000", EndPort: 9100, Protocol: config.ProtoUDP},
				}}},
			})},
			want: []int{8000},
		},
		"port 0 adds no port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "0", Protocol: config.ProtoTCP},
					{Port: "8443", Protocol: config.ProtoTCP},
				}}},
			})},
			want: []int{8443},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := tt.cfg.ResolveOpenTCPPorts(t.Context())
			if tt.want == nil {
				assert.Empty(t, got)
			} else {
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func TestOpensTCPPort(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		egress []config.EgressRule
		want   bool
	}{
		"TCP port": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}},
			}},
			want: true,
		},
		"ANY port": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "ANY"}}}},
			}},
			want: true,
		},
		"empty protocol": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
			}},
			want: true,
		},
		"UDP port": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "UDP"}}}},
			}},
		},
		"TCP range that holds the port": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "70", EndPort: 90, Protocol: "TCP"}}}},
			}},
			want: true,
		},
		"TCP range that ends at the port": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "70", EndPort: 80, Protocol: "TCP"}}}},
			}},
			want: true,
		},
		"TCP range that does not hold the port": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "81", EndPort: 90, Protocol: "TCP"}}}},
			}},
		},
		"UDP range that holds the port": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "70", EndPort: 90, Protocol: "UDP"}}}},
			}},
		},
		"another TCP port": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
			}},
		},
		"port 0": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}},
			}},
			want: true,
		},
		"port 0 ANY": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "ANY"}}}},
			}},
			want: true,
		},
		"port 0 with an empty protocol": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
			}},
			want: true,
		},
		"port 0 UDP": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
			}},
		},
		"entry without ports": {
			egress: []config.EgressRule{{
				ToPorts: []config.PortRule{{}},
			}},
			want: true,
		},
		"rule with toFQDNs": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}},
			}},
		},
		"rule with toCIDR": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.0.0.0/8"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}},
			}},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{Egress: egressRules(tt.egress...)}
			assert.Equal(t, tt.want, cfg.OpensTCPPort(t.Context(), 80))
		})
	}
}

func TestResolveOpenPortListeners(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want []int
	}{
		"TCP port of a toPorts-only rule": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
			})},
			want: []int{8080},
		},
		"protocol ANY opens the TCP port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "ANY"}}}},
			})},
			want: []int{8080},
		},
		"empty protocol opens the TCP port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
			})},
			want: []int{8080},
		},
		"UDP port is left out": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "UDP"}}}},
			})},
		},
		"port range is left out": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8000", EndPort: 8100, Protocol: "TCP"}}}},
			})},
		},
		"single port beside a range that starts at it": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "8000", EndPort: 8100, Protocol: "TCP"},
					{Port: "8000", Protocol: "TCP"},
				}}},
			})},
			want: []int{8000},
		},
		"port 80 is left out": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}},
			})},
		},
		"port 443 is in the result": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
			})},
			want: []int{443},
		},
		"rule with toFQDNs does not open its ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
			})},
		},
		"rule with toCIDR does not open its ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDR:  []string{"10.0.0.0/8"},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
			})},
		},
		"rule with toCIDRSet does not open its ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
				ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
			})},
		},
		"ports of several rules in port order, each one time": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "9090", Protocol: "TCP"},
						{Port: "2525", Protocol: "ANY"},
					}}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8443", Protocol: "TCP"}}}},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "2525", Protocol: "TCP"},
						{Port: "80", Protocol: "TCP"},
						{Port: "5353", Protocol: "UDP"},
					}}},
				},
			)},
			want: []int{2525, 9090},
		},
		"port 0 does not get a listener": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "0", Protocol: "TCP"},
					{Port: "8443", Protocol: "TCP"},
				}}},
			})},
			want: []int{8443},
		},
		"unrestricted egress": {
			cfg: &config.Config{},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := tt.cfg.ResolveOpenPortListeners(t.Context())
			if tt.want == nil {
				assert.Empty(t, got)
			} else {
				assert.Equal(t, tt.want, got)
			}

			// The firewall redirects only the ports of ResolvePorts
			// to a per-port listener.
			assert.Subset(t, tt.cfg.ResolvePorts(t.Context()), got)
		})
	}
}

func TestResolveOpenPortRules(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want []config.ResolvedOpenPort
	}{
		"TCP open port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
			})},
			want: []config.ResolvedOpenPort{{Port: 8080, Protocol: "TCP"}},
		},
		"UDP open port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "5353", Protocol: "UDP"}}}},
			})},
			want: []config.ResolvedOpenPort{{Port: 5353, Protocol: "UDP"}},
		},
		"ANY protocol open port expands": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "ANY"}}}},
			})},
			want: []config.ResolvedOpenPort{
				{Port: 8080, Protocol: "TCP"},
				{Port: 8080, Protocol: "UDP"},
			},
		},
		"empty protocol open port expands": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
			})},
			want: []config.ResolvedOpenPort{
				{Port: 8080, Protocol: "TCP"},
				{Port: 8080, Protocol: "UDP"},
			},
		},
		"rule with toFQDNs not open": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
			})},
		},
		"TCP open port with endPort": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "8000", EndPort: 9000, Protocol: "TCP"},
				}}},
			})},
			want: []config.ResolvedOpenPort{
				{Port: 8000, EndPort: 9000, Protocol: "TCP"},
			},
		},
		"UDP open port with endPort": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "5000", EndPort: 6000, Protocol: "UDP"},
				}}},
			})},
			want: []config.ResolvedOpenPort{
				{Port: 5000, EndPort: 6000, Protocol: "UDP"},
			},
		},
		"ANY protocol open port with endPort expands": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8000", EndPort: 9000}}}},
			})},
			want: []config.ResolvedOpenPort{
				{Port: 8000, EndPort: 9000, Protocol: "TCP"},
				{Port: 8000, EndPort: 9000, Protocol: "UDP"},
			},
		},
		"endPort equal to port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "8000", EndPort: 8000, Protocol: "TCP"},
				}}},
			})},
			want: []config.ResolvedOpenPort{
				{Port: 8000, EndPort: 8000, Protocol: "TCP"},
			},
		},
		"dedup across rules with same range": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "8000", EndPort: 9000, Protocol: "TCP"}}},
					},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "8000", EndPort: 9000, Protocol: "TCP"}}},
					},
				},
			)},
			want: []config.ResolvedOpenPort{
				{Port: 8000, EndPort: 9000, Protocol: "TCP"},
			},
		},
		"mixed single and range for same start port": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8000", Protocol: "TCP"}}}},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "8000", EndPort: 9000, Protocol: "TCP"}}},
					},
				},
			)},
			want: []config.ResolvedOpenPort{
				{Port: 8000, Protocol: "TCP"},
				{Port: 8000, EndPort: 9000, Protocol: "TCP", EgressIndex: 1},
			},
		},
		"port 0 with TCP opens every TCP port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}},
			})},
			want: []config.ResolvedOpenPort{{Port: 0, Protocol: "TCP"}},
		},
		"port 0 with UDP opens every UDP port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
			})},
			want: []config.ResolvedOpenPort{{Port: 0, Protocol: "UDP"}},
		},
		"port 0 with ANY expands": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "ANY"}}}},
			})},
			want: []config.ResolvedOpenPort{
				{Port: 0, Protocol: "TCP"},
				{Port: 0, Protocol: "UDP"},
			},
		},
		"port 0 without a protocol expands": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
			})},
			want: []config.ResolvedOpenPort{
				{Port: 0, Protocol: "TCP"},
				{Port: 0, Protocol: "UDP"},
			},
		},
		"port 0 has no range": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", EndPort: 9000, Protocol: "TCP"}}}},
			})},
			want: []config.ResolvedOpenPort{{Port: 0, Protocol: "TCP"}},
		},
		"port 0 comes before the other ports of the rules": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "8443", Protocol: "TCP"},
						{Port: "5353", Protocol: "UDP"},
					}}},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}},
						{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}},
					},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
				},
			)},
			want: []config.ResolvedOpenPort{
				{Port: 0, Protocol: "UDP", EgressIndex: 1},
				{Port: 443, Protocol: "TCP", EgressIndex: 1},
				{Port: 5353, Protocol: "UDP"},
				{Port: 8443, Protocol: "TCP"},
			},
		},
		"entry without ports adds no entry": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{}, {Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
			})},
			want: []config.ResolvedOpenPort{{Port: 8080, Protocol: "TCP"}},
		},
		"port of several rules holds the first egress index": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "5353", Protocol: "UDP"}}}},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "5353", Protocol: "UDP"}}}},
				},
			)},
			want: []config.ResolvedOpenPort{
				{Port: 5353, Protocol: "UDP", EgressIndex: 1},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := tt.cfg.ResolveOpenPortRules(t.Context())
			if tt.want == nil {
				assert.Empty(t, got)
			} else {
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

// TestOpensEveryTCPPort checks the rules with toPorts and no L3
// selector that open every TCP port. Port 0 opens every port only of
// the protocol of its entry.
func TestOpensEveryTCPPort(t *testing.T) {
	t.Parallel()

	portOnly := func(ports ...config.Port) config.EgressRule {
		return config.EgressRule{ToPorts: []config.PortRule{{Ports: ports}}}
	}

	tests := map[string]struct {
		egress []config.EgressRule
		want   bool
	}{
		"entry without ports": {
			egress: []config.EgressRule{{ToPorts: []config.PortRule{{}}}},
			want:   true,
		},
		"port 0 with TCP": {
			egress: []config.EgressRule{portOnly(config.Port{Port: "0", Protocol: "TCP"})},
			want:   true,
		},
		"port 0 with ANY": {
			egress: []config.EgressRule{portOnly(config.Port{Port: "0", Protocol: "ANY"})},
			want:   true,
		},
		"port 0 without a protocol": {
			egress: []config.EgressRule{portOnly(config.Port{Port: "0"})},
			want:   true,
		},
		"port 0 with UDP": {
			egress: []config.EgressRule{portOnly(config.Port{Port: "0", Protocol: "UDP"})},
		},
		"port 0 with UDP beside a TCP port": {
			egress: []config.EgressRule{portOnly(
				config.Port{Port: "0", Protocol: "UDP"},
				config.Port{Port: "443", Protocol: "TCP"},
			)},
		},
		"port 0 with UDP and port 0 with TCP in two rules": {
			egress: []config.EgressRule{
				portOnly(config.Port{Port: "0", Protocol: "UDP"}),
				portOnly(config.Port{Port: "0", Protocol: "TCP"}),
			},
			want: true,
		},
		"TCP range of every port": {
			egress: []config.EgressRule{portOnly(config.Port{Port: "1", EndPort: 65535, Protocol: "TCP"})},
		},
		"single TCP port": {
			egress: []config.EgressRule{portOnly(config.Port{Port: "443", Protocol: "TCP"})},
		},
		"FQDN rule with port 0": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
			}},
		},
		"CIDR rule with an entry without ports": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.0.0.0/8"},
				ToPorts: []config.PortRule{{}},
			}},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{Egress: egressRules(tt.egress...)}
			assert.Equal(t, tt.want, cfg.OpensEveryTCPPort(t.Context()))
		})
	}
}

// TestUnrestrictedOpenPortsIndex checks the rules with toPorts and no
// L3 selector that allow every protocol on every port. Only a toPorts
// entry without ports makes such a rule. Port 0 opens every port only
// of the protocol of its entry, so a rule with port 0 is not one.
func TestUnrestrictedOpenPortsIndex(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg    *config.Config
		want   int
		wantOK bool
	}{
		"first rule with an entry without ports": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{}},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				},
				config.EgressRule{ToPorts: []config.PortRule{{}}},
				config.EgressRule{ToPorts: []config.PortRule{{}}},
			)},
			want:   4,
			wantOK: true,
		},
		"entry without ports beside an entry with ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{
					{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}},
					{},
				},
			})},
			want:   0,
			wantOK: true,
		},
		"single port": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				},
			)},
		},
		"port 0 with TCP": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}},
			})},
		},
		"port 0 with UDP": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
			})},
		},
		"port 0 with ANY": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "ANY"}}}},
			})},
		},
		"port 0 without a protocol": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
			})},
		},
		"FQDN rule with an entry without ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{}},
			})},
		},
		"CIDR set rule with an entry without ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
				ToPorts:   []config.PortRule{{}},
			})},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, ok := tt.cfg.UnrestrictedOpenPortsIndex()
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestResolveFQDNNonTCPPorts(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want []config.FQDNRulePorts
	}{
		"FQDN UDP port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
			})},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, Ports: []config.ResolvedOpenPort{{Port: 443, Protocol: "UDP"}}},
			},
		},
		"FQDN ANY port expands to udp": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			})},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, Ports: []config.ResolvedOpenPort{
					{Port: 443, Protocol: "UDP"},
				}},
			},
		},
		"FQDN TCP-only returns nil": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
			})},
		},
		"CIDR rule with UDP returns nil": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDRSet: []config.CIDRRule{{CIDR: "8.8.8.0/24"}},
				ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "53", Protocol: "UDP"}}}},
			})},
		},
		"unrestricted returns nil": {
			cfg: &config.Config{},
		},
		"two FQDN rules get separate indices": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "a.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "b.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "UDP"}}}},
				},
			)},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, Ports: []config.ResolvedOpenPort{{Port: 443, Protocol: "UDP"}}},
				{RuleIndex: 1, EgressIndex: 1, Ports: []config.ResolvedOpenPort{
					{Port: 8080, Protocol: "UDP", EgressIndex: 1},
				}},
			},
		},
		"egress index counts rules without non-TCP ports": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "b.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "UDP"}}}},
				},
			)},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, EgressIndex: 1, Ports: []config.ResolvedOpenPort{
					{Port: 8080, Protocol: "UDP", EgressIndex: 1},
				}},
			},
		},
		// An entry with serverNames allows only TLS over TCP, so its
		// port without a protocol does not expand to UDP.
		"serverNames port without a protocol returns nil": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "443"}},
					ServerNames: []string{"allowed.example.com"},
				}},
			})},
		},
		"serverNames port range without a protocol returns nil": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "8000", EndPort: 8010}},
					ServerNames: []string{"allowed.example.com"},
				}},
			})},
		},
		"serverNames port beside a UDP entry of the same rule": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "443"}, {Port: "8443"}},
						ServerNames: []string{"allowed.example.com"},
					},
					{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}},
				},
			})},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, Ports: []config.ResolvedOpenPort{{Port: 443, Protocol: "UDP"}}},
			},
		},
		"serverNames port beside the same port without serverNames": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "443"}},
						ServerNames: []string{"allowed.example.com"},
					},
					{Ports: []config.Port{{Port: "443"}}},
				},
			})},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, Ports: []config.ResolvedOpenPort{{Port: 443, Protocol: "UDP"}}},
			},
		},
		// The rule with serverNames does not get an ipset pair, so
		// the rule after it has the first pair.
		"rule index skips a rule with serverNames on each port": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "a.example.com"}},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "443"}},
						ServerNames: []string{"allowed.example.com"},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "b.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
				},
			)},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, EgressIndex: 1, Ports: []config.ResolvedOpenPort{
					{Port: 8080, Protocol: "UDP", EgressIndex: 1},
				}},
			},
		},
		// An entry with HTTP rules allows only HTTP requests over TCP,
		// so its port without a protocol does not expand to UDP.
		"HTTP port without a protocol returns nil": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
				}},
			})},
		},
		"HTTP port with TCP returns nil": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443", Protocol: "TCP"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
				}},
			})},
		},
		"HTTP port range without a protocol returns nil": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "8000", EndPort: 8010}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
				}},
			})},
		},
		// An entry with an empty list of HTTP rules has no HTTP
		// rules, so its port without a protocol stands for ANY.
		"port without a protocol beside an empty HTTP list": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}},
					Rules: &config.L7Rules{},
				}},
			})},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, Ports: []config.ResolvedOpenPort{{Port: 443, Protocol: "UDP"}}},
			},
		},
		"HTTP port beside a UDP entry of the same rule": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports: []config.Port{{Port: "443"}, {Port: "8443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					},
					{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}},
				},
			})},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, Ports: []config.ResolvedOpenPort{{Port: 443, Protocol: "UDP"}}},
			},
		},
		"HTTP port beside the same port without HTTP rules": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					},
					{Ports: []config.Port{{Port: "443"}}},
				},
			})},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, Ports: []config.ResolvedOpenPort{{Port: 443, Protocol: "UDP"}}},
			},
		},
		// The rule with HTTP rules does not get an ipset pair, so the
		// rule after it has the first pair.
		"rule index skips a rule with HTTP rules on each port": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "a.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "b.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
				},
			)},
			want: []config.FQDNRulePorts{
				{RuleIndex: 0, EgressIndex: 1, Ports: []config.ResolvedOpenPort{
					{Port: 8080, Protocol: "UDP", EgressIndex: 1},
				}},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := tt.cfg.ResolveFQDNNonTCPPorts(t.Context())
			assert.Equal(t, len(got) > 0, tt.cfg.HasFQDNNonTCPPorts(t.Context()))

			if tt.want == nil {
				assert.Empty(t, got)
			} else {
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func TestResolvePorts(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want []int
	}{
		"explicit ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "80"},
						{Port: "443"},
						{Port: "8080"},
					}}},
				}),
			},
			want: []int{80, 443, 8080},
		},
		"FQDN with explicit ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				}),
			},
			want: []int{80, 443},
		},
		"nil egress returns nil": {
			cfg: &config.Config{},
		},
		"empty egress returns nil": {
			cfg: &config.Config{Egress: egressRules()},
		},
		"deduplication": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "a.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "b.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			want: []int{443},
		},
		"toCIDR-only rule excluded from ports": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToCIDR:  []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			want: []int{443},
		},
		"CIDR-only rule excluded from ports": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
						ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			want: []int{443},
		},
		"empty rule returns nil ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{}),
			},
		},
		"CIDR-only rule returns nil": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
				}),
			},
		},
		"UDP-only port excluded": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "443", Protocol: "TCP"},
						{Port: "5353", Protocol: "UDP"},
					}}},
				}),
			},
			want: []int{443},
		},
		"ANY protocol port included": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "8080", Protocol: "ANY"},
					}}},
				}),
			},
			want: []int{8080},
		},
		"separate FQDN and CIDR rules contribute FQDN ports": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
					config.EgressRule{
						ToCIDR:  []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			want: []int{443},
		},
		"open-port range excluded from Envoy listeners": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToPorts: []config.PortRule{
							{Ports: []config.Port{{Port: "8000", EndPort: 9000, Protocol: "TCP"}}},
						},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			want: []int{443},
		},
		"open-port single port included in Envoy listeners": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			want: []int{443, 8080},
		},
		"port 0 does not appear in resolved ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				}),
			},
		},
		"FQDN endPort expands range": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "8000", EndPort: 8003},
					}}},
				}),
			},
			want: []int{8000, 8001, 8002, 8003},
		},
		"FQDN endPort mixed with single port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "443"},
						{Port: "8000", EndPort: 8002},
					}}},
				}),
			},
			want: []int{443, 8000, 8001, 8002},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.cfg.ResolvePorts(t.Context()))
		})
	}
}

func TestExtraPorts(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want []int
	}{
		"extra ports present": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "80"}, {Port: "443"}, {Port: "8080"}, {Port: "9090"},
					}}},
				}),
			},
			want: []int{8080, 9090},
		},
		"no extra ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "80"}, {Port: "443"},
					}}},
				}),
			},
		},
		"nil egress": {
			cfg: &config.Config{},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.cfg.ExtraPorts(t.Context()))
		})
	}
}

func TestResolveCIDRRules(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg      *config.Config
		wantIPv4 []config.ResolvedCIDR
		wantIPv6 []config.ResolvedCIDR
		validate bool
	}{
		"mixed IPv4 and IPv6": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{
						{CIDR: "0.0.0.0/0", Except: []string{"10.0.0.0/8", "172.16.0.0/12"}},
						{CIDR: "::/0", Except: []string{"fc00::/7"}},
					},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "0.0.0.0/0", Except: []string{"10.0.0.0/8", "172.16.0.0/12"}},
			},
			wantIPv6: []config.ResolvedCIDR{
				{CIDR: "::/0", Except: []string{"fc00::/7"}},
			},
		},
		"no CIDR rules": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"port-scoped CIDR": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "8.8.8.0/24"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "8.8.8.0/24", Ports: []config.ResolvedPortProto{
					{Port: 80, Protocol: "TCP"},
					{Port: 80, Protocol: "UDP"},
					{Port: 443, Protocol: "TCP"},
					{Port: 443, Protocol: "UDP"},
				}},
			},
		},
		"empty Ports list means any port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "8.8.8.0/24"}},
					ToPorts: []config.PortRule{{Rules: &config.L7Rules{
						HTTP: []config.HTTPRule{{Path: "/v1/"}},
					}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "8.8.8.0/24"},
			},
		},
		"no toPorts means any port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "8.8.8.0/24"}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "8.8.8.0/24"},
			},
		},
		"multiple rules with different ports": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToCIDRSet: []config.CIDRRule{{CIDR: "8.8.8.0/24"}},
						ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "53"}}}},
					},
					config.EgressRule{
						ToCIDRSet: []config.CIDRRule{{CIDR: "1.1.1.0/24"}},
						ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "8.8.8.0/24", Ports: []config.ResolvedPortProto{
					{Port: 53, Protocol: "TCP"},
					{Port: 53, Protocol: "UDP"},
				}, RuleIndex: 0},
				{CIDR: "1.1.1.0/24", Ports: []config.ResolvedPortProto{
					{Port: 443, Protocol: "TCP"},
					{Port: 443, Protocol: "UDP"},
				}, RuleIndex: 1},
			},
		},
		"toCIDR without except": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"8.8.8.0/24"},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "8.8.8.0/24"},
			},
		},
		"toCIDR and toCIDRSet in same rule share RuleIndex": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR:    []string{"10.0.0.0/8"},
					ToCIDRSet: []config.CIDRRule{{CIDR: "192.168.0.0/16", Except: []string{"192.168.1.0/24"}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", RuleIndex: 0},
				{CIDR: "192.168.0.0/16", Except: []string{"192.168.1.0/24"}, RuleIndex: 0},
			},
		},
		"toCIDR and toCIDRSet in separate rules": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{ToCIDR: []string{"1.1.1.0/24"}},
					config.EgressRule{
						ToCIDRSet: []config.CIDRRule{{CIDR: "8.8.8.0/24", Except: []string{"8.8.8.8/32"}}},
					},
				),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "1.1.1.0/24", RuleIndex: 0},
				{CIDR: "8.8.8.0/24", Except: []string{"8.8.8.8/32"}, RuleIndex: 1},
			},
		},
		"UDP port-scoped CIDR": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "8.8.8.0/24"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "53", Protocol: "UDP"}}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "8.8.8.0/24", Ports: []config.ResolvedPortProto{{Port: 53, Protocol: "UDP"}}},
			},
		},
		"ANY protocol CIDR": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "8.8.8.0/24"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "53", Protocol: "ANY"}}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "8.8.8.0/24", Ports: []config.ResolvedPortProto{
					{Port: 53, Protocol: "TCP"},
					{Port: 53, Protocol: "UDP"},
				}},
			},
		},
		"port range propagated": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "8.8.8.0/24"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "8000", EndPort: 9000}}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "8.8.8.0/24", Ports: []config.ResolvedPortProto{
					{Port: 8000, EndPort: 9000, Protocol: "TCP"},
					{Port: 8000, EndPort: 9000, Protocol: "UDP"},
				}},
			},
		},
		// IPv4-mapped IPv6 CIDRs (e.g. ::ffff:10.0.0.0/104) are
		// silently normalized to their IPv4 equivalents during
		// validation, matching Cilium's Unmap() behavior.
		"separate FQDN and CIDR rules contribute CIDRs": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
					config.EgressRule{
						ToCIDR:  []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
				),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", Ports: []config.ResolvedPortProto{
					{Port: 443, Protocol: "TCP"},
					{Port: 443, Protocol: "UDP"},
				}, RuleIndex: 1},
			},
		},
		"port 0 without a protocol allows every TCP and UDP port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "TCP"},
					{Port: 0, Protocol: "UDP"},
				}},
			},
		},
		"port 0 with ANY allows every TCP and UDP port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR:  []string{"10.0.0.0/8", "fd00::/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "ANY"}}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "TCP"},
					{Port: 0, Protocol: "UDP"},
				}},
			},
			wantIPv6: []config.ResolvedCIDR{
				{CIDR: "fd00::/8", Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "TCP"},
					{Port: 0, Protocol: "UDP"},
				}},
			},
		},
		"port 0 with TCP allows only TCP": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "TCP"},
				}},
			},
		},
		"port 0 with UDP allows only UDP": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "UDP"},
				}},
			},
		},
		"port 0 keeps the ports beside it": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{
							{Port: "53", Protocol: "UDP"},
							{Port: "0", Protocol: "TCP"},
						}},
						{Ports: []config.Port{{Port: "8000", EndPort: 8080, Protocol: "UDP"}}},
					},
				}),
			},
			validate: true,
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "TCP"},
					{Port: 53, Protocol: "UDP"},
					{Port: 8000, EndPort: 8080, Protocol: "UDP"},
				}},
			},
		},
		"port 0 in two entries resolves one time for each protocol": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}},
						{Ports: []config.Port{{Port: "0"}}},
					},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "TCP"},
					{Port: 0, Protocol: "UDP"},
				}},
			},
		},
		"port 0 ignores its endPort": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", EndPort: 443, Protocol: "TCP"}}}},
				}),
			},
			validate: true,
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "TCP"},
				}},
			},
		},
		"port 0 beside an entry without ports allows every protocol": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}},
						{},
					},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8"},
			},
		},
		"ANY expands to TCP UDP": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "8.8.8.0/24"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "53"}}}},
				}),
			},
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "8.8.8.0/24", Ports: []config.ResolvedPortProto{
					{Port: 53, Protocol: "TCP"},
					{Port: 53, Protocol: "UDP"},
				}},
			},
		},
		"bare IPv4 toCIDR normalizes to /32": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"8.8.8.8"},
				}),
			},
			validate: true,
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "8.8.8.8/32"},
			},
		},
		"bare IPv6 toCIDR normalizes to /128": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"fd00::1"},
				}),
			},
			validate: true,
			wantIPv6: []config.ResolvedCIDR{
				{CIDR: "fd00::1/128"},
			},
		},
		"ICMP rule scoped to toCIDR is skipped": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"203.0.113.0/24", "2001:db8::/32"},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}},
					}},
				}),
			},
			validate: true,
		},
		"ICMP rule scoped to toCIDRSet is skipped": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToCIDRSet: []config.CIDRRule{{CIDR: "203.0.113.0/24", Except: []string{"203.0.113.8/29"}}},
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}},
						}},
					},
					config.EgressRule{
						ToCIDR: []string{"198.51.100.0/24"},
					},
				),
			},
			validate: true,
			wantIPv4: []config.ResolvedCIDR{
				{CIDR: "198.51.100.0/24", RuleIndex: 1},
			},
		},
		"L7Ports holds the ports with HTTP rules": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{
						{
							Ports: []config.Port{{Port: "80", Protocol: "TCP"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						},
						{Ports: []config.Port{{Port: "8080", Protocol: "TCP"}}},
					},
				}),
			},
			validate: true,
			wantIPv4: []config.ResolvedCIDR{{
				CIDR: "10.0.0.0/8",
				Ports: []config.ResolvedPortProto{
					{Port: 80, Protocol: "TCP"},
					{Port: 8080, Protocol: "TCP"},
				},
				L7Ports: map[int]bool{80: true},
			}},
		},
		"L7Ports leaves out a port that an entry without HTTP rules lists": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{
						{
							Ports: []config.Port{{Port: "80", Protocol: "TCP"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						},
						{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}},
					},
				}),
			},
			validate: true,
			wantIPv4: []config.ResolvedCIDR{{
				CIDR:  "10.0.0.0/8",
				Ports: []config.ResolvedPortProto{{Port: 80, Protocol: "TCP"}},
			}},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if tt.validate {
				require.NoError(t, tt.cfg.Validate(t.Context()))
			}

			ipv4, ipv6 := tt.cfg.ResolveCIDRRules(t.Context())
			assert.Equal(t, tt.wantIPv4, ipv4)
			assert.Equal(t, tt.wantIPv6, ipv6)
		})
	}
}

func TestCompileFQDNPatterns(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		match       map[string]bool
		noMatch     map[string]bool
		want        []string
		wantIndices []int
		cfg         config.Config
	}{
		"matchName exact": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}),
			},
			want:        []string{"api.example.com"},
			wantIndices: []int{0},
			match:       map[string]bool{"api.example.com.": true},
			noMatch:     map[string]bool{"evil.api.example.com.": true, "example.com.": true},
		},
		"single-star wildcard": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}),
			},
			want:        []string{"*.example.com"},
			wantIndices: []int{0},
			match:       map[string]bool{"sub.example.com.": true},
			noMatch:     map[string]bool{"a.b.example.com.": true, "example.com.": true},
		},
		"double-star wildcard": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "**.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}),
			},
			want:        []string{"**.example.com"},
			wantIndices: []int{0},
			match:       map[string]bool{"sub.example.com.": true, "a.b.example.com.": true},
			noMatch:     map[string]bool{"example.com.": true},
		},
		"bare wildcard": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}),
			},
			want:        []string{"*"},
			wantIndices: []int{0},
			match:       map[string]bool{"anything.com.": true, "a.b.c.": true, ".": true},
			noMatch:     map[string]bool{"": true},
		},
		"triple-star bare wildcard": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "***"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}),
			},
			want:        []string{"***"},
			wantIndices: []int{0},
			match:       map[string]bool{"anything.com.": true, ".": true},
		},
		"triple-star suffix wildcard": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "***.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}),
			},
			want:        []string{"***.example.com"},
			wantIndices: []int{0},
			match:       map[string]bool{"sub.example.com.": true, "a.b.example.com.": true},
			noMatch:     map[string]bool{"example.com.": true},
		},
		"mid-position double-star falls back to single-label": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "test.**.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}),
			},
			want:        []string{"test.**.example.com"},
			wantIndices: []int{0},
			match:       map[string]bool{"test.sub.example.com.": true},
			noMatch:     map[string]bool{"test.a.b.example.com.": true},
		},
		"excludes TCPForward hosts": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}),
				TCPForwards: []config.TCPForward{{Port: 22, Host: "git.example.com"}},
			},
			want:        []string{"api.example.com"},
			wantIndices: []int{0},
		},
		"same pattern in two rules produces two entries": {
			cfg: config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080", Protocol: "UDP"}}}},
					},
				),
			},
			want:        []string{"api.example.com", "api.example.com"},
			wantIndices: []int{0, 1},
		},
		"deduplicates within same rule": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{
						{MatchName: "api.example.com"},
						{MatchName: "api.example.com"},
					},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}}},
				}),
			},
			want:        []string{"api.example.com"},
			wantIndices: []int{0},
		},
		"skips TCP-only FQDN rules": {
			cfg: config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "tcp-only.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "udp.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "5353", Protocol: "UDP"}}}},
					},
				),
			},
			want:        []string{"udp.example.com"},
			wantIndices: []int{0},
		},
		// The port of an entry with serverNames stands for TCP, so
		// the rule does not get an ipset pair.
		"skips FQDN rules with serverNames on each port": {
			cfg: config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "sni.example.com"}},
						ToPorts: []config.PortRule{{
							Ports:       []config.Port{{Port: "443"}},
							ServerNames: []string{"allowed.example.com"},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "udp.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "5353"}}}},
					},
				),
			},
			want:        []string{"udp.example.com"},
			wantIndices: []int{0},
		},
		"keeps an FQDN rule with a UDP entry beside serverNames": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "both.example.com"}},
					ToPorts: []config.PortRule{
						{
							Ports:       []config.Port{{Port: "443"}},
							ServerNames: []string{"allowed.example.com"},
						},
						{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}},
					},
				}),
			},
			want:        []string{"both.example.com"},
			wantIndices: []int{0},
		},
		// The port of an entry with HTTP rules stands for TCP, so the
		// rule does not get an ipset pair.
		"skips FQDN rules with HTTP rules on each port": {
			cfg: config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "http.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "udp.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "5353"}}}},
					},
				),
			},
			want:        []string{"udp.example.com"},
			wantIndices: []int{0},
		},
		"keeps an FQDN rule with a UDP entry beside HTTP rules": {
			cfg: config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "both.example.com"}},
					ToPorts: []config.PortRule{
						{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						},
						{Ports: []config.Port{{Port: "443", Protocol: "UDP"}}},
					},
				}),
			},
			want:        []string{"both.example.com"},
			wantIndices: []int{0},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			patterns := tt.cfg.CompileFQDNPatterns()

			var originals []string

			var indices []int

			for _, p := range patterns {
				originals = append(originals, p.Original)
				indices = append(indices, p.RuleIndex)
			}

			assert.Equal(t, tt.want, originals)

			if tt.wantIndices != nil {
				assert.Equal(t, tt.wantIndices, indices)
			}

			for qname := range tt.match {
				matched := false

				for _, p := range patterns {
					if p.Regex.MatchString(qname) {
						matched = true

						break
					}
				}

				assert.True(t, matched, "expected %q to match", qname)
			}

			for qname := range tt.noMatch {
				matched := false

				for _, p := range patterns {
					if p.Regex.MatchString(qname) {
						matched = true

						break
					}
				}

				assert.False(t, matched, "expected %q not to match", qname)
			}
		})
	}
}

// TestResolveCIDRRulesWithServerNames checks that the ports of a
// resolved CIDR come only from the toPorts entries without
// serverNames.
func TestResolveCIDRRulesWithServerNames(t *testing.T) {
	t.Parallel()

	// The subtests run in parallel, and the validation normalizes a
	// policy in place, so each case gets an entry of its own.
	sni := func() config.PortRule {
		return config.PortRule{
			Ports:       []config.Port{{Port: "443", Protocol: "TCP"}},
			ServerNames: []string{"api.internal.example.com"},
		}
	}

	tests := map[string]struct {
		toPorts []config.PortRule
		want    []config.ResolvedCIDR
	}{
		"entry with serverNames alone": {
			toPorts: []config.PortRule{sni()},
		},
		"entry with serverNames and without ports": {
			toPorts: []config.PortRule{{ServerNames: []string{"api.internal.example.com"}}},
		},
		"entry for another port": {
			toPorts: []config.PortRule{sni(), {Ports: []config.Port{{Port: "22", Protocol: "TCP"}}}},
			want: []config.ResolvedCIDR{{
				CIDR:  "10.0.0.0/8",
				Ports: []config.ResolvedPortProto{{Port: 22, Protocol: "TCP"}},
			}},
		},
		"entry without serverNames for the same port": {
			toPorts: []config.PortRule{sni(), {Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
			want: []config.ResolvedCIDR{{
				CIDR:  "10.0.0.0/8",
				Ports: []config.ResolvedPortProto{{Port: 443, Protocol: "TCP"}},
			}},
		},
		"entry without serverNames and without ports": {
			toPorts: []config.PortRule{sni(), {}},
			want:    []config.ResolvedCIDR{{CIDR: "10.0.0.0/8"}},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: tt.toPorts,
				}),
			}
			require.NoError(t, cfg.Validate(t.Context()))

			v4, v6 := cfg.ResolveCIDRRules(t.Context())
			assert.Equal(t, tt.want, v4)
			assert.Empty(t, v6)
		})
	}
}

// TestResolveCIDRRulesWithHTTPRules checks the protocols of the ports
// of a resolved CIDR whose rule has a toPorts entry with HTTP rules.
// Such an entry allows only HTTP requests over TCP, so its port
// without a protocol resolves to TCP alone.
func TestResolveCIDRRulesWithHTTPRules(t *testing.T) {
	t.Parallel()

	// The subtests run in parallel, and the validation normalizes a
	// policy in place, so each case gets an entry of its own.
	http := func(ports ...config.Port) config.PortRule {
		return config.PortRule{
			Ports: ports,
			Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
		}
	}

	plain := func(ports ...config.Port) config.PortRule {
		return config.PortRule{Ports: ports}
	}

	tcp80 := config.ResolvedPortProto{Port: 80, Protocol: "TCP"}
	udp80 := config.ResolvedPortProto{Port: 80, Protocol: "UDP"}

	tests := map[string]struct {
		l7Ports map[int]bool
		toPorts []config.PortRule
		want    []config.ResolvedPortProto
	}{
		"port without a protocol": {
			toPorts: []config.PortRule{http(config.Port{Port: "80"})},
			want:    []config.ResolvedPortProto{tcp80},
			l7Ports: map[int]bool{80: true},
		},
		"port with TCP": {
			toPorts: []config.PortRule{http(config.Port{Port: "80", Protocol: "TCP"})},
			want:    []config.ResolvedPortProto{tcp80},
			l7Ports: map[int]bool{80: true},
		},
		// The entry without HTTP rules allows every TCP connection
		// to the port, so the rule does not apply HTTP rules there.
		// No entry names UDP.
		"beside the same port with TCP": {
			toPorts: []config.PortRule{
				http(config.Port{Port: "80"}),
				plain(config.Port{Port: "80", Protocol: "TCP"}),
			},
			want: []config.ResolvedPortProto{tcp80},
		},
		"after the same port with TCP": {
			toPorts: []config.PortRule{
				plain(config.Port{Port: "80", Protocol: "TCP"}),
				http(config.Port{Port: "80"}),
			},
			want: []config.ResolvedPortProto{tcp80},
		},
		// The entry without HTTP rules lists the port without a
		// protocol, which stands for TCP and UDP there.
		"beside the same port without a protocol": {
			toPorts: []config.PortRule{
				http(config.Port{Port: "80"}),
				plain(config.Port{Port: "80"}),
			},
			want: []config.ResolvedPortProto{tcp80, udp80},
		},
		"beside the same port with UDP": {
			toPorts: []config.PortRule{
				http(config.Port{Port: "80"}),
				plain(config.Port{Port: "80", Protocol: "UDP"}),
			},
			want:    []config.ResolvedPortProto{tcp80, udp80},
			l7Ports: map[int]bool{80: true},
		},
		"beside another port without a protocol": {
			toPorts: []config.PortRule{
				http(config.Port{Port: "80"}),
				plain(config.Port{Port: "8080"}),
			},
			want: []config.ResolvedPortProto{
				tcp80,
				{Port: 8080, Protocol: "TCP"},
				{Port: 8080, Protocol: "UDP"},
			},
			l7Ports: map[int]bool{80: true},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR:  []string{"10.1.2.0/24", "2001:db8::/32"},
					ToPorts: tt.toPorts,
				}),
			}
			require.NoError(t, cfg.Validate(t.Context()))

			v4, v6 := cfg.ResolveCIDRRules(t.Context())
			assert.Equal(t, []config.ResolvedCIDR{{
				CIDR: "10.1.2.0/24", Ports: tt.want, L7Ports: tt.l7Ports,
			}}, v4)
			assert.Equal(t, []config.ResolvedCIDR{{
				CIDR: "2001:db8::/32", Ports: tt.want, L7Ports: tt.l7Ports,
			}}, v6)
		})
	}
}

func TestResolveDenyCIDRRules(t *testing.T) {
	t.Parallel()

	denyRules := func(rules ...config.EgressDenyRule) *[]config.EgressDenyRule {
		return &rules
	}

	// Validate normalizes the fields in place, so each case gets its
	// own slice.
	echo := func() []config.ICMPRule {
		return []config.ICMPRule{{
			Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}},
		}}
	}

	tests := map[string]struct {
		cfg *config.Config
		// validate runs Validate first, which expands toEntities
		// into CIDRs.
		validate bool
		wantV4   []config.ResolvedCIDR
		wantV6   []config.ResolvedCIDR
	}{
		"nil egressDeny": {
			cfg: &config.Config{},
		},
		"ICMP rule scoped to toCIDR is skipped": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR: []string{"203.0.113.0/24", "2001:db8::/32"},
					ICMPs:  echo(),
				}),
			},
			validate: true,
		},
		"ICMP rule scoped to toCIDRSet is skipped": {
			cfg: &config.Config{
				EgressDeny: denyRules(
					config.EgressDenyRule{
						ToCIDRSet: []config.CIDRRule{{CIDR: "203.0.113.0/24", Except: []string{"203.0.113.8/29"}}},
						ICMPs:     echo(),
					},
					config.EgressDenyRule{
						ToCIDR: []string{"198.51.100.0/24"},
					},
				),
			},
			validate: true,
			wantV4: []config.ResolvedCIDR{
				{CIDR: "198.51.100.0/24", RuleIndex: 1},
			},
		},
		"ICMP rule scoped to toEntities is skipped": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToEntities: []string{"world"},
					ICMPs:      echo(),
				}),
			},
			validate: true,
		},
		"deny CIDR v4": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR: []string{"10.0.0.0/8"},
				}),
			},
			wantV4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", RuleIndex: 0},
			},
		},
		"deny CIDR v6": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR: []string{"fd00::/8"},
				}),
			},
			wantV6: []config.ResolvedCIDR{
				{CIDR: "fd00::/8", RuleIndex: 0},
			},
		},
		"deny CIDR with ports": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
				}),
			},
			wantV4: []config.ResolvedCIDR{
				{
					CIDR:      "10.0.0.0/8",
					RuleIndex: 0,
					Ports: []config.ResolvedPortProto{
						{Port: 443, Protocol: "TCP"},
					},
				},
			},
		},
		"deny CIDR with a toPorts entry without ports denies every protocol": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{}},
				}),
			},
			wantV4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", RuleIndex: 0},
			},
		},
		"deny CIDR with port 0 for TCP denies only TCP": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR:  []string{"10.0.0.0/8", "fd00::/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}},
				}),
			},
			wantV4: []config.ResolvedCIDR{{
				CIDR:  "10.0.0.0/8",
				Ports: []config.ResolvedPortProto{{Port: 0, Protocol: "TCP"}},
			}},
			wantV6: []config.ResolvedCIDR{{
				CIDR:  "fd00::/8",
				Ports: []config.ResolvedPortProto{{Port: 0, Protocol: "TCP"}},
			}},
		},
		"deny CIDR with port 0 for UDP denies only UDP": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
				}),
			},
			wantV4: []config.ResolvedCIDR{{
				CIDR:  "10.0.0.0/8",
				Ports: []config.ResolvedPortProto{{Port: 0, Protocol: "UDP"}},
			}},
		},
		"deny CIDR with port 0 for ANY denies TCP and UDP": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "ANY"}}}},
				}),
			},
			wantV4: []config.ResolvedCIDR{{
				CIDR: "10.0.0.0/8",
				Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "TCP"},
					{Port: 0, Protocol: "UDP"},
				},
			}},
		},
		"deny CIDR with port 0 without a protocol denies TCP and UDP": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				}),
			},
			wantV4: []config.ResolvedCIDR{{
				CIDR: "10.0.0.0/8",
				Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "TCP"},
					{Port: 0, Protocol: "UDP"},
				},
			}},
		},
		"deny CIDR with port 0 keeps the ports beside it": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "53", Protocol: "UDP"},
						{Port: "0", Protocol: "TCP"},
					}}},
				}),
			},
			wantV4: []config.ResolvedCIDR{{
				CIDR: "10.0.0.0/8",
				Ports: []config.ResolvedPortProto{
					{Port: 0, Protocol: "TCP"},
					{Port: 53, Protocol: "UDP"},
				},
			}},
		},
		"deny CIDR with port 0 beside an entry without ports denies every protocol": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}},
						{},
					},
				}),
			},
			wantV4: []config.ResolvedCIDR{
				{CIDR: "10.0.0.0/8", RuleIndex: 0},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if tt.validate {
				require.NoError(t, tt.cfg.Validate(t.Context()))
			}

			v4, v6 := tt.cfg.ResolveDenyCIDRRules(t.Context())
			assert.Equal(t, tt.wantV4, v4)
			assert.Equal(t, tt.wantV6, v6)
		})
	}
}

func TestResolveDenyPortOnlyRules(t *testing.T) {
	t.Parallel()

	denyRules := func(rules ...config.EgressDenyRule) *[]config.EgressDenyRule {
		return &rules
	}

	denyPort := func(port int, protocol string, denyIndex int) config.ResolvedDenyPort {
		return config.ResolvedDenyPort{
			ResolvedPortProto: config.ResolvedPortProto{Port: port, Protocol: protocol},
			DenyIndex:         denyIndex,
		}
	}

	tests := map[string]struct {
		cfg  *config.Config
		want []config.ResolvedDenyPort
	}{
		"nil egressDeny": {
			cfg: &config.Config{},
		},
		"port-only deny rule": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "6379", Protocol: "TCP"}}}},
				}),
			},
			want: []config.ResolvedDenyPort{
				denyPort(6379, "TCP", 0),
			},
		},
		"CIDR+port deny rule not included": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
				}),
			},
		},
		"port-only with ANY expands": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "53"}}}},
				}),
			},
			want: []config.ResolvedDenyPort{
				denyPort(53, "TCP", 0),
				denyPort(53, "UDP", 0),
			},
		},
		"empty ports list means wildcard": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToPorts: []config.PortRule{{}},
				}),
			},
			want: []config.ResolvedDenyPort{
				{},
			},
		},
		"port 0 for TCP denies only TCP": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}},
				}),
			},
			want: []config.ResolvedDenyPort{
				denyPort(0, "TCP", 0),
			},
		},
		"port 0 for UDP denies only UDP": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
				}),
			},
			want: []config.ResolvedDenyPort{
				denyPort(0, "UDP", 0),
			},
		},
		"port 0 for ANY denies TCP and UDP": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "ANY"}}}},
				}),
			},
			want: []config.ResolvedDenyPort{
				denyPort(0, "TCP", 0),
				denyPort(0, "UDP", 0),
			},
		},
		"port 0 without a protocol denies TCP and UDP": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				}),
			},
			want: []config.ResolvedDenyPort{
				denyPort(0, "TCP", 0),
				denyPort(0, "UDP", 0),
			},
		},
		"port 0 keeps the ports beside it": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "53", Protocol: "UDP"},
						{Port: "0", Protocol: "TCP"},
					}}},
				}),
			},
			want: []config.ResolvedDenyPort{
				denyPort(0, "TCP", 0),
				denyPort(53, "UDP", 0),
			},
		},
		"port 0 beside an entry without ports denies every protocol": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}},
						{},
					},
				}),
			},
			want: []config.ResolvedDenyPort{
				{},
			},
		},
		"port 0 holds the index of the first rule that denies its protocol": {
			cfg: &config.Config{
				EgressDeny: denyRules(
					// 0: denies every TCP port.
					config.EgressDenyRule{
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}},
					},
					// 1: denies every TCP port again, and every UDP
					// port for the first time.
					config.EgressDenyRule{
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
					},
					// 2: denies every port of every protocol.
					config.EgressDenyRule{ToPorts: []config.PortRule{{}}},
				),
			},
			want: []config.ResolvedDenyPort{
				{DenyIndex: 2},
				denyPort(0, "TCP", 0),
				denyPort(0, "UDP", 1),
			},
		},
		"each port holds the index of the first rule that denies it": {
			cfg: &config.Config{
				EgressDeny: denyRules(
					// 0: a CIDR rule, which resolves no port-only entry.
					config.EgressDenyRule{ToCIDR: []string{"10.0.0.0/8"}},
					// 1: an empty rule, which denies nothing.
					config.EgressDenyRule{},
					// 2: the first rule that denies UDP 9999.
					config.EgressDenyRule{
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "9999", Protocol: "UDP"}}}},
					},
					// 3: denies UDP 9999 again, and UDP 53 for the first time.
					config.EgressDenyRule{
						ToPorts: []config.PortRule{{Ports: []config.Port{
							{Port: "9999", Protocol: "UDP"},
							{Port: "53", Protocol: "UDP"},
						}}},
					},
					// 4: denies every port.
					config.EgressDenyRule{ToPorts: []config.PortRule{{}}},
				),
			},
			want: []config.ResolvedDenyPort{
				{DenyIndex: 4},
				denyPort(53, "UDP", 3),
				denyPort(9999, "UDP", 2),
			},
		},
		"empty deny rule is no-op": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{}),
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := tt.cfg.ResolveDenyPortOnlyRules(t.Context())
			if tt.want == nil {
				assert.Empty(t, got)
			} else {
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func TestResolveICMPRules(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want []config.ResolvedICMP
	}{
		"single IPv4 ICMP rule": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{Family: "IPv4", Type: 8, RuleIndex: 0},
			},
		},
		"mixed IPv4 and IPv6": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
							{Family: "IPv6", Type: "128"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{Family: "IPv4", Type: 8, RuleIndex: 0},
				{Family: "IPv6", Type: 128, RuleIndex: 0},
			},
		},
		"multiple rules": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{
								{Family: "IPv4", Type: "8"},
							},
						}},
					},
					config.EgressRule{
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{
								{Family: "IPv4", Type: "0"},
							},
						}},
					},
				),
			},
			want: []config.ResolvedICMP{
				{Family: "IPv4", Type: 8, RuleIndex: 0},
				{Family: "IPv4", Type: 0, RuleIndex: 1},
			},
		},
		"no ICMP rules": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
				}),
			},
			want: nil,
		},
		"nil egress": {
			cfg:  &config.Config{},
			want: nil,
		},
		"ICMP with toCIDR attaches CIDRs": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{
					Family:    "IPv4",
					Type:      8,
					RuleIndex: 0,
					CIDRs:     []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
				},
			},
		},
		"ICMP without L3 has nil CIDRs": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{Family: "IPv4", Type: 8, RuleIndex: 0},
			},
		},
		"ICMP filters CIDRs by address family": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8", "fd00::/64"},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
							{Family: "IPv6", Type: "128"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{
					Family:    "IPv4",
					Type:      8,
					RuleIndex: 0,
					CIDRs:     []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
				},
				{
					Family:    "IPv6",
					Type:      128,
					RuleIndex: 0,
					CIDRs:     []config.CIDRRule{{CIDR: "fd00::/64"}},
				},
			},
		},
		"ICMP field of a family without a CIDR resolves to no entry": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"2001:db8::/32"},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
						},
					}},
				}),
			},
			want: nil,
		},
		"ICMP field of a family without a CIDR set resolves to no entry": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv6", Type: "128"},
						},
					}},
				}),
			},
			want: nil,
		},
		"ICMP keeps the fields whose family has a CIDR": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToCIDR: []string{"2001:db8::/32"},
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{
								{Family: "IPv4", Type: "8"},
								{Family: "IPv6", Type: "128"},
							},
						}},
					},
					config.EgressRule{
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{
								{Family: "IPv4", Type: "0"},
							},
						}},
					},
				),
			},
			want: []config.ResolvedICMP{
				{
					Family:    "IPv6",
					Type:      128,
					RuleIndex: 0,
					CIDRs:     []config.CIDRRule{{CIDR: "2001:db8::/32"}},
				},
				{Family: "IPv4", Type: 0, RuleIndex: 1},
			},
		},
		"ICMP with toCIDRSet preserves except": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{
						{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}},
					},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{
					Family:    "IPv4",
					Type:      8,
					RuleIndex: 0,
					CIDRs: []config.CIDRRule{
						{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}},
					},
				},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := tt.cfg.ResolveICMPRules()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestResolveDenyICMPRules(t *testing.T) {
	t.Parallel()

	denyRules := func(rules ...config.EgressDenyRule) *[]config.EgressDenyRule {
		return &rules
	}

	tests := map[string]struct {
		cfg  *config.Config
		want []config.ResolvedICMP
	}{
		"deny ICMP rule": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{Family: "IPv4", Type: 8, RuleIndex: 0},
			},
		},
		"no deny rules": {
			cfg:  &config.Config{},
			want: nil,
		},
		"deny ICMP with toCIDR attaches CIDRs": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{
					Family:    "IPv4",
					Type:      8,
					RuleIndex: 0,
					CIDRs:     []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
				},
			},
		},
		"deny ICMP field of a family without a CIDR resolves to no entry": {
			cfg: &config.Config{
				EgressDeny: denyRules(config.EgressDenyRule{
					ToCIDR: []string{"2001:db8::/32"},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
							{Family: "IPv6", Type: "128"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{
					Family:    "IPv6",
					Type:      128,
					RuleIndex: 0,
					CIDRs:     []config.CIDRRule{{CIDR: "2001:db8::/32"}},
				},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := tt.cfg.ResolveDenyICMPRules()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestICMPFamilyMismatches(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml string
		want []config.ICMPFamilyMismatch
	}{
		"IPv6 field with an IPv4 CIDR": {
			yaml: `
egress:
  - toCIDR: ["10.0.0.0/8"]
    icmps:
      - fields:
          - type: 128
            family: IPv6
`,
			want: []config.ICMPFamilyMismatch{
				{Family: "IPv6", CIDRFamily: "IPv4", RuleIndex: 0},
			},
		},
		"field without a family with an IPv6 CIDR set": {
			yaml: `
egress:
  - toCIDRSet:
      - cidr: "2001:db8::/32"
    icmps:
      - fields:
          - type: EchoRequest
`,
			want: []config.ICMPFamilyMismatch{
				{Family: "IPv4", CIDRFamily: "IPv6", RuleIndex: 0},
			},
		},
		"every field of several icmps entries": {
			yaml: `
egress:
  - toCIDR: ["10.0.0.0/8", "192.168.0.0/16"]
    icmps:
      - fields:
          - type: EchoRequest
            family: IPv6
      - fields:
          - type: EchoReply
            family: IPv6
`,
			want: []config.ICMPFamilyMismatch{
				{Family: "IPv6", CIDRFamily: "IPv4", RuleIndex: 0},
			},
		},
		"entity of one family": {
			yaml: `
egress:
  - toEntities: [world-ipv4]
    icmps:
      - fields:
          - type: EchoRequest
            family: IPv6
`,
			want: []config.ICMPFamilyMismatch{
				{Family: "IPv6", CIDRFamily: "IPv4", RuleIndex: 0},
			},
		},
		"deny rule": {
			yaml: `
egress:
  - toCIDR: ["10.0.0.0/8"]
egressDeny:
  - toCIDR: ["10.1.0.0/16"]
  - toCIDR: ["2001:db8::/32"]
    icmps:
      - fields:
          - type: EchoRequest
            family: IPv4
`,
			want: []config.ICMPFamilyMismatch{
				{Family: "IPv4", CIDRFamily: "IPv6", RuleIndex: 1, Deny: true},
			},
		},
		"egress rules come before deny rules": {
			yaml: `
egress:
  - toCIDR: ["10.0.0.0/8"]
  - toCIDR: ["10.0.0.0/8"]
    icmps:
      - fields:
          - type: 128
            family: IPv6
egressDeny:
  - toCIDR: ["2001:db8::/32"]
    icmps:
      - fields:
          - type: EchoRequest
            family: IPv4
`,
			want: []config.ICMPFamilyMismatch{
				{Family: "IPv6", CIDRFamily: "IPv4", RuleIndex: 1},
				{Family: "IPv4", CIDRFamily: "IPv6", RuleIndex: 0, Deny: true},
			},
		},
		"one field has the family of a CIDR": {
			yaml: `
egress:
  - toCIDR: ["10.0.0.0/8"]
    icmps:
      - fields:
          - type: EchoRequest
            family: IPv4
          - type: EchoRequest
            family: IPv6
`,
		},
		"CIDRs of both families": {
			yaml: `
egress:
  - toCIDR: ["10.0.0.0/8", "2001:db8::/32"]
    icmps:
      - fields:
          - type: EchoRequest
            family: IPv6
`,
		},
		"rule without CIDRs": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: EchoRequest
            family: IPv6
`,
		},
		"rule scoped to FQDNs": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    icmps:
      - fields:
          - type: EchoRequest
            family: IPv6
`,
		},
		"icmps without fields": {
			yaml: `
egress:
  - toCIDR: ["10.0.0.0/8"]
    icmps:
      - {}
`,
		},
		"rule without icmps": {
			yaml: `
egress:
  - toCIDR: ["10.0.0.0/8"]
`,
		},
		"no rules": {
			yaml: `{}`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			require.NoError(t, err)

			got := cfg.ICMPFamilyMismatches()
			assert.Equal(t, tt.want, got)

			// A reported rule resolves to no firewall entry.
			for _, m := range got {
				resolved := cfg.ResolveICMPRules()
				if m.Deny {
					resolved = cfg.ResolveDenyICMPRules()
				}

				for _, r := range resolved {
					assert.NotEqual(t, m.RuleIndex, r.RuleIndex)
				}
			}
		})
	}
}

func TestResolveCatchAllFQDNRules(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want []config.CatchAllFQDNRule
	}{
		"no toPorts": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				}),
			},
			want: []config.CatchAllFQDNRule{{RuleIndex: 0, EgressIndex: 0, AllProtocols: true, TCP: true}},
		},
		"wildcard port 0": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				}),
			},
			want: []config.CatchAllFQDNRule{
				{Protocols: []string{"TCP", "UDP"}, RuleIndex: 0, EgressIndex: 0, TCP: true},
			},
		},
		"wildcard port 0 with TCP": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}}},
				}),
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		"wildcard port 0 with UDP": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
				}),
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"UDP"}, RuleIndex: 0, EgressIndex: 0}},
		},
		"wildcard port 0 with ANY": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "ANY"}}}},
				}),
			},
			want: []config.CatchAllFQDNRule{
				{Protocols: []string{"TCP", "UDP"}, RuleIndex: 0, EgressIndex: 0, TCP: true},
			},
		},
		"wildcard port 0 with UDP and with TCP in two entries": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}},
						{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{
				{Protocols: []string{"TCP", "UDP"}, RuleIndex: 0, EgressIndex: 0, TCP: true},
			},
		},
		"wildcard port 0 with TCP in two entries": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}},
						{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		// An entry without ports allows every protocol, so the rule
		// does not hold a list of protocols.
		"wildcard port 0 with TCP before a toPorts entry without ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}},
						{},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{{RuleIndex: 0, EgressIndex: 0, AllProtocols: true, TCP: true}},
		},
		"wildcard port 0 with UDP and with TCP": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "0", Protocol: "UDP"},
						{Port: "0", Protocol: "TCP"},
					}}},
				}),
			},
			want: []config.CatchAllFQDNRule{
				{Protocols: []string{"TCP", "UDP"}, RuleIndex: 0, EgressIndex: 0, TCP: true},
			},
		},
		// An entry with serverNames allows only TLS, so it does not
		// add a protocol. Port 0 without a protocol stands for every
		// TCP port there.
		"wildcard port 0 with serverNames": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "0"}},
						ServerNames: []string{"allowed.example.com"},
					}},
				}),
			},
			want: []config.CatchAllFQDNRule{
				{ServerNames: []string{"allowed.example.com"}, RuleIndex: 0, EgressIndex: 0},
			},
		},
		"wildcard port 0 with TCP and serverNames": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "0", Protocol: "TCP"}},
						ServerNames: []string{"allowed.example.com"},
					}},
				}),
			},
			want: []config.CatchAllFQDNRule{
				{ServerNames: []string{"allowed.example.com"}, RuleIndex: 0, EgressIndex: 0},
			},
		},
		"serverNames without ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{ServerNames: []string{"allowed.example.com"}}},
				}),
			},
			want: []config.CatchAllFQDNRule{
				{ServerNames: []string{"allowed.example.com"}, RuleIndex: 0, EgressIndex: 0},
			},
		},
		// The names of the entries come in sorted order, each name
		// one time.
		"serverNames in two entries": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{ServerNames: []string{"b.example.com", "a.example.com"}},
						{
							Ports:       []config.Port{{Port: "0", Protocol: "TCP"}},
							ServerNames: []string{"*.example.com", "a.example.com"},
						},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{{
				ServerNames: []string{"*.example.com", "a.example.com", "b.example.com"},
				RuleIndex:   0,
				EgressIndex: 0,
			}},
		},
		// The UDP entry does not allow TCP, so the server names
		// still restrict the TCP of the rule.
		"serverNames beside a wildcard port 0 with UDP": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{ServerNames: []string{"allowed.example.com"}},
						{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{{
				Protocols:   []string{"UDP"},
				ServerNames: []string{"allowed.example.com"},
				RuleIndex:   0,
				EgressIndex: 0,
			}},
		},
		"serverNames without ports before a port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{ServerNames: []string{"allowed.example.com"}},
						{Ports: []config.Port{{Port: "8080"}}},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{
				{ServerNames: []string{"allowed.example.com"}, RuleIndex: 0, EgressIndex: 0},
			},
		},
		// The entry without serverNames allows every TCP connection
		// to the domains, so the server names restrict nothing.
		"serverNames beside a wildcard port 0": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{
							Ports:       []config.Port{{Port: "0"}},
							ServerNames: []string{"allowed.example.com"},
						},
						{Ports: []config.Port{{Port: "0"}}},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{
				{Protocols: []string{"TCP", "UDP"}, RuleIndex: 0, EgressIndex: 0, TCP: true},
			},
		},
		"serverNames beside a toPorts entry without ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{ServerNames: []string{"allowed.example.com"}},
						{},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{{RuleIndex: 0, EgressIndex: 0, AllProtocols: true, TCP: true}},
		},
		"UDP rule before a rule without toPorts": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "udp.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					},
				),
			},
			want: []config.CatchAllFQDNRule{
				{Protocols: []string{"UDP"}, RuleIndex: 0, EgressIndex: 0},
				{RuleIndex: 1, EgressIndex: 1, AllProtocols: true, TCP: true},
			},
		},
		// The entries of toPorts are alternatives, so an entry
		// without ports opens every port after an entry with a port
		// too.
		"port before a toPorts entry without ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "9090"}}},
						{},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{{RuleIndex: 0, EgressIndex: 0, AllProtocols: true, TCP: true}},
		},
		"toPorts entry without ports before a port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{},
						{Ports: []config.Port{{Port: "9090"}}},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{{RuleIndex: 0, EgressIndex: 0, AllProtocols: true, TCP: true}},
		},
		// The ports of an entry are alternatives, so port 0 opens
		// every port of its protocol beside another port.
		"wildcard port 0 with TCP before a port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "0", Protocol: "TCP"},
						{Port: "8443", Protocol: "TCP"},
					}}},
				}),
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		"wildcard port 0 with TCP after a port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "8443", Protocol: "TCP"},
						{Port: "0", Protocol: "TCP"},
					}}},
				}),
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		"wildcard port 0 with TCP in an entry after a port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "8443", Protocol: "TCP"}}},
						{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		// The UDP port does not add TCP to the protocols that port 0
		// opens.
		"wildcard port 0 with TCP beside a UDP port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "5353", Protocol: "UDP"},
						{Port: "0", Protocol: "TCP"},
					}}},
				}),
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		"wildcard port 0 with UDP after a TCP port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "8443", Protocol: "TCP"},
						{Port: "0", Protocol: "UDP"},
					}}},
				}),
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"UDP"}, RuleIndex: 0, EgressIndex: 0}},
		},
		"port with serverNames before serverNames without ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{
							Ports:       []config.Port{{Port: "8443", Protocol: "TCP"}},
							ServerNames: []string{"port.example.com"},
						},
						{ServerNames: []string{"allowed.example.com"}},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{
				{ServerNames: []string{"allowed.example.com"}, RuleIndex: 0, EgressIndex: 0},
			},
		},
		// The entry without ports and without HTTP rules allows
		// every connection. So the HTTP rules of the other entry do
		// not keep the rule from every port.
		"port with HTTP rules before a toPorts entry without ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{
							Ports: []config.Port{{Port: "8080", Protocol: "TCP"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						},
						{},
					},
				}),
			},
			want: []config.CatchAllFQDNRule{{RuleIndex: 0, EgressIndex: 0, AllProtocols: true, TCP: true}},
		},
		"explicit ports not catch-all": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			want: nil,
		},
		"mixed catch-all and ported": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "other.com"}},
					},
				),
			},
			want: []config.CatchAllFQDNRule{
				{RuleIndex: 0, EgressIndex: 0, AllProtocols: true, TCP: true},
				{RuleIndex: 1, EgressIndex: 2, AllProtocols: true, TCP: true},
			},
		},
		"ICMP rule not catch-all": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "ping.example.com"}},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}},
					}},
				}),
			},
			want: nil,
		},
		"ICMP rule before a catch-all rule": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "ping.example.com"}},
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					},
				),
			},
			want: []config.CatchAllFQDNRule{{RuleIndex: 0, EgressIndex: 1, AllProtocols: true, TCP: true}},
		},
		"unrestricted returns nil": {
			cfg:  &config.Config{},
			want: nil,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NoError(t, tt.cfg.Validate(t.Context()))

			got := tt.cfg.ResolveCatchAllFQDNRules()
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestResolveCatchAllFQDNRulesIgnoreOrder checks that the order of
// the toPorts entries of a toFQDNs rule does not change the catch-all
// rule. The order of the ports of an entry does not change it either.
// Each order also gives the same patterns and the same ports of the
// other resolvers.
func TestResolveCatchAllFQDNRulesIgnoreOrder(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		toPorts []config.PortRule
		want    []config.CatchAllFQDNRule
	}{
		"port and entry without ports": {
			toPorts: []config.PortRule{
				{Ports: []config.Port{{Port: "9090"}}},
				{},
			},
			want: []config.CatchAllFQDNRule{{RuleIndex: 0, EgressIndex: 0, AllProtocols: true, TCP: true}},
		},
		"TCP port and entry without ports": {
			toPorts: []config.PortRule{
				{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}},
				{},
			},
			want: []config.CatchAllFQDNRule{{RuleIndex: 0, EgressIndex: 0, AllProtocols: true, TCP: true}},
		},
		"TCP port and wildcard port 0 with TCP in one entry": {
			toPorts: []config.PortRule{{Ports: []config.Port{
				{Port: "8443", Protocol: "TCP"},
				{Port: "0", Protocol: "TCP"},
			}}},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		"TCP port and wildcard port 0 with TCP in two entries": {
			toPorts: []config.PortRule{
				{Ports: []config.Port{{Port: "8443", Protocol: "TCP"}}},
				{Ports: []config.Port{{Port: "0", Protocol: "TCP"}}},
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		"UDP port and wildcard port 0 with TCP": {
			toPorts: []config.PortRule{{Ports: []config.Port{
				{Port: "5353", Protocol: "UDP"},
				{Port: "0", Protocol: "TCP"},
			}}},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		"ports and wildcard port 0 without a protocol": {
			toPorts: []config.PortRule{
				{Ports: []config.Port{{Port: "8443", Protocol: "TCP"}, {Port: "0"}}},
				{Ports: []config.Port{{Port: "5353", Protocol: "UDP"}}},
			},
			want: []config.CatchAllFQDNRule{
				{Protocols: []string{"TCP", "UDP"}, RuleIndex: 0, EgressIndex: 0, TCP: true},
			},
		},
		"port with serverNames and serverNames without ports": {
			toPorts: []config.PortRule{
				{
					Ports:       []config.Port{{Port: "8443", Protocol: "TCP"}},
					ServerNames: []string{"port.example.com"},
				},
				{ServerNames: []string{"allowed.example.com"}},
			},
			want: []config.CatchAllFQDNRule{
				{ServerNames: []string{"allowed.example.com"}, RuleIndex: 0, EgressIndex: 0},
			},
		},
		"ports without wildcard port 0": {
			toPorts: []config.PortRule{
				{Ports: []config.Port{{Port: "443", Protocol: "TCP"}, {Port: "5353", Protocol: "UDP"}}},
				{Ports: []config.Port{{Port: "8443", Protocol: "TCP"}}},
			},
		},
	}

	// reversed returns the entries of toPorts in the opposite order.
	// With ports set, it also reverses the ports of each entry.
	reversed := func(toPorts []config.PortRule, entries, ports bool) []config.PortRule {
		out := slices.Clone(toPorts)
		if entries {
			slices.Reverse(out)
		}

		if ports {
			for i := range out {
				out[i].Ports = slices.Clone(out[i].Ports)
				slices.Reverse(out[i].Ports)
			}
		}

		return out
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			newConfig := func(toPorts []config.PortRule) *config.Config {
				cfg := &config.Config{
					Egress: egressRules(config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
						ToPorts: toPorts,
					}),
				}
				require.NoError(t, cfg.Validate(t.Context()))

				return cfg
			}

			first := newConfig(tt.toPorts)
			assert.Equal(t, tt.want, first.ResolveCatchAllFQDNRules())
			assert.Len(t, first.CompileCatchAllFQDNPatterns(), len(tt.want))

			for _, order := range []struct{ entries, ports bool }{
				{entries: true}, {ports: true}, {entries: true, ports: true},
			} {
				cfg := newConfig(reversed(tt.toPorts, order.entries, order.ports))

				assert.Equal(t, tt.want, cfg.ResolveCatchAllFQDNRules(),
					"entries reversed: %t, ports reversed: %t", order.entries, order.ports)
				assert.Len(t, cfg.CompileCatchAllFQDNPatterns(), len(tt.want))
				assert.Equal(t, first.ResolvePorts(t.Context()), cfg.ResolvePorts(t.Context()))
				assert.Equal(t, first.ResolveFQDNNonTCPPorts(t.Context()),
					cfg.ResolveFQDNNonTCPPorts(t.Context()))
			}
		})
	}
}

// TestResolveWildcardPortSpellings checks that every spelling of
// port 0 gives a rule the same meaning. [config.ResolvePort] reads
// "00" and "000" as port 0, so a rule with one of those spellings
// passes or fails validation as the rule with "0" does. Each resolver
// also returns the same result for it.
func TestResolveWildcardPortSpellings(t *testing.T) {
	t.Parallel()

	fqdn := func(toPorts ...config.PortRule) config.EgressRule {
		return config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: toPorts,
		}
	}

	tests := map[string]struct {
		rule func(port string) config.EgressRule
		err  error
		want []config.CatchAllFQDNRule
	}{
		"FQDN rule with TCP": {
			rule: func(port string) config.EgressRule {
				return fqdn(config.PortRule{Ports: []config.Port{{Port: port, Protocol: "TCP"}}})
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		"FQDN rule with UDP": {
			rule: func(port string) config.EgressRule {
				return fqdn(config.PortRule{Ports: []config.Port{{Port: port, Protocol: "UDP"}}})
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"UDP"}, RuleIndex: 0, EgressIndex: 0}},
		},
		"FQDN rule without a protocol beside other ports": {
			rule: func(port string) config.EgressRule {
				return fqdn(
					config.PortRule{Ports: []config.Port{{Port: "8443", Protocol: "TCP"}, {Port: port}}},
					config.PortRule{Ports: []config.Port{{Port: "5353", Protocol: "UDP"}}},
				)
			},
			want: []config.CatchAllFQDNRule{
				{Protocols: []string{"TCP", "UDP"}, RuleIndex: 0, EgressIndex: 0, TCP: true},
			},
		},
		"FQDN rule with serverNames": {
			rule: func(port string) config.EgressRule {
				return fqdn(config.PortRule{
					Ports:       []config.Port{{Port: port, Protocol: "TCP"}},
					ServerNames: []string{"allowed.example.com"},
				})
			},
			want: []config.CatchAllFQDNRule{
				{ServerNames: []string{"allowed.example.com"}, RuleIndex: 0, EgressIndex: 0},
			},
		},
		// Validation ignores the endPort of port 0, so the range
		// limit of a toFQDNs rule does not apply.
		"FQDN rule with endPort": {
			rule: func(port string) config.EgressRule {
				return fqdn(config.PortRule{Ports: []config.Port{{Port: port, EndPort: 500, Protocol: "TCP"}}})
			},
			want: []config.CatchAllFQDNRule{{Protocols: []string{"TCP"}, RuleIndex: 0, EgressIndex: 0, TCP: true}},
		},
		"FQDN rule with HTTP rules in another entry": {
			rule: func(port string) config.EgressRule {
				return fqdn(
					config.PortRule{
						Ports: []config.Port{{Port: "8080", Protocol: "TCP"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					},
					config.PortRule{Ports: []config.Port{{Port: port, Protocol: "TCP"}}},
				)
			},
			err: config.ErrFQDNWildcardPort,
		},
		"CIDR rule with TCP": {
			rule: func(port string) config.EgressRule {
				return config.EgressRule{
					ToCIDR:  []string{"192.0.2.0/24"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: port, Protocol: "TCP"}}}},
				}
			},
		},
		"rule without an L3 selector": {
			rule: func(port string) config.EgressRule {
				return config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: port, Protocol: "TCP"}}}},
				}
			},
		},
	}

	// resolve returns the results of the resolvers that read the
	// ports of a rule, by the name of each resolver.
	resolve := func(t *testing.T, cfg *config.Config) map[string]any {
		t.Helper()

		cidr4, cidr6 := cfg.ResolveCIDRRules(t.Context())

		return map[string]any{
			"ResolveCatchAllFQDNRules":       cfg.ResolveCatchAllFQDNRules(),
			"ResolveCatchAllFQDNServerNames": cfg.ResolveCatchAllFQDNServerNames(),
			"ResolvePorts":                   cfg.ResolvePorts(t.Context()),
			"ResolveFQDNNonTCPPorts":         cfg.ResolveFQDNNonTCPPorts(t.Context()),
			"ResolveCIDRRules IPv4":          cidr4,
			"ResolveCIDRRules IPv6":          cidr6,
			"ResolveOpenPortRules":           cfg.ResolveOpenPortRules(t.Context()),
			"OpensEveryTCPPort":              cfg.OpensEveryTCPPort(t.Context()),
		}
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var want map[string]any

			for _, port := range []string{"0", "00", "000"} {
				cfg := &config.Config{Egress: egressRules(tt.rule(port))}

				err := cfg.Validate(t.Context())
				if tt.err != nil {
					require.ErrorIs(t, err, tt.err, "port %q", port)

					continue
				}

				require.NoError(t, err, "port %q", port)

				got := resolve(t, cfg)
				assert.Equal(t, tt.want, got["ResolveCatchAllFQDNRules"], "port %q", port)

				if port == "0" {
					want = got

					continue
				}

				assert.Equal(t, want, got, "port %q", port)
			}
		})
	}
}

// TestResolveCatchAllFQDNServerNames checks the server names of the
// Envoy listener on [config.FQDNTLSPort]. They are the server names
// that the catch-all FQDN rules apply on every port. A rule that
// allows every TCP connection to its domains does not add a name.
// Neither does a rule that applies serverNames only on a port.
func TestResolveCatchAllFQDNServerNames(t *testing.T) {
	t.Parallel()

	fqdn := func(name string, toPorts ...config.PortRule) config.EgressRule {
		return config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: name}},
			ToPorts: toPorts,
		}
	}

	sni := func(port string, names ...string) config.PortRule {
		pr := config.PortRule{ServerNames: names}
		if port != "" {
			pr.Ports = []config.Port{{Port: port, Protocol: "TCP"}}
		}

		return pr
	}

	tests := map[string]struct {
		cfg  *config.Config
		want []string
	}{
		"serverNames without ports": {
			cfg:  &config.Config{Egress: egressRules(fqdn("example.com", sni("", "allowed.example.com")))},
			want: []string{"allowed.example.com"},
		},
		"serverNames on port 0": {
			cfg:  &config.Config{Egress: egressRules(fqdn("example.com", sni("0", "allowed.example.com")))},
			want: []string{"allowed.example.com"},
		},
		"two rules share a name": {
			cfg: &config.Config{Egress: egressRules(
				fqdn("b.example.com", sni("", "shared.example.com", "b.example.com")),
				fqdn("a.example.com", sni("0", "a.example.com", "shared.example.com")),
			)},
			want: []string{"a.example.com", "b.example.com", "shared.example.com"},
		},
		"serverNames on a port": {
			cfg: &config.Config{Egress: egressRules(fqdn("example.com", sni("443", "allowed.example.com")))},
		},
		"serverNames beside an entry without ports": {
			cfg: &config.Config{Egress: egressRules(
				fqdn("example.com", sni("", "allowed.example.com"), config.PortRule{}),
			)},
		},
		"rule without toPorts": {
			cfg: &config.Config{Egress: egressRules(fqdn("example.com"))},
		},
		"CIDR rule with serverNames on port 0": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToCIDR:  []string{"10.0.0.0/8"},
				ToPorts: []config.PortRule{sni("0", "allowed.example.com")},
			})},
		},
		"unrestricted": {
			cfg: &config.Config{},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NoError(t, tt.cfg.Validate(t.Context()))

			assert.Equal(t, tt.want, tt.cfg.ResolveCatchAllFQDNServerNames())
		})
	}
}

func TestCompileCatchAllFQDNPatterns(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{
					{MatchName: "example.com"},
					{MatchPattern: "*.test.com"},
				},
			},
		),
	}
	require.NoError(t, cfg.Validate(t.Context()))

	patterns := cfg.CompileCatchAllFQDNPatterns()
	require.Len(t, patterns, 2)
	assert.Equal(t, "example.com", patterns[0].Original)
	assert.Equal(t, 0, patterns[0].RuleIndex)
	assert.Equal(t, "*.test.com", patterns[1].Original)
	assert.Equal(t, 0, patterns[1].RuleIndex)

	// Verify regex matching.
	assert.True(t, patterns[0].Regex.MatchString("example.com."))
	assert.False(t, patterns[0].Regex.MatchString("sub.example.com."))
	assert.True(t, patterns[1].Regex.MatchString("foo.test.com."))
}

func TestCompileCatchAllFQDNPatterns_SkipsICMPRules(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "ping.example.com"}},
				ICMPs: []config.ICMPRule{{
					Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}},
				}},
			},
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			},
		),
	}
	require.NoError(t, cfg.Validate(t.Context()))

	// The pattern of the catch-all rule holds the rule index that
	// ResolveCatchAllFQDNRules gives the rule.
	patterns := cfg.CompileCatchAllFQDNPatterns()
	require.Len(t, patterns, 1)
	assert.Equal(t, "example.com", patterns[0].Original)
	assert.Equal(t, 0, patterns[0].RuleIndex)

	icmpPatterns := cfg.CompileICMPFQDNPatterns()
	require.Len(t, icmpPatterns, 1)
	assert.Equal(t, "ping.example.com", icmpPatterns[0].Original)
	assert.Equal(t, 0, icmpPatterns[0].RuleIndex)
}

func TestResolveICMPFQDNRules(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want []int
	}{
		"ICMP with toFQDNs": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
						},
					}},
				}),
			},
			want: []int{0},
		},
		"ICMP without toFQDNs": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
						},
					}},
				}),
			},
			want: nil,
		},
		"mixed ICMP+FQDN and ICMP-only": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{
								{Family: "IPv4", Type: "8"},
							},
						}},
					},
					config.EgressRule{
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{
								{Family: "IPv4", Type: "0"},
							},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "other.com"}},
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{
								{Family: "IPv6", Type: "128"},
							},
						}},
					},
				),
			},
			want: []int{0, 1},
		},
		"unrestricted returns nil": {
			cfg:  &config.Config{},
			want: nil,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NoError(t, tt.cfg.Validate(t.Context()))

			got := tt.cfg.ResolveICMPFQDNRules()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCompileICMPFQDNPatterns(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		Egress: egressRules(
			config.EgressRule{
				ToFQDNs: []config.FQDNSelector{
					{MatchName: "example.com"},
					{MatchPattern: "*.test.com"},
				},
				ICMPs: []config.ICMPRule{{
					Fields: []config.ICMPField{
						{Family: "IPv4", Type: "8"},
					},
				}},
			},
		),
	}
	require.NoError(t, cfg.Validate(t.Context()))

	patterns := cfg.CompileICMPFQDNPatterns()
	require.Len(t, patterns, 2)
	assert.Equal(t, "example.com", patterns[0].Original)
	assert.Equal(t, 0, patterns[0].RuleIndex)
	assert.Equal(t, "*.test.com", patterns[1].Original)
	assert.Equal(t, 0, patterns[1].RuleIndex)

	// Verify regex matching.
	assert.True(t, patterns[0].Regex.MatchString("example.com."))
	assert.False(t, patterns[0].Regex.MatchString("sub.example.com."))
	assert.True(t, patterns[1].Regex.MatchString("foo.test.com."))
}

func TestResolveICMPRules_FQDNFields(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  *config.Config
		want []config.ResolvedICMP
	}{
		"ICMP with toFQDNs sets UseFQDNSet": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
							{Family: "IPv6", Type: "128"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{
					Family:        "IPv4",
					Type:          8,
					RuleIndex:     0,
					UseFQDNSet:    true,
					FQDNRuleIndex: 0,
				},
				{
					Family:        "IPv6",
					Type:          128,
					RuleIndex:     0,
					UseFQDNSet:    true,
					FQDNRuleIndex: 0,
				},
			},
		},
		"ICMP without toFQDNs has UseFQDNSet false": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ICMPs: []config.ICMPRule{{
						Fields: []config.ICMPField{
							{Family: "IPv4", Type: "8"},
						},
					}},
				}),
			},
			want: []config.ResolvedICMP{
				{Family: "IPv4", Type: 8, RuleIndex: 0},
			},
		},
		"FQDNRuleIndex increments per qualifying rule": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "a.com"}},
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{
								{Family: "IPv4", Type: "8"},
							},
						}},
					},
					config.EgressRule{
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{
								{Family: "IPv4", Type: "0"},
							},
						}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "b.com"}},
						ICMPs: []config.ICMPRule{{
							Fields: []config.ICMPField{
								{Family: "IPv4", Type: "8"},
							},
						}},
					},
				),
			},
			want: []config.ResolvedICMP{
				{
					Family:        "IPv4",
					Type:          8,
					RuleIndex:     0,
					UseFQDNSet:    true,
					FQDNRuleIndex: 0,
				},
				{Family: "IPv4", Type: 0, RuleIndex: 1},
				{
					Family:        "IPv4",
					Type:          8,
					RuleIndex:     2,
					UseFQDNSet:    true,
					FQDNRuleIndex: 1,
				},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NoError(t, tt.cfg.Validate(t.Context()))

			got := tt.cfg.ResolveICMPRules()
			assert.Equal(t, tt.want, got)
		})
	}
}
