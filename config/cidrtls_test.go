package config_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
)

// tcpPort returns one toPorts entry that lists port for TCP.
func tcpPort(port string) config.PortRule {
	return config.PortRule{Ports: []config.Port{{Port: port, Protocol: config.ProtoTCP}}}
}

// sniPorts returns one toPorts entry that applies names to TCP on
// port.
func sniPorts(port string, names ...string) []config.PortRule {
	pr := tcpPort(port)
	pr.ServerNames = names

	return []config.PortRule{pr}
}

func TestResolveCIDRServerNameRegions(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		port   int
		egress []config.EgressRule
		want   []config.CIDRServerNameRegion
	}{
		"no rule with serverNames": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{tcpPort("443")},
			}},
		},
		"toFQDNs rule with serverNames": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: sniPorts("443", "db.example.com"),
			}},
		},
		"one CIDR": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: sniPorts("443", "db.example.com"),
			}},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), ServerNames: []string{"db.example.com"}},
			},
		},
		"serverNames come in sorted order without duplicates": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{
					sniPorts("443", "db.example.com", "*.example.com")[0],
					sniPorts("443", "api.example.com", "db.example.com")[0],
				},
			}},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{
					CIDRs:       prefixes("10.1.0.0/24"),
					ServerNames: []string{"*.example.com", "api.example.com", "db.example.com"},
				},
			},
		},
		"except entry belongs to the region without serverNames": {
			egress: []config.EgressRule{{
				ToCIDRSet: []config.CIDRRule{{CIDR: "10.1.0.0/24", Except: []string{"10.1.0.3/32", "10.1.0.128/25"}}},
				ToPorts:   sniPorts("443", "db.example.com"),
			}},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "10.1.0.3/32", "10.1.0.128/25", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), ServerNames: []string{"db.example.com"}},
			},
		},
		"world CIDRs leave no address without serverNames": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"0.0.0.0/0", "::/0"},
				ToPorts: sniPorts("443", "db.example.com"),
			}},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0"), ServerNames: []string{"db.example.com"}},
			},
		},
		"IPv6 CIDR": {
			egress: []config.EgressRule{{
				ToCIDRSet: []config.CIDRRule{{CIDR: "fd00:1::/32", Except: []string{"fd00:1:2::/48"}}},
				ToPorts:   sniPorts("443", "db.example.com"),
			}},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0", "fd00:1:2::/48")},
				{CIDRs: prefixes("fd00:1::/32"), ServerNames: []string{"db.example.com"}},
			},
		},
		"rules with separate CIDRs keep their serverNames apart": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: sniPorts("443", "a.example.com")},
				{ToCIDR: []string{"10.2.0.0/24"}, ToPorts: sniPorts("443", "b.example.com")},
			},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), ServerNames: []string{"a.example.com"}},
				{CIDRs: prefixes("10.2.0.0/24"), ServerNames: []string{"b.example.com"}},
			},
		},
		"nested CIDRs merge the serverNames of both rules": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.0.0.0/8"}, ToPorts: sniPorts("443", "b.example.com")},
				{ToCIDR: []string{"10.1.0.0/16"}, ToPorts: sniPorts("443", "a.example.com")},
			},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.0.0.0/8"), ServerNames: []string{"b.example.com"}},
				{CIDRs: prefixes("10.1.0.0/16"), ServerNames: []string{"a.example.com", "b.example.com"}},
			},
		},
		"CIDR inside the except entry of another rule": {
			egress: []config.EgressRule{
				{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}}},
					ToPorts:   sniPorts("443", "a.example.com"),
				},
				{ToCIDR: []string{"10.1.2.0/24"}, ToPorts: sniPorts("443", "b.example.com")},
			},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "10.1.0.0/16", "::/0")},
				{CIDRs: prefixes("10.0.0.0/8"), ServerNames: []string{"a.example.com"}},
				{CIDRs: prefixes("10.1.2.0/24"), ServerNames: []string{"b.example.com"}},
			},
		},
		"rules with the same serverNames share a region": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: sniPorts("443", "a.example.com")},
				{ToCIDR: []string{"10.2.0.0/24"}, ToPorts: sniPorts("443", "a.example.com")},
			},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24", "10.2.0.0/24"), ServerNames: []string{"a.example.com"}},
			},
		},
		"CIDR rule without toPorts allows every connection to its CIDR": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.0.0.0/8"}, ToPorts: sniPorts("443", "a.example.com")},
				{ToCIDR: []string{"10.1.0.0/16"}},
			},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.0.0.0/8"), ServerNames: []string{"a.example.com"}},
				{CIDRs: prefixes("10.1.0.0/16"), AllowAll: true},
			},
		},
		"CIDR rule that lists the port without serverNames": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.0.0.0/8"}, ToPorts: sniPorts("443", "a.example.com")},
				{ToCIDR: []string{"10.1.0.0/16"}, ToPorts: []config.PortRule{tcpPort("443")}},
				{ToCIDR: []string{"10.2.0.0/16"}, ToPorts: []config.PortRule{tcpPort("22")}},
				{ToCIDR: []string{"10.3.0.0/16"}, ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443", Protocol: config.ProtoUDP}},
				}}},
			},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.0.0.0/8"), ServerNames: []string{"a.example.com"}},
				{CIDRs: prefixes("10.1.0.0/16"), AllowAll: true},
			},
		},
		"CIDR rules without serverNames alone": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/16"}},
				{ToCIDR: []string{"10.2.0.0/16"}, ToPorts: []config.PortRule{tcpPort("443")}},
			},
		},
		"serverNames of another port": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: sniPorts("8443", "db.example.com"),
			}},
		},
		"entry without serverNames for the port in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: append(sniPorts("443", "db.example.com"), tcpPort("443")),
			}},
		},
		"entry without ports and without serverNames in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: append(sniPorts("443", "db.example.com"), config.PortRule{}),
			}},
		},
		"entry with a port range and without serverNames in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(sniPorts("443", "db.example.com"), config.PortRule{
					Ports: []config.Port{{Port: "400", EndPort: 500, Protocol: config.ProtoTCP}},
				}),
			}},
		},
		"entry with port 0 and without serverNames in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(sniPorts("443", "db.example.com"), config.PortRule{
					Ports: []config.Port{{Port: "0", Protocol: config.ProtoAny}},
				}),
			}},
		},
		"UDP entry for the port in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: append(sniPorts("443", "db.example.com"), config.PortRule{
					Ports: []config.Port{{Port: "443", Protocol: config.ProtoUDP}},
				}),
			}},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), ServerNames: []string{"db.example.com"}},
			},
		},
		"serverNames of a port range": {
			port: 8443,
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "8000", EndPort: 9000, Protocol: config.ProtoTCP}},
					ServerNames: []string{"db.example.com"},
				}},
			}},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), ServerNames: []string{"db.example.com"}},
			},
		},
		"serverNames without ports": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{{ServerNames: []string{"db.example.com"}}},
			}},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), ServerNames: []string{"db.example.com"}},
			},
		},
		"port 80": {
			port: 80,
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: sniPorts("80", "db.example.com"),
			}},
		},
		"rule with toPorts and no L3 selector opens the port": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{tcpPort("443")}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: sniPorts("443", "db.example.com")},
			},
		},
		"rule with toPorts and no L3 selector opens the port for UDP": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: config.ProtoUDP}}}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: sniPorts("443", "db.example.com")},
			},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), ServerNames: []string{"db.example.com"}},
			},
		},
		"rule with toPorts and no L3 selector opens a range that holds the port": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "400", EndPort: 500, Protocol: config.ProtoTCP}},
				}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: sniPorts("443", "db.example.com")},
			},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), ServerNames: []string{"db.example.com"}},
			},
		},
		"matchPattern star keeps the serverNames": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{tcpPort("443")},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: sniPorts("443", "db.example.com")},
			},
			want: []config.CIDRServerNameRegion{
				{CIDRs: prefixes("0.0.0.0/0", "::/0")},
				{CIDRs: prefixes("10.1.0.0/24"), ServerNames: []string{"db.example.com"}},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{Egress: egressRules(tt.egress...)}
			require.NoError(t, cfg.Validate(t.Context()))

			port := tt.port
			if port == 0 {
				port = 443
			}

			assert.Equal(t, tt.want, cfg.ResolveCIDRServerNameRegions(t.Context(), port))
		})
	}
}

// TestResolveCIDRServerNameRegionsEntities checks that a toEntities
// rule gives the regions of the CIDRs that its entities stand for.
func TestResolveCIDRServerNameRegionsEntities(t *testing.T) {
	t.Parallel()

	cfg, err := config.ParseConfig(t.Context(), []byte(`egress:
  - toEntities:
      - world-ipv4
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        serverNames:
          - DB.Example.com.
`))
	require.NoError(t, err)

	assert.Equal(t, []config.CIDRServerNameRegion{
		{CIDRs: prefixes("0.0.0.0/0"), ServerNames: []string{"db.example.com"}},
		{CIDRs: prefixes("::/0")},
	}, cfg.ResolveCIDRServerNameRegions(t.Context(), 443))
}

func TestResolveCIDRServerNamePorts(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		egress []config.EgressRule
		want   []int
	}{
		"no rule with serverNames": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{tcpPort("443")},
			}},
		},
		"toFQDNs rule with serverNames": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: sniPorts("443", "db.example.com"),
			}},
		},
		"each single port with serverNames": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: sniPorts("8443", "db.example.com")},
				{ToCIDR: []string{"10.2.0.0/24"}, ToPorts: sniPorts("443", "db.example.com")},
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{tcpPort("9443")},
				},
			},
			want: []int{443, 8443},
		},
		"port 80 does not apply serverNames": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: sniPorts("80", "db.example.com"),
			}},
		},
		"open port does not apply serverNames": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{tcpPort("443")}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: sniPorts("443", "db.example.com")},
			},
		},
		"port range adds no port": {
			egress: []config.EgressRule{{
				ToCIDR: []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "8000", EndPort: 9000, Protocol: config.ProtoTCP}},
					ServerNames: []string{"db.example.com"},
				}},
			}},
		},
		"port range applies on a port of another rule": {
			egress: []config.EgressRule{
				{
					ToCIDR: []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "8000", EndPort: 9000, Protocol: config.ProtoTCP}},
						ServerNames: []string{"db.example.com"},
					}},
				},
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{tcpPort("443"), tcpPort("8443")},
				},
			},
			want: []int{8443},
		},
		"serverNames without ports apply on each port of another rule": {
			egress: []config.EgressRule{
				{
					ToCIDR:  []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{{ServerNames: []string{"db.example.com"}}},
				},
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{tcpPort("80"), tcpPort("443"), tcpPort("8443")},
				},
			},
			want: []int{443, 8443},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{Egress: egressRules(tt.egress...)}
			require.NoError(t, cfg.Validate(t.Context()))

			assert.Equal(t, tt.want, cfg.ResolveCIDRServerNamePorts(t.Context()))
		})
	}
}
