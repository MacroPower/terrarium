package config_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
)

func TestValidate(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg *config.Config
		err error
	}{
		"valid with forwards": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
				TCPForwards: []config.TCPForward{{Port: 22, Host: "github.com"}},
			},
		},
		"valid no forwards": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"valid FQDN with L7 paths": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "/v1/"},
							{Path: "/v2/"},
						}},
					}},
				}),
			},
		},
		"FQDN selector empty": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{}},
				}),
			},
			err: config.ErrFQDNSelectorEmpty,
		},
		"FQDN without toPorts valid (catch-all)": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				}),
			},
		},
		"FQDN with L7 and empty Ports list rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrFQDNRequiresPorts,
		},
		"FQDN with wildcard port 0 valid (catch-all)": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "0"}},
					}},
				}),
			},
		},
		"FQDN with L7 and wildcard port 0 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "0"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrFQDNWildcardPort,
		},
		"empty egress rule is valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{}),
			},
		},
		"nil egress is valid": {
			cfg: &config.Config{},
		},
		"empty egress slice is valid": {
			cfg: &config.Config{
				Egress: egressRules(),
			},
		},
		"invalid path regex": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "[unclosed"},
						}},
					}},
				}),
			},
			err: config.ErrPathInvalidRegex,
		},
		"valid regex paths": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "/v1/.*"},
							{Path: "/api/v[12]/.*"},
						}},
					}},
				}),
			},
		},
		"duplicate forward port": {
			cfg: &config.Config{
				TCPForwards: []config.TCPForward{
					{Port: 22, Host: "github.com"},
					{Port: 22, Host: "gitlab.com"},
				},
			},
			err: config.ErrDuplicateTCPForwardPort,
		},
		"forward port conflicts with resolved port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
				}),
				TCPForwards: []config.TCPForward{{Port: 8080, Host: "example.com"}},
			},
			err: config.ErrTCPForwardPortConflict,
		},
		"invalid zero port": {
			cfg: &config.Config{
				TCPForwards: []config.TCPForward{{Port: 0, Host: "example.com"}},
			},
			err: config.ErrInvalidTCPForward,
		},
		"invalid negative port": {
			cfg: &config.Config{
				TCPForwards: []config.TCPForward{{Port: -1, Host: "example.com"}},
			},
			err: config.ErrInvalidTCPForward,
		},
		"invalid empty host": {
			cfg: &config.Config{
				TCPForwards: []config.TCPForward{{Port: 22, Host: ""}},
			},
			err: config.ErrInvalidTCPForward,
		},
		"tcp forwards with blocked egress": {
			cfg: &config.Config{
				Egress:      egressRules(config.EgressRule{}),
				TCPForwards: []config.TCPForward{{Port: 22, Host: "github.com"}},
			},
			err: config.ErrTCPForwardRequiresEgress,
		},
		"port exceeds proxy range": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "50536"}}}},
				}),
			},
			err: config.ErrPortExceedsProxyRange,
		},
		"tcp forward port exceeds proxy range": {
			cfg: &config.Config{
				TCPForwards: []config.TCPForward{{Port: 50536, Host: "example.com"}},
			},
			err: config.ErrPortExceedsProxyRange,
		},
		"FQDN port 3 maps to the CIDR catch-all port": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "a.example.com"}},
					},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "b.example.com"}},
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "3", Protocol: "TCP"}}}},
					},
				),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"FQDN port 3 without a CIDR catch-all listener": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "3", Protocol: "TCP"}}}},
				}),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"FQDN port 4 maps to the CIDR HTTP port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "4", Protocol: "TCP"}}}},
				}),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"open port 4 maps to the CIDR HTTP port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "4"}}}},
				}),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"tcp forward port 4 maps to the CIDR HTTP port": {
			cfg: &config.Config{
				TCPForwards: []config.TCPForward{{Port: 4, Host: "example.com"}},
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"FQDN port 5 maps to the CIDR TLS port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "5", Protocol: "TCP"}}}},
				}),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"CIDR port 5 with serverNames maps to the CIDR TLS port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "5", Protocol: "TCP"}},
						ServerNames: []string{"db.example.com"},
					}},
				}),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"tcp forward port 5 maps to the CIDR TLS port": {
			cfg: &config.Config{
				TCPForwards: []config.TCPForward{{Port: 5, Host: "example.com"}},
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"FQDN port 6 maps to the FQDN TLS port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "6", Protocol: "TCP"}}}},
				}),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"open port 6 maps to the FQDN TLS port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "6"}}}},
				}),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"tcp forward port 6 maps to the FQDN TLS port": {
			cfg: &config.Config{
				TCPForwards: []config.TCPForward{{Port: 6, Host: "example.com"}},
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"FQDN port 1 maps to the catch-all TCP port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "1", Protocol: "TCP"}}}},
				}),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"FQDN port range covers the CIDR catch-all port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "2", EndPort: 10}}}},
				}),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"open port 3 maps to the CIDR catch-all port": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToCIDR: []string{"10.0.0.0/8"},
					},
					config.EgressRule{
						ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "3"}}}},
					},
				),
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"FQDN port 2 beside the catch-all UDP port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "2", Protocol: "TCP"}}}},
				}),
			},
		},
		"FQDN UDP port 3": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "3", Protocol: "UDP"}}}},
				}),
			},
		},
		"open port range over ports 1 and 3": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "1", EndPort: 10, Protocol: "TCP"}}}},
				}),
			},
		},
		"tcp forward port 3 maps to the CIDR catch-all port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				}),
				TCPForwards: []config.TCPForward{{Port: 3, Host: "example.com"}},
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"tcp forward port 1 maps to the catch-all TCP port": {
			cfg: &config.Config{
				TCPForwards: []config.TCPForward{{Port: 1, Host: "example.com"}},
			},
			err: config.ErrPortCollidesWithProxyListener,
		},
		"valid methods": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Method: "GET"},
							{Method: "POST"},
						}},
					}},
				}),
			},
		},
		"lowercase method is valid regex": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Method: "get"},
						}},
					}},
				}),
			},
		},
		"custom method is valid regex": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Method: "FOOBAR"},
						}},
					}},
				}),
			},
		},
		"method regex pattern": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Method: "GET|POST"},
						}},
					}},
				}),
			},
		},
		"invalid method regex": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Method: "[unclosed"},
						}},
					}},
				}),
			},
			err: config.ErrMethodInvalidRegex,
		},
		"invalid empty method string": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Method: ""},
						}},
					}},
				}),
			},
			// Empty method is allowed (means "all methods").
		},
		"FQDN with toCIDR rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
					ToCIDR:  []string{"10.0.0.0/8"},
				}),
			},
			err: config.ErrFQDNWithCIDR,
		},
		"toCIDR with toCIDRSet rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR:    []string{"10.0.0.0/8"},
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
				}),
			},
			err: config.ErrCIDRAndCIDRSetMixed,
		},
		"toCIDR and toCIDRSet in separate rules valid": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
					config.EgressRule{ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}}},
				),
			},
		},
		"FQDN with toCIDR and L7 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrFQDNWithCIDR,
		},
		"FQDN with toCIDRSet rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs:   []config.FQDNSelector{{MatchName: "example.com"}},
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrFQDNWithCIDR,
		},
		"FQDN selector both matchName and matchPattern": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com", MatchPattern: "*.example.com"}},
				}),
			},
			err: config.ErrFQDNSelectorAmbiguous,
		},
		"deep wildcard accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "**.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"triple star wildcard accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "***.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"bare double star accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "**"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"mid-pattern double star accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "test.**.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"bare wildcard accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"bare wildcard with specific ports": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				}),
			},
		},
		"matchName regex compiles during validation": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"matchPattern with underscore compiles": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*._tcp.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"matchPattern with hyphen and digits compiles": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.api-v2.example-123.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"partial wildcard mid-label allowed": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "api.*-staging.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"partial wildcard suffix allowed": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "example.com.*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"multiple wildcards allowed": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.*.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"valid leading wildcard prefix": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"valid toCIDR": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
				}),
			},
		},
		"bare IPv4 in toCIDR accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.1"},
				}),
			},
		},
		"bare IPv6 in toCIDR accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"fd00::1"},
				}),
			},
		},
		"bare IPv4-mapped IPv6 in toCIDR normalized": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"::ffff:10.0.0.1"},
				}),
			},
		},
		"IPv4-mapped IPv6 CIDR in toCIDR normalized": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"::ffff:10.0.0.0/104"},
				}),
			},
		},
		"IPv4-mapped IPv6 parent in toCIDRSet normalized": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "::ffff:10.0.0.0/104"}},
				}),
			},
		},
		"IPv4-mapped IPv6 except entry family mismatch after normalization": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "fd00::/8",
						Except: []string{"::ffff:10.0.0.0/104"},
					}},
				}),
			},
			err: config.ErrExceptAddressFamilyMismatch,
		},
		"cross-family except IPv4 parent IPv6 except rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "10.0.0.0/8",
						Except: []string{"fd00::/16"},
					}},
				}),
			},
			err: config.ErrExceptAddressFamilyMismatch,
		},
		"cross-family except IPv6 parent IPv4 except rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "fd00::/8",
						Except: []string{"10.0.0.0/16"},
					}},
				}),
			},
			err: config.ErrExceptAddressFamilyMismatch,
		},
		"invalid toCIDR": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"not-a-cidr"},
				}),
			},
			err: config.ErrCIDRInvalid,
		},
		"bare IPv4 in toCIDRSet rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.1"}},
				}),
			},
			err: config.ErrCIDRInvalid,
		},
		"bare IPv6 in toCIDRSet rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "fd00::1"}},
				}),
			},
			err: config.ErrCIDRInvalid,
		},
		"bare IPv4 in toCIDRSet except rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "10.0.0.0/8",
						Except: []string{"10.0.0.1"},
					}},
				}),
			},
			err: config.ErrCIDRInvalid,
		},
		"bare IPv6 in toCIDRSet except rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "fd00::/64",
						Except: []string{"fd00::1"},
					}},
				}),
			},
			err: config.ErrCIDRInvalid,
		},
		"valid protocol TCP/UDP/ANY": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "80", Protocol: "TCP"},
						{Port: "53", Protocol: "UDP"},
						{Port: "443", Protocol: "ANY"},
					}}},
				}),
			},
		},
		"SCTP protocol rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "SCTP"}}}},
				}),
			},
			err: config.ErrProtocolInvalid,
		},
		"invalid protocol": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "ICMP"}}}},
				}),
			},
			err: config.ErrProtocolInvalid,
		},
		"valid endPort": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "8000", EndPort: 9000}}}},
				}),
			},
		},
		"endPort less than port": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "9000", EndPort: 8000}}}},
				}),
			},
			err: config.ErrEndPortInvalid,
		},
		"endPort with toFQDNs valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8000", EndPort: 8100}}}},
				}),
			},
		},
		"empty CIDR string": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: ""}},
				}),
			},
			err: config.ErrCIDREmpty,
		},
		"toCIDRSet with empty object": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{}},
				}),
			},
			err: config.ErrCIDREmpty,
		},
		"invalid CIDR": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "not-a-cidr"}},
				}),
			},
			err: config.ErrCIDRInvalid,
		},
		"invalid CIDR except": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0", Except: []string{"bad"}}},
				}),
			},
			err: config.ErrCIDRInvalid,
		},
		"valid CIDR rule": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "0.0.0.0/0",
						Except: []string{"10.0.0.0/8", "172.16.0.0/12"},
					}},
				}),
			},
		},
		"port empty string": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: ""}}}},
				}),
			},
			err: config.ErrPortEmpty,
		},
		"port invalid string": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "abc"}}}},
				}),
			},
			err: config.ErrPortInvalid,
		},
		"except not subnet of parent": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "10.0.0.0/8",
						Except: []string{"192.168.0.0/16"},
					}},
				}),
			},
			err: config.ErrExceptNotSubnet,
		},
		"except subnet valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "10.0.0.0/8",
						Except: []string{"10.1.0.0/16"},
					}},
				}),
			},
		},
		"except equal to parent valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "10.0.0.0/8",
						Except: []string{"10.0.0.0/8"},
					}},
				}),
			},
		},
		"except broader than parent": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "10.0.0.0/16",
						Except: []string{"10.0.0.0/8"},
					}},
				}),
			},
			err: config.ErrExceptNotSubnet,
		},
		"except different address family": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "10.0.0.0/8",
						Except: []string{"fd00::/8"},
					}},
				}),
			},
			err: config.ErrExceptAddressFamilyMismatch,
		},
		"L7 on toPorts-only rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrL7RequiresL3,
		},
		"L7 with toCIDR valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/api/"}}},
					}},
				}),
			},
		},
		"L7 with toCIDRSet valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				}),
			},
		},
		"L7 with toCIDR on TLS port rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"203.0.113.0/24"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				}),
			},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"L7 with toCIDRSet on extra port rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "80"}, {Port: "8080"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				}),
			},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"L7 with toCIDR on port range past 80 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "80", EndPort: 81}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				}),
			},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"L7 with toEntities world on TLS port rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToEntities: []string{"world"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				}),
			},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"L7 with toCIDR on TLS port opened by toPorts rule valid": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
						}},
					},
					config.EgressRule{
						ToCIDR: []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
				),
			},
		},
		"L7 with toCIDR on TLS port opened by UDP toPorts rule rejected": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToCIDR: []string{"10.1.0.0/24"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "8443", Protocol: config.ProtoTCP}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
					config.EgressRule{
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "8443", Protocol: config.ProtoUDP}},
						}},
					},
				),
			},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"L7 with toCIDR on TLS port opened by ANY toPorts rule valid": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToCIDR: []string{"10.1.0.0/24"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "8443", Protocol: config.ProtoTCP}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
					config.EgressRule{
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "8443", Protocol: config.ProtoAny}},
						}},
					},
				),
			},
		},
		"L7 with toCIDR on TLS port opened by matchPattern star valid": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
						}},
					},
					config.EgressRule{
						ToCIDR: []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
				),
			},
		},
		"L7 with toCIDR on extra port with all ports open valid": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToPorts: []config.PortRule{{}},
					},
					config.EgressRule{
						ToCIDR: []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "8443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
				),
			},
		},
		"L7 with toCIDR on extra port with port 0 open for TCP valid": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "0", Protocol: config.ProtoTCP}},
						}},
					},
					config.EgressRule{
						ToCIDR: []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "8443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
				),
			},
		},
		"L7 with toCIDR on extra port with port 0 open without a protocol valid": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "0"}},
						}},
					},
					config.EgressRule{
						ToCIDR: []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "8443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
				),
			},
		},
		"L7 with toCIDR on extra port with port 0 open for UDP rejected": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "0", Protocol: config.ProtoUDP}},
						}},
					},
					config.EgressRule{
						ToCIDR: []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "8443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
				),
			},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"L7 with toCIDR on TLS port beside an entry without L7 in the same rule valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{
						{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						},
						{Ports: []config.Port{{Port: "443"}}},
					},
				}),
			},
		},
		"L7 with toCIDR on TLS port beside an entry without L7 in another CIDR rule rejected": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToCIDR: []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{
							{
								Ports: []config.Port{{Port: "443"}},
								Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
							},
							{Ports: []config.Port{{Port: "443"}}},
						},
					},
					config.EgressRule{
						ToCIDR: []string{"192.168.0.0/16"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
				),
			},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"L7 with toCIDR on TLS port beside another open port rejected": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "8443"}},
						}},
					},
					config.EgressRule{
						ToCIDR: []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
				),
			},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"L7 with toCIDR on TLS port beside matchPattern star on another port rejected": {
			cfg: &config.Config{
				Egress: egressRules(
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "8443"}},
						}},
					},
					config.EgressRule{
						ToCIDR: []string{"10.0.0.0/8"},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
						}},
					},
				),
			},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"L7 with toCIDR and serverNames rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "443"}},
						ServerNames: []string{"api.internal.example.com"},
						Rules:       &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrL7WithServerNames,
		},
		"L7 with toFQDNs and serverNames rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "443"}},
						ServerNames: []string{"example.com"},
						Rules:       &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrL7WithServerNames,
		},
		"DNS L7 with serverNames rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "53", Protocol: "TCP"}},
						ServerNames: []string{"dns.example.com"},
						Rules:       &config.L7Rules{DNS: []config.DNSRule{{MatchName: "example.com"}}},
					}},
				}),
			},
			err: config.ErrL7WithServerNames,
		},
		"empty HTTP on toPorts-only valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{}},
					}},
				}),
			},
		},
		"toPorts-only without L7 valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
				}),
			},
		},
		"empty ports on non-FQDN rule valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToPorts: []config.PortRule{{}},
				}),
			},
		},
		"empty ports with CIDR valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{}},
				}),
			},
		},
		"suffix wildcard matchPattern with L7 valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
		},
		"double-star suffix wildcard with L7 valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "**.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/api/"}}},
					}},
				}),
			},
		},
		"bare wildcard matchPattern with L7 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrPartialWildcardWithL7,
		},
		"bare double-star with L7 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "**"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrPartialWildcardWithL7,
		},
		"partial wildcard with L7 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "api.*.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrPartialWildcardWithL7,
		},
		"wildcard suffix with L7 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.ci*.io"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrPartialWildcardWithL7,
		},
		"multiple wildcards with L7 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.*.cilium.io"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrPartialWildcardWithL7,
		},
		"partial wildcard without L7 allowed": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "api.*.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"partial wildcard with serverNames allowed": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "api.*.example.com"}},
					ToPorts: []config.PortRule{{
						Ports:       []config.Port{{Port: "443"}},
						ServerNames: []string{"api.*.example.com"},
					}},
				}),
			},
		},
		"wildcard matchPattern without L7 allowed": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"FQDN endPort range within limit valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8000", EndPort: 8100}},
					}},
				}),
			},
		},
		"FQDN endPort range too large rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8000", EndPort: 8200}},
					}},
				}),
			},
			err: config.ErrFQDNPortRangeTooLarge,
		},
		"FQDN endPort range too large after port 0 in same entry rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{
							{Port: "0", Protocol: "UDP"},
							{Port: "1000", EndPort: 3000, Protocol: "TCP"},
						},
					}},
				}),
			},
			err: config.ErrFQDNPortRangeTooLarge,
		},
		"FQDN endPort range too large after port 0 in later entry rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "0"}}},
						{Ports: []config.Port{{Port: "1000", EndPort: 5000}}},
					},
				}),
			},
			err: config.ErrFQDNPortRangeTooLarge,
		},
		"FQDN endPort range too large before port 0 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "1000", EndPort: 5000}}},
						{Ports: []config.Port{{Port: "0"}}},
					},
				}),
			},
			err: config.ErrFQDNPortRangeTooLarge,
		},
		"FQDN port 0 beside endPort range within limit valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{
							{Port: "0"},
							{Port: "8000", EndPort: 8100},
						},
					}},
				}),
			},
		},
		"path regex too long rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: strings.Repeat("a", 1001)},
						}},
					}},
				}),
			},
			err: config.ErrPathInvalidRegex,
		},
		"except CIDR with host bits uses network base": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{
						CIDR:   "10.0.0.0/8",
						Except: []string{"10.1.2.3/16"},
					}},
				}),
			},
		},
		"canonical uppercase TCP accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
				}),
			},
		},
		"mixed case protocol Tcp rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "Tcp"}}}},
				}),
			},
			err: config.ErrProtocolInvalid,
		},
		"lowercase protocol tcp rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "tcp"}}}},
				}),
			},
			err: config.ErrProtocolInvalid,
		},
		"matchName case normalized": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "GitHub.COM"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"matchName trailing dot stripped": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com."}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"matchPattern case normalized": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.Example.COM"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"matchPattern trailing dot stripped": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com."}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"matchName only dot rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "."}},
				}),
			},
			err: config.ErrFQDNSelectorEmpty,
		},
		"HTTP host field accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "/v1/", Host: "api\\.example\\.com"},
						}},
					}},
				}),
			},
		},
		"HTTP headers valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "/v1/", Headers: []string{"X-Custom"}},
						}},
					}},
				}),
			},
		},
		"HTTP headers empty name rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "/v1/", Headers: []string{""}},
						}},
					}},
				}),
			},
			err: config.ErrHeaderNameInvalid,
		},
		"headerMatches valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{{Name: "X-Token", Value: "secret"}}},
						}},
					}},
				}),
			},
		},
		"headerMatches empty name rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{{Name: ""}}},
						}},
					}},
				}),
			},
			err: config.ErrHeaderMatchNameEmpty,
		},
		"headerMatches mismatch LOG accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{
								{Name: "X-Token", Value: "abc", Mismatch: config.MismatchLOG},
							}},
						}},
					}},
				}),
			},
		},
		"headerMatches mismatch ADD accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{
								{Name: "X-Custom", Value: "default", Mismatch: config.MismatchADD},
							}},
						}},
					}},
				}),
			},
		},
		"headerMatches mismatch DELETE accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{
								{Name: "X-Bad", Mismatch: config.MismatchDELETE},
							}},
						}},
					}},
				}),
			},
		},
		"headerMatches mismatch REPLACE accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{
								{Name: "X-Version", Value: "v2", Mismatch: config.MismatchREPLACE},
							}},
						}},
					}},
				}),
			},
		},
		"headerMatches mismatch invalid rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{
								{Name: "X-Token", Mismatch: "INVALID"},
							}},
						}},
					}},
				}),
			},
			err: config.ErrHeaderMatchMismatchInvalid,
		},
		"headerMatches mismatch ADD at the limit accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "/a", HeaderMatches: addHeaderMatches(8)},
							{Path: "/b", HeaderMatches: addHeaderMatches(8)},
						}},
					}},
				}),
			},
		},
		"headerMatches mismatch ADD past the limit rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: addHeaderMatches(9)},
						}},
					}},
				}),
			},
			err: config.ErrHeaderMatchMismatchTooMany,
		},
		"headerMatches mismatch ADD and LOG past the limit rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: append(addHeaderMatches(8),
								config.HeaderMatch{Name: "X-Log", Value: "expected", Mismatch: config.MismatchLOG},
							)},
						}},
					}},
				}),
			},
			err: config.ErrHeaderMatchMismatchTooMany,
		},
		"headerMatches mismatch ADD and DELETE past the limit rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: append(addHeaderMatches(8),
								config.HeaderMatch{Name: "X-Del", Value: "expected", Mismatch: config.MismatchDELETE},
							)},
						}},
					}},
				}),
			},
			err: config.ErrHeaderMatchMismatchTooMany,
		},
		"headerMatches other entries do not count toward the mismatch limit": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: append(addHeaderMatches(8),
								config.HeaderMatch{Name: "X-Version", Value: "v2", Mismatch: config.MismatchREPLACE},
								config.HeaderMatch{Name: "X-Token", Value: "secret"},
								config.HeaderMatch{Name: "X-Del", Mismatch: config.MismatchDELETE},
							)},
						}},
					}},
				}),
			},
		},
		"headerMatches mismatch ADD without value accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{
								{Name: "X-Custom", Mismatch: config.MismatchADD},
							}},
						}},
					}},
				}),
			},
		},
		"headerMatches mismatch REPLACE without value accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{
								{Name: "X-Version", Mismatch: config.MismatchREPLACE},
							}},
						}},
					}},
				}),
			},
		},
		"headerMatches mismatch combined with header matching": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{
								{Name: "X-Required", Value: "yes"},
								{Name: "X-Custom", Value: "default", Mismatch: config.MismatchADD},
							}},
						}},
					}},
				}),
			},
		},
		"headerMatches secret rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{
								{Name: "X-Token", Secret: map[string]any{"name": "my-secret"}},
							}},
						}},
					}},
				}),
			},
			err: config.ErrHeaderMatchSecret,
		},
		"headerMatches without secret valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{{Name: "X-Token", Value: "abc"}}},
						}},
					}},
				}),
			},
		},
		"headerMatches secret alongside other fields rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{HeaderMatches: []config.HeaderMatch{
								{
									Name:   "X-Token",
									Value:  "fallback",
									Secret: map[string]any{"name": "my-secret"},
								},
							}},
						}},
					}},
				}),
			},
			err: config.ErrHeaderMatchSecret,
		},
		"L7 on port 8443 valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
		},
		"L7 on port 80 valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
		},
		"L7 with UDP protocol rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443", Protocol: "UDP"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrL7RequiresTCP,
		},
		"L7 with ANY protocol rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443", Protocol: "ANY"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrL7RequiresTCP,
		},
		"L7 with explicit TCP protocol valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443", Protocol: "TCP"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
		},
		"L7 with empty protocol valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
		},
		"L7 with mixed TCP and UDP ports rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{
							{Port: "80", Protocol: "TCP"},
							{Port: "443", Protocol: "UDP"},
						},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrL7RequiresTCP,
		},
		"L7 with lowercase udp normalized then rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443", Protocol: "UDP"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrL7RequiresTCP,
		},
		"empty HTTP rules with UDP protocol valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443", Protocol: "UDP"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{}},
					}},
				}),
			},
		},
		"matchName with spaces rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example .com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNNameInvalidChars,
		},
		"matchName with colon rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example:8080.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNNameInvalidChars,
		},
		"matchName with slash rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com/path"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNNameInvalidChars,
		},
		"matchName with semicolon rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example;.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNNameInvalidChars,
		},
		"matchPattern with spaces rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example .com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNPatternInvalidChars,
		},
		"matchPattern with semicolon rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example;.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNPatternInvalidChars,
		},
		"matchPattern with colon rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example:8080.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNPatternInvalidChars,
		},
		"matchPattern with slash rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com/path"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNPatternInvalidChars,
		},
		"matchName exceeding 255 chars rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: strings.Repeat("a", 256)}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNTooLong,
		},
		"matchPattern exceeding 255 chars rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*." + strings.Repeat("a", 254)}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNTooLong,
		},
		"matchName at exactly 255 chars valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: strings.Repeat("a", 255)}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"matchName with underscore valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "_dmarc.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"matchName with hyphen valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "my-service.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"uppercase matchName accepted after normalization": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "Example.COM"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"uppercase matchPattern accepted after normalization": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.Example.COM"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"punycode IDN matchName valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "xn--n3h.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"raw unicode matchName rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "\u2603.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			err: config.ErrFQDNNameInvalidChars,
		},
		"port 0 without L7 accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				}),
			},
		},
		"port 0 with FQDN accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				}),
			},
		},
		"port 0 with FQDN and L7 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "0"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
			err: config.ErrFQDNWildcardPort,
		},
		"empty ports with L7 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "443"}}},
						{Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}}},
					},
				}),
			},
			err: config.ErrL7WithWildcardPort,
		},
		"DNS rules with port 0 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "0"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{{MatchName: "example.com"}}},
					}},
				}),
			},
			err: config.ErrL7WithWildcardPort,
		},
		"HTTP rules with port 0 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "0"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/api"}}},
					}},
				}),
			},
			err: config.ErrL7WithWildcardPort,
		},
		"DNS rules with port 0 and port 53 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "0"}, {Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{{MatchName: "example.com"}}},
					}},
				}),
			},
			err: config.ErrL7WithWildcardPort,
		},
		"HTTP rules with port 0 and port 80 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "0"}, {Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/api"}}},
					}},
				}),
			},
			err: config.ErrL7WithWildcardPort,
		},
		"port 0 with endPort silently ignored": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "0", EndPort: 443}}}},
				}),
			},
		},
		"port 0 with UDP accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}},
				}),
			},
		},
		"both HTTP and DNS L7 rules rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}, {Port: "443"}},
						Rules: &config.L7Rules{
							HTTP: []config.HTTPRule{{Path: "/api"}},
							DNS:  []config.DNSRule{{MatchName: "example.com"}},
						},
					}},
				}),
			},
			err: config.ErrL7MutualExclusivity,
		},
		"HTTP only L7 rules accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/api"}}},
					}},
				}),
			},
		},
		"DNS only L7 rules accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53", Protocol: "UDP"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{{MatchName: "example.com"}}},
					}},
				}),
			},
		},
		"neither HTTP nor DNS L7 rules accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
		},
		"negative endPort rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "443", EndPort: -1}}}},
				}),
			},
			err: config.ErrEndPortNegative,
		},
		"more than 40 ports rejected": {
			cfg: &config.Config{
				Egress: egressRules(func() config.EgressRule {
					ports := make([]config.Port, 41)
					for i := range ports {
						ports[i] = config.Port{Port: "443"}
					}

					return config.EgressRule{
						ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
						ToPorts:   []config.PortRule{{Ports: ports}},
					}
				}()),
			},
			err: config.ErrPortsTooMany,
		},
		"exactly 40 ports accepted": {
			cfg: &config.Config{
				Egress: egressRules(func() config.EgressRule {
					ports := make([]config.Port, 40)
					for i := range ports {
						ports[i] = config.Port{Port: "443"}
					}

					return config.EgressRule{
						ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
						ToPorts:   []config.PortRule{{Ports: ports}},
					}
				}()),
			},
		},
		"valid envoy settings": {
			cfg: &config.Config{
				Envoy: &config.EnvoySettings{
					DrainTimeout:             config.Duration{Duration: 10 * time.Second},
					StartupTimeout:           config.Duration{Duration: 30 * time.Second},
					MaxDownstreamConnections: 1024,
				},
			},
		},
		"nil envoy settings": {
			cfg: &config.Config{},
		},
		"envoy log level normalized via logging": {
			cfg: &config.Config{
				Logging: &config.LoggingConfig{
					Envoy: &config.EnvoyLogging{Level: "WARNING"},
				},
			},
		},
		"invalid envoy log level via logging": {
			cfg: &config.Config{
				Logging: &config.LoggingConfig{
					Envoy: &config.EnvoyLogging{Level: "verbose"},
				},
			},
			err: config.ErrInvalidEnvoyLogLevel,
		},
		"invalid dns log format": {
			cfg: &config.Config{
				Logging: &config.LoggingConfig{
					DNS: &config.DNSLogging{Format: "xml"},
				},
			},
			err: config.ErrInvalidLogFormat,
		},
		"valid dns log format json": {
			cfg: &config.Config{
				Logging: &config.LoggingConfig{
					DNS: &config.DNSLogging{Format: "json"},
				},
			},
		},
		"negative drain timeout": {
			cfg: &config.Config{
				Envoy: &config.EnvoySettings{DrainTimeout: config.Duration{Duration: -1 * time.Second}},
			},
			err: config.ErrInvalidEnvoyDrainTimeout,
		},
		"negative startup timeout": {
			cfg: &config.Config{
				Envoy: &config.EnvoySettings{StartupTimeout: config.Duration{Duration: -1 * time.Second}},
			},
			err: config.ErrInvalidEnvoyStartupTimeout,
		},
		"negative max connections": {
			cfg: &config.Config{
				Envoy: &config.EnvoySettings{MaxDownstreamConnections: -1},
			},
			err: config.ErrInvalidEnvoyMaxConnections,
		},
		"valid DNS rule on port 53": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchName: "example.com"},
						}},
					}},
				}),
			},
		},
		"valid DNS rule with matchPattern on port 53": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchPattern: "*.example.com"},
						}},
					}},
				}),
			},
		},
		"valid DNS rule with port name dns": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "dns"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchName: "example.com"},
						}},
					}},
				}),
			},
		},
		"DNS rule with port range rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53", EndPort: 100}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchName: "example.com"},
						}},
					}},
				}),
			},
			err: config.ErrDNSRulePortRange,
		},
		"DNS rule with endPort equal to port accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53", EndPort: 53}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchName: "example.com"},
						}},
					}},
				}),
			},
		},
		"DNS rule without endPort accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchName: "example.com"},
						}},
					}},
				}),
			},
		},
		"DNS rule with empty ports list rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchName: "example.com"},
						}},
					}},
				}),
			},
			err: config.ErrDNSRuleRequiresPort53,
		},
		"DNS rule on non-53 port rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{
						{Ports: []config.Port{{Port: "443"}}},
						{
							Ports: []config.Port{{Port: "8053"}},
							Rules: &config.L7Rules{DNS: []config.DNSRule{
								{MatchName: "example.com"},
							}},
						},
					},
				}),
			},
			err: config.ErrDNSRuleRequiresPort53,
		},
		"DNS rule empty selector rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{},
						}},
					}},
				}),
			},
			err: config.ErrDNSRuleSelectorEmpty,
		},
		"DNS rule both matchName and matchPattern accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchName: "example.com", MatchPattern: "*.example.com"},
						}},
					}},
				}),
			},
		},
		"DNS rule invalid matchName chars rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchName: "exam ple.com"},
						}},
					}},
				}),
			},
			err: config.ErrFQDNNameInvalidChars,
		},
		"DNS rule invalid matchPattern chars rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchPattern: "*.exam ple.com"},
						}},
					}},
				}),
			},
			err: config.ErrFQDNPatternInvalidChars,
		},
		"DNS rule partial wildcard allowed": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchPattern: "api.*-staging.example.com"},
						}},
					}},
				}),
			},
		},
		"DNS rule normalized uppercase and trailing dot": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchName: "Example.COM."},
						}},
					}},
				}),
			},
		},
		"DNS rule matchName compiles regex": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchName: "api.example.com"},
						}},
					}},
				}),
			},
		},
		"DNS rule matchPattern compiles regex": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchPattern: "*.example.com"},
						}},
					}},
				}),
			},
		},
		"DNS rule matchPattern with underscores compiles regex": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchPattern: "*._tcp.example.com"},
						}},
					}},
				}),
			},
		},
		"DNS rule matchPattern with hyphens and digits compiles regex": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "53"}},
						Rules: &config.L7Rules{DNS: []config.DNSRule{
							{MatchPattern: "api-v2.*-staging.example.com"},
						}},
					}},
				}),
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := tt.cfg.Validate(t.Context())
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestValidateBridgeUplinks checks which entries of bridgeUplinks the
// validation accepts. Each entry must be a name that the kernel
// accepts for a network interface. Where msg is set, the error text
// must name the rule that the entry breaks.
func TestValidateBridgeUplinks(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err     error
		msg     string
		uplinks []string
	}{
		"no uplinks": {},
		"one uplink": {
			uplinks: []string{"eth1"},
		},
		"several uplinks": {
			uplinks: []string{"bond0", "eth1.100", "veth-up"},
		},
		"name of 15 bytes": {
			uplinks: []string{"abcdefghijklmno"},
		},
		"empty name": {
			uplinks: []string{""},
			err:     config.ErrInvalidBridgeUplink,
		},
		"name of 16 bytes": {
			uplinks: []string{"abcdefghijklmnop"},
			err:     config.ErrInvalidBridgeUplink,
		},
		"name with a slash": {
			uplinks: []string{"eth/1"},
			err:     config.ErrInvalidBridgeUplink,
		},
		"name with a colon": {
			uplinks: []string{"eth0:1"},
			err:     config.ErrInvalidBridgeUplink,
		},
		"name with a space": {
			uplinks: []string{"eth 1"},
			err:     config.ErrInvalidBridgeUplink,
		},
		"name with a tab": {
			uplinks: []string{"eth\t1"},
			err:     config.ErrInvalidBridgeUplink,
		},
		"name with a NUL byte": {
			uplinks: []string{"eth0\x00"},
			err:     config.ErrInvalidBridgeUplink,
		},
		// The kernel treats the byte 0xA0 as whitespace. The UTF-8
		// form of U+00A0 holds it.
		"name with a no-break space": {
			uplinks: []string{"eth\u00a00"},
			err:     config.ErrInvalidBridgeUplink,
		},
		"name with the byte 0xA0": {
			uplinks: []string{"eth\xa00"},
			err:     config.ErrInvalidBridgeUplink,
		},
		// The kernel accepts bytes outside ASCII other than 0xA0.
		"name with a UTF-8 letter": {
			uplinks: []string{"\u00e9th0"},
		},
		"dot": {
			uplinks: []string{"."},
			err:     config.ErrInvalidBridgeUplink,
			msg:     `must not be "." or ".."`,
		},
		"two dots": {
			uplinks: []string{".."},
			err:     config.ErrInvalidBridgeUplink,
			msg:     `must not be "." or ".."`,
		},
		"invalid name after a valid name": {
			uplinks: []string{"eth1", ""},
			err:     config.ErrInvalidBridgeUplink,
		},
		"duplicate name": {
			uplinks: []string{"eth1", "bond0", "eth1"},
			err:     config.ErrDuplicateBridgeUplink,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{BridgeUplinks: tt.uplinks}

			err := cfg.Validate(t.Context())
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				if tt.msg != "" {
					require.ErrorContains(t, err, tt.msg)
				}

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestValidateHeaderMatchReservedHeader checks which headerMatches
// entries the validation rejects for the Host header and for a header
// whose name starts with ":". Envoy does not load a route that adds or
// removes one of these headers.
func TestValidateHeaderMatchReservedHeader(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		name     string
		value    string
		mismatch config.MismatchAction
		err      error
	}{
		"Host REPLACE rejected": {
			name: "Host", value: "other.example", mismatch: config.MismatchREPLACE,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"Host ADD rejected": {
			name: "Host", value: "other.example", mismatch: config.MismatchADD,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"Host DELETE with value rejected": {
			name: "Host", value: "other.example", mismatch: config.MismatchDELETE,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"Host REPLACE without value rejected": {
			name: "Host", mismatch: config.MismatchREPLACE,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"Host ADD without value rejected": {
			name: "Host", mismatch: config.MismatchADD,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"lowercase host REPLACE rejected": {
			name: "host", value: "other.example", mismatch: config.MismatchREPLACE,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"uppercase HOST DELETE with value rejected": {
			name: "HOST", value: "other.example", mismatch: config.MismatchDELETE,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"authority REPLACE rejected": {
			name: ":authority", value: "other.example", mismatch: config.MismatchREPLACE,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"path DELETE with value rejected": {
			name: ":path", value: "/v1", mismatch: config.MismatchDELETE,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"method ADD rejected": {
			name: ":method", value: "GET", mismatch: config.MismatchADD,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"unknown pseudo-header ADD rejected": {
			name: ":custom", value: "v", mismatch: config.MismatchADD,
			err: config.ErrHeaderMatchMismatchReservedHeader,
		},
		"Host DELETE without value accepted": {
			name: "Host", mismatch: config.MismatchDELETE,
		},
		"path DELETE without value accepted": {
			name: ":path", mismatch: config.MismatchDELETE,
		},
		"Host LOG accepted": {
			name: "Host", value: "other.example", mismatch: config.MismatchLOG,
		},
		"authority LOG accepted": {
			name: ":authority", value: "other.example", mismatch: config.MismatchLOG,
		},
		"Host without mismatch accepted": {
			name: "Host", value: "other.example",
		},
		"path without mismatch accepted": {
			name: ":path", value: "/v1",
		},
		"name that ends with host REPLACE accepted": {
			name: "X-Forwarded-Host", value: "other.example", mismatch: config.MismatchREPLACE,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{
							HeaderMatches: []config.HeaderMatch{
								{Name: "X-Token", Value: "secret"},
								{Name: tt.name, Value: tt.value, Mismatch: tt.mismatch},
							},
						}}},
					}},
				}),
			}

			err := cfg.Validate(t.Context())
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				assert.ErrorContains(t, err, fmt.Sprintf(
					"rule 0 headerMatches[1] name %q mismatch %q", tt.name, tt.mismatch))

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestValidateHeaderNamesAndValues checks which header names and which
// header values of an HTTP rule the validation rejects. A headers entry
// without a space is a name. Each other headers entry holds a name
// before its first space and a value after that space, and the name
// loses each ":" at its end. A valid name is
// an HTTP token after an optional ":". A valid value is valid UTF-8
// and does not hold a control character other than a tab. It does not
// start or end with a space or a tab. Both are at most 16384 bytes
// long, and each "%" of an ADD or REPLACE value counts as two bytes.
// The value of a headers entry is also not empty.
// Envoy rejects each request that holds another name or a value with a
// control character, except that it removes a carriage return from a
// value of an HTTP/1 request. Envoy does not load a route that adds a
// longer name or a longer value.
// The Envoy bootstrap holds only UTF-8 text.
func TestValidateHeaderNamesAndValues(t *testing.T) {
	t.Parallel()

	const symbols = "!#$%&'*+-.^_`|~09azAZ"

	longest := strings.Repeat("a", 16384)

	headers := func(names ...string) config.HTTPRule {
		return config.HTTPRule{Headers: names}
	}
	matches := func(entries ...config.HeaderMatch) config.HTTPRule {
		return config.HTTPRule{HeaderMatches: entries}
	}

	tests := map[string]struct {
		err error
		// want is the part of the message that names the entry.
		want string
		rule config.HTTPRule
	}{
		"headers entry empty rejected": {
			rule: headers(""),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name ""`,
		},
		"headers entry with a NUL rejected": {
			rule: headers("a\x00b"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x00 at byte offset 1 after "a"`,
		},
		"headers entry with a carriage return rejected": {
			rule: headers("a\rb"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x0d at byte offset 1 after "a"`,
		},
		"headers entry with a line feed rejected": {
			rule: headers("a\nb"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x0a at byte offset 1 after "a"`,
		},
		"headers entry with a tab rejected": {
			rule: headers("a\tb"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x09 at byte offset 1 after "a"`,
		},
		"headers entry with a comma rejected": {
			rule: headers("X-A,X-B"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x2c at byte offset 3 after "X-A"`,
		},
		// An entry with a space holds a name before its first space and
		// a value after that space. The name loses each ":" at its end.
		"headers entry with a name and a value accepted": {
			rule: headers("X-My-Header: true"),
		},
		"headers entry with a name and a value without a colon accepted": {
			rule: headers("X-My-Header true"),
		},
		"headers entry with two colons before the value accepted": {
			rule: headers("X-My-Header:: true"),
		},
		"headers entry with a leading colon and a value accepted": {
			rule: headers(":authority: api.example.com"),
		},
		"headers entry with spaces in the value accepted": {
			rule: headers("Authorization: Bearer s3cret  token"),
		},
		"headers entry with a tab in the value accepted": {
			rule: headers("X-A: a\tb"),
		},
		"headers entry with a colon in the value accepted": {
			rule: headers("X-A: b:c"),
		},
		"headers entry with a name of the maximum length and a value accepted": {
			rule: headers(longest + ": v"),
		},
		"headers entry with a value of the maximum length accepted": {
			rule: headers("X-A: " + longest),
		},
		// Each "%" counts as two bytes only in an ADD or REPLACE value.
		"headers entry with a value of the maximum length with a percent sign accepted": {
			rule: headers("X-A: " + longest[1:] + "%"),
		},
		"headers entry with UTF-8 past ASCII in the value accepted": {
			rule: headers("X-A: caf\xc3\xa9"),
		},
		// The message of each entry with a value holds the name and
		// never the value, which can be a credential.
		"headers entry with a leading space rejected": {
			rule: headers(" s3cret"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name ""`,
		},
		"headers entry of a colon and a value rejected": {
			rule: headers(": s3cret"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name ""`,
		},
		"headers entry of one space rejected": {
			rule: headers(" "),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name ""`,
		},
		"headers entry with a value and a name that is not a token rejected": {
			rule: headers("X@A: s3cret"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x40 at byte offset 1 after "X"`,
		},
		"headers entry with a value and a colon inside the name rejected": {
			rule: headers("x:custom: s3cret"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x3a at byte offset 1 after "x"`,
		},
		"headers entry with a value and a name past the maximum length rejected": {
			rule: headers(longest + "a: s3cret"),
			err:  config.ErrHeaderNameInvalid,
			want: "rule 0 headers[0] name too long (16385 > 16384)",
		},
		// An entry without a space is a name, and that name keeps the
		// ":" at its end.
		"headers entry that ends with a colon rejected": {
			rule: headers("X-A:"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x3a at byte offset 3 after "X-A"`,
		},
		"headers entry with a tab before the value rejected": {
			rule: headers("X-A:\ts3cret"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x3a at byte offset 3 after "X-A"`,
		},
		"headers entry with a value after a colon without a space rejected": {
			rule: headers("X-A:s3cret"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x3a at byte offset 3 after "X-A"`,
		},
		// Cilium compares the header with the empty value for an
		// entry that ends with its first space. Terrarium cannot
		// require the empty value.
		"headers entry that ends with its first space rejected": {
			rule: headers("X-A: "),
			err:  config.ErrHeaderValueEmpty,
			want: `rule 0 headers[0] name "X-A"`,
		},
		"headers entry without a colon that ends with its first space rejected": {
			rule: headers("X-A "),
			err:  config.ErrHeaderValueEmpty,
			want: `rule 0 headers[0] name "X-A"`,
		},
		"headers entry with two spaces before the value rejected": {
			rule: headers("X-A:  s3cret"),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value starts with a space`,
		},
		"headers entry of a name and two spaces rejected": {
			rule: headers("X-A:  "),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value starts with a space`,
		},
		"headers entry with a tab after the space rejected": {
			rule: headers("X-A: \ts3cret"),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value starts with a tab`,
		},
		"headers entry with a space after the value rejected": {
			rule: headers("X-A: s3cret "),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value ends with a space`,
		},
		"headers entry with a tab after the value rejected": {
			rule: headers("X-A: s3cret\t"),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value ends with a tab`,
		},
		"headers entry with a NUL in the value rejected": {
			rule: headers("X-A: s3cret\x00d"),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value holds the control character 0x00 at byte offset 6`,
		},
		"headers entry with a carriage return in the value rejected": {
			rule: headers("X-A: s3cret\rd"),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value holds the control character 0x0d at byte offset 6`,
		},
		"headers entry with a value that ends with a line feed rejected": {
			rule: headers("X-A: s3cret\n"),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value holds the control character 0x0a at byte offset 6`,
		},
		"headers entry with a DEL in the value rejected": {
			rule: headers("X-A: s3cret\x7f"),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value holds the control character 0x7f at byte offset 6`,
		},
		"headers entry with a value that is not valid UTF-8 rejected": {
			rule: headers("X-A: s3cret\xffb"),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value holds a byte that is not valid UTF-8 at byte offset 6`,
		},
		"headers entry with a value past the maximum length rejected": {
			rule: headers("X-A: " + longest + "a"),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[0] name "X-A" value too long (16385 > 16384)`,
		},
		"second headers entry value rejected": {
			rule: headers("X-A: v", "X-B: s3cret\n"),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headers[1] name "X-B" value holds the control character 0x0a at byte offset 6`,
		},
		// The validation checks the name of an entry before its value.
		"headers entry with a name and a value that are not valid rejected": {
			rule: headers("X@A: s3cret\n"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x40 at byte offset 1 after "X"`,
		},
		"headerMatches name with a credential rejected": {
			rule: matches(config.HeaderMatch{Name: "Authorization: Bearer s3cret"}),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headerMatches[0] name holds the character 0x3a at byte offset 13 after "Authorization"`,
		},
		"headers entry with a colon after the first character rejected": {
			rule: headers("x:custom"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x3a at byte offset 1 after "x"`,
		},
		"headers entry of one colon rejected": {
			rule: headers(":"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name ":"`,
		},
		"headers entry with two leading colons rejected": {
			rule: headers("::path"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0x3a at byte offset 1 after ":"`,
		},
		"headers entry with a byte past ASCII rejected": {
			rule: headers("a\xffb"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[0] name holds the character 0xff at byte offset 1 after "a"`,
		},
		"second headers entry rejected": {
			rule: headers("X-A", "a,b"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[1] name holds the character 0x2c at byte offset 1 after "a"`,
		},
		"headers entry after an entry with a value rejected": {
			rule: headers("X-A: v", "a,b"),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headers[1] name holds the character 0x2c at byte offset 1 after "a"`,
		},
		"headers entry past the maximum length rejected": {
			rule: headers(longest + "a"),
			err:  config.ErrHeaderNameInvalid,
			want: "rule 0 headers[0] name too long (16385 > 16384)",
		},
		"headers entry with every token character accepted": {
			rule: headers(symbols),
		},
		"headers entry with a leading colon accepted": {
			rule: headers(":authority"),
		},
		"headers entry of the maximum length accepted": {
			rule: headers(longest),
		},
		"headerMatches name with a NUL rejected": {
			rule: matches(config.HeaderMatch{Name: "a\x00b", Value: "v"}),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headerMatches[0] name holds the character 0x00 at byte offset 1 after "a"`,
		},
		"headerMatches name with a carriage return LOG rejected": {
			rule: matches(config.HeaderMatch{Name: "a\rb", Value: "v", Mismatch: config.MismatchLOG}),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headerMatches[0] name holds the character 0x0d at byte offset 1 after "a"`,
		},
		"headerMatches name with a line feed ADD rejected": {
			rule: matches(config.HeaderMatch{Name: "a\nb", Value: "v", Mismatch: config.MismatchADD}),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headerMatches[0] name holds the character 0x0a at byte offset 1 after "a"`,
		},
		"headerMatches name with a line feed DELETE without value rejected": {
			rule: matches(config.HeaderMatch{Name: "a\nb", Mismatch: config.MismatchDELETE}),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headerMatches[0] name holds the character 0x0a at byte offset 1 after "a"`,
		},
		"headerMatches name with a space without value rejected": {
			rule: matches(config.HeaderMatch{Name: "a b"}),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headerMatches[0] name holds the character 0x20 at byte offset 1 after "a"`,
		},
		"headerMatches name with a colon after the first character REPLACE rejected": {
			rule: matches(config.HeaderMatch{Name: "x:custom", Value: "v", Mismatch: config.MismatchREPLACE}),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headerMatches[0] name holds the character 0x3a at byte offset 1 after "x"`,
		},
		"headerMatches name of one colon rejected": {
			rule: matches(config.HeaderMatch{Name: ":", Value: "v"}),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headerMatches[0] name ":"`,
		},
		"second headerMatches name rejected": {
			rule: matches(
				config.HeaderMatch{Name: "X-A", Value: "v"},
				config.HeaderMatch{Name: "a=b", Value: "v"},
			),
			err:  config.ErrHeaderNameInvalid,
			want: `rule 0 headerMatches[1] name holds the character 0x3d at byte offset 1 after "a"`,
		},
		"headerMatches name past the maximum length rejected": {
			rule: matches(config.HeaderMatch{Name: longest + "a", Value: "v"}),
			err:  config.ErrHeaderNameInvalid,
			want: "rule 0 headerMatches[0] name too long (16385 > 16384)",
		},
		"headerMatches empty name rejected as empty": {
			rule: matches(config.HeaderMatch{Value: "v"}),
			err:  config.ErrHeaderMatchNameEmpty,
			want: "rule 0 headerMatches[0]",
		},
		"headerMatches name with every token character REPLACE accepted": {
			rule: matches(config.HeaderMatch{Name: symbols, Value: "v", Mismatch: config.MismatchREPLACE}),
		},
		"headerMatches name with a leading colon accepted": {
			rule: matches(config.HeaderMatch{Name: ":authority", Value: "api.example.com"}),
		},
		"headerMatches name of the maximum length ADD accepted": {
			rule: matches(config.HeaderMatch{Name: longest, Value: "v", Mismatch: config.MismatchADD}),
		},
		"headerMatches value with a NUL rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\x00d"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x00 at byte offset 6`,
		},
		"headerMatches value with a carriage return REPLACE rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\rd", Mismatch: config.MismatchREPLACE}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x0d at byte offset 6`,
		},
		"headerMatches value with a line feed ADD rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\nd", Mismatch: config.MismatchADD}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x0a at byte offset 6`,
		},
		"headerMatches value with a line feed LOG rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\nd", Mismatch: config.MismatchLOG}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x0a at byte offset 6`,
		},
		"headerMatches value with a line feed DELETE rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\nd", Mismatch: config.MismatchDELETE}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x0a at byte offset 6`,
		},
		"headerMatches value that ends with a line feed rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\n"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x0a at byte offset 6`,
		},
		"headerMatches value with the first control character rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "\x01s3cret"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x01 at byte offset 0`,
		},
		"headerMatches value with the control character before the space rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\x1f"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x1f at byte offset 6`,
		},
		"headerMatches value with a DEL rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\x7f"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x7f at byte offset 6`,
		},
		"second headerMatches value rejected": {
			rule: matches(
				config.HeaderMatch{Name: "X-A", Value: "v"},
				config.HeaderMatch{Name: "X-B", Value: "s3cret\n"},
			),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[1] name "X-B" value holds the control character 0x0a at byte offset 6`,
		},
		"headerMatches value past the maximum length rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: longest + "a"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value too long (16385 > 16384)`,
		},
		"headerMatches value with a tab accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "a\tb", Mismatch: config.MismatchADD}),
		},
		"headerMatches value with spaces accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "a b  c", Mismatch: config.MismatchADD}),
		},
		// HTTP does not allow a space or a tab at either end of a
		// header value. Envoy removes them from each header value of an
		// HTTP/1 request, but it keeps them in an HTTP/2 request.
		"headerMatches value with a space at each end ADD rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: " s3cret b ", Mismatch: config.MismatchADD}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value starts with a space`,
		},
		"headerMatches value with a leading space rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: " s3cret"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value starts with a space`,
		},
		"headerMatches value with a trailing space REPLACE rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret ", Mismatch: config.MismatchREPLACE}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value ends with a space`,
		},
		"headerMatches value with a leading tab LOG rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "\ts3cret", Mismatch: config.MismatchLOG}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value starts with a tab`,
		},
		"headerMatches value with a trailing tab ADD rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\t", Mismatch: config.MismatchADD}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value ends with a tab`,
		},
		"headerMatches value of one tab DELETE rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "\t", Mismatch: config.MismatchDELETE}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value starts with a tab`,
		},
		"headerMatches value of one space rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: " "}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value starts with a space`,
		},
		// The detail names a control character before a space or a tab
		// at either end.
		"headerMatches value with a leading tab and a line feed rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "\ts3cret\n"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x0a at byte offset 7`,
		},
		"headerMatches value with UTF-8 past ASCII accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "caf\xc3\xa9 \xc3\xbf", Mismatch: config.MismatchADD}),
		},
		"headerMatches value with the replacement character accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "a\xef\xbf\xbdb", Mismatch: config.MismatchADD}),
		},
		// The Envoy bootstrap holds only UTF-8 text.
		"headerMatches value with a byte that is not valid UTF-8 rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\xffb"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds a byte that is not valid UTF-8 at byte offset 6`,
		},
		"headerMatches value with a continuation byte first ADD rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "\x80s3cret", Mismatch: config.MismatchADD}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds a byte that is not valid UTF-8 at byte offset 0`,
		},
		"headerMatches value that ends in a truncated sequence REPLACE rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret caf\xc3", Mismatch: config.MismatchREPLACE}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds a byte that is not valid UTF-8 at byte offset 10`,
		},
		"headerMatches value with an overlong sequence LOG rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\xc0\xaf", Mismatch: config.MismatchLOG}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds a byte that is not valid UTF-8 at byte offset 6`,
		},
		"headerMatches value with a surrogate DELETE rejected": {
			rule: matches(config.HeaderMatch{
				Name: "X-A", Value: "s3cret\xed\xa0\x80", Mismatch: config.MismatchDELETE,
			}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds a byte that is not valid UTF-8 at byte offset 6`,
		},
		"headerMatches value with a byte that is not valid UTF-8 before a control character rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\xc3\n"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds a byte that is not valid UTF-8 at byte offset 6`,
		},
		"headerMatches value with a control character before a byte that is not valid UTF-8 rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "s3cret\n\xff"}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value holds the control character 0x0a at byte offset 6`,
		},
		"headerMatches value with the first and the last printable character accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: "a ~"}),
		},
		"headerMatches value of the maximum length REPLACE accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: longest, Mismatch: config.MismatchREPLACE}),
		},
		// The route of an ADD or REPLACE entry adds the value as an
		// Envoy format string, which holds each "%" twice.
		"headerMatches value with a percent sign past the maximum length ADD rejected": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: longest[1:] + "%", Mismatch: config.MismatchADD}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value too long (16385 > 16384, each "%" counts as two bytes)`,
		},
		"headerMatches value of percent signs past the maximum length REPLACE rejected": {
			rule: matches(config.HeaderMatch{
				Name: "X-A", Value: strings.Repeat("%", 8193), Mismatch: config.MismatchREPLACE,
			}),
			err:  config.ErrHeaderValueInvalid,
			want: `rule 0 headerMatches[0] name "X-A" value too long (16386 > 16384, each "%" counts as two bytes)`,
		},
		"headerMatches value with a percent sign of the maximum length ADD accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: longest[2:] + "%", Mismatch: config.MismatchADD}),
		},
		"headerMatches value of percent signs of the maximum length REPLACE accepted": {
			rule: matches(config.HeaderMatch{
				Name: "X-A", Value: strings.Repeat("%", 8192), Mismatch: config.MismatchREPLACE,
			}),
		},
		"headerMatches value of the maximum length with a percent sign accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: longest[1:] + "%"}),
		},
		"headerMatches value of the maximum length with a percent sign LOG accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: longest[1:] + "%", Mismatch: config.MismatchLOG}),
		},
		"headerMatches value of the maximum length with a percent sign DELETE accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A", Value: longest[1:] + "%", Mismatch: config.MismatchDELETE}),
		},
		"headerMatches without value accepted": {
			rule: matches(config.HeaderMatch{Name: "X-A"}),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{tt.rule}},
					}},
				}),
			}

			err := cfg.Validate(t.Context())
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				// The message names the entry and the first character
				// that is not valid. It does not hold a header value,
				// which can be a credential.
				require.EqualError(t, err, tt.err.Error()+": "+tt.want)
				assert.NotContains(t, err.Error(), "s3cret")

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestParseConfigInvalidHeaders checks that [config.ParseConfig]
// rejects a policy whose HTTP rule holds a header name or a header
// value that Envoy does not accept. Envoy does not load the proxy
// bootstrap of most of these rules. The test also checks that
// [config.ParseConfig] accepts a headers entry in the Cilium form of a
// name and a value.
func TestParseConfigInvalidHeaders(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		rule string
		err  error
	}{
		"headers entry empty": {
			rule: `headers: [""]`,
			err:  config.ErrHeaderNameInvalid,
		},
		"headers entry with a line feed": {
			rule: `headers: ["a\nb"]`,
			err:  config.ErrHeaderNameInvalid,
		},
		"headers entry with a NUL": {
			rule: `headers: ["a\0b"]`,
			err:  config.ErrHeaderNameInvalid,
		},
		"headers entry with a name and a value": {
			rule: `headers: ["X-My-Header: true"]`,
		},
		"headers entry with a name and a value in single quotes": {
			rule: `headers: ['X-My-Header: true']`,
		},
		"headers entry with a value and a name that is not a token": {
			rule: `headers: ["X@A: true"]`,
			err:  config.ErrHeaderNameInvalid,
		},
		"headers entry that ends with its first space": {
			rule: `headers: ["X-A: "]`,
			err:  config.ErrHeaderValueEmpty,
		},
		"headers entry with two spaces before the value": {
			rule: `headers: ["X-A:  true"]`,
			err:  config.ErrHeaderValueInvalid,
		},
		"headers entry with a line feed in the value": {
			rule: `headers: ["X-A: c\nd"]`,
			err:  config.ErrHeaderValueInvalid,
		},
		"headerMatches name with a carriage return": {
			rule: `headerMatches: [{name: "a\rb", mismatch: DELETE}]`,
			err:  config.ErrHeaderNameInvalid,
		},
		"headerMatches value with a line feed ADD": {
			rule: `headerMatches: [{name: X-A, value: "c\nd", mismatch: ADD}]`,
			err:  config.ErrHeaderValueInvalid,
		},
		"headerMatches value with a NUL": {
			rule: `headerMatches: [{name: X-A, value: "c\0d"}]`,
			err:  config.ErrHeaderValueInvalid,
		},
		// A literal block scalar keeps the line feed of its last line.
		"headerMatches value from a literal block scalar": {
			rule: "headerMatches:\n" +
				"                - name: X-A\n" +
				"                  value: |\n" +
				"                    token\n",
			err: config.ErrHeaderValueInvalid,
		},
		"headerMatches value from a stripped block scalar": {
			rule: "headerMatches:\n" +
				"                - name: X-A\n" +
				"                  value: |-\n" +
				"                    token\n",
		},
		"headerMatches value with a trailing space": {
			rule: `headerMatches: [{name: X-A, value: "token "}]`,
			err:  config.ErrHeaderValueInvalid,
		},
		"headerMatches value with a leading tab ADD": {
			rule: `headerMatches: [{name: X-A, value: "\ttoken", mismatch: ADD}]`,
			err:  config.ErrHeaderValueInvalid,
		},
		// YAML reads the escape \xff as the character U+00FF, so the
		// value is valid UTF-8.
		"headerMatches value with a YAML escape past ASCII": {
			rule: `headerMatches: [{name: X-A, value: "a\xffb", mismatch: ADD}]`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			policy := "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: test.example\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - " + tt.rule + "\n"

			_, err := config.ParseConfig(t.Context(), []byte(policy))
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestValidateHTTPRulePatterns checks the path, the method, and the
// host of an HTTP rule. Each of them is a regular expression that must
// compile and that must not be longer than 1000 bytes. Envoy does not
// load a route whose regular expression does not compile in RE2. The
// RE2 program of each of them must also fit in
// [config.MaxRegexProgramSize], because Envoy does not load a route
// whose program is larger. Envoy 1.40.2 reports the sizes that the
// messages give. The HTTP rule of each case sits in the second egress
// rule, so each message names rule 1.
func TestValidateHTTPRulePatterns(t *testing.T) {
	t.Parallel()

	longest := strings.Repeat("a", 1000)

	// The program of this pattern holds 9000 instructions that match a
	// character. Each case adds a repetition to it. The program of the
	// regular expression in the bootstrap then has the size of the
	// limit or one instruction more.
	large := strings.Repeat("a{1000}", 9)

	// The compiler of RE2 allocates 698992 instructions for this path.
	// The count includes the four instructions that the program of each
	// path holds besides those of the path: one that fails, one that
	// matches, and two of the loop that skips the text before a match.
	nearBudget := strings.Repeat(`\PS{1000}`, 22) + `\PS{548}`

	tests := map[string]struct {
		err error
		// want is the part of the message that names the rule and the
		// pattern.
		want string
		rule config.HTTPRule
	}{
		"path with an open group rejected": {
			rule: config.HTTPRule{Path: "("},
			err:  config.ErrPathInvalidRegex,
			want: `rule 1 path "("`,
		},
		"path longer than the limit rejected": {
			rule: config.HTTPRule{Path: longest + "a"},
			err:  config.ErrPathInvalidRegex,
			want: "rule 1 path too long (1001 > 1000)",
		},
		"path of the maximum length accepted": {
			rule: config.HTTPRule{Path: longest},
		},
		"method with an open group rejected": {
			rule: config.HTTPRule{Method: "("},
			err:  config.ErrMethodInvalidRegex,
			want: `rule 1 method "("`,
		},
		"method longer than the limit rejected": {
			rule: config.HTTPRule{Method: longest + "a"},
			err:  config.ErrMethodInvalidRegex,
			want: "rule 1 method too long (1001 > 1000)",
		},
		"method of the maximum length accepted": {
			rule: config.HTTPRule{Method: longest},
		},
		"host with an open group rejected": {
			rule: config.HTTPRule{Host: "("},
			err:  config.ErrHostInvalidRegex,
			want: `rule 1 host "("`,
		},
		"host with an open group after a literal rejected": {
			rule: config.HTTPRule{Host: "(a"},
			err:  config.ErrHostInvalidRegex,
			want: `rule 1 host "(a"`,
		},
		"host with two repetition operators rejected": {
			rule: config.HTTPRule{Host: "a**"},
			err:  config.ErrHostInvalidRegex,
			want: `rule 1 host "a**"`,
		},
		"host that ends with a backslash rejected": {
			rule: config.HTTPRule{Host: `a\`},
			err:  config.ErrHostInvalidRegex,
			want: `rule 1 host "a\\"`,
		},
		"host with an open group and an open class rejected": {
			rule: config.HTTPRule{Host: "(a["},
			err:  config.ErrHostInvalidRegex,
			want: `rule 1 host "(a["`,
		},
		// The Envoy route holds the host in a group. The ")" of this
		// host closes that group, and the ")" of that group closes the
		// group that this host opens, so Envoy loads the route.
		"host that closes a group and opens a group rejected": {
			rule: config.HTTPRule{Host: "a)(b"},
			err:  config.ErrHostInvalidRegex,
			want: `rule 1 host "a)(b"`,
		},
		"host longer than the limit rejected": {
			rule: config.HTTPRule{Host: longest + "a"},
			err:  config.ErrHostInvalidRegex,
			want: "rule 1 host too long (1001 > 1000)",
		},
		// The limit counts bytes. Each character of this host takes two
		// bytes.
		"host of 501 characters of two bytes rejected": {
			rule: config.HTTPRule{Host: strings.Repeat("\u00e9", 501)},
			err:  config.ErrHostInvalidRegex,
			want: "rule 1 host too long (1002 > 1000)",
		},
		"host of the maximum length accepted": {
			rule: config.HTTPRule{Host: longest},
		},
		"host with anchors accepted": {
			rule: config.HTTPRule{Host: `^api\.example\.com$`},
		},
		// The program of each of these patterns is larger than the
		// Envoy default of 100 instructions.
		"path of 150 literal characters accepted": {
			rule: config.HTTPRule{Path: "/" + strings.Repeat("a", 150)},
		},
		"host with a repetition of 1000 accepted": {
			rule: config.HTTPRule{Host: "a{1000}"},
		},
		"method with nested repetitions accepted": {
			rule: config.HTTPRule{Method: "(((a{10}){10}){10})"},
		},
		// The bootstrap holds the path as it is. RE2 adds four
		// instructions to its program: one that fails, one that
		// matches, and two of the loop that skips the text before a
		// match.
		"path with a program of the maximum size accepted": {
			rule: config.HTTPRule{Path: large + "a{996}"},
		},
		"path with a program larger than the limit rejected": {
			rule: config.HTTPRule{Path: large + "a{997}"},
			err:  config.ErrRegexTooLarge,
			want: "rule 1 path (10001 > 10000)",
		},
		// The bootstrap holds the method as it is, so RE2 adds the same
		// four instructions to its program.
		"method with a program of the maximum size accepted": {
			rule: config.HTTPRule{Method: large + "a{996}"},
		},
		"method with a program larger than the limit rejected": {
			rule: config.HTTPRule{Method: large + "a{997}"},
			err:  config.ErrRegexTooLarge,
			want: "rule 1 method (10001 > 10000)",
		},
		// The bootstrap holds the host between "^(?:" and ")(:[0-9]+)?$",
		// which take eight instructions together with the instructions
		// that fail and match.
		"host with a program of the maximum size accepted": {
			rule: config.HTTPRule{Host: large + "a{992}"},
		},
		"host with a program larger than the limit rejected": {
			rule: config.HTTPRule{Host: large + "a{993}"},
			err:  config.ErrRegexTooLarge,
			want: "rule 1 host (10001 > 10000)",
		},
		// The bootstrap holds the host without the anchors of the
		// pattern, so the anchors do not count twice.
		"host with anchors and a program of the maximum size accepted": {
			rule: config.HTTPRule{Host: "^" + large + "a{992}$"},
		},
		// RE2 copies the class of each inner loop into the lists of the
		// outer loops when it flattens the program. The pattern is 24
		// bytes long.
		"path with nested loops that match the empty string rejected": {
			rule: config.HTTPRule{Path: `(?:(?s:(?:|\PS)*)*){300}`},
			err:  config.ErrRegexTooLarge,
			want: "rule 1 path (11404 > 10000)",
		},
		"path of nested loops with a program of the maximum size accepted": {
			rule: config.HTTPRule{Path: `(?:(?s:(?:|\PS)*)*){263}aa`},
		},
		"path of nested loops with a program larger than the limit rejected": {
			rule: config.HTTPRule{Path: `(?:(?s:(?:|\PS)*)*){263}aaa`},
			err:  config.ErrRegexTooLarge,
			want: "rule 1 path (10001 > 10000)",
		},
		// RE2 compiles each empty group to a no-op instruction. The
		// compiler allocates more than 200000 instructions for each of
		// these patterns, and RE2 removes the no-op instructions before
		// it reports the size. The programs hold 4 and 1004 instructions.
		"path of empty groups in a repetition accepted": {
			rule: config.HTTPRule{Path: "(?:" + strings.Repeat("(?:)", 201) + "){1000}"},
		},
		"path of a literal and empty groups in a repetition accepted": {
			rule: config.HTTPRule{Path: "(?:x" + strings.Repeat("(?:)", 199) + "){1000}"},
		},
		// The memory budget of RE2 holds 698996 instructions, and RE2
		// does not compile a pattern that needs more. The compiler
		// allocates that many instructions for the first of these
		// patterns. The class at the end of each pattern does not match a
		// byte in Latin-1 mode, so the program never matches and keeps
		// one instruction.
		"path with unreachable instructions at the memory budget of RE2 accepted": {
			rule: config.HTTPRule{Path: nearBudget + "aaaa" + `[^\x00-\xff]`},
		},
		"path with unreachable instructions past the memory budget of RE2 rejected": {
			rule: config.HTTPRule{Path: nearBudget + "aaaaa" + `[^\x00-\xff]`},
			err:  config.ErrRegexTooLarge,
			want: "rule 1 path: program too large for the memory budget of RE2",
		},
		// RE2 needs about 3.4 million instructions for this pattern.
		"path with a program past the memory budget of RE2 rejected": {
			rule: config.HTTPRule{Path: strings.Repeat(`\PS{1000}`, 111)},
			err:  config.ErrRegexTooLarge,
			want: "rule 1 path: program too large for the memory budget of RE2",
		},
		// In Latin-1 mode, RE2 does not accept an escape of a character
		// greater than 0xFF.
		"path with an escape of a character greater than 0xFF rejected": {
			rule: config.HTTPRule{Path: `/\x{100}`},
			err:  config.ErrPathInvalidRegex,
			want: `rule 1 path "/\\x{100}": RE2 does not parse the regex: invalid escape sequence: \x{100`,
		},
		"method with an escape of a character greater than 0xFF rejected": {
			rule: config.HTTPRule{Method: `\x{100}`},
			err:  config.ErrMethodInvalidRegex,
			want: `rule 1 method "\\x{100}": RE2 does not parse the regex: invalid escape sequence: \x{100`,
		},
		"host with a class of characters greater than 0xFF rejected": {
			rule: config.HTTPRule{Host: `[\x{100}-\x{200}]`},
			err:  config.ErrHostInvalidRegex,
			want: `rule 1 host "[\\x{100}-\\x{200}]": RE2 does not parse the regex: invalid escape sequence: \x{100`,
		},
		"path with an escape of 0xFF accepted": {
			rule: config.HTTPRule{Path: `/\x{FF}`},
		},
		// Envoy reads each byte of a pattern as one character, so this
		// class holds the two bytes of its character. As one character,
		// the class gives a program of 5004 instructions.
		"path with a class of a character of two bytes rejected": {
			rule: config.HTTPRule{Path: strings.Repeat("[\u00e9]{1000}", 5)},
			err:  config.ErrRegexTooLarge,
			want: "rule 1 path (10004 > 10000)",
		},
		// The class of the characters that are not symbols holds 16
		// ranges of Latin-1 characters in three bytes. A pattern without
		// a repetition with a count does not hold more instructions for
		// each of its bytes.
		"path of the longest sequence of the class with the most ranges accepted": {
			rule: config.HTTPRule{Path: strings.Repeat(`\PS`, 333)},
		},
		"path, method, and host accepted": {
			rule: config.HTTPRule{Path: "/v1/.*", Method: "GET|HEAD", Host: `api\.example\.com`},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{
				Egress: egressRules(
					config.EgressRule{ToCIDR: []string{"192.0.2.0/24"}},
					config.EgressRule{
						ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
						ToPorts: []config.PortRule{{
							Ports: []config.Port{{Port: "443"}},
							Rules: &config.L7Rules{HTTP: []config.HTTPRule{tt.rule}},
						}},
					},
				),
			}

			err := cfg.Validate(t.Context())
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				require.EqualError(t, err, tt.err.Error()+": "+tt.want)

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestParseConfigInvalidHost checks that [config.ParseConfig] rejects
// a policy whose HTTP rule holds a host that is not a valid regular
// expression, or a host that is longer than 1000 bytes. Envoy does not
// load the proxy bootstrap of a host that does not compile.
func TestParseConfigInvalidHost(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		rule string
		err  error
	}{
		"open group": {
			rule: `host: "("`,
			err:  config.ErrHostInvalidRegex,
		},
		"open group after a literal": {
			rule: `host: '(a'`,
			err:  config.ErrHostInvalidRegex,
		},
		"two repetition operators": {
			rule: `host: "a**"`,
			err:  config.ErrHostInvalidRegex,
		},
		"backslash at the end": {
			rule: `host: 'a\'`,
			err:  config.ErrHostInvalidRegex,
		},
		"5000 characters": {
			rule: `host: "` + strings.Repeat("a", 5000) + `"`,
			err:  config.ErrHostInvalidRegex,
		},
		"escaped dots": {
			rule: `host: 'api\.example\.com'`,
		},
		"escaped dots with a path and a method": {
			rule: `{host: 'api\.example\.com', path: "/v1/.*", method: GET}`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			policy := "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: test.example\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n" +
				"        rules:\n" +
				"          http:\n" +
				"            - " + tt.rule + "\n"

			_, err := config.ParseConfig(t.Context(), []byte(policy))
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				assert.ErrorContains(t, err, "rule 0 host")

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestValidateHeaderMatchAfterChange checks which headerMatches entries
// the validation rejects because an earlier entry of the same HTTP rule
// changes their header. Cilium compares such an entry with the changed
// header, and the Envoy routes compare it with the request that the
// client sent.
func TestValidateHeaderMatchAfterChange(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		matches []config.HeaderMatch
		err     error
		want    string
	}{
		"REPLACE after REPLACE rejected": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchREPLACE},
				{Name: "X-A", Value: "two", Mismatch: config.MismatchREPLACE},
			},
			err:  config.ErrHeaderMatchMismatchAfterChange,
			want: `rule 0 headerMatches[1] name "X-A" mismatch "REPLACE" follows headerMatches[0] mismatch "REPLACE"`,
		},
		"LOG after REPLACE rejected": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchREPLACE},
				{Name: "X-A", Value: "one", Mismatch: config.MismatchLOG},
			},
			err:  config.ErrHeaderMatchMismatchAfterChange,
			want: `rule 0 headerMatches[1] name "X-A" mismatch "LOG" follows headerMatches[0] mismatch "REPLACE"`,
		},
		"ADD after ADD rejected": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchADD},
				{Name: "X-A", Value: "two", Mismatch: config.MismatchADD},
			},
			err:  config.ErrHeaderMatchMismatchAfterChange,
			want: `rule 0 headerMatches[1] name "X-A" mismatch "ADD" follows headerMatches[0] mismatch "ADD"`,
		},
		"DELETE with value after ADD rejected": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchADD},
				{Name: "X-A", Value: "two", Mismatch: config.MismatchDELETE},
			},
			err:  config.ErrHeaderMatchMismatchAfterChange,
			want: `rule 0 headerMatches[1] name "X-A" mismatch "DELETE" follows headerMatches[0] mismatch "ADD"`,
		},
		"ADD after DELETE with value rejected": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchDELETE},
				{Name: "X-A", Value: "two", Mismatch: config.MismatchADD},
			},
			err:  config.ErrHeaderMatchMismatchAfterChange,
			want: `rule 0 headerMatches[1] name "X-A" mismatch "ADD" follows headerMatches[0] mismatch "DELETE"`,
		},
		"LOG after ADD without value rejected": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Mismatch: config.MismatchADD},
				{Name: "X-A", Mismatch: config.MismatchLOG},
			},
			err:  config.ErrHeaderMatchMismatchAfterChange,
			want: `rule 0 headerMatches[1] name "X-A" mismatch "LOG" follows headerMatches[0] mismatch "ADD"`,
		},
		"name in another case rejected": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchREPLACE},
				{Name: "x-a", Value: "two", Mismatch: config.MismatchADD},
			},
			err:  config.ErrHeaderMatchMismatchAfterChange,
			want: `rule 0 headerMatches[1] name "x-a" mismatch "ADD" follows headerMatches[0] mismatch "REPLACE"`,
		},
		"entries of other headers between the two rejected": {
			matches: []config.HeaderMatch{
				{Name: "X-Token", Value: "secret"},
				{Name: "X-A", Value: "one", Mismatch: config.MismatchREPLACE},
				{Name: "X-B", Value: "one", Mismatch: config.MismatchREPLACE},
				{Name: "X-A", Value: "two", Mismatch: config.MismatchLOG},
			},
			err:  config.ErrHeaderMatchMismatchAfterChange,
			want: `rule 0 headerMatches[3] name "X-A" mismatch "LOG" follows headerMatches[1] mismatch "REPLACE"`,
		},
		"first of two earlier changes named": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchLOG},
				{Name: "X-A", Value: "one", Mismatch: config.MismatchADD},
				{Name: "X-A", Value: "two", Mismatch: config.MismatchREPLACE},
			},
			err:  config.ErrHeaderMatchMismatchAfterChange,
			want: `rule 0 headerMatches[2] name "X-A" mismatch "REPLACE" follows headerMatches[1] mismatch "ADD"`,
		},
		"entry without mismatch after REPLACE accepted": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchREPLACE},
				{Name: "X-A", Value: "one"},
			},
		},
		"DELETE without value after REPLACE accepted": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchREPLACE},
				{Name: "X-A", Mismatch: config.MismatchDELETE},
			},
		},
		"REPLACE after LOG accepted": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchLOG},
				{Name: "X-A", Value: "two", Mismatch: config.MismatchREPLACE},
			},
		},
		"LOG after LOG accepted": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchLOG},
				{Name: "X-A", Value: "two", Mismatch: config.MismatchLOG},
			},
		},
		"ADD after DELETE without value accepted": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Mismatch: config.MismatchDELETE},
				{Name: "X-A", Value: "one", Mismatch: config.MismatchADD},
			},
		},
		"REPLACE after entry without mismatch accepted": {
			matches: []config.HeaderMatch{
				{Name: "X-A"},
				{Name: "X-A", Value: "one", Mismatch: config.MismatchREPLACE},
			},
		},
		"changes to two headers accepted": {
			matches: []config.HeaderMatch{
				{Name: "X-A", Value: "one", Mismatch: config.MismatchREPLACE},
				{Name: "X-B", Value: "one", Mismatch: config.MismatchREPLACE},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							// An entry of another HTTP rule does not
							// count as an earlier entry. The two rules
							// have different literal paths, so no
							// request matches both.
							{Path: "/zero", HeaderMatches: []config.HeaderMatch{
								{Name: "X-A", Value: "zero", Mismatch: config.MismatchREPLACE},
							}},
							{Path: "/one", HeaderMatches: tt.matches},
						}},
					}},
				}),
			}

			err := cfg.Validate(t.Context())
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				assert.ErrorContains(t, err, tt.want)

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestNamedPortValidation(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg *config.Config
		err error
	}{
		"named port https accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "https"}}}},
				}),
			},
		},
		"named port http accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "http"}}}},
				}),
			},
		},
		"named port dns accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "dns"}}}},
				}),
			},
		},
		"named port domain accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "domain"}}}},
				}),
			},
		},
		"unknown named port rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "zzz-unknown"}}}},
				}),
			},
			err: config.ErrPortInvalid,
		},
		"invalid syntax rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "abc!!"}}}},
				}),
			},
			err: config.ErrPortInvalid,
		},
		"negative port rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "-1"}}}},
				}),
			},
			err: config.ErrPortInvalid,
		},
		"endPort with named port silently ignored": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "https", EndPort: 500}}}},
				}),
			},
		},
		"L7 on named port http accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "http"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
		},
		"L7 on named port https accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "https"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
		},
		"L7 on named port dns valid": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "dns.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "dns"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				}),
			},
		},
		"uppercase named port normalized": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "HTTPS"}}}},
				}),
			},
		},
		"port 65536 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "65536"}}}},
				}),
			},
			err: config.ErrPortInvalid,
		},
		"port 70000 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "70000"}}}},
				}),
			},
			err: config.ErrPortInvalid,
		},
		"port 65535 accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "65535"}}}},
				}),
			},
		},
		"endPort 70000 rejected": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "443", EndPort: 70000}}}},
				}),
			},
			err: config.ErrEndPortInvalid,
		},
		"port 0 accepted": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToCIDRSet: []config.CIDRRule{{CIDR: "0.0.0.0/0"}},
					ToPorts:   []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				}),
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := tt.cfg.Validate(t.Context())
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestUnsupportedSelectors(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err       error
		yaml      string
		wantRules int
	}{
		"toEndpoints with labels rejected": {
			yaml: `
egress:
  - toEndpoints:
      - matchLabels:
          role: backend
    toPorts:
      - ports:
          - port: "443"
`,
			err: config.ErrUnsupportedSelector,
		},
		"toEndpoints wildcard rejected": {
			yaml: `
egress:
  - toEndpoints:
      - {}
`,
			err: config.ErrUnsupportedSelector,
		},
		"toEndpoints empty list selects nothing": {
			yaml: `
egress:
  - toEndpoints: []
    toCIDR:
      - 10.0.0.0/8
`,
			wantRules: 1,
		},
		"toEndpoints nil not rejected": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
`,
			wantRules: 1,
		},
		"toEntities world expanded to CIDRs": {
			yaml: `
egress:
  - toEntities:
      - world
`,
			wantRules: 1,
		},
		"toEntities host rejected": {
			yaml: `
egress:
  - toEntities:
      - host
`,
			err: config.ErrUnsupportedEntity,
		},
		"toEntities mixed world and host rejected": {
			yaml: `
egress:
  - toEntities:
      - world
      - host
`,
			err: config.ErrUnsupportedEntity,
		},
		"toServices rejected": {
			yaml: `
egress:
  - toServices:
      - k8sService:
          serviceName: my-svc
          namespace: default
`,
			err: config.ErrUnsupportedSelector,
		},
		"toNodes rejected": {
			yaml: `
egress:
  - toNodes:
      - matchLabels:
          node-role: worker
`,
			err: config.ErrUnsupportedSelector,
		},
		"toGroups rejected": {
			yaml: `
egress:
  - toGroups:
      - aws:
          securityGroupsIds:
            - sg-123
`,
			err: config.ErrUnsupportedSelector,
		},
		"toRequires rejected": {
			yaml: `
egress:
  - toRequires:
      - something
`,
			err: config.ErrUnsupportedSelector,
		},
		"icmps valid": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: 8
`,
			wantRules: 1,
		},
		"authentication rejected": {
			yaml: `
egress:
  - authentication:
      mode: required
`,
			err: config.ErrUnsupportedSelector,
		},
		"empty toEntities not rejected": {
			yaml: `
egress:
  - toEntities: []
    toCIDR:
      - 10.0.0.0/8
`,
			wantRules: 1,
		},
		"null toEntities not rejected": {
			yaml: `
egress:
  - toEntities: null
    toCIDR:
      - 10.0.0.0/8
`,
			wantRules: 1,
		},
		"absent toEntities not rejected": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
`,
			wantRules: 1,
		},
		"error message includes field name and rule index": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
  - toEndpoints:
      - matchLabels:
          role: backend
`,
			err: config.ErrUnsupportedSelector,
		},
		"unknown field rejected at parse time": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
    someFutureField: true
`,
		},
		"unknown top-level field rejected": {
			yaml: `
egressPolicy:
  - toFQDNs:
      - matchName: example.com
`,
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

			if tt.wantRules > 0 {
				require.NoError(t, err)
				assert.Len(t, cfg.EgressRules(), tt.wantRules)

				return
			}

			// Unknown field cases: expect a parse error (not a sentinel)
			require.Error(t, err)
		})
	}

	// Verify the error message format includes field name and rule index.
	t.Run("error format", func(t *testing.T) {
		t.Parallel()

		_, err := config.ParseConfig(t.Context(), []byte(`
egress:
  - toCIDR:
      - 10.0.0.0/8
  - toEndpoints:
      - matchLabels:
          role: backend
`))
		require.ErrorIs(t, err, config.ErrUnsupportedSelector)
		assert.ErrorContains(t, err, "rule 1 has toEndpoints")
	})
}

func TestToEntitiesWorldExpansion(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml     string
		err      error
		wantCIDR []string
	}{
		"world expands to dual-stack CIDRs": {
			yaml: `
egress:
  - toEntities:
      - world
`,
			wantCIDR: []string{"0.0.0.0/0", "::/0"},
		},
		"world with toPorts preserved": {
			yaml: `
egress:
  - toEntities:
      - world
    toPorts:
      - ports:
          - port: "443"
`,
			wantCIDR: []string{"0.0.0.0/0", "::/0"},
		},
		"world with toCIDR rejected (mutual exclusivity)": {
			yaml: `
egress:
  - toEntities:
      - world
    toCIDR:
      - 10.0.0.0/8
`,
			err: config.ErrEntitiesMixedL3,
		},
		"world with toCIDRSet rejected (mutual exclusivity)": {
			yaml: `
egress:
  - toEntities:
      - world
    toCIDRSet:
      - cidr: 10.0.0.0/8
`,
			err: config.ErrEntitiesMixedL3,
		},
		"world with toFQDNs rejected (mutual exclusivity)": {
			yaml: `
egress:
  - toEntities:
      - world
    toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
`,
			err: config.ErrEntitiesMixedL3,
		},
		"mixed-case World rejected": {
			yaml: `
egress:
  - toEntities:
      - World
`,
			err: config.ErrUnsupportedEntity,
		},
		"toEntities all expanded to dual-stack CIDRs": {
			yaml: `
egress:
  - toEntities:
      - all
`,
			wantCIDR: []string{"0.0.0.0/0", "::/0"},
		},
		"toEntities all with toPorts": {
			yaml: `
egress:
  - toEntities:
      - all
    toPorts:
      - ports:
          - port: "443"
`,
			wantCIDR: []string{"0.0.0.0/0", "::/0"},
		},
		"world-ipv4 expands to IPv4 only": {
			yaml: `
egress:
  - toEntities:
      - world-ipv4
`,
			wantCIDR: []string{"0.0.0.0/0"},
		},
		"world-ipv6 expands to IPv6 only": {
			yaml: `
egress:
  - toEntities:
      - world-ipv6
`,
			wantCIDR: []string{"::/0"},
		},
		"mixed-case World-IPv4 rejected": {
			yaml: `
egress:
  - toEntities:
      - World-IPv4
`,
			err: config.ErrUnsupportedEntity,
		},
		"world-ipv6 with toPorts": {
			yaml: `
egress:
  - toEntities:
      - world-ipv6
    toPorts:
      - ports:
          - port: "443"
`,
			wantCIDR: []string{"::/0"},
		},
		"world-ipv4 combined with world-ipv6": {
			yaml: `
egress:
  - toEntities:
      - world-ipv4
      - world-ipv6
`,
			wantCIDR: []string{"0.0.0.0/0", "::/0"},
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

			rules := cfg.EgressRules()
			require.Len(t, rules, 1)
			assert.Equal(t, tt.wantCIDR, rules[0].ToCIDR)
			assert.Empty(t, rules[0].ToEntities)
		})
	}
}

func TestToEndpointsRejected(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		yaml     string
		err      error
		wantCIDR []string
	}{
		"wildcard rejected": {
			yaml: `
egress:
  - toEndpoints:
      - {}
`,
			err: config.ErrUnsupportedSelector,
		},
		"wildcard with toPorts rejected": {
			yaml: `
egress:
  - toEndpoints:
      - {}
    toPorts:
      - ports:
          - port: "443"
`,
			err: config.ErrUnsupportedSelector,
		},
		"wildcard with toCIDR rejected": {
			yaml: `
egress:
  - toEndpoints:
      - {}
    toCIDR:
      - 10.0.0.0/8
`,
			err: config.ErrUnsupportedSelector,
		},
		"wildcard with toCIDRSet rejected": {
			yaml: `
egress:
  - toEndpoints:
      - {}
    toCIDRSet:
      - cidr: 10.0.0.0/8
`,
			err: config.ErrUnsupportedSelector,
		},
		"wildcard with toFQDNs rejected": {
			yaml: `
egress:
  - toEndpoints:
      - {}
    toFQDNs:
      - matchName: example.com
`,
			err: config.ErrUnsupportedSelector,
		},
		"empty list treated as absent": {
			yaml: `
egress:
  - toEndpoints: []
    toCIDR:
      - 10.0.0.0/8
`,
			wantCIDR: []string{"10.0.0.0/8"},
		},
		"non-empty labels rejected": {
			yaml: `
egress:
  - toEndpoints:
      - matchLabels:
          k: v
`,
			err: config.ErrUnsupportedSelector,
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

			rules := cfg.EgressRules()
			require.Len(t, rules, 1)
			assert.Equal(t, tt.wantCIDR, rules[0].ToCIDR)
			assert.Empty(t, rules[0].ToEndpoints)
		})
	}
}

func TestUnsupportedFeatures(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  error
		yaml string
	}{
		"terminatingTLS rejected": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
        terminatingTLS:
          secret:
            name: my-secret
`,
			err: config.ErrUnsupportedFeature,
		},
		"originatingTLS rejected": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
        originatingTLS:
          secret:
            name: my-secret
`,
			err: config.ErrUnsupportedFeature,
		},
		"serverNames on FQDN without L7 accepted": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - example.com
`,
		},
		"listener rejected": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
        listener:
          envoyConfig:
            name: my-listener
`,
			err: config.ErrUnsupportedFeature,
		},
		"cidrGroupRef rejected": {
			yaml: `
egress:
  - toCIDRSet:
      - cidr: 10.0.0.0/8
        cidrGroupRef: my-cidr-group
`,
			err: config.ErrUnsupportedFeature,
		},
		"cidrGroupSelector rejected": {
			yaml: `
egress:
  - toCIDRSet:
      - cidr: 10.0.0.0/8
        cidrGroupSelector:
          matchLabels:
            env: prod
`,
			err: config.ErrUnsupportedFeature,
		},
		"kafka L7 rejected": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: kafka.example.com
    toPorts:
      - ports:
          - port: "9092"
        rules:
          kafka:
            - topic: my-topic
`,
			err: config.ErrUnsupportedFeature,
		},
		"dns L7 on port 53 accepted": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: dns.example.com
    toPorts:
      - ports:
          - port: "53"
        rules:
          dns:
            - matchPattern: "*.example.com"
`,
		},
		"l7proto rejected": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
        rules:
          l7proto: envoy.filters.network.my_filter
`,
			err: config.ErrUnsupportedFeature,
		},
		"l7 generic rejected": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
        rules:
          l7:
            - action: allow
`,
			err: config.ErrUnsupportedFeature,
		},
		"empty serverNames not rejected": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
        serverNames: []
`,
		},
		"null terminatingTLS not rejected": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
        terminatingTLS: null
`,
		},
		"empty kafka not rejected": {
			yaml: `
egress:
  - toFQDNs:
      - matchName: example.com
    toPorts:
      - ports:
          - port: "443"
        rules:
          kafka: []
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

	// Verify the error message format includes field name and rule index.
	t.Run("error format includes context", func(t *testing.T) {
		t.Parallel()

		_, err := config.ParseConfig(t.Context(), []byte(`
egress:
  - toCIDR:
      - 10.0.0.0/8
  - toCIDRSet:
      - cidr: 10.0.0.0/8
        cidrGroupRef: my-group
`))
		require.ErrorIs(t, err, config.ErrUnsupportedFeature)
		require.ErrorContains(t, err, "rule 1")
		require.ErrorContains(t, err, "cidrGroupRef")
	})
}

func TestEgressDenyRules(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  error
		yaml string
	}{
		"valid deny CIDR": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
`,
		},
		"valid deny CIDRSet": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
egressDeny:
  - toCIDRSet:
      - cidr: 10.0.0.0/8
        except:
          - 10.1.0.0/16
`,
		},
		"valid deny with toPorts": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
    toPorts:
      - ports:
          - port: "443"
`,
		},
		"deny with L7 rejected": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
    toPorts:
      - ports:
          - port: "443"
        rules:
          http:
            - path: /secret
`,
			err: config.ErrDenyRuleL7,
		},
		"deny rule with serverNames rejected": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - evil.example.com
`,
			err: config.ErrDenyRuleServerNames,
		},
		"deny rule with toFQDNs matchName rejected": {
			yaml: `
egressDeny:
  - toFQDNs:
      - matchName: example.com
`,
			err: config.ErrDenyRuleToFQDNs,
		},
		"deny rule with toFQDNs matchPattern rejected": {
			yaml: `
egressDeny:
  - toFQDNs:
      - matchPattern: "*.example.com"
`,
			err: config.ErrDenyRuleToFQDNs,
		},
		"deny empty rule accepted as no-op": {
			yaml: `
egressDeny:
  - {}
`,
		},
		"deny empty rule with selectors unchanged": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.0.0.0/8
`,
		},
		"multiple deny rules with empty no-op": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.0.0.0/8
  - {}
`,
		},
		"deny empty CIDR in toCIDRSet rejected": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
egressDeny:
  - toCIDRSet:
      - cidr: ""
`,
			err: config.ErrCIDREmpty,
		},
		"deny toCIDRSet empty object rejected": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
egressDeny:
  - toCIDRSet:
      - {}
`,
			err: config.ErrCIDREmpty,
		},
		"deny invalid CIDR rejected": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
egressDeny:
  - toCIDR:
      - not-a-cidr
`,
			err: config.ErrCIDRInvalid,
		},
		"deny toCIDR and toCIDRSet mixed rejected": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
    toCIDRSet:
      - cidr: 10.2.0.0/16
`,
			err: config.ErrCIDRAndCIDRSetMixed,
		},
		"deny-only config with no allow rules is valid": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.0.0.0/8
`,
		},
		"egressDeny toEntities world expanded": {
			yaml: `
egressDeny:
  - toEntities:
      - world
`,
		},
		"egressDeny toEntities all expanded": {
			yaml: `
egressDeny:
  - toEntities:
      - all
`,
		},
		"egressDeny toEntities with toPorts": {
			yaml: `
egressDeny:
  - toEntities:
      - world
    toPorts:
      - ports:
          - port: "443"
`,
		},
		"egressDeny toEntities mixed with toCIDR rejected": {
			yaml: `
egressDeny:
  - toEntities:
      - world
    toCIDR:
      - 10.0.0.0/8
`,
			err: config.ErrDenyEntitiesMixedL3,
		},
		"egressDeny toEntities unsupported rejected": {
			yaml: `
egressDeny:
  - toEntities:
      - host
`,
			err: config.ErrUnsupportedEntity,
		},
		"egressDeny toEntities world-ipv4 expanded": {
			yaml: `
egressDeny:
  - toEntities:
      - world-ipv4
`,
		},
		"egressDeny toEntities world-ipv6 expanded": {
			yaml: `
egressDeny:
  - toEntities:
      - world-ipv6
`,
		},
		"deny toPorts with empty ports list accepted": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
    toPorts:
      - {}
`,
		},
		"deny toPorts with wildcard port 0 accepted": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
    toPorts:
      - ports:
          - port: "0"
`,
		},
		"deny toPorts exceeds maxPorts rejected": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
    toPorts:
      - ports:` + generatePorts(41) + `
`,
			err: config.ErrPortsTooMany,
		},
		"deny toPorts with terminatingTLS rejected": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
    toPorts:
      - ports:
          - port: "443"
        terminatingTLS:
          secret: foo
`,
			err: config.ErrUnsupportedFeature,
		},
		"deny toPorts with originatingTLS rejected": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
    toPorts:
      - ports:
          - port: "443"
        originatingTLS:
          secret: foo
`,
			err: config.ErrUnsupportedFeature,
		},
		"deny toPorts with listener rejected": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.1.0.0/16
    toPorts:
      - ports:
          - port: "443"
        listener:
          name: my-listener
`,
			err: config.ErrUnsupportedFeature,
		},
		"deny toEndpoints wildcard rejected": {
			yaml: `
egressDeny:
  - toEndpoints:
      - {}
`,
			err: config.ErrUnsupportedSelector,
		},
		"deny toEndpoints empty list not rejected": {
			yaml: `
egressDeny:
  - toEndpoints: []
    toCIDR:
      - 10.0.0.0/8
`,
		},
		"deny toEndpoints wildcard with toCIDR rejected": {
			yaml: `
egressDeny:
  - toEndpoints:
      - {}
    toCIDR:
      - 10.0.0.0/8
`,
			err: config.ErrUnsupportedSelector,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestServerNames(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  error
		yaml string
	}{
		"valid serverNames on CIDR rule": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - api.internal.example.com
`,
		},
		"valid serverNames on CIDRSet rule": {
			yaml: `
egress:
  - toCIDRSet:
      - cidr: 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - api.internal.example.com
`,
		},
		"serverNames requires L3 selector": {
			yaml: `
egress:
  - toPorts:
      - ports:
          - port: "443"
        serverNames:
          - api.internal.example.com
`,
			err: config.ErrServerNamesRequiresL3,
		},
		"serverNames requires TCP": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
            protocol: UDP
        serverNames:
          - api.internal.example.com
`,
			err: config.ErrServerNamesRequiresTCP,
		},
		"serverNames empty string": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - ""
`,
			err: config.ErrServerNamesEmpty,
		},
		"serverNames empty string among valid names": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "api.example.com"
          - ""
`,
			err: config.ErrServerNamesEmpty,
		},
		"serverNames invalid hostname": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "api.example.com/path"
`,
			err: config.ErrServerNamesInvalidHostname,
		},
		"serverNames empty protocol ok (defaults to TCP)": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - api.internal.example.com
`,
		},
		"serverNames wildcard *.example.com accepted": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "*.example.com"
`,
		},
		"serverNames wildcard **.example.com accepted": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "**.example.com"
`,
		},
		"serverNames partial wildcard allowed": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "api.*.example.com"
`,
		},
		"serverNames bare wildcard accepted (equivalent to omitting)": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "*"
`,
		},
		"serverNames bare wildcard alongside other names": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "*"
          - api.example.com
`,
		},
		"serverNames bare wildcard alongside suffix wildcards": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "*"
          - "*.example.com"
`,
		},
		"serverNames leading dot rejected": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - ".example.com"
`,
			err: config.ErrServerNamesInvalidHostname,
		},
		"serverNames consecutive dots rejected": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "api..example.com"
`,
			err: config.ErrServerNamesInvalidHostname,
		},
		"serverNames exceeds 255 chars": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "` + strings.Repeat("a", 253) + `.co"`,
			err: config.ErrServerNamesTooLong,
		},
		"serverNames at 255 chars accepted": {
			yaml: `
egress:
  - toCIDR:
      - 10.0.0.0/8
    toPorts:
      - ports:
          - port: "443"
        serverNames:
          - "` + strings.Repeat("a", 252) + `.co"`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestICMPRules(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  error
		yaml string
	}{
		"valid numeric IPv4 type": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: "8"
`,
		},
		"valid CamelCase IPv4 type": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: EchoRequest
`,
		},
		"valid Echo alias for type 8": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: Echo
`,
		},
		"valid RouterSelection alias for type 10": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: RouterSelection
`,
		},
		"valid RouterSolicitation for type 10": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: RouterSolicitation
`,
		},
		"valid numeric IPv6 type": {
			yaml: `
egress:
  - icmps:
      - fields:
          - family: IPv6
            type: "128"
`,
		},
		"valid CamelCase IPv6 type": {
			yaml: `
egress:
  - icmps:
      - fields:
          - family: IPv6
            type: EchoRequest
`,
		},
		"lowercase family ipv6 rejected": {
			yaml: `
egress:
  - icmps:
      - fields:
          - family: ipv6
            type: "128"
`,
			err: config.ErrICMPInvalidFamily,
		},
		"empty type rejected": {
			yaml: `
egress:
  - icmps:
      - fields:
          - family: IPv4
`,
			err: config.ErrICMPTypeRequired,
		},
		"invalid type name rejected": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: NotARealType
`,
			err: config.ErrICMPInvalidType,
		},
		"out of range type rejected": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: "256"
`,
			err: config.ErrICMPInvalidType,
		},
		"invalid family rejected": {
			yaml: `
egress:
  - icmps:
      - fields:
          - family: IPv5
            type: "8"
`,
			err: config.ErrICMPInvalidFamily,
		},
		"icmps with toPorts rejected": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: "8"
    toPorts:
      - ports:
          - port: "443"
`,
			err: config.ErrICMPWithToPorts,
		},
		"too many fields rejected": {
			yaml: `
egress:
  - icmps:
      - fields:` + generateICMPFields(41) + `
`,
			err: config.ErrICMPFieldsTooMany,
		},
		"icmps coexists with toCIDR": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: "8"
    toCIDR:
      - 10.0.0.0/8
`,
		},
		"icmps coexists with toEntities": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: "8"
    toEntities:
      - world
`,
		},
		"icmps-only rule not blocked": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: "8"
`,
		},
		"icmps with toFQDNs valid": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: "8"
    toFQDNs:
      - matchName: example.com
`,
		},
		"deny rule with icmps valid": {
			yaml: `
egressDeny:
  - icmps:
      - fields:
          - type: "8"
`,
		},
		"deny rule with icmps and toPorts rejected": {
			yaml: `
egressDeny:
  - icmps:
      - fields:
          - type: "8"
    toPorts:
      - ports:
          - port: "443"
`,
			err: config.ErrICMPWithToPorts,
		},
		"wrong family name for type rejected": {
			yaml: `
egress:
  - icmps:
      - fields:
          - family: IPv6
            type: Photuris
`,
			err: config.ErrICMPInvalidType,
		},
		"multiple fields in one rule": {
			yaml: `
egress:
  - icmps:
      - fields:
          - type: EchoRequest
          - type: EchoReply
          - family: IPv6
            type: EchoRequest
`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestICMPIsEgressBlocked(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		Egress: egressRules(config.EgressRule{
			ICMPs: []config.ICMPRule{{
				Fields: []config.ICMPField{{Type: "8"}},
			}},
		}),
	}
	assert.False(t, cfg.IsEgressBlocked())
}

func TestEgressDenyUnsupportedSelectors(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  error
		yaml string
	}{
		"deny toEndpoints with labels rejected": {
			yaml: `
egressDeny:
  - toEndpoints:
      - matchLabels:
          role: backend
`,
			err: config.ErrUnsupportedSelector,
		},
		"deny toServices rejected": {
			yaml: `
egressDeny:
  - toServices:
      - k8sService:
          serviceName: my-svc
`,
			err: config.ErrUnsupportedSelector,
		},
		"deny toNodes rejected": {
			yaml: `
egressDeny:
  - toNodes:
      - matchLabels:
          role: worker
`,
			err: config.ErrUnsupportedSelector,
		},
		"deny toGroups rejected": {
			yaml: `
egressDeny:
  - toGroups:
      - aws:
          securityGroupsIds: ["sg-123"]
`,
			err: config.ErrUnsupportedSelector,
		},
		"deny toRequires rejected": {
			yaml: `
egressDeny:
  - toRequires:
      - something
`,
			err: config.ErrUnsupportedSelector,
		},
		"deny authentication rejected": {
			yaml: `
egressDeny:
  - toCIDR:
      - 10.0.0.0/8
    authentication:
      mode: required
`,
			err: config.ErrUnsupportedSelector,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := config.ParseConfig(t.Context(), []byte(tt.yaml))
			require.ErrorIs(t, err, tt.err)
		})
	}
}

// generateICMPFields returns a YAML snippet with n ICMP field entries.
func generateICMPFields(n int) string {
	var b strings.Builder

	for range n {
		b.WriteString("\n          - type: \"8\"")
	}

	return b.String()
}

func generatePorts(n int) string {
	var b strings.Builder

	for i := range n {
		fmt.Fprintf(&b, "\n          - port: \"%d\"", i+1)
	}

	return b.String()
}
