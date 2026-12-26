package tests

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"dagger.io/dagger/core"
	"golang.org/x/sync/errgroup"
)

// e2eVariants lists the image variants to test.
var e2eVariants = []string{"debian"}

const (
	defaultNginxConf = `server {
    listen 80;
    listen 443 ssl;
    ssl_certificate /etc/nginx/cert.pem;
    ssl_certificate_key /etc/nginx/key.pem;
    location / {
        return 200 "OK\n";
        add_header Content-Type text/plain;
    }
}`
	headerEchoNginxConf = `server {
    listen 80;
    listen 443 ssl;
    ssl_certificate /etc/nginx/cert.pem;
    ssl_certificate_key /etc/nginx/key.pem;
    location / {
        return 200 "TOKEN=$http_x_token\n";
        add_header Content-Type text/plain;
    }
}`
	l7NginxConf = `server {
    listen 80;
    listen 443 ssl;
    ssl_certificate /etc/nginx/cert.pem;
    ssl_certificate_key /etc/nginx/key.pem;

    location /allowed/ {
        return 200 "ALLOWED_PATH\n";
        add_header Content-Type text/plain;
    }
    location /denied/ {
        return 200 "DENIED_PATH\n";
        add_header Content-Type text/plain;
    }
    location / {
        return 200 "ROOT_PATH\n";
        add_header Content-Type text/plain;
    }
}`
	// swappedPortsNginxConf serves plain HTTP on port 443 and TLS on
	// port 80. So the TCP of port 443 is not TLS, and the TCP of port
	// 80 is not HTTP.
	swappedPortsNginxConf = `server {
    listen 443;
    listen 80 ssl;
    ssl_certificate /etc/nginx/cert.pem;
    ssl_certificate_key /etc/nginx/key.pem;
    location / {
        return 200 "OK\n";
        add_header Content-Type text/plain;
    }
}`
)

// e2eTestFuncs registers all e2e test functions for dispatch by
// [Tests.TestEgressAll].
var e2eTestFuncs = []struct {
	name string
	fn   func(*Tests, context.Context) error
}{
	{"deny-all", (*Tests).TestEgressDenyAll},
	{"fqdn-exact", (*Tests).TestEgressFqdnExact},
	{"fqdn-wildcard", (*Tests).TestEgressFqdnWildcard},
	{"fqdn-port-restrict", (*Tests).TestEgressFqdnPortRestrict},
	{"fqdn-no-ports", (*Tests).TestEgressFqdnNoPorts},
	{"fqdn-port-zero-tcp", (*Tests).TestEgressFqdnPortZeroTcp},
	{"fqdn-server-names", (*Tests).TestEgressFqdnServerNames},
	{"cidr-allow", (*Tests).TestEgressCidrAllow},
	{"cidr-port-zero-tcp", (*Tests).TestEgressCidrPortZeroTcp},
	{"cidr-logging", (*Tests).TestEgressCidrLogging},
	{"l7-http-path", (*Tests).TestEgressL7HttpPath},
	{"l7-http-method", (*Tests).TestEgressL7HttpMethod},
	{"multiple-rules", (*Tests).TestEgressMultipleRules},
	{"unrestricted", (*Tests).TestEgressUnrestricted},
	{"cidr-except", (*Tests).TestEgressCidrExcept},
	{"tcp-forward", (*Tests).TestEgressTcpForward},
	{"fqdn-wildcard-depth", (*Tests).TestEgressFqdnWildcardDepth},
	{"fqdn-wildcard-multi-label", (*Tests).TestEgressFqdnWildcardMultiLabel},
	{"fqdn-bare-wildcard", (*Tests).TestEgressFqdnBareWildcard},
	{"l7-http-host", (*Tests).TestEgressL7HttpHost},
	{"l7-http-header-presence", (*Tests).TestEgressL7HttpHeaderPresence},
	{"l7-http-header-value", (*Tests).TestEgressL7HttpHeaderValue},
	{"l7-http-header-repeated", (*Tests).TestEgressL7HttpHeaderRepeated},
	{"l7-http-combined", (*Tests).TestEgressL7HttpCombined},
	{"l7-http-or-semantics", (*Tests).TestEgressL7HttpOrSemantics},
	{"l7-http-plain", (*Tests).TestEgressL7HttpPlain},
	{"l7-l4-nullification", (*Tests).TestEgressL7L4Nullification},
	{"cidr-multi-except", (*Tests).TestEgressCidrMultiExcept},
	{"cidr-http-rules", (*Tests).TestEgressCidrHttpRules},
	{"cidr-server-names", (*Tests).TestEgressCidrServerNames},
	{"fqdn-multiple", (*Tests).TestEgressFqdnMultiple},
	{"port-range", (*Tests).TestEgressPortRange},
	{"dns-proxy-filtering", (*Tests).TestEgressDnsProxyFiltering},
	{"privilege-isolation", (*Tests).TestEgressPrivilegeIsolation},
	{"envoy-uid", (*Tests).TestEgressEnvoyUID},
	{"loopback-deny-all", (*Tests).TestEgressLoopbackDenyAll},
	{"exit-code-propagation", (*Tests).TestEgressExitCodePropagation},
	{"logging", (*Tests).TestEgressLogging},
	{"udp-forward", (*Tests).TestEgressUdpForward},
	{"udp-deny-all", (*Tests).TestEgressUdpDenyAll},
	{"udp-filtered", (*Tests).TestEgressUdpFiltered},
	{"udp-logging", (*Tests).TestEgressUdpLogging},
	{"egress-deny", (*Tests).TestEgressDenyAllViaEgressDeny},
	{"egress-deny-port", (*Tests).TestEgressDenyPortOnly},
	{"egress-deny-cidr-port-zero-tcp", (*Tests).TestEgressDenyCidrPortZeroTcp},
	{"entity-world-ipv4", (*Tests).TestEgressEntityWorldIpv4},
	{"icmp-fqdn", (*Tests).TestEgressIcmpFqdn},
	{"icmp-cidr", (*Tests).TestEgressIcmpCidr},
	{"header-match-mismatch", (*Tests).TestEgressHeaderMatchMismatch},
	{"server-name-bare-wildcard", (*Tests).TestEgressServerNameBareWildcard},
	{"fqdn-wildcard-http-rbac", (*Tests).TestEgressFqdnWildcardHttpRbac},
	{"event-attribution", (*Tests).TestEgressEventAttribution},
}

// TestEgressAll runs all egress E2E tests across all e2e variants.
//
// [Tests.All] leaves these tests out, because they require
// InsecureRootCapabilities, take significant time, and depend on external
// network conditions within the Dagger engine. Run manually:
//
//	dagger api call -m ci/tests test-egress-all
func (m *Tests) TestEgressAll(ctx context.Context) error {
	g, ctx := errgroup.WithContext(ctx)
	for _, t := range e2eTestFuncs {
		g.Go(func() error { return t.fn(m, ctx) })
	}
	return g.Wait()
}

// TestEgressDenyAll verifies that the deny-all config (egress: [{}]) blocks
// all outbound traffic from the terrarium user. The deny-all pattern has no
// ports, so Envoy is not started; nftables rules alone enforce the lockdown.
//
//	dagger api call -m ci/tests test-egress-deny-all
func (m *Tests) TestEgressDenyAll(ctx context.Context) error {
	return newTestCase("deny-all", `egress:
  - {}
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		withoutEnvoy(),
		withAssertions(
			networkDenied("http://target-allow:80/", "deny-all: HTTP to target-allow"),
			networkDenied("https://target-allow:443/", "deny-all: HTTPS to target-allow"),
			networkDenied("http://target-deny:80/", "deny-all: HTTP to target-deny"),
			networkDenied("https://target-deny:443/", "deny-all: HTTPS to target-deny"),
		),
	).run(ctx)
}

// TestEgressFqdnExact verifies exact FQDN matching. Only the explicitly named
// host on the specified ports should be reachable.
//
//	dagger api call -m ci/tests test-egress-fqdn-exact
func (m *Tests) TestEgressFqdnExact(ctx context.Context) error {
	return newTestCase("fqdn-exact", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
          - port: "443"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		withAssertions(
			httpAllowed("http://target-allow:80/", "fqdn-exact: HTTP to target-allow"),
			httpsPassthrough("https://target-allow:443/", "OK", "fqdn-exact: HTTPS passthrough to target-allow"),
			httpDenied("http://target-deny:80/", "fqdn-exact: HTTP to target-deny"),
			networkDenied("https://target-deny:443/", "fqdn-exact: HTTPS to target-deny"),
		),
	).run(ctx)
}

// TestEgressFqdnWildcard verifies wildcard FQDN matching. Single * matches
// exactly one DNS label.
//
//	dagger api call -m ci/tests test-egress-fqdn-wildcard
func (m *Tests) TestEgressFqdnWildcard(ctx context.Context) error {
	return newTestCase("fqdn-wildcard", `egress:
  - toFQDNs:
      - matchPattern: "*.target-zone"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("allowed.target-zone", defaultNginxConf),
		targetService("denied.other-zone", defaultNginxConf),
		withAssertions(
			httpAllowed("https://allowed.target-zone:443/", "fqdn-wildcard: HTTPS to allowed.target-zone"),
			networkDenied("https://denied.other-zone:443/", "fqdn-wildcard: HTTPS to denied.other-zone"),
			httpDenied("http://allowed.target-zone:80/", "fqdn-wildcard: HTTP port 80 not allowed"),
		),
	).run(ctx)
}

// TestEgressFqdnWildcardDepth verifies that *.target-zone matches exactly one
// DNS label. Multi-label subdomains (deep.sub.target-zone) must be rejected to
// prevent policy bypass.
//
//	dagger api call -m ci/tests test-egress-fqdn-wildcard-depth
func (m *Tests) TestEgressFqdnWildcardDepth(ctx context.Context) error {
	return newTestCase("fqdn-wildcard-depth", `egress:
  - toFQDNs:
      - matchPattern: "*.target-zone"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("one.target-zone", defaultNginxConf),
		targetService("deep.sub.target-zone", defaultNginxConf),
		targetService("denied.other-zone", defaultNginxConf),
		withAssertions(
			httpAllowed("https://one.target-zone:443/", "wildcard-depth: single-label match allowed"),
			networkDenied("https://deep.sub.target-zone:443/", "wildcard-depth: multi-label rejected"),
			networkDenied("https://denied.other-zone:443/", "wildcard-depth: wrong zone denied"),
		),
	).run(ctx)
}

// TestEgressFqdnWildcardMultiLabel verifies that **.target-zone matches
// subdomains at arbitrary depth. Both single-label (one.target-zone) and
// multi-label (two.one.target-zone) subdomains are allowed, so the test
// covers the server name regex that Envoy matches for a "**" pattern.
//
//	dagger api call -m ci/tests test-egress-fqdn-wildcard-multi-label
func (m *Tests) TestEgressFqdnWildcardMultiLabel(ctx context.Context) error {
	return newTestCase("fqdn-wildcard-multi-label", `egress:
  - toFQDNs:
      - matchPattern: "**.target-zone"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("one.target-zone", defaultNginxConf),
		targetService("two.one.target-zone", defaultNginxConf),
		targetService("denied.other-zone", defaultNginxConf),
		withAssertions(
			httpAllowed("https://one.target-zone:443/", "multi-label-wildcard: single-label match allowed"),
			httpAllowed("https://two.one.target-zone:443/", "multi-label-wildcard: multi-label match allowed"),
			networkDenied("https://denied.other-zone:443/", "multi-label-wildcard: wrong zone denied"),
		),
	).run(ctx)
}

// TestEgressFqdnWildcardHttpRbac verifies that the HTTP RBAC filter enforces
// single-label wildcard depth on plain HTTP (port 80). This exercises
// [envoy.buildWildcardHTTPRBACFilter] on the http_forward listener, which
// validates the :authority header against the wildcard pattern. Without this
// filter, multi-label subdomains could bypass the wildcard restriction over
// plain HTTP.
//
//	dagger api call -m ci/tests test-egress-fqdn-wildcard-http-rbac
func (m *Tests) TestEgressFqdnWildcardHttpRbac(ctx context.Context) error {
	return newTestCase("fqdn-wildcard-http-rbac", `egress:
  - toFQDNs:
      - matchPattern: "*.target-zone"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		targetService("one.target-zone", defaultNginxConf),
		targetService("deep.sub.target-zone", defaultNginxConf),
		targetService("denied.other-zone", defaultNginxConf),
		withAssertions(
			httpAllowed("http://one.target-zone:80/", "wildcard-http-rbac: single-label match allowed"),
			l7Denied("http://deep.sub.target-zone:80/", "GET", "wildcard-http-rbac: multi-label rejected by HTTP RBAC"),
			httpDenied("http://denied.other-zone:80/", "wildcard-http-rbac: wrong zone denied"),
		),
	).run(ctx)
}

// TestEgressFqdnBareWildcard verifies that matchPattern: "*" allows all FQDNs
// while still enforcing port restrictions. HTTPS (port 443) to any service is
// allowed, but HTTP (port 80) is denied because it is not in toPorts.
//
//	dagger api call -m ci/tests test-egress-fqdn-bare-wildcard
func (m *Tests) TestEgressFqdnBareWildcard(ctx context.Context) error {
	return newTestCase("fqdn-bare-wildcard", `egress:
  - toFQDNs:
      - matchPattern: "*"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-a", defaultNginxConf),
		targetService("target-b", defaultNginxConf),
		withAssertions(
			httpAllowed("https://target-a:443/", "bare-wildcard: HTTPS to target-a allowed"),
			httpAllowed("https://target-b:443/", "bare-wildcard: HTTPS to target-b allowed"),
			httpDenied("http://target-a:80/", "bare-wildcard: HTTP port 80 to target-a denied"),
			httpDenied("http://target-b:80/", "bare-wildcard: HTTP port 80 to target-b denied"),
		),
	).run(ctx)
}

// TestEgressFqdnPortRestrict verifies port-level restriction on an allowed
// FQDN. The target is reachable on port 443 but not on port 80.
//
//	dagger api call -m ci/tests test-egress-fqdn-port-restrict
func (m *Tests) TestEgressFqdnPortRestrict(ctx context.Context) error {
	return newTestCase("fqdn-port-restrict", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		withAssertions(
			httpAllowed("https://target-allow:443/", "fqdn-port-restrict: HTTPS port 443 allowed"),
			httpDenied("http://target-allow:80/", "fqdn-port-restrict: HTTP port 80 denied"),
		),
	).run(ctx)
}

// TestEgressFqdnNoPorts verifies that a toFQDNs rule without toPorts allows
// TCP on every port to its domain. No rule names a port, so the NAT chain
// does not hold a per-port REDIRECT for port 80 or for port 443. The
// firewall redirects the TCP to the CIDR catch-all listener of Envoy, which
// forwards it via original_dst. The DNS proxy does not resolve target-deny,
// so each request to target-deny fails.
//
//	dagger api call -m ci/tests test-egress-fqdn-no-ports
func (m *Tests) TestEgressFqdnNoPorts(ctx context.Context) error {
	return newTestCase("fqdn-no-ports", `egress:
  - toFQDNs:
      - matchName: "target-allow"
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		withAssertions(
			httpAllowed("http://target-allow:80/", "fqdn-no-ports: HTTP to target-allow"),
			httpsPassthrough("https://target-allow:443/", "OK", "fqdn-no-ports: HTTPS passthrough to target-allow"),
			networkDenied("http://target-deny:80/", "fqdn-no-ports: HTTP to target-deny"),
			networkDenied("https://target-deny:443/", "fqdn-no-ports: HTTPS to target-deny"),
		),
	).run(ctx)
}

// TestEgressFqdnPortZeroTcp verifies that a toFQDNs rule with port 0 and
// the protocol TCP allows only TCP to its domain. HTTP and HTTPS to
// target-allow pass on ports that no rule names, and ping to target-allow
// fails. The second rule has no toPorts, so it allows every protocol to
// target-b, and ping to target-b passes. The passed ping shows that the
// policy, not the network of the test, stops the ping to target-allow.
//
// The HTTP assertions run as UID 1000, because the firewall of a container
// applies the policy only to that UID. The ping assertions run as root, and
// terrarium exec switches each ping to UID 1000.
//
//	dagger api call -m ci/tests test-egress-fqdn-port-zero-tcp
func (m *Tests) TestEgressFqdnPortZeroTcp(ctx context.Context) error {
	return newTestCase("fqdn-port-zero-tcp", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "0"
            protocol: TCP
  - toFQDNs:
      - matchName: "target-b"
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-b", defaultNginxConf),
		withPackages("iputils-ping"),
		withAssertions(
			httpAllowed("http://target-allow:80/", "fqdn-port-zero-tcp: HTTP to target-allow"),
			httpsPassthrough("https://target-allow:443/", "OK", "fqdn-port-zero-tcp: HTTPS passthrough to target-allow"),
		),
		withRootAssertions(
			pingAllowed("target-b", "fqdn-port-zero-tcp: ping to target-b"),
			pingDenied("target-allow", "fqdn-port-zero-tcp: ping to target-allow denied"),
		),
	).run(ctx)
}

// TestEgressFqdnServerNames verifies that the serverNames of a toFQDNs rule
// without ports allow only the TLS connections to its domains. No rule names
// a port, so the firewall redirects the TCP to the domains of the first rule
// to the FQDN TLS listener of Envoy. That listener forwards the connection
// with the server name of target-allow via original_dst. The connection to
// target-other fails because the rule does not list its server name. Plain
// HTTP to target-allow fails because it is not TLS.
//
// The ping to target-allow fails, because the rule allows only TLS. The
// second rule has no toPorts, so it allows every protocol to target-b, and
// ping to target-b passes. The passed ping shows that the policy, not the
// network of the test, stops the ping to target-allow.
//
// The HTTP assertions run as UID 1000, because the firewall of a container
// applies the policy only to that UID. The ping assertions run as root, and
// terrarium exec switches each ping to UID 1000.
//
//	dagger api call -m ci/tests test-egress-fqdn-server-names
func (m *Tests) TestEgressFqdnServerNames(ctx context.Context) error {
	return newTestCase("fqdn-server-names", `egress:
  - toFQDNs:
      - matchName: "target-allow"
      - matchName: "target-other"
    toPorts:
      - serverNames:
          - "target-allow"
  - toFQDNs:
      - matchName: "target-b"
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-other", defaultNginxConf),
		targetService("target-b", defaultNginxConf),
		withPackages("iputils-ping"),
		withAssertions(
			httpsPassthrough("https://target-allow:443/", "OK", "fqdn-server-names: HTTPS to target-allow"),
			networkDenied("https://target-other:443/", "fqdn-server-names: HTTPS with a server name that the rule does not list denied"),
			networkDenied("http://target-allow:80/", "fqdn-server-names: HTTP to target-allow denied"),
		),
		withRootAssertions(
			pingAllowed("target-b", "fqdn-server-names: ping to target-b"),
			pingDenied("target-allow", "fqdn-server-names: ping to target-allow denied"),
		),
	).run(ctx)
}

// TestEgressCidrAllow verifies CIDR-based allowlisting. Any IP is reachable
// on port 80 (broad CIDR), but other ports should be blocked. CIDR TCP
// traffic is routed through Envoy's CIDR catch-all listener (original_dst).
//
//	dagger api call -m ci/tests test-egress-cidr-allow
func (m *Tests) TestEgressCidrAllow(ctx context.Context) error {
	return newTestCase("cidr-allow", `egress:
  - toCIDR:
      - "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		withAssertions(
			httpAllowed("http://target-allow:80/", "cidr-allow: HTTP to target-allow"),
			httpAllowed("http://target-deny:80/", "cidr-allow: HTTP to target-deny"),
			networkDenied("https://target-allow:443/", "cidr-allow: HTTPS port 443 denied"),
		),
	).run(ctx)
}

// TestEgressCidrPortZeroTcp verifies that a toCIDR rule with port 0 and
// the protocol TCP allows only TCP to its CIDR. HTTP and HTTPS to
// target-allow pass on ports that no rule names, and ping to target-allow
// fails. The second rule has no toPorts, so it allows every protocol to
// target-b, and ping to target-b passes. The passed ping shows that the
// policy, not the network of the test, stops the ping to target-allow. The
// terrarium container resolves each placeholder to the address of its
// target.
//
// The HTTP assertions run as UID 1000, because the firewall of a container
// applies the policy only to that UID. The ping assertions run as root, and
// terrarium exec switches each ping to UID 1000.
//
//	dagger api call -m ci/tests test-egress-cidr-port-zero-tcp
func (m *Tests) TestEgressCidrPortZeroTcp(ctx context.Context) error {
	return newTestCase("cidr-port-zero-tcp", `egress:
  - toCIDR:
      - "__TARGET_ALLOW_IP__/32"
    toPorts:
      - ports:
          - port: "0"
            protocol: TCP
  - toCIDR:
      - "__TARGET_B_IP__/32"
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-b", defaultNginxConf),
		withConfigReplacements(map[string]string{
			"__TARGET_ALLOW_IP__": "target-allow",
			"__TARGET_B_IP__":     "target-b",
		}),
		withPackages("iputils-ping"),
		withAssertions(
			httpAllowed("http://target-allow:80/", "cidr-port-zero-tcp: HTTP to target-allow"),
			httpsPassthrough("https://target-allow:443/", "OK", "cidr-port-zero-tcp: HTTPS passthrough to target-allow"),
		),
		withRootAssertions(
			pingAllowed("target-b", "cidr-port-zero-tcp: ping to target-b"),
			pingDenied("target-allow", "cidr-port-zero-tcp: ping to target-allow denied"),
		),
	).run(ctx)
}

// TestEgressCidrLogging verifies that CIDR TCP traffic routed through
// Envoy's CIDR catch-all listener produces stats events. The test
// enables stats and makes an HTTP request to a CIDR-allowed target,
// then checks the SQLite event store via `terrarium stats list` for
// an envoy-source allow event on port 80.
//
//	dagger api call -m ci/tests test-egress-cidr-logging
func (m *Tests) TestEgressCidrLogging(ctx context.Context) error {
	return newTestCase("cidr-logging", `stats:
  enabled: true
logging:
  firewall:
    enabled: true
egress:
  - toCIDR:
      - "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		targetService("target-cidr", defaultNginxConf),
		withAssertions(
			httpAllowed("http://target-cidr:80/", "cidr-logging: HTTP to target-cidr"),
		),
		// CIDR TCP goes through the CIDR catch-all listener.
		// The stats event records the upstream port; we look
		// for `"port":80,` in the JSON output.
		withPostExec(statsListContains(`"port": 80`,
			"stats list does not contain events for CIDR TCP traffic")),
	).run(ctx)
}

// TestEgressL7HttpPath verifies L7 HTTP path filtering via MITM. Terrarium
// terminates TLS, inspects the HTTP request, and only allows GET requests
// to paths matching /allowed/.*.
//
//	dagger api call -m ci/tests test-egress-l7-http-path
func (m *Tests) TestEgressL7HttpPath(ctx context.Context) error {
	return newTestCase("l7-http-path", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/allowed/.*"
`,
		targetService("target-l7", l7NginxConf),
		withAssertions(
			l7Allowed("https://target-l7:443/allowed/resource", "GET", "ALLOWED_PATH", "l7-path: GET /allowed/resource"),
			l7Allowed("https://target-l7:443/allowed/nested/deep", "GET", "ALLOWED_PATH", "l7-path: GET /allowed/nested/deep"),
			l7Denied("https://target-l7:443/denied/resource", "GET", "l7-path: GET /denied/resource denied"),
			l7Denied("https://target-l7:443/allowed/resource", "POST", "l7-path: POST /allowed/resource denied"),
		),
	).run(ctx)
}

// TestEgressL7HttpMethod verifies method-only L7 restriction. GET and HEAD
// are allowed; POST, PUT, DELETE are denied.
//
//	dagger api call -m ci/tests test-egress-l7-http-method
func (m *Tests) TestEgressL7HttpMethod(ctx context.Context) error {
	return newTestCase("l7-http-method", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET|HEAD"
`,
		targetService("target-l7", l7NginxConf),
		withAssertions(
			l7Allowed("https://target-l7:443/", "GET", "ROOT_PATH", "l7-method: GET allowed"),
			l7Allowed("https://target-l7:443/", "HEAD", "", "l7-method: HEAD allowed"),
			l7Denied("https://target-l7:443/", "POST", "l7-method: POST denied"),
			l7Denied("https://target-l7:443/", "PUT", "l7-method: PUT denied"),
			l7Denied("https://target-l7:443/", "DELETE", "l7-method: DELETE denied"),
		),
	).run(ctx)
}

// TestEgressL7HttpHost verifies L7 host header matching. Envoy's RBAC checks
// the HTTP Host/:authority header against the configured host field. Requests
// with the correct host are allowed; requests smuggled with a different Host
// header value are denied with HTTP 403.
//
//	dagger api call -m ci/tests test-egress-l7-http-host
func (m *Tests) TestEgressL7HttpHost(ctx context.Context) error {
	return newTestCase("l7-http-host", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - host: "target-l7"
`,
		targetService("target-l7", defaultNginxConf),
		withAssertions(
			l7Allowed("https://target-l7:443/", "GET", "OK", "l7-host: matching Host header allowed"),
			l7DeniedWithHeader("https://target-l7:443/", "GET", "Host: evil-host", "l7-host: smuggled Host header denied"),
		),
	).run(ctx)
}

// TestEgressL7HttpHeaderPresence verifies that L7 rules with a headers field
// check for the presence of specific request headers. Requests that include the
// required header are allowed; requests without it are denied with HTTP 403.
//
//	dagger api call -m ci/tests test-egress-l7-http-header-presence
func (m *Tests) TestEgressL7HttpHeaderPresence(ctx context.Context) error {
	return newTestCase("l7-http-header-presence", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - headers:
                - "X-Allowed"
`,
		targetService("target-l7", defaultNginxConf),
		withAssertions(
			l7BodyWithHeader("https://target-l7:443/", "GET", "X-Allowed: yes", "", "l7-header-presence: request with X-Allowed header allowed"),
			l7Denied("https://target-l7:443/", "GET", "l7-header-presence: request without X-Allowed header denied"),
		),
	).run(ctx)
}

// TestEgressL7HttpHeaderValue verifies that L7 rules with headerMatches check
// exact header name/value pairs. Requests with the correct header value are
// allowed; requests with a wrong value or missing the header entirely are
// denied with HTTP 403.
//
//	dagger api call -m ci/tests test-egress-l7-http-header-value
func (m *Tests) TestEgressL7HttpHeaderValue(ctx context.Context) error {
	return newTestCase("l7-http-header-value", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - headerMatches:
                - name: "X-Token"
                  value: "secret"
`,
		targetService("target-l7", defaultNginxConf),
		withAssertions(
			l7BodyWithHeader("https://target-l7:443/", "GET", "X-Token: secret", "", "l7-header-value: request with X-Token: secret allowed"),
			l7DeniedWithHeader("https://target-l7:443/", "GET", "X-Token: wrong", "l7-header-value: request with X-Token: wrong denied"),
			l7Denied("https://target-l7:443/", "GET", "l7-header-value: request without X-Token denied"),
		),
	).run(ctx)
}

// TestEgressL7HttpHeaderRepeated verifies that Envoy compares a headerMatches
// value with every value of a header that a request sends two times. Envoy
// joins the values with a comma in the order of the request, as Cilium does.
// So the value "one" does not match a request that sends "one" and "other".
// The value "one,two" matches only a request that sends "one" before "two".
// A REPLACE rule replaces both fields of a mismatch with one field that holds
// "one". The upstream echoes the value that it receives in the response body,
// and each allowed request checks the whole value. The assertions run on port
// 80 against the plain HTTP listener and on port 443 against the MITM filter
// chain.
//
//	dagger api call -m ci/tests test-egress-l7-http-header-repeated
func (m *Tests) TestEgressL7HttpHeaderRepeated(ctx context.Context) error {
	return newTestCase("l7-http-header-repeated", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
          - port: "443"
            protocol: TCP
        rules:
          http:
            - path: "/one/.*"
              headerMatches:
                - name: "X-Token"
                  value: "one"
            - path: "/list/.*"
              headerMatches:
                - name: "X-Token"
                  value: "one,two"
            - path: "/replace/.*"
              headerMatches:
                - name: "X-Token"
                  value: "one"
                  mismatch: REPLACE
`,
		targetService("target-l7", headerEchoNginxConf),
		withAssertions(slices.Concat(
			repeatedHeaderAssertions("http://target-l7:80"),
			repeatedHeaderAssertions("https://target-l7:443"),
		)...),
	).run(ctx)
}

// repeatedHeaderAssertions returns the assertions of
// [Tests.TestEgressL7HttpHeaderRepeated] for the requests to base, such
// as "https://target-l7:443". Each description names base.
func repeatedHeaderAssertions(base string) []assertion {
	desc := func(text string) string {
		return "l7-header-repeated: " + base + ": " + text
	}

	// The upstream answers "TOKEN=$http_x_token\n". In nginx 1.23.0 and
	// later, that variable joins the fields of a repeated header with
	// ", ". Each allowed assertion names the whole body with its
	// trailing newline, so it pins the complete value that reaches the
	// upstream. A forwarded "one" and "other" give "TOKEN=one, other\n",
	// which does not contain "TOKEN=one\n".
	allowed := func(path string, headers []string, body, text string) assertion {
		return l7BodyWithHeaders(base+path, "GET", headers, body, desc(text))
	}

	denied := func(path string, headers []string, text string) assertion {
		return l7DeniedWithHeaders(base+path, "GET", headers, desc(text))
	}

	const (
		one   = "X-Token: one"
		two   = "X-Token: two"
		other = "X-Token: other"
	)

	return []assertion{
		allowed("/one/x", []string{one}, "TOKEN=one\n", "one allowed on value one"),
		denied("/one/x", []string{one, other}, "one then other denied on value one"),
		denied("/one/x", []string{other, one}, "other then one denied on value one"),
		allowed("/list/x", []string{one, two}, "TOKEN=one, two\n", "one then two allowed on value one,two"),
		denied("/list/x", []string{two, one}, "two then one denied on value one,two"),
		allowed("/replace/x", []string{other, one}, "TOKEN=one\n", "other then one replaced with one"),
	}
}

// TestEgressL7HttpCombined verifies AND semantics for multiple L7 constraints
// within a single HTTP rule. A rule with method, path, and host fields requires
// all three to match; violating any single constraint results in HTTP 403.
//
//	dagger api call -m ci/tests test-egress-l7-http-combined
func (m *Tests) TestEgressL7HttpCombined(ctx context.Context) error {
	return newTestCase("l7-http-combined", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/api/.*"
              host: "target-l7"
`,
		targetService("target-l7", l7NginxConf),
		withAssertions(
			l7Allowed("https://target-l7:443/api/foo", "GET", "ROOT_PATH", "l7-combined: GET /api/foo correct host allowed"),
			l7Denied("https://target-l7:443/api/foo", "POST", "l7-combined: POST /api/foo denied (wrong method)"),
			l7Denied("https://target-l7:443/other", "GET", "l7-combined: GET /other denied (wrong path)"),
			l7DeniedWithHeader("https://target-l7:443/api/foo", "GET", "Host: evil-host", "l7-combined: GET /api/foo wrong host denied"),
		),
	).run(ctx)
}

// TestEgressL7HttpOrSemantics verifies OR semantics for multiple HTTP rule
// entries within a single rules block. Two rules -- {GET, /read/.*} and
// {POST, /write/.*} -- mean a request matching either rule is allowed.
// Cross-combinations (GET /write, POST /read) must be denied with HTTP 403.
//
//	dagger api call -m ci/tests test-egress-l7-http-or-semantics
func (m *Tests) TestEgressL7HttpOrSemantics(ctx context.Context) error {
	return newTestCase("l7-http-or-semantics", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/read/.*"
            - method: "POST"
              path: "/write/.*"
`,
		targetService("target-l7", l7NginxConf),
		withAssertions(
			l7Allowed("https://target-l7:443/read/x", "GET", "ROOT_PATH", "l7-or: GET /read/x allowed (rule 1)"),
			l7Allowed("https://target-l7:443/write/x", "POST", "ROOT_PATH", "l7-or: POST /write/x allowed (rule 2)"),
			l7Denied("https://target-l7:443/write/x", "GET", "l7-or: GET /write/x denied (no rule match)"),
			l7Denied("https://target-l7:443/read/x", "POST", "l7-or: POST /read/x denied (no rule match)"),
		),
	).run(ctx)
}

// TestEgressL7HttpPlain verifies that L7 rules work on plain HTTP (port 80)
// where Envoy inspects traffic via http_connection_manager without TLS
// termination. This exercises the virtual host path without MITM.
//
//	dagger api call -m ci/tests test-egress-l7-http-plain
func (m *Tests) TestEgressL7HttpPlain(ctx context.Context) error {
	return newTestCase("l7-http-plain", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/allowed/.*"
`,
		targetService("target-l7", l7NginxConf),
		withAssertions(
			l7Allowed("http://target-l7:80/allowed/resource", "GET", "ALLOWED_PATH", "l7-http-plain: GET /allowed/resource on port 80"),
			l7Denied("http://target-l7:80/denied/resource", "GET", "l7-http-plain: GET /denied/resource on port 80 denied"),
			l7Denied("http://target-l7:80/allowed/resource", "POST", "l7-http-plain: POST /allowed/resource on port 80 denied"),
		),
	).run(ctx)
}

// TestEgressL7L4Nullification verifies that when a rule has both an
// L7-restricted and an L4-only (no rules) toPorts entry for the same port,
// the L4-only entry nullifies the L7 restriction. Under Cilium semantics,
// unrestricted wins: the merged result is plain L4 forwarding with no HTTP
// inspection. This exercises the nullification logic in config/resolve.go
// (matchRuleForPort).
//
//	dagger api call -m ci/tests test-egress-l7l4-nullification
func (m *Tests) TestEgressL7L4Nullification(ctx context.Context) error {
	return newTestCase("l7-l4-nullification", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/allowed/.*"
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-l7", l7NginxConf),
		withAssertions(
			httpAllowed("https://target-l7:443/allowed/resource", "l7-l4-nullification: /allowed/ path reachable"),
			httpAllowed("https://target-l7:443/denied/resource", "l7-l4-nullification: /denied/ path reachable (L4 nullifies L7)"),
			httpAllowed("https://target-l7:443/", "l7-l4-nullification: root path reachable (L4 nullifies L7)"),
		),
	).run(ctx)
}

// TestEgressMultipleRules verifies that multiple egress rules are OR'd.
// Traffic matching any rule is allowed; traffic matching none is denied.
//
//	dagger api call -m ci/tests test-egress-multiple-rules
func (m *Tests) TestEgressMultipleRules(ctx context.Context) error {
	return newTestCase("multiple-rules", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-l7", l7NginxConf),
		targetService("target-deny", defaultNginxConf),
		withAssertions(
			httpAllowed("http://target-allow:80/", "multiple-rules: HTTP to target-allow (rule 1)"),
			httpDenied("https://target-allow:443/", "multiple-rules: HTTPS to target-allow (rule 1 port 80 only)"),
			httpAllowed("https://target-l7:443/", "multiple-rules: HTTPS to target-l7 (rule 2)"),
			httpDenied("http://target-l7:80/", "multiple-rules: HTTP to target-l7 (rule 2 port 443 only)"),
			networkDenied("http://target-deny:80/", "multiple-rules: HTTP to target-deny (no rule)"),
		),
	).run(ctx)
}

// TestEgressUnrestricted verifies that when no egress rules are present, all
// traffic is unrestricted. The policy allows every TCP connection, so plain
// HTTP passes on port 443 and TLS passes on port 80. Envoy forwards those
// connections to their original destination. Envoy also forwards the HTTP of
// port 80 to the original destination of its connection, and it does not
// read the requests. So a request passes when its Host header names a host
// that DNS does not resolve. A request whose path holds an escaped slash
// reaches the server, and an HTTP proxy that normalizes paths redirects it.
//
//	dagger api call -m ci/tests test-egress-unrestricted
func (m *Tests) TestEgressUnrestricted(ctx context.Context) error {
	return newTestCase("unrestricted", `{}`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		targetService("target-swapped", swappedPortsNginxConf),
		withoutEnvoy(),
		withAssertions(
			httpAllowed("http://target-allow:80/", "unrestricted: HTTP to target-allow"),
			httpAllowed("https://target-allow:443/", "unrestricted: HTTPS to target-allow"),
			httpAllowed("http://target-deny:80/", "unrestricted: HTTP to target-deny"),
			httpAllowed("https://target-deny:443/", "unrestricted: HTTPS to target-deny"),
			httpAllowed("http://target-swapped:443/", "unrestricted: plain HTTP to port 443"),
			httpAllowed("https://target-swapped:80/", "unrestricted: TLS to port 80"),
			l7BodyWithHeader("http://target-allow:80/", "GET", "Host: unresolved.invalid", "OK",
				"unrestricted: HTTP with a Host header that DNS does not resolve reaches target-allow"),
			l7Allowed("http://target-allow:80/x%2Fy", "GET", "OK",
				"unrestricted: HTTP with an escaped slash in its path reaches target-allow"),
		),
	).run(ctx)
}

// TestEgressCidrExcept verifies toCIDRSet with an except clause. A broad
// 0.0.0.0/0 CIDR allows all IPs on port 80, but the except list carves out
// target-deny's IP. The placeholder is resolved inside the terrarium container
// where the service binding is active, so the IP always matches.
//
//	dagger api call -m ci/tests test-egress-cidr-except
func (m *Tests) TestEgressCidrExcept(ctx context.Context) error {
	return newTestCase("cidr-except", `egress:
  - toCIDRSet:
      - cidr: "0.0.0.0/0"
        except:
          - "__TARGET_DENY_IP__/32"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		withConfigReplacements(map[string]string{
			"__TARGET_DENY_IP__": "target-deny",
		}),
		withAssertions(
			httpAllowed("http://target-allow:80/", "cidr-except: HTTP to target-allow (not in except)"),
			networkDenied("http://target-deny:80/", "cidr-except: HTTP to target-deny (carved out by except)"),
			networkDenied("https://target-allow:443/", "cidr-except: HTTPS port 443 not in toPorts"),
		),
	).run(ctx)
}

// TestEgressCidrMultiExcept verifies that toCIDRSet with multiple entries in
// the except list carves out each excepted IP from the allowed CIDR range.
// A broad 0.0.0.0/0 CIDR allows all IPs on port 80, but two IPs in the except
// list are blocked. Placeholders are resolved inside the terrarium container
// where the service bindings are active, so the IPs always match.
//
//	dagger api call -m ci/tests test-egress-cidr-multi-except
func (m *Tests) TestEgressCidrMultiExcept(ctx context.Context) error {
	return newTestCase("cidr-multi-except", `egress:
  - toCIDRSet:
      - cidr: "0.0.0.0/0"
        except:
          - "__TARGET_DENY_1_IP__/32"
          - "__TARGET_DENY_2_IP__/32"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny-1", defaultNginxConf),
		targetService("target-deny-2", defaultNginxConf),
		withConfigReplacements(map[string]string{
			"__TARGET_DENY_1_IP__": "target-deny-1",
			"__TARGET_DENY_2_IP__": "target-deny-2",
		}),
		withAssertions(
			httpAllowed("http://target-allow:80/", "cidr-multi-except: HTTP to target-allow (not in except)"),
			networkDenied("http://target-deny-1:80/", "cidr-multi-except: HTTP to target-deny-1 (excepted)"),
			networkDenied("http://target-deny-2:80/", "cidr-multi-except: HTTP to target-deny-2 (excepted)"),
		),
	).run(ctx)
}

// TestEgressCidrHttpRules verifies that the HTTP rules of a toCIDRSet rule
// allow only the requests to an address of its CIDR. The rule allows GET on
// port 80 to every address except the address of target-deny. Envoy forwards
// each request that passes to the destination address of its connection, so
// the Host header of a request does not select the server. A request to
// target-allow with the Host header of target-deny therefore gets the answer
// of target-allow, and the same request to target-deny fails. The world CIDR
// covers 127.0.0.1, but the rule does not allow a request to an address of
// the container. The placeholder is resolved inside the terrarium container
// where the service binding is active, so the IP always matches.
//
//	dagger api call -m ci/tests test-egress-cidr-http-rules
func (m *Tests) TestEgressCidrHttpRules(ctx context.Context) error {
	return newTestCase("cidr-http-rules", `egress:
  - toCIDRSet:
      - cidr: "0.0.0.0/0"
        except:
          - "__TARGET_DENY_IP__/32"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
        rules:
          http:
            - method: "GET"
`,
		targetService("target-allow", l7NginxConf),
		targetService("target-deny", defaultNginxConf),
		withConfigReplacements(map[string]string{
			"__TARGET_DENY_IP__": "target-deny",
		}),
		withAssertions(
			l7Allowed("http://target-allow:80/", "GET", "ROOT_PATH", "cidr-http-rules: GET to target-allow"),
			l7Denied("http://target-allow:80/", "POST", "cidr-http-rules: POST to target-allow denied"),
			l7BodyWithHeader("http://target-allow:80/", "GET", "Host: target-deny", "ROOT_PATH",
				"cidr-http-rules: GET with the Host header of target-deny reaches target-allow"),
			networkDenied("http://target-deny:80/", "cidr-http-rules: GET to target-deny (carved out by except)"),
			l7DeniedWithHeader("http://target-deny:80/", "GET", "Host: target-allow",
				"cidr-http-rules: GET to target-deny with the Host header of target-allow denied"),
			networkDenied("http://127.0.0.1:80/", "cidr-http-rules: GET to loopback denied"),
		),
	).run(ctx)
}

// TestEgressCidrServerNames verifies that the serverNames of a toCIDRSet rule
// allow only the TLS connections to an address of its CIDR. The rule allows
// the server names of target-allow and of target-deny on port 443, to every
// address except the address of target-deny. Envoy forwards each connection
// that passes to the destination address of the connection, and it does not
// resolve the server name. So the connection to target-deny fails although the
// rule lists its server name. The connection to target-other fails because
// the rule does not list its server name. The placeholder is resolved inside
// the terrarium container where the service binding is active, so the IP
// always matches.
//
//	dagger api call -m ci/tests test-egress-cidr-server-names
func (m *Tests) TestEgressCidrServerNames(ctx context.Context) error {
	return newTestCase("cidr-server-names", `egress:
  - toCIDRSet:
      - cidr: "0.0.0.0/0"
        except:
          - "__TARGET_DENY_IP__/32"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        serverNames:
          - "target-allow"
          - "target-deny"
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		targetService("target-other", defaultNginxConf),
		withConfigReplacements(map[string]string{
			"__TARGET_DENY_IP__": "target-deny",
		}),
		withAssertions(
			httpsPassthrough("https://target-allow:443/", "OK", "cidr-server-names: HTTPS to target-allow"),
			networkDenied("https://target-deny:443/", "cidr-server-names: HTTPS to target-deny (carved out by except)"),
			networkDenied("https://target-other:443/", "cidr-server-names: HTTPS with a server name that the rule does not list denied"),
			networkDenied("http://target-allow:80/", "cidr-server-names: HTTP to target-allow denied"),
		),
	).run(ctx)
}

// TestEgressTcpForward verifies that tcpForwards creates a plain TCP proxy
// on localhost that reaches the upstream service. A socat echo server
// listens on port 22, and terrarium proxies localhost:15022 to it.
//
//	dagger api call -m ci/tests test-egress-tcp-forward
func (m *Tests) TestEgressTcpForward(ctx context.Context) error {
	return newTestCase("tcp-forward", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
tcpForwards:
  - host: "PLACEHOLDER_TARGET_TCP"
    port: 8080
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		targetServiceOnPort("target-tcp", 8080),
		withConfigReplacements(map[string]string{
			"PLACEHOLDER_TARGET_TCP": "target-tcp",
		}),
		withAssertions(
			httpAllowed("https://target-allow:443/", "tcp-forward: HTTPS to target-allow via FQDN rule"),
			networkDenied("https://target-deny:443/", "tcp-forward: HTTPS to target-deny denied"),
			httpAllowed("http://127.0.0.1:23080/", "tcp-forward: HTTP via TCP forward to target-tcp:8080"),
		),
	).run(ctx)
}

// TestEgressFqdnMultiple verifies that multiple matchName entries in toFQDNs
// are OR'd correctly. Both named FQDNs are allowed on port 443; an unlisted
// FQDN is denied.
//
//	dagger api call -m ci/tests test-egress-fqdn-multiple
func (m *Tests) TestEgressFqdnMultiple(ctx context.Context) error {
	return newTestCase("fqdn-multiple", `egress:
  - toFQDNs:
      - matchName: "target-a"
      - matchName: "target-b"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-a", defaultNginxConf),
		targetService("target-b", defaultNginxConf),
		targetService("target-c", defaultNginxConf),
		withAssertions(
			httpAllowed("https://target-a:443/", "fqdn-multiple: HTTPS to target-a allowed"),
			httpAllowed("https://target-b:443/", "fqdn-multiple: HTTPS to target-b allowed"),
			networkDenied("https://target-c:443/", "fqdn-multiple: HTTPS to target-c denied"),
		),
	).run(ctx)
}

// TestEgressPortRange verifies that endPort correctly allows a range of ports.
// An FQDN rule with port 8000 and endPort 8100 should allow services running
// on ports within the range (e.g., 8080) while blocking ports outside the
// range (e.g., 9000). Uses custom nginx services on non-standard ports.
//
//	dagger api call -m ci/tests test-egress-port-range
func (m *Tests) TestEgressPortRange(ctx context.Context) error {
	return newTestCase("port-range", `egress:
  - toFQDNs:
      - matchName: "target-range"
    toPorts:
      - ports:
          - port: "8000"
            endPort: 8100
            protocol: TCP
`,
		targetServiceOnPort("target-range", 8080),
		targetServiceOnPort("target-outside", 9000),
		withAssertions(
			httpAllowed("https://target-range:8080/", "port-range: port 8080 within range 8000-8100"),
			httpDenied("https://target-range:9000/", "port-range: port 9000 outside range 8000-8100"),
			networkDenied("https://target-outside:9000/", "port-range: different FQDN outside rule denied"),
		),
	).run(ctx)
}

// TestEgressDnsProxyFiltering verifies that the DNS proxy returns REFUSED for
// domains not in the allowlist. An FQDN rule allows "target-allow" on port 443;
// dig queries against "target-deny" must receive status REFUSED (not NXDOMAIN
// or a valid answer), while queries for "target-allow" must return NOERROR with
// a resolved address.
//
//	dagger api call -m ci/tests test-egress-dns-proxy-filtering
func (m *Tests) TestEgressDnsProxyFiltering(ctx context.Context) error {
	return newTestCase("dns-proxy-filtering", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		withRootAssertions(
			dnsForwarded("target-allow", "dns-proxy: allowed domain is forwarded"),
			dnsBlocked("target-deny", "dns-proxy: denied domain returns NXDOMAIN"),
		),
	).run(ctx)
}

// TestEgressPrivilegeIsolation verifies that the terrarium process runs as
// UID 1000 / GID 1000 with all Linux capabilities dropped. The terrarium
// command writes identity and capability info to files, which the assertion
// script then validates. A filtered policy (FQDN rule) is used to ensure
// privilege drop happens in the filtered code path.
//
//	dagger api call -m ci/tests test-egress-privilege-isolation
func (m *Tests) TestEgressPrivilegeIsolation(ctx context.Context) error {
	return newTestCase("privilege-isolation", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		withInitCommand(`sh -c 'id > /tmp/terrarium_id.txt; grep "^Cap" /proc/self/status > /tmp/terrarium_caps.txt; sleep infinity'`),
		withRootAssertions(
			fileGrep("/tmp/terrarium_id.txt", "uid=1000", "privilege-isolation: UID is 1000"),
			fileGrep("/tmp/terrarium_id.txt", "gid=1000", "privilege-isolation: GID is 1000"),
			fileGrep("/tmp/terrarium_caps.txt", "CapInh:.*0000000000000000", "privilege-isolation: CapInh is zeroed"),
			fileGrep("/tmp/terrarium_caps.txt", "CapPrm:.*0000000000000000", "privilege-isolation: CapPrm is zeroed"),
			fileGrep("/tmp/terrarium_caps.txt", "CapEff:.*0000000000000000", "privilege-isolation: CapEff is zeroed"),
			fileGrep("/tmp/terrarium_caps.txt", "CapBnd:.*0000000000000000", "privilege-isolation: CapBnd is zeroed"),
			fileGrep("/tmp/terrarium_caps.txt", "CapAmb:.*0000000000000000", "privilege-isolation: CapAmb is zeroed"),
		),
	).run(ctx)
}

// TestEgressEnvoyUID verifies that the Envoy process runs as UID 1001. A
// filtered policy (FQDN rule) is used to ensure Envoy is started. After
// Envoy readiness, the test checks ps output to confirm the envoy process
// owner.
//
//	dagger api call -m ci/tests test-egress-envoy-uid
func (m *Tests) TestEgressEnvoyUID(ctx context.Context) error {
	return newTestCase("envoy-uid", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		withRootAssertions(
			envoyUID("1001", "envoy-uid: Envoy process running as UID 1001"),
		),
	).run(ctx)
}

// TestEgressLoopbackDenyAll verifies that localhost communication works even
// under a deny-all policy. A simple HTTP listener is started on localhost
// inside the container before terrarium init. The terrarium command (UID 1000)
// verifies it can reach the localhost service while external traffic is denied.
//
//	dagger api call -m ci/tests test-egress-loopback-deny-all
func (m *Tests) TestEgressLoopbackDenyAll(ctx context.Context) error {
	return newTestCase("loopback-deny-all", `egress:
  - {}
`,
		targetService("target-external", defaultNginxConf),
		withoutEnvoy(),
		withLoopbackPort(8080),
		withAssertions(
			httpAllowed("http://127.0.0.1:8080/", "loopback-deny-all: terrarium can reach localhost:8080"),
			networkDenied("http://target-external:80/", "loopback-deny-all: external traffic denied"),
		),
	).run(ctx)
}

// TestEgressExitCodePropagation verifies that terrarium propagates the child
// process exit code. When the terrarium command exits with a non-zero code,
// terrarium should exit with the same code. When it exits with 0, terrarium
// should exit with 0.
//
//	dagger api call -m ci/tests test-egress-exit-code-propagation
func (m *Tests) TestEgressExitCodePropagation(ctx context.Context) error {
	config := `egress:
  - {}
`

	g, ctx := errgroup.WithContext(ctx)

	for _, variant := range e2eVariants {
		g.Go(func() error {
			// Test 1: exit 42 should propagate as exit code 42.
			ctr, err := terrariumContainer(ctx, variant, config, nil)
			if err != nil {
				return fmt.Errorf("exit-code/%s: building container: %w", variant, err)
			}

			ctr = ctr.WithExec(
				[]string{"sh", "-c", "terrarium init --config /etc/terrarium/config.yaml -- sh -c 'exit 42'"},
				core.ContainerWithExecOpts{InsecureRootCapabilities: true},
			)

			_, err = ctr.Stdout(ctx)
			if err == nil {
				return fmt.Errorf("exit-code/%s: expected exit code 42 but command succeeded", variant)
			}

			var execErr *core.ExecError
			if !errors.As(err, &execErr) {
				return fmt.Errorf("exit-code/%s: expected ExecError, got: %w", variant, err)
			}

			if execErr.ExitCode != 42 {
				return fmt.Errorf("exit-code/%s: expected exit code 42, got %d\nstdout:\n%s\nstderr:\n%s",
					variant, execErr.ExitCode, execErr.Stdout, execErr.Stderr)
			}

			// Test 2: exit 0 should succeed.
			ctr2, err := terrariumContainer(ctx, variant, config, nil)
			if err != nil {
				return fmt.Errorf("exit-code/%s: building container for exit 0: %w", variant, err)
			}

			ctr2 = ctr2.WithExec(
				[]string{"sh", "-c", "terrarium init --config /etc/terrarium/config.yaml -- sh -c 'exit 0'"},
				core.ContainerWithExecOpts{InsecureRootCapabilities: true},
			)

			_, err = ctr2.Stdout(ctx)
			if err != nil {
				var execErr2 *core.ExecError
				if errors.As(err, &execErr2) {
					return fmt.Errorf("exit-code/%s: expected exit code 0, got %d\nstdout:\n%s\nstderr:\n%s",
						variant, execErr2.ExitCode, execErr2.Stdout, execErr2.Stderr)
				}
				return fmt.Errorf("exit-code/%s: expected exit code 0, got error: %w", variant, err)
			}

			return nil
		})
	}

	return g.Wait()
}

// TestEgressLogging verifies that enabling stats produces SQLite event
// store entries for proxied traffic. Replaces the previous file-based
// access log assertion.
//
//	dagger api call -m ci/tests test-egress-logging
func (m *Tests) TestEgressLogging(ctx context.Context) error {
	return newTestCase("logging", `stats:
  enabled: true
egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		withAssertions(
			httpAllowed("https://target-allow:443/", "logging: HTTPS to target-allow"),
			networkDenied("https://target-deny:443/", "logging: HTTPS to target-deny"),
		),
		withPostExec(statsListContains("target-allow",
			"stats list does not contain entries for target-allow")),
	).run(ctx)
}

// TestEgressEventAttribution verifies the cross-package wiring
// between traffic generation, the three event sources (Envoy ALS,
// DNS proxy, nflog firewall reader), the dnscache reverse-attribution
// cache, and the `terrarium stats` CLI surfaces (list, top, summary,
// CSV, cursor pagination). Existing tests assert a single substring;
// this test pins down decision, source, http_status, domain
// attribution, group-by paths, and CSV/cursor output across one
// container boot.
//
//	dagger api call -m ci/tests test-egress-event-attribution
func (m *Tests) TestEgressEventAttribution(ctx context.Context) error {
	return newTestCase("event-attribution", `stats:
  enabled: true
logging:
  firewall:
    enabled: true
egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/allowed/.*"
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		// target-allow runs the L7 nginx so /allowed/ and /denied/
		// paths return distinct bodies.
		targetService("target-allow", l7NginxConf),
		// target-l7 has no L7 rule so traffic is TLS passthrough,
		// surfacing as a TCP+SNI access-log entry. The body content
		// is irrelevant; the assertion only needs the SNI bucket.
		targetService("target-l7", defaultNginxConf),
		withAssertions(
			// Envoy HTTP allow path: terminates TLS, RBAC matches
			// `/allowed/.*`, request forwarded with 200. The query
			// string exercises the path-stripping logic in
			// `stats top --by path`.
			l7Allowed("https://target-allow:443/allowed/resource?session=abc",
				"GET", "ALLOWED_PATH",
				"event-attribution: GET /allowed/resource allowed via L7"),
			// Envoy HTTP deny path: RBAC rejects with 403.
			l7Denied("https://target-allow:443/denied/resource", "GET",
				"event-attribution: GET /denied/resource denied by L7"),
			// DNS proxy deny: `blocked-fqdn` is not in the FQDN
			// allowlist, so the proxy returns NXDOMAIN and emits a
			// DecisionDeny / ReasonNotAllowlisted row.
			networkDenied("https://blocked-fqdn:443/",
				"event-attribution: blocked-fqdn denied by DNS proxy"),
			// TCP+SNI passthrough path: target-l7 has no L7 rule,
			// so Envoy emits a TCPAccessLogEntry with SNI=target-l7.
			httpsPassthrough("https://target-l7:443/", "OK",
				"event-attribution: target-l7 HTTPS passthrough (TCP+SNI)"),
		),
		withPostExec(combinePostExec(
			// Envoy allow row with http_status=200 from the
			// /allowed/ request (proves the gRPC ALS round-trip
			// completes for the allow path, not just the 403
			// RBAC path).
			statsListMatchesField("envoy", map[string]any{
				"decision":    "allow",
				"http_status": 200,
			}, "event-attribution: no envoy allow row with http_status=200"),
			// Envoy deny row with http_status=403 from the
			// /denied/ request (RBAC rejection).
			statsListMatchesField("envoy", map[string]any{
				"decision":    "deny",
				"http_status": 403,
			}, "event-attribution: no envoy deny row with http_status=403"),
			// DNS proxy deny row for blocked-fqdn (proves
			// dnsproxy.emitDNS fires with ReasonNotAllowlisted).
			statsListMatchesField("dns", map[string]any{
				"decision": "deny",
				"domain":   "blocked-fqdn",
			}, "event-attribution: no dns deny row for blocked-fqdn"),
			// At least one firewall row carries a non-empty
			// domain field (proves dnscache reverse-attribution).
			statsListNonEmptyDomain("firewall",
				"event-attribution: no firewall row with non-empty domain"),
			// `stats top --denied --by domain` returns a bucket
			// for the denied FQDN.
			statsTopReturns([]string{"--denied", "--by", "domain"},
				"blocked-fqdn",
				"event-attribution: top --denied --by domain missing blocked-fqdn"),
			// `stats top --allowed --by domain` returns a bucket
			// for the allowed target.
			statsTopReturns([]string{"--allowed", "--by", "domain"},
				"target-allow",
				"event-attribution: top --allowed --by domain missing target-allow"),
			// `stats top --by sni` returns at least one row,
			// exercising the SNI grouping branch in stats.go
			// that filters to protocol=tcp.
			statsTopReturns([]string{"--allowed", "--by", "sni"}, "",
				"event-attribution: top --allowed --by sni returned no rows"),
			// `stats top --by path` strips the query string from
			// the /allowed/resource?session=abc request, so the
			// bucket should equal the path-only portion.
			statsTopReturns([]string{"--allowed", "--by", "path"},
				"/allowed/resource",
				"event-attribution: top --by path did not strip query string"),
			// 24-hour summary returns at least one non-zero
			// count.
			statsSummaryNonZero(
				"event-attribution: stats summary returned no rows"),
			// `stats list --format csv` begins with the
			// canonical RFC-4180 header line.
			statsListCSVHeader(
				"event-attribution: stats list CSV missing header"),
			// `stats top --format csv` begins with the
			// `<groupBy>,count,instance` header (separate CSV code path
			// from list).
			statsTopCSVHeader(
				"event-attribution: stats top CSV missing header"),
			// `stats list --cursor` pagination returns a
			// distinct second page.
			statsListCursor(
				"event-attribution: stats list cursor pagination broken"),
		)),
	).run(ctx)
}

// TestEgressUdpForward verifies that UDP datagrams reach an echo service
// in unrestricted mode (no egress rules). Root has a blanket ACCEPT in the
// output chain so traffic goes directly without TPROXY.
//
//	dagger api call -m ci/tests test-egress-udp-forward
func (m *Tests) TestEgressUdpForward(ctx context.Context) error {
	return newTestCase("udp-forward", `{}`,
		udpEchoService("target-udp", 5000),
		withoutEnvoy(),
		withRootAssertions(
			udpAllowed("target-udp", 5000, "UDP_ECHO_OK", "udp-forward: UDP to target-udp:5000 allowed"),
		),
	).run(ctx)
}

// TestEgressUdpDenyAll verifies that UDP is blocked in deny-all mode.
// No mangle chains or Envoy TPROXY listener are created. Assertions run
// as UID 1000 so the denial is tested through the terrarium-UID path.
//
//	dagger api call -m ci/tests test-egress-udp-deny-all
func (m *Tests) TestEgressUdpDenyAll(ctx context.Context) error {
	return newTestCase("udp-deny-all", `egress:
  - {}
`,
		udpEchoService("target-udp", 5000),
		withoutEnvoy(),
		withAssertions(
			udpDenied("target-udp", 5000, "udp-deny-all: UDP to target-udp:5000 denied"),
		),
	).run(ctx)
}

// TestEgressUdpFiltered verifies that UDP traffic on a non-policy port is
// denied in filtered mode. A CIDR rule allows UDP port 5000, but port 6000
// has no policy and must be dropped by the nftables filter chain. The
// allowed-port assertion is omitted because Envoy's ORIGINAL_DST cluster
// cannot recover the destination from TPROXY'd UDP transparent sockets
// (upstream Envoy issue). Assertions run as UID 1000 because nftables
// policy only applies to that UID.
//
//	dagger api call -m ci/tests test-egress-udp-filtered
func (m *Tests) TestEgressUdpFiltered(ctx context.Context) error {
	return newTestCase("udp-filtered", `egress:
  - toCIDRSet:
      - cidr: "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "5000"
            protocol: UDP
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		udpEchoService("target-udp-deny", 6000),
		targetService("target-allow", defaultNginxConf),
		withAssertions(
			udpDenied("target-udp-deny", 6000, "udp-filtered: UDP to target-udp-deny:6000 denied (wrong port)"),
		),
	).run(ctx)
}

// TestEgressUdpLogging verifies UDP traffic still surfaces in the
// Envoy process log even though the v1 stats event store does not
// capture UDP access events.
//
//	dagger api call -m ci/tests test-egress-udp-logging
func (m *Tests) TestEgressUdpLogging(ctx context.Context) error {
	return newTestCase("udp-logging", `stats:
  enabled: true
`,
		udpEchoService("target-udp", 5000),
		withoutEnvoy(),
		withAssertions(
			udpSend("target-udp", 5000, "udp-logging: send UDP datagram"),
		),
		// UDP access events are not captured in v1; we still
		// expect the Envoy process log to mention the UDP cluster.
		withPostExec(envoyLogContains("original_dst",
			"envoy log does not contain entries for UDP traffic")),
	).run(ctx)
}

// TestEgressDenyAllViaEgressDeny verifies that egressDeny rules block a subset
// of otherwise allowed traffic. Deny CIDR NAT chains ACCEPT (skip redirect)
// before allow CIDR chains REDIRECT, so port 443 is denied even though a
// broad CIDR allow covers it. The filter chain's deny rules DROP the
// non-redirected traffic.
//
//	dagger api call -m ci/tests test-egress-deny-all-via-egress-deny
func (m *Tests) TestEgressDenyAllViaEgressDeny(ctx context.Context) error {
	return newTestCase("egress-deny", `egress:
  - toCIDR:
      - "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
          - port: "443"
            protocol: TCP
egressDeny:
  - toCIDR:
      - "0.0.0.0/0"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		withAssertions(
			httpAllowed("http://target-allow:80/", "egress-deny: HTTP port 80 allowed"),
			networkDenied("https://target-deny:443/", "egress-deny: HTTPS port 443 denied by egressDeny"),
		),
	).run(ctx)
}

// TestEgressDenyPortOnly verifies that an egressDeny rule with ports and no
// destination blocks a TCP port that an FQDN rule allows. The NAT chain
// accepts TCP to port 443 before the per-port REDIRECT rules, so Envoy never
// receives it. The deny rules of the filter chain DROP it.
//
//	dagger api call -m ci/tests test-egress-deny-port-only
func (m *Tests) TestEgressDenyPortOnly(ctx context.Context) error {
	return newTestCase("egress-deny-port", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
          - port: "443"
            protocol: TCP
egressDeny:
  - toPorts:
      - ports:
          - port: "443"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		withAssertions(
			httpAllowed("http://target-allow:80/", "egress-deny-port: HTTP port 80 allowed"),
			networkDenied("https://target-allow:443/", "egress-deny-port: HTTPS port 443 denied by egressDeny"),
		),
	).run(ctx)
}

// TestEgressDenyCidrPortZeroTcp verifies that an egressDeny rule with port 0
// and the protocol TCP denies only TCP to its CIDR. The egress rule has no
// toPorts, so it allows every protocol to target-deny and to target-b. HTTP
// to target-deny fails on a port that no rule names, and ping to target-deny
// passes. HTTP to target-b passes. The passed request shows that the
// egressDeny rule, not the network of the test, stops the HTTP to
// target-deny. The terrarium container resolves each placeholder to the
// address of its target.
//
// The HTTP assertions run as UID 1000, because the firewall of a container
// applies the policy only to that UID. The ping assertion runs as root, and
// terrarium exec switches the ping to UID 1000.
//
//	dagger api call -m ci/tests test-egress-deny-cidr-port-zero-tcp
func (m *Tests) TestEgressDenyCidrPortZeroTcp(ctx context.Context) error {
	return newTestCase("egress-deny-cidr-port-zero-tcp", `egress:
  - toCIDR:
      - "__TARGET_DENY_IP__/32"
      - "__TARGET_B_IP__/32"
egressDeny:
  - toCIDR:
      - "__TARGET_DENY_IP__/32"
    toPorts:
      - ports:
          - port: "0"
            protocol: TCP
`,
		targetService("target-deny", defaultNginxConf),
		targetService("target-b", defaultNginxConf),
		withConfigReplacements(map[string]string{
			"__TARGET_DENY_IP__": "target-deny",
			"__TARGET_B_IP__":    "target-b",
		}),
		withPackages("iputils-ping"),
		withAssertions(
			httpAllowed("http://target-b:80/", "egress-deny-cidr-port-zero-tcp: HTTP to target-b"),
			networkDenied("http://target-deny:80/",
				"egress-deny-cidr-port-zero-tcp: HTTP to target-deny denied by egressDeny"),
		),
		withRootAssertions(
			pingAllowed("target-deny", "egress-deny-cidr-port-zero-tcp: ping to target-deny"),
		),
	).run(ctx)
}

// TestEgressEntityWorldIpv4 verifies that toEntities with world-ipv4 expands
// to 0.0.0.0/0. Port 80 is allowed; port 443 is not in toPorts and is blocked.
//
//	dagger api call -m ci/tests test-egress-entity-world-ipv4
func (m *Tests) TestEgressEntityWorldIpv4(ctx context.Context) error {
	return newTestCase("entity-world-ipv4", `egress:
  - toEntities:
      - world-ipv4
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		withoutEnvoy(),
		withAssertions(
			httpAllowed("http://target-allow:80/", "entity-world-ipv4: HTTP port 80 allowed"),
			networkDenied("https://target-allow:443/", "entity-world-ipv4: HTTPS port 443 denied"),
		),
	).run(ctx)
}

// TestEgressIcmpFqdn verifies that ICMP rules combined with toFQDNs create
// dedicated FQDN ipsets for ICMP traffic. DNS resolution through the proxy
// populates the ICMP ipset, so ping to target-allow passes.
//
// The rule with icmps allows a ping only to the addresses of target-allow.
// The DNS proxy resolves target-b, because the third rule names it, and
// target-b has an address of its own. So the ping to target-b sends an
// echo request to an address that is not an address of target-allow. The
// firewall must drop that request. A ping to target-deny shows nothing
// about the firewall. No rule names target-deny, so the DNS proxy does not
// resolve the name, and ping does not send a request.
//
// The rule with icmps allows only its ICMP types, so it must not open
// another port to target-allow. Envoy keeps the allowed domains of each
// port that a rule opens, and the third rule opens port 80 to target-b.
// The denied request on port 80 then shows that the domain of the rule
// with icmps is not among the domains of that port. Without the third
// rule, Envoy rejects each connection to port 80 before it reads the
// domain.
//
// The HTTP assertions run as UID 1000, because the firewall of a container
// applies the policy only to that UID. The ping assertions run as root, and
// terrarium exec switches each ping to UID 1000.
//
//	dagger api call -m ci/tests test-egress-icmp-fqdn
func (m *Tests) TestEgressIcmpFqdn(ctx context.Context) error {
	return newTestCase("icmp-fqdn", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
  - toFQDNs:
      - matchName: "target-allow"
    icmps:
      - fields:
          - type: 8
            family: IPv4
  - toFQDNs:
      - matchName: "target-b"
    toPorts:
      - ports:
          - port: "80"
            protocol: TCP
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		targetService("target-b", defaultNginxConf),
		withPackages("iputils-ping"),
		withAssertions(
			httpsPassthrough("https://target-allow:443/", "OK", "icmp-fqdn: HTTPS passthrough"),
			networkDenied("https://target-deny:443/", "icmp-fqdn: HTTPS to target-deny denied"),
			httpAllowed("http://target-b:80/", "icmp-fqdn: HTTP to target-b"),
			httpDenied("http://target-allow:80/", "icmp-fqdn: HTTP port 80 to target-allow denied"),
		),
		withRootAssertions(
			pingAllowed("target-allow", "icmp-fqdn: ping to target-allow"),
			pingDenied("target-b", "icmp-fqdn: ping to target-b denied"),
		),
	).run(ctx)
}

// TestEgressIcmpCidr verifies that a rule with icmps and toCIDR allows only
// its ICMP types to the CIDR. Ping to target-allow passes, and ping to
// target-deny, which is outside the CIDR, fails. No rule opens a TCP port,
// so HTTP and HTTPS to target-allow must fail. The terrarium container
// resolves the placeholder to the address of target-allow.
//
// The HTTP assertions run as UID 1000, because the firewall of a container
// applies the policy only to that UID. The ping assertions run as root, and
// terrarium exec switches each ping to UID 1000.
//
//	dagger api call -m ci/tests test-egress-icmp-cidr
func (m *Tests) TestEgressIcmpCidr(ctx context.Context) error {
	return newTestCase("icmp-cidr", `egress:
  - toCIDR:
      - "__TARGET_ALLOW_IP__/32"
    icmps:
      - fields:
          - type: 8
            family: IPv4
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		withConfigReplacements(map[string]string{
			"__TARGET_ALLOW_IP__": "target-allow",
		}),
		withPackages("iputils-ping"),
		withAssertions(
			httpDenied("http://target-allow:80/", "icmp-cidr: HTTP port 80 to target-allow denied"),
			httpDenied("https://target-allow:443/", "icmp-cidr: HTTPS port 443 to target-allow denied"),
		),
		withRootAssertions(
			pingAllowed("target-allow", "icmp-cidr: ping to target-allow"),
			pingDenied("target-deny", "icmp-cidr: ping to target-deny denied"),
		),
	).run(ctx)
}

// TestEgressHeaderMatchMismatch verifies the headerMatch mismatch REPLACE
// action. When a request header does not match the expected value, Envoy
// overwrites it before forwarding. A custom nginx config echoes the X-Token
// header value in the response body, allowing verification that REPLACE
// normalizes all requests to carry the correct value.
//
//	dagger api call -m ci/tests test-egress-header-match-mismatch
func (m *Tests) TestEgressHeaderMatchMismatch(ctx context.Context) error {
	return newTestCase("header-match-mismatch", `egress:
  - toFQDNs:
      - matchName: "target-l7"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - headerMatches:
                - name: "X-Token"
                  value: "secret"
                  mismatch: REPLACE
`,
		targetService("target-l7", headerEchoNginxConf),
		withAssertions(
			l7BodyWithHeader("https://target-l7:443/", "GET", "X-Token: secret", "TOKEN=secret", "header-mismatch: correct header passed through"),
			l7BodyWithHeader("https://target-l7:443/", "GET", "X-Token: wrong", "TOKEN=secret", "header-mismatch: wrong header replaced with correct value"),
			l7Allowed("https://target-l7:443/", "GET", "TOKEN=secret", "header-mismatch: missing header replaced with correct value"),
		),
	).run(ctx)
}

// TestEgressServerNameBareWildcard verifies that serverNames: ["*"] normalizes
// to nil, meaning no effective serverNames restriction. With no L7 rules and no
// effective serverNames, TLS passes through without MITM interception.
//
//	dagger api call -m ci/tests test-egress-server-name-bare-wildcard
func (m *Tests) TestEgressServerNameBareWildcard(ctx context.Context) error {
	return newTestCase("server-name-bare-wildcard", `egress:
  - toFQDNs:
      - matchName: "target-allow"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        serverNames:
          - "*"
`,
		targetService("target-allow", defaultNginxConf),
		targetService("target-deny", defaultNginxConf),
		withAssertions(
			httpsPassthrough("https://target-allow:443/", "OK", "server-name-bare-wildcard: HTTPS passthrough (no MITM)"),
			networkDenied("https://target-deny:443/", "server-name-bare-wildcard: HTTPS to target-deny denied"),
		),
	).run(ctx)
}
