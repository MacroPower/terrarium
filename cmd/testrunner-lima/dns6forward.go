package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "embed"
)

const (
	// The path of [dns6ForwardScript] in the VM.
	dns6ForwardScriptPath = "/tmp/dns6-forward.sh"

	// The time limit of the removal of the network that
	// [dns6ForwardScript] builds.
	dns6ForwardCleanupTimeout = 30 * time.Second

	// The address that the client of [dns6ForwardScript] sends its
	// DNS to. The policy of the vm-container-ipv6-dns case allows
	// port 53 of the subnet of this address.
	dns6ResolverAddr = "[fd00:d5::2]:53"

	// The name that the policy of the vm-container-ipv6-dns case
	// allows, and the address that [verifyForwardedIPv6DNS] maps the
	// name to.
	dns6Name    = "tdns6-name"
	dns6Address = "192.0.2.53"
)

// The shell script that [verifyForwardedIPv6DNS] runs in the VM. The
// script builds a bridge client and a resolver address for forwarded
// IPv6 DNS. It counts the DNS packets that arrive at the resolver
// address. Its header comment describes the network and names each
// counter.
//
//go:embed dns6_forward.sh
var dns6ForwardScript string

// runInDNS6Client runs the assertions with the testrunner in the
// client namespace of [dns6ForwardScript], as root. It reports each
// failed assertion as an error of the test.
func runInDNS6Client(ctx context.Context, t *testing.T, d *driver, assertions ...assertion) {
	t.Helper()

	// The testrunner does not check the daemon, because one caller
	// runs it after the daemon stopped.
	err := d.writeSpec(ctx, daemonSpec{
		DaemonMode:      true,
		SkipDaemonCheck: true,
		RootAssertions:  assertions,
	})
	require.NoError(t, err, "writing spec")

	// The error of a failed run holds the output of the testrunner.
	out, err := d.shell(ctx, "sudo", "sh", dns6ForwardScriptPath, "client",
		"/usr/local/bin/testrunner", "--spec", "/tmp/spec.json")
	if err != nil {
		t.Errorf("assertions of the bridge client: %v", err)

		return
	}

	t.Log(out)
}

// dns6ResolverCounters returns the counters of [dns6ForwardScript]
// and the report that holds them.
func dns6ResolverCounters(ctx context.Context, t *testing.T, d *driver) (map[string]uint64, string) {
	t.Helper()

	report, err := d.shell(ctx, "sudo", "sh", dns6ForwardScriptPath, "report")
	require.NoError(t, err, "reading the counters: %s", report)

	counters := parseRuleCounters(report)

	for _, name := range []string{"resolver_udp", "resolver_tcp"} {
		require.Containsf(t, counters, name, "the report holds no counter %q\n%s", name, report)
	}

	return counters, report
}

// verifyForwardedIPv6DNS checks that the VM sends the forwarded IPv6
// DNS of a bridge client to the DNS proxy. It is the verify hook of
// the vm-container-ipv6-dns case. See [dns6ForwardScript].
//
// The container networks of the VM have only IPv4 addresses. So the
// client is a network namespace on a veth port of a bridge that the
// script builds. The client sends its DNS to an IPv6 address in a
// second namespace, which the VM routes to. The policy of the case
// allows port 53 of that address, and a listener accepts each TCP
// connection that arrives there. So only the interception of the VM
// keeps a query of the client from the address.
//
// The hook checks that:
//
//   - A UDP query and a TCP query of the client get the answer of the
//     DNS proxy. No packet of either query arrives at the resolver
//     address.
//   - After the daemon stops, the VM refuses a TCP connection of the
//     client to port 53. No packet of the connection arrives at the
//     resolver address. A stopped daemon leaves its firewall rules in
//     place, and the DNS proxy does not listen.
func verifyForwardedIPv6DNS(ctx context.Context, t *testing.T, d *driver) {
	t.Helper()

	// The DNS proxy resolves the name through dnsmasq.
	err := d.writeFile(ctx, "/etc/dnsmasq-hosts", dns6Address+" "+dns6Name+"\n")
	require.NoError(t, err)

	out, err := d.shell(ctx, "sudo", "systemctl", "reload", "dnsmasq")
	require.NoError(t, err, "reloading dnsmasq: %s", out)

	err = d.writeFile(ctx, dns6ForwardScriptPath, dns6ForwardScript)
	require.NoError(t, err)

	// The caller cancels ctx before the cleanup functions of the
	// test run, so the cleanup needs a context of its own.
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dns6ForwardCleanupTimeout)
		defer cancel()

		_, err := d.shell(cleanupCtx, "sudo", "sh", dns6ForwardScriptPath, "down")
		if err != nil {
			t.Logf("cleanup: removing the DNS network: %v", err)
		}
	})

	out, err = d.shell(ctx, "sudo", "sh", dns6ForwardScriptPath, "up")
	require.NoError(t, err, "building the DNS network: %s", out)

	runInDNS6Client(ctx, t, d,
		dnsAnswer("udp", dns6ResolverAddr, dns6Name, dns6Address,
			"ipv6-dns: the DNS proxy answers a UDP query of the bridge client"),
		dnsAnswer("tcp", dns6ResolverAddr, dns6Name, dns6Address,
			"ipv6-dns: the DNS proxy answers a TCP query of the bridge client"),
	)

	counters, report := dns6ResolverCounters(ctx, t, d)
	assert.Zerof(t, counters["resolver_udp"],
		"a datagram of the UDP query arrived at the resolver address")
	assert.Zerof(t, counters["resolver_tcp"],
		"a packet of the TCP query arrived at the resolver address")

	err = d.stopDaemon(ctx)
	require.NoError(t, err, "stopping the daemon")

	runInDNS6Client(ctx, t, d,
		tcpRefused(dns6ResolverAddr,
			"ipv6-dns: the VM refuses TCP DNS of the bridge client without the DNS proxy"),
	)

	// The counter keeps the packets of a TCP query that the first
	// check reported, so only its growth counts here.
	after, stopped := dns6ResolverCounters(ctx, t, d)
	assert.Equalf(t, counters["resolver_tcp"], after["resolver_tcp"],
		"a packet of the TCP connection arrived at the resolver address after the daemon stopped")

	if !t.Failed() {
		return
	}

	// Collect diagnostics on failure.
	nft, nftErr := d.shell(ctx, "sudo", "nft", "list", "table", "inet", "terrarium")
	rules, rulesErr := d.shell(ctx, "ip", "-6", "rule", "show")
	routes, routesErr := d.shell(ctx, "ip", "-6", "route", "show", "table", "all")
	conntrack, conntrackErr := d.shell(ctx, "sudo", "conntrack", "-L", "-f", "ipv6")

	for name, derr := range map[string]error{
		"firewall": nftErr, "IPv6 rules": rulesErr, "IPv6 routes": routesErr, "IPv6 connections": conntrackErr,
	} {
		if derr != nil {
			t.Logf("diagnostic %s: %v", name, derr)
		}
	}

	t.Logf("resolver counters with the daemon:\n%s\n\nresolver counters without the daemon:\n%s\n\n"+
		"nft inet terrarium:\n%s\nip -6 rule:\n%s\nip -6 route:\n%s\nconntrack:\n%s",
		report, stopped, nft, rules, routes, conntrack)
}
