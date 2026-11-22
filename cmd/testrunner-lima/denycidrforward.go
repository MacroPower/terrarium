package main

import (
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "embed"
)

const (
	// The path of [denyCIDRForwardScript] in the VM.
	denyCIDRForwardScriptPath = "/tmp/deny-cidr-forward.sh"

	// The time limit of the removal of the network that
	// [denyCIDRForwardScript] builds.
	denyCIDRForwardCleanupTimeout = 30 * time.Second

	// The addresses of the link that [denyCIDRForwardScript] builds.
	// The egressDeny rule of the vm-container-deny-cidr case denies
	// the subnet of the link. Of these addresses, the except range of
	// the rule holds only denyCIDRExceptAddress.
	denyCIDRVMAddress     = "10.212.0.1"
	denyCIDRDeniedAddress = "10.212.0.2"
	denyCIDRExceptAddress = "10.212.0.130"

	// The names that the policy of the vm-container-deny-cidr case
	// allows on TCP port 80. [verifyForwardedDenyCIDR] maps each name
	// to the service address of the same role.
	denyCIDRDeniedHost = "tdeny-denied"
	denyCIDRExceptHost = "tdeny-except"

	// The address of the VM on the bridge network of its containers.
	bridgeGateway = "172.20.0.1"

	// The text that curl prints after the response body in
	// [curlFromBridge]. It holds the HTTP status, the exit status of
	// curl, and the Server header of the response. The HTTP status is
	// 000 when curl did not get a response.
	bridgeCurlFormat = "curl-result %{http_code} %{exitcode} %header{server}"
)

var (
	// The shell script that [verifyForwardedDenyCIDR] runs in the VM.
	// The script serves HTTP on addresses inside an egressDeny CIDR
	// and counts the packets that arrive at each address. Its header
	// comment describes the network and names each counter.
	//
	//go:embed deny_cidr_forward.sh
	denyCIDRForwardScript string

	// Matches the text that [bridgeCurlFormat] makes curl print.
	bridgeCurlResult = regexp.MustCompile(`curl-result (\d{3}) \d+ ?(\S*)`)
)

// bridgeCurl is the outcome of one curl run of [curlFromBridge].
type bridgeCurl struct {
	// The HTTP status of the response, or 000 without a response.
	status string

	// The Server header of the response. Envoy sets it to "envoy" on
	// each response that it sends.
	server string

	// Everything that the run printed, which ends with the text of
	// [bridgeCurlFormat].
	output string
}

// curlFromBridge runs curl with args in a new container on the bridge
// network of the VM and returns its outcome. The container resolves
// names through the server at the address dns.
//
// A request without a response is an outcome, not a failure of the
// test. The function fails the test only when curl did not print its
// result, because the container then did not run.
func curlFromBridge(ctx context.Context, t *testing.T, d *driver, dns string, args ...string) bridgeCurl {
	t.Helper()

	cmd := append([]string{
		"curl", "-s",
		"--connect-timeout", "5", "--max-time", "10",
		"-w", bridgeCurlFormat,
	}, args...)

	// The run returns an error when curl does not get a response. The
	// result that curl prints tells that outcome from a container
	// that did not run.
	out, err := d.runInBridgeContainer(ctx, dns, cmd...)

	match := bridgeCurlResult.FindStringSubmatch(out)
	require.NotNilf(t, match, "curl printed no result: %v\noutput: %s", err, out)

	return bridgeCurl{status: match[1], server: match[2], output: out}
}

// verifyForwardedDenyCIDR checks that an egressDeny CIDR decides the
// forwarded TCP of a bridge-attached container. It is the verify hook
// of the vm-container-deny-cidr case. The policy of that case allows
// two names on TCP port 80, so the VM sends the forwarded TCP of that
// port to Envoy. An egressDeny rule denies the subnet of a service
// namespace, and the except range of the rule holds one address of
// the service. See [denyCIDRForwardScript].
//
// The hook maps each name of the policy to one address of the
// service. Envoy routes a request for either name, and the firewall
// accepts each connection that Envoy opens. So a request for the
// denied name reaches the denied address when the connection of the
// container arrives at Envoy. The firewall must drop that connection
// before the VM sends it to Envoy.
//
// The client is curl in a container on the bridge network of the VM.
// The hook checks that:
//
//   - A request to the except address gets the response of that
//     address from Envoy.
//   - A request to the denied address does not get a response, and
//     its packets do not arrive at the service.
//   - A request to the address of the VM inside the denied CIDR gets
//     a response from Envoy. The VM does not forward TCP to an address
//     of its own, so the egressDeny rule cannot drop that TCP on the
//     forward path.
//   - A container whose DNS server is the denied address resolves the
//     except name. The VM sends each forwarded DNS query to the DNS
//     proxy, whatever the destination of the query.
func verifyForwardedDenyCIDR(ctx context.Context, t *testing.T, d *driver) {
	t.Helper()

	// Envoy and the DNS proxy resolve the names through dnsmasq.
	err := d.writeFile(ctx, "/etc/dnsmasq-hosts",
		denyCIDRDeniedAddress+" "+denyCIDRDeniedHost+"\n"+
			denyCIDRExceptAddress+" "+denyCIDRExceptHost+"\n")
	require.NoError(t, err)

	out, err := d.shell(ctx, "sudo", "systemctl", "reload", "dnsmasq")
	require.NoError(t, err, "reloading dnsmasq: %s", out)

	err = d.writeFile(ctx, denyCIDRForwardScriptPath, denyCIDRForwardScript)
	require.NoError(t, err)

	// The caller cancels ctx before the cleanup functions of the
	// test run, so the cleanup needs a context of its own.
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), denyCIDRForwardCleanupTimeout)
		defer cancel()

		_, err := d.shell(cleanupCtx, "sudo", "sh", denyCIDRForwardScriptPath, "down")
		if err != nil {
			t.Logf("cleanup: removing the service network: %v", err)
		}
	})

	out, err = d.shell(ctx, "sudo", "sh", denyCIDRForwardScriptPath, "up")
	require.NoError(t, err, "building the service network: %s", out)

	exceptURL := "http://" + denyCIDRExceptHost + "/"
	exceptBody := "served-by " + denyCIDRExceptAddress

	// The --resolve option gives curl the address of the name, so
	// the container does not send a DNS query.
	except := curlFromBridge(ctx, t, d, bridgeGateway,
		"--resolve", denyCIDRExceptHost+":80:"+denyCIDRExceptAddress, exceptURL)
	assert.Equalf(t, "200", except.status,
		"except address: the request got no response of the service: %s", except.output)
	assert.Equalf(t, "envoy", except.server,
		"except address: the response did not come from Envoy: %s", except.output)
	assert.Containsf(t, except.output, exceptBody,
		"except address: another address answered: %s", except.output)

	denied := curlFromBridge(ctx, t, d, bridgeGateway,
		"--resolve", denyCIDRDeniedHost+":80:"+denyCIDRDeniedAddress,
		"http://"+denyCIDRDeniedHost+"/")
	assert.Equalf(t, "000", denied.status,
		"denied address: the request got a response: %s", denied.output)

	// The policy does not name the address as a host, so Envoy does
	// not route the request. The Server header shows that the
	// response still came from Envoy.
	vm := curlFromBridge(ctx, t, d, bridgeGateway, "http://"+denyCIDRVMAddress+"/")
	assert.Equalf(t, "envoy", vm.server,
		"VM address: the response did not come from Envoy: %s", vm.output)

	dns := curlFromBridge(ctx, t, d, denyCIDRDeniedAddress, exceptURL)
	assert.Equalf(t, "200", dns.status,
		"DNS server at the denied address: the request got no response of the service: %s", dns.output)
	assert.Containsf(t, dns.output, exceptBody,
		"DNS server at the denied address: another address answered: %s", dns.output)

	report, err := d.shell(ctx, "sudo", "sh", denyCIDRForwardScriptPath, "report")
	require.NoError(t, err, "reading the counters: %s", report)

	counters := parseRuleCounters(report)

	for _, name := range []string{"service_denied", "service_except"} {
		require.Containsf(t, counters, name, "the report holds no counter %q\n%s", name, report)
	}

	assert.Positivef(t, counters["service_except"],
		"no packet of the allowed requests arrived at the except address")
	assert.Zerof(t, counters["service_denied"],
		"a packet arrived at the denied address")

	if !t.Failed() {
		return
	}

	// Collect diagnostics on failure.
	nft, nftErr := d.shell(ctx, "sudo", "nft", "list", "table", "inet", "terrarium")
	routes, routesErr := d.shell(ctx, "ip", "route", "show")
	conntrack, conntrackErr := d.shell(ctx, "sudo", "conntrack", "-L")

	for name, derr := range map[string]error{
		"nft inet": nftErr, "route table": routesErr, "connections": conntrackErr,
	} {
		if derr != nil {
			t.Logf("diagnostic %s: %v", name, derr)
		}
	}

	t.Logf("service counters:\n%s\n\nnft inet terrarium:\n%s\nip route:\n%s\nconntrack:\n%s",
		report, nft, routes, conntrack)
}
