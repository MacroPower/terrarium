//go:build linux

package jail_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestWorkloadProfileMediatesUnixSockets checks the rules that make the
// kernel enforce the deny rules on the systemd and D-Bus sockets. The
// kernel checks a connect to a unix socket only for a profile of the
// 5.0 ABI. So the two deny rules have no effect without the abi rule.
//
// Under the 5.0 ABI, AppArmor also denies a user namespace and io_uring
// unless a rule allows them. On a kernel that mediates POSIX message
// queues, such as an Ubuntu kernel, it denies message queues in the same
// way. The profile does not restrict any of the three, so the test
// checks the rules that allow them.
func TestWorkloadProfileMediatesUnixSockets(t *testing.T) {
	t.Parallel()

	rules := workloadProfileRules(t)

	tcs := map[string]struct {
		want string
	}{
		"5.0 ABI":                {want: "abi <abi/5.0>,"},
		"systemd private socket": {want: "deny /run/systemd/private rw,"},
		"system D-Bus socket":    {want: "deny /run/dbus/system_bus_socket rw,"},
		"user namespaces":        {want: "userns,"},
		"io_uring":               {want: "io_uring,"},
		"POSIX message queues":   {want: "mqueue,"},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, rules, tc.want)
		})
	}
}

// TestWorkloadProfileLimitsUnixPeers checks the unix rules of the
// profile. A jailed process needs the bind and listen rule to serve the
// other processes of the workload on an abstract socket.
//
// The test also fails when the profile allows more than that rule, for
// example through a bare `unix,` rule. A bare rule allows every peer,
// so a jailed process can then connect to an abstract socket of a host
// daemon.
func TestWorkloadProfileLimitsUnixPeers(t *testing.T) {
	t.Parallel()

	var got []string

	for _, rule := range workloadProfileRules(t) {
		words := strings.Fields(strings.TrimSuffix(rule, ","))
		if slices.Contains(words, "unix") && !slices.Contains(words, "deny") {
			got = append(got, rule)
		}
	}

	assert.Equal(t, []string{"unix (bind, listen),"}, got)
}
