//go:build linux

package jail_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// workloadProfileRules returns the rules of the terrarium.workload
// profile that ships in the lima directory. Each rule has no comment
// and no surrounding whitespace.
func workloadProfileRules(t *testing.T) []string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("..", "lima", "terrarium-workload.profile"))
	require.NoError(t, err)

	var rules []string

	for line := range strings.SplitSeq(string(data), "\n") {
		rule, _, _ := strings.Cut(line, "#")

		rule = strings.TrimSpace(rule)
		if rule != "" {
			rules = append(rules, rule)
		}
	}

	return rules
}

// TestWorkloadProfileDeniesUnfilteredSockets checks that the profile
// denies the link-layer socket families. Each of them sends frames on
// an Ethernet device without passing them through the inet hooks of
// the terrarium nftables table.
func TestWorkloadProfileDeniesUnfilteredSockets(t *testing.T) {
	t.Parallel()

	rules := workloadProfileRules(t)

	tcs := map[string]struct {
		want string
	}{
		"packet sockets": {want: "deny network packet,"},
		"XDP sockets":    {want: "deny network xdp,"},
		"LLC sockets":    {want: "deny network llc,"},
		"PPPoE sockets":  {want: "deny network pppox,"},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, rules, tc.want)
		})
	}
}

// TestWorkloadProfileKeepsDevptsCovered checks the rules that keep the
// devpts mounts of [jail.Exec] in effect. A workload that can change its
// mounts can remove the devpts instance that hides the pseudoterminals
// of other sessions. A workload that can decode a file handle can open
// a directory in the mount namespace of the caller, where no devpts
// instance hides them.
func TestWorkloadProfileKeepsDevptsCovered(t *testing.T) {
	t.Parallel()

	rules := workloadProfileRules(t)

	tcs := map[string]struct {
		want string
	}{
		"mount":      {want: "deny mount,"},
		"remount":    {want: "deny remount,"},
		"umount":     {want: "deny umount,"},
		"pivot_root": {want: "deny pivot_root,"},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, rules, tc.want)
		})
	}

	t.Run("sys_admin", func(t *testing.T) {
		t.Parallel()

		// A capability rule without a name grants every capability.
		assert.NotContains(t, rules, "capability,")

		for _, rule := range rules {
			if strings.HasPrefix(rule, "capability ") {
				assert.NotContains(t, rule, "sys_admin")
			}
		}
	})

	t.Run("dac_read_search", func(t *testing.T) {
		t.Parallel()

		// With dac_read_search, open_by_handle_at(2) opens a directory
		// on the mount of an inherited descriptor, such as /dev/null.
		// That mount belongs to the mount namespace of the caller, so
		// the directory leads to the devpts mounts that Exec covers.
		assert.Contains(t, rules, "deny capability dac_read_search,")

		for _, rule := range rules {
			if strings.HasPrefix(rule, "capability ") {
				assert.NotContains(t, rule, "dac_read_search")
			}
		}
	})
}
