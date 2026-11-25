//go:build linux

package jail_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
)

// unitDataHome matches the line of lima/configuration.nix that sets
// XDG_DATA_HOME for the terrarium unit.
var unitDataHome = regexp.MustCompile(`(?m)^\s*XDG_DATA_HOME = "([^"]+)";$`)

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
//
// The same rules keep the mounts of Exec on the device nodes in
// effect. A workload that can unmount them can remove /dev/null and
// put a link to a protected file in its place.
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
		// on the mount of an inherited descriptor, such as a terminal.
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

// TestWorkloadProfileDeniesKeyReads checks that the profile denies
// reads in the directories where the daemon of the Lima VM keeps the CA
// key and the keys of the leaf certificates. The terrarium unit in
// lima/configuration.nix sets XDG_DATA_HOME and does not pass --ca-dir
// or --certs-dir. So the daemon keeps the keys in the default
// directories of those flags for that XDG_DATA_HOME.
//
// The file permissions do not protect the keys from a root workload.
// Each key file has mode 0600. The daemon runs as root, so a root
// workload owns the CA key. The user of Envoy owns the leaf keys, and
// the profile grants dac_override. So a root workload reads each key
// when no rule denies the read.
//
//nolint:paralleltest // t.Setenv does not allow a parallel test.
func TestWorkloadProfileDeniesKeyReads(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "lima", "configuration.nix"))
	require.NoError(t, err)

	// The comments of the file name the flags that its code must not
	// pass, so the test reads the file without its comment lines.
	var code []string

	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			code = append(code, line)
		}
	}

	unit := strings.Join(code, "\n")

	matches := unitDataHome.FindAllStringSubmatch(unit, -1)
	require.Len(t, matches, 1, "expected one XDG_DATA_HOME in lima/configuration.nix")

	usr := config.NewUser()

	// With one of these flags, the daemon keeps the keys in a directory
	// that this test does not derive.
	require.NotContains(t, unit, "--"+usr.Flags.CADir)
	require.NotContains(t, unit, "--"+usr.Flags.CertsDir)

	t.Setenv("XDG_DATA_HOME", matches[0][1])
	usr.RegisterFlags(pflag.NewFlagSet("daemon", pflag.ContinueOnError))

	rules := workloadProfileRules(t)

	tcs := map[string]struct {
		dir string
	}{
		"CA key":    {dir: usr.CADir},
		"leaf keys": {dir: usr.CertsDir},
	}

	for name, tc := range tcs {
		assert.Contains(t, rules, "deny "+tc.dir+"/** r,", name)
	}
}
