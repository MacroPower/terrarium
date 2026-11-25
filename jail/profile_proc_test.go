//go:build linux

package jail_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// denies reports whether a deny rule of rules matches path and holds
// the permission perm, such as "r" or "w".
func denies(rules []fileRule, path, perm string) bool {
	for _, rule := range rules {
		if rule.deny && strings.Contains(rule.perms, perm) && rule.path.MatchString(path) {
			return true
		}
	}

	return false
}

// TestWorkloadProfileDeniesConntrackFiles checks that the profile
// denies reads and writes of the conntrack files of procfs. The files
// list the connections of every process in the network namespace, such
// as the connections of the daemon and of Envoy. The read rules of the
// profile allow a read of every path outside /dev. So a root workload
// reads the files when no deny rule matches them.
//
// /proc/net is a symbolic link to self/net, and /proc/self and
// /proc/thread-self are links to the directory of the process and of
// the thread. The kernel resolves the links before AppArmor matches
// the path. So each case holds a path that AppArmor matches, with a
// process ID and a thread ID in place of the links.
func TestWorkloadProfileDeniesConntrackFiles(t *testing.T) {
	t.Parallel()

	rules := workloadFileRules(t)
	require.NotEmpty(t, rules)

	tcs := map[string]struct {
		path string
		want bool
	}{
		// The paths that /proc/net and /proc/self/net lead to.
		"table of a process":               {path: "/proc/1234/net/nf_conntrack"},
		"expectations of a process":        {path: "/proc/1234/net/nf_conntrack_expect"},
		"legacy table of a process":        {path: "/proc/1234/net/ip_conntrack"},
		"legacy expectations of a process": {path: "/proc/1234/net/ip_conntrack_expect"},
		"table of the first process":       {path: "/proc/1/net/nf_conntrack"},

		// The paths that /proc/thread-self/net leads to.
		"table of a thread":               {path: "/proc/1234/task/1235/net/nf_conntrack"},
		"expectations of a thread":        {path: "/proc/1234/task/1235/net/nf_conntrack_expect"},
		"legacy table of a thread":        {path: "/proc/1234/task/1235/net/ip_conntrack"},
		"legacy expectations of a thread": {path: "/proc/1234/task/1235/net/ip_conntrack_expect"},

		// The other files of the net directory stay readable.
		"devices of a process":    {path: "/proc/1234/net/dev", want: true},
		"devices of a thread":     {path: "/proc/1234/task/1235/net/dev", want: true},
		"statistics of the table": {path: "/proc/1234/net/stat/nf_conntrack", want: true},
		"net directory":           {path: "/proc/1234/net/", want: true},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, readAllowed(rules, tc.path), "read of %s", tc.path)
			assert.Equal(t, !tc.want, denies(rules, tc.path, "r"), "deny rule for a read of %s", tc.path)
			assert.Equal(t, !tc.want, denies(rules, tc.path, "w"), "deny rule for a write of %s", tc.path)
		})
	}
}

// TestWorkloadProfileDeniesAttrWrites checks that a deny rule of the
// profile matches a write of the attribute files of each process and of
// each thread. A process asks AppArmor for another profile with a write
// to those files.
//
// The profile does not hold a rule that grants the write, so the write
// also fails without the deny rules. The deny rules keep it failing
// when a rule grants `w` on a directory that holds the files. As in
// [TestWorkloadProfileDeniesConntrackFiles], each case holds a path
// that AppArmor matches, and not a path through the /proc/self link or
// the /proc/thread-self link.
//
// A jailed process reads its own label from the same files, so the
// test also checks that the profile allows a read of each path.
func TestWorkloadProfileDeniesAttrWrites(t *testing.T) {
	t.Parallel()

	rules := workloadFileRules(t)
	require.NotEmpty(t, rules)

	tcs := map[string]struct {
		path string
	}{
		"label of a process":               {path: "/proc/1234/attr/current"},
		"exec label of a process":          {path: "/proc/1234/attr/exec"},
		"AppArmor label of a process":      {path: "/proc/1234/attr/apparmor/current"},
		"AppArmor exec label of a process": {path: "/proc/1234/attr/apparmor/exec"},
		"label of a thread":                {path: "/proc/1234/task/1235/attr/current"},
		"exec label of a thread":           {path: "/proc/1234/task/1235/attr/exec"},
		"AppArmor label of a thread":       {path: "/proc/1234/task/1235/attr/apparmor/current"},
		"AppArmor exec label of a thread":  {path: "/proc/1234/task/1235/attr/apparmor/exec"},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.True(t, denies(rules, tc.path, "w"), "deny rule for a write of %s", tc.path)
			assert.True(t, readAllowed(rules, tc.path), "read of %s", tc.path)
		})
	}
}

// TestWorkloadProfileDeniesIntrospectionFiles checks the deny rules on
// the environ file, the mem file, and the oom_score_adj file of each
// process and of each thread. The profile denies a read of the environ
// file, a read and a write of the mem file, and a write of the
// oom_score_adj file. The environ file of the daemon holds its
// environment, and the mem file of a process holds its memory.
//
// /proc/thread-self is a link to /proc/<pid>/task/<tid>, which holds
// the same files as the directory of the process. As in
// [TestWorkloadProfileDeniesConntrackFiles], each case holds a path
// that AppArmor matches.
func TestWorkloadProfileDeniesIntrospectionFiles(t *testing.T) {
	t.Parallel()

	rules := workloadFileRules(t)
	require.NotEmpty(t, rules)

	tcs := map[string]struct {
		path  string
		perms string
	}{
		"environment of a process": {path: "/proc/1234/environ", perms: "r"},
		"environment of a thread":  {path: "/proc/1234/task/1235/environ", perms: "r"},
		"memory of a process":      {path: "/proc/1234/mem", perms: "rw"},
		"memory of a thread":       {path: "/proc/1234/task/1235/mem", perms: "rw"},
		"OOM score of a process":   {path: "/proc/1234/oom_score_adj", perms: "w"},
		"OOM score of a thread":    {path: "/proc/1234/task/1235/oom_score_adj", perms: "w"},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for perm := range strings.SplitSeq(tc.perms, "") {
				assert.True(t, denies(rules, tc.path, perm), "deny rule for %s of %s", perm, tc.path)
			}
		})
	}
}

// procLinks holds the symbolic links in the root of procfs and the
// target of each link.
var procLinks = map[string]string{
	"/proc/self":        "/proc/<pid>",
	"/proc/thread-self": "/proc/<pid>/task/<tid>",
	"/proc/net":         "/proc/<pid>/net",
	"/proc/mounts":      "/proc/<pid>/mounts",
}

// expandBraces returns the globs that the brace alternatives of glob
// spell out, such as /a/b and /a/c for /a/{b,c}. It returns glob
// unchanged when glob does not hold a balanced pair of braces.
func expandBraces(glob string) []string {
	start := strings.IndexByte(glob, '{')
	if start < 0 {
		return []string{glob}
	}

	var (
		alts  []string
		depth int
		last  = start + 1
	)

	for i := start; i < len(glob); i++ {
		switch glob[i] {
		case '{':
			depth++

		case ',':
			if depth == 1 {
				alts = append(alts, glob[last:i])
				last = i + 1
			}

		case '}':
			depth--
			if depth > 0 {
				continue
			}

			alts = append(alts, glob[last:i])

			var globs []string

			for _, alt := range alts {
				globs = append(globs, expandBraces(glob[:start]+alt+glob[i+1:])...)
			}

			return globs
		}
	}

	return []string{glob}
}

// procLink returns the link of [procLinks] that glob names a path
// through, or that glob names itself. It returns the empty string when
// glob does not name such a path.
func procLink(glob string) string {
	for _, alt := range expandBraces(glob) {
		for link := range procLinks {
			if alt == link || strings.HasPrefix(alt, link+"/") {
				return link
			}
		}
	}

	return ""
}

// TestProcLink checks that [procLink] finds a link in each spelling of
// a path glob.
func TestProcLink(t *testing.T) {
	t.Parallel()

	tcs := map[string]struct {
		glob string
		want string
	}{
		"path through a link":         {glob: "/proc/thread-self/environ", want: "/proc/thread-self"},
		"link itself":                 {glob: "/proc/mounts", want: "/proc/mounts"},
		"link in an alternative":      {glob: "/proc/{self,thread-self}/attr/**", want: "/proc/self"},
		"link in the last option":     {glob: "/proc/{1,net}/dev", want: "/proc/net"},
		"link in a nested option":     {glob: "/proc/{1,{2,self}}/environ", want: "/proc/self"},
		"link after an empty option":  {glob: "/proc/{,thread-}self/mem", want: "/proc/self"},
		"process directory":           {glob: "/proc/[0-9]*/environ"},
		"thread directory":            {glob: "/proc/[0-9]*/task/[0-9]*/net/nf_conntrack"},
		"name that starts like links": {glob: "/proc/selfish/environ"},
		"directory of a process":      {glob: "/proc/{1,2}/net/dev"},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, procLink(tc.glob))
		})
	}
}

// TestWorkloadProfileRulesNameNoProcLink checks that no file rule of
// the profile names a path through a symbolic link in the root of
// procfs, or the link itself. The kernel resolves the link before
// AppArmor matches the path, so such a rule never matches. For
// example, AppArmor matches an open of /proc/net/nf_conntrack as
// /proc/<pid>/net/nf_conntrack.
func TestWorkloadProfileRulesNameNoProcLink(t *testing.T) {
	t.Parallel()

	rules := workloadFileRules(t)
	require.NotEmpty(t, rules)

	for _, rule := range rules {
		if link := procLink(rule.glob); link != "" {
			assert.Fail(t, "rule names a link of procfs",
				"the rule on %s never matches, because %s is a link to %s", rule.glob, link, procLinks[link])
		}
	}
}
