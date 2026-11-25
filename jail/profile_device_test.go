//go:build linux

package jail_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fileRule is one file rule of the terrarium.workload profile.
type fileRule struct {
	// path matches the paths of the rule.
	path *regexp.Regexp
	// glob holds the path glob of the rule, as the profile spells it.
	glob string
	// perms holds the permissions of the rule, such as "rw".
	perms string
	// deny reports whether the rule is a deny rule.
	deny bool
}

// globRegexp converts the path glob of an AppArmor file rule to a
// regular expression, the way apparmor_parser converts it:
//
//   - `**` matches each run of characters, and `*` matches each run of
//     characters without a slash.
//   - After a slash, a `*` or a `**` that ends the path or precedes a
//     slash matches at least one character. So `/dev/**` does not match
//     `/dev/`.
//   - `?` matches one character that is not a slash.
//   - `{a,b}` matches `a` or `b`.
//   - A character class matches as in a regular expression. So a
//     negated class such as `[^d]` also matches a slash.
func globRegexp(t *testing.T, glob string) *regexp.Regexp {
	t.Helper()

	var (
		b       strings.Builder
		inClass bool
		groups  int
	)

	b.WriteString(`^`)

	for i := 0; i < len(glob); i++ {
		c := glob[i]

		switch {
		case inClass:
			b.WriteByte(c)

			inClass = c != ']'

		case c == '\\' && i+1 < len(glob):
			i++

			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))

		case c == '[':
			b.WriteByte(c)

			inClass = true

		case c == '*':
			afterSlash := i > 0 && glob[i-1] == '/'
			double := i+1 < len(glob) && glob[i+1] == '*'

			if double {
				i++
			}

			rest := strings.TrimLeft(glob[i+1:], "*")
			if afterSlash && (rest == "" || rest[0] == '/') {
				b.WriteString(`[^/]`)
			}

			if double {
				b.WriteString(`.*`)
			} else {
				b.WriteString(`[^/]*`)
			}

		case c == '?':
			b.WriteString(`[^/]`)

		case c == '{':
			groups++

			b.WriteString(`(?:`)

		case c == '}' && groups > 0:
			groups--

			b.WriteString(`)`)

		case c == ',' && groups > 0:
			b.WriteString(`|`)

		default:
			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		}
	}

	b.WriteString(`$`)

	re, err := regexp.Compile(`(?s)` + b.String())
	require.NoError(t, err, "glob %s", glob)

	return re
}

// workloadFileRules returns the file rules of the terrarium.workload
// profile that ships in the lima directory. It does not return the
// rules of abstractions/base, which the profile includes.
//
// A rule can start with the qualifiers audit, allow, deny, and owner.
// The audit qualifier changes only the logging of the rule. The owner
// qualifier limits the rule to the files that the process owns, and
// the returned rule matches each path of the rule. The tests check
// the files of procfs for a root workload, and root owns the files of
// each root process.
func workloadFileRules(t *testing.T) []fileRule {
	t.Helper()

	qualifiers := []string{"audit", "allow", "deny", "owner"}

	var rules []fileRule

	for _, rule := range workloadProfileRules(t) {
		words := strings.Fields(strings.TrimSuffix(rule, ","))

		deny := false

		for len(words) > 0 && slices.Contains(qualifiers, words[0]) {
			deny = deny || words[0] == "deny"
			words = words[1:]
		}

		// A file rule holds a path and its permissions. Each other
		// rule of the profile starts with a keyword, such as mount.
		if len(words) != 2 || !strings.HasPrefix(words[0], "/") {
			continue
		}

		rules = append(rules, fileRule{
			path:  globRegexp(t, words[0]),
			glob:  words[0],
			perms: words[1],
			deny:  deny,
		})
	}

	return rules
}

// readAllowed reports whether rules allow a read of path. A deny rule
// wins over each allow rule.
func readAllowed(rules []fileRule, path string) bool {
	allowed := false

	for _, rule := range rules {
		if !strings.Contains(rule.perms, "r") || !rule.path.MatchString(path) {
			continue
		}

		if rule.deny {
			return false
		}

		allowed = true
	}

	return allowed
}

// TestWorkloadProfileReadsDevicesFromAllowList checks that the file
// rules of the profile allow a read in /dev only for the paths of an
// allow-list. It also checks that they allow a read of each path
// outside /dev.
//
// A disk holds the bytes of every file. So a root workload that reads a
// block device reads the CA key and the password hashes despite the
// deny rules on their paths. The names of the disks differ between
// hosts, so a profile that allows a read of every path in /dev cannot
// deny each of them.
//
// The test reads only the rules of the profile file. The profile also
// includes abstractions/base, which allows a read of /dev/null,
// /dev/zero, /dev/full, /dev/random, and /dev/urandom. So the test does
// not hold a case for those paths. A path of AppArmor ends with a slash
// when it names a directory.
func TestWorkloadProfileReadsDevicesFromAllowList(t *testing.T) {
	t.Parallel()

	rules := workloadFileRules(t)
	require.NotEmpty(t, rules)

	tcs := map[string]struct {
		path string
		want bool
	}{
		// Disks and other block devices.
		"virtio disk":             {path: "/dev/vda"},
		"virtio partition":        {path: "/dev/vda2"},
		"SCSI disk":               {path: "/dev/sda1"},
		"NVMe namespace":          {path: "/dev/nvme0n1p1"},
		"MMC partition":           {path: "/dev/mmcblk0p2"},
		"Xen disk":                {path: "/dev/xvda1"},
		"device mapper node":      {path: "/dev/dm-0"},
		"device mapper name":      {path: "/dev/mapper/root"},
		"LVM volume":              {path: "/dev/vg0/root"},
		"loop device":             {path: "/dev/loop0"},
		"RAID array":              {path: "/dev/md0"},
		"network block device":    {path: "/dev/nbd0"},
		"compressed RAM disk":     {path: "/dev/zram0"},
		"optical drive":           {path: "/dev/sr0"},
		"node in a new directory": {path: "/dev/terrarium/disk"},

		// Devices that return memory or the input of other users.
		"memory":                  {path: "/dev/mem"},
		"I/O ports":               {path: "/dev/port"},
		"hibernation image":       {path: "/dev/snapshot"},
		"system console":          {path: "/dev/console"},
		"serial console":          {path: "/dev/ttyS0"},
		"hypervisor console":      {path: "/dev/hvc0"},
		"virtual console":         {path: "/dev/tty1"},
		"virtual console memory":  {path: "/dev/vcs1"},
		"BSD pseudoterminal":      {path: "/dev/ptyp0"},
		"input events":            {path: "/dev/input/event0"},
		"raw HID device":          {path: "/dev/hidraw0"},
		"SCSI generic device":     {path: "/dev/sg0"},
		"huge page file":          {path: "/dev/hugepages/guest"},
		"file in the dev root":    {path: "/dev/core"},
		"nested pseudoterminal":   {path: "/dev/pts/dir/0"},
		"nested message queue":    {path: "/dev/mqueue/dir/q"},
		"name that extends tty":   {path: "/dev/tty0"},
		"name that extends ptmx":  {path: "/dev/ptmx0"},
		"name that extends kmsg":  {path: "/dev/kmsg0"},
		"name that extends shm":   {path: "/dev/shm0/file"},
		"file named as directory": {path: "/dev/disk"},

		// The allow-list.
		"dev directory":           {path: "/dev/", want: true},
		"directory in dev":        {path: "/dev/disk/", want: true},
		"nested directory in dev": {path: "/dev/disk/by-uuid/", want: true},
		"controlling terminal":    {path: "/dev/tty", want: true},
		"multiplexer":             {path: "/dev/ptmx", want: true},
		"devpts directory":        {path: "/dev/pts/", want: true},
		"devpts multiplexer":      {path: "/dev/pts/ptmx", want: true},
		"pseudoterminal":          {path: "/dev/pts/0", want: true},
		"shared memory directory": {path: "/dev/shm/", want: true},
		"shared memory file":      {path: "/dev/shm/segment", want: true},
		"nested shared memory":    {path: "/dev/shm/dir/segment", want: true},
		"message queue":           {path: "/dev/mqueue/queue", want: true},
		"kernel log":              {path: "/dev/kmsg", want: true},

		// Paths outside /dev.
		"root directory":             {path: "/", want: true},
		"file in the root directory": {path: "/file", want: true},
		"file named d":               {path: "/d", want: true},
		"file named de":              {path: "/de", want: true},
		"directory named d":          {path: "/d/", want: true},
		"file in d":                  {path: "/d/file", want: true},
		"file in de":                 {path: "/de/file", want: true},
		"file in data":               {path: "/data/file", want: true},
		"file in debug":              {path: "/debug/file", want: true},
		"file named dev2":            {path: "/dev2", want: true},
		"file in dev2":               {path: "/dev2/vda", want: true},
		"file in devices":            {path: "/devices/vda", want: true},
		"directory named devices":    {path: "/devices/", want: true},
		"passwd":                     {path: "/etc/passwd", want: true},
		"dev directory in etc":       {path: "/etc/dev/vda", want: true},
		"process status":             {path: "/proc/1/status", want: true},
		"block devices in sysfs":     {path: "/sys/class/block/", want: true},
		"store path":                 {path: "/nix/store/hash-name/bin/sh", want: true},
		"daemon config":              {path: "/var/lib/terrarium/config.yaml", want: true},

		// Deny rules still win outside /dev.
		"password hashes": {path: "/etc/shadow"},
		"environ":         {path: "/proc/1/environ"},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, readAllowed(rules, tc.path), tc.path)
		})
	}
}
