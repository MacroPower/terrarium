//go:build linux

package jail

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// devptsType is the file system type of a devpts mount in mountinfo.
const devptsType = "devpts"

// ptmxNode is the name of the pseudoterminal multiplexer node in each
// devpts instance.
const ptmxNode = "ptmx"

// The keys of the devpts options that name the owner and the group of
// new pseudoterminals.
const (
	uidOption = "uid"
	gidOption = "gid"
)

// unreachablePrefix starts the path that getcwd(2) returns for a
// working directory outside the root directory of the process.
const unreachablePrefix = "(unreachable)"

var (
	// The error of [coverDevpts] for a devpts mount that propagates
	// its mounts to another mount namespace.
	errSharedMount = errors.New("devpts mount is shared")

	// The error of [mountReachable], [checkWorkingDir], and
	// [checkDevptsIDs] when statx(2) does not report a mount ID. Linux
	// 5.8 and later report it.
	errNoMountID = errors.New("kernel reports no mount ID")

	// The error of [parseMountinfoLine] for a line that it cannot
	// parse, and of [mountEntry.devptsOptions] for an owner or a group
	// that is not a number.
	errMountinfoSyntax = errors.New("malformed mountinfo line")

	// The error of [parseIDMap] for a line that it cannot parse.
	errIDMapSyntax = errors.New("malformed ID map line")

	// The error of [checkDevptsIDs] for a devpts instance that shows
	// another owner or group than the mount that it covers.
	errDevptsIDs = errors.New("devpts instance shows another owner or group")
)

// isolateTerminals moves the calling thread into a new mount namespace
// and covers each devpts mount of that namespace with a new devpts
// instance.
//
// The process that the thread then executes cannot open the
// pseudoterminals of the caller's namespace by path. It keeps the
// terminal that it inherits as an open descriptor, and /dev/ptmx
// allocates its new pseudoterminals in the new instance.
// [coverDevpts] describes the /dev/ptmx of a container that binds the
// multiplexer node of an instance to that path.
//
// The new namespace does not receive the mounts that another namespace
// makes afterward, so a later mount cannot uncover a covered instance.
func isolateTerminals(procRoot string) error {
	err := checkInheritedDirs(procRoot)
	if err != nil {
		return err
	}

	err = checkWorkingDir(procRoot)
	if err != nil {
		return err
	}

	err = unix.Unshare(unix.CLONE_NEWNS)
	if err != nil {
		return fmt.Errorf("creating a mount namespace: %w", err)
	}

	// A mount on a shared mount propagates to the namespace of the
	// caller. A devpts mount on /dev/pts there covers the terminals of
	// every session.
	err = unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
	if err != nil {
		return fmt.Errorf("making the mounts private: %w", err)
	}

	return coverDevpts(procRoot)
}

// checkInheritedDirs returns [ErrInheritedDirectory] when a descriptor
// that stays open across execve is a directory.
//
// An open directory stays in the mount namespace of the caller. A
// process can open a path relative to it, such as ../dev/pts/1, and
// that path resolves to the terminals of that namespace.
//
// The function lists the descriptors of the calling thread, because
// execve passes those descriptors to the new program.
func checkInheritedDirs(procRoot string) error {
	dir := filepath.Join(procRoot, "thread-self", "fd")

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("listing open descriptors: %w", err)
	}

	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			return fmt.Errorf("parsing descriptor %q in %s: %w", entry.Name(), dir, err)
		}

		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if errors.Is(err, unix.EBADF) {
			// The listing names the descriptor that read it, and
			// os.ReadDir closed that descriptor.
			continue
		}

		if err != nil {
			return fmt.Errorf("reading the flags of descriptor %d: %w", fd, err)
		}

		if flags&unix.FD_CLOEXEC != 0 {
			continue
		}

		var st unix.Stat_t

		err = unix.Fstat(fd, &st)
		if err != nil {
			return fmt.Errorf("reading the type of descriptor %d: %w", fd, err)
		}

		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			return fmt.Errorf("%w: descriptor %d", ErrInheritedDirectory, fd)
		}
	}

	return nil
}

// checkWorkingDir returns [ErrInheritedDirectory] when the working
// directory gives a process a path to the terminals of the caller.
//
// A new mount namespace keeps the working directory of its creator. A
// working directory on a devpts mount still lists the terminals of
// that instance after another mount covers it. A working directory
// outside the root directory is outside the mounts that
// [isolateTerminals] covers.
//
// A working directory that another mount covers also gets the error.
// [coverDevpts] skips each devpts mount that no path from the root
// directory reaches. But a path relative to the covered directory
// still reaches such a mount.
//
// A removed working directory also gets the error. The kernel does not
// report whether that directory was outside the root directory, and
// the path ".." still leads from it to its parent directories.
//
// CheckWorkingDir does not look up a path that starts at the working
// directory, such as ".". The kernel checks the search permission of
// the working directory for each such lookup. A FUSE mount that another
// user mounted without the allow_other option refuses that check for
// root. So checkWorkingDir reads the mount of the working directory
// with statx(2) on an empty path, and it finds the mounts that cover
// the working directory in the mounts file.
func checkWorkingDir(procRoot string) error {
	buf := make([]byte, unix.PathMax)

	n, err := unix.Getcwd(buf)
	if errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%w: working directory is removed", ErrInheritedDirectory)
	}

	if err != nil {
		return fmt.Errorf("reading the working directory: %w", err)
	}

	cwd := unix.ByteSliceToString(buf[:n])
	if strings.HasPrefix(cwd, unreachablePrefix) {
		return fmt.Errorf("%w: working directory outside the root directory", ErrInheritedDirectory)
	}

	// An empty request mask also keeps a FUSE mount that refuses the
	// caller from failing the call. For an empty request mask, such a
	// mount reports only the device number, and the kernel adds the
	// mount ID.
	var here unix.Statx_t

	err = unix.Statx(unix.AT_FDCWD, "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT, 0, &here)
	if err != nil {
		return fmt.Errorf("reading the mount of the working directory: %w", err)
	}

	if here.Mask&unix.STATX_MNT_ID == 0 {
		return fmt.Errorf("%w: %s", errNoMountID, cwd)
	}

	path := filepath.Join(procRoot, "thread-self", "mountinfo")

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading the mounts: %w", err)
	}

	mounts, err := parseMountinfo(string(data))
	if err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}

	i := slices.IndexFunc(mounts, func(m mountEntry) bool { return m.id == here.Mnt_id })
	if i < 0 {
		return fmt.Errorf("%w: working directory on a mount that %s does not list", ErrInheritedDirectory, path)
	}

	if mounts[i].fstype == devptsType {
		return fmt.Errorf("%w: working directory on a devpts mount", ErrInheritedDirectory)
	}

	reachable, err := mountReachable(mounts[i])
	if err != nil {
		return err
	}

	if !reachable || mountCovers(mounts, here.Mnt_id, cwd) {
		return fmt.Errorf("%w: working directory is covered by another mount", ErrInheritedDirectory)
	}

	return nil
}

// mountCovers reports whether a mount on the mount with the ID parent
// covers the path cwd or one of its parent directories. Cwd is the
// path that getcwd(2) returns for a working directory on that mount.
//
// The kernel attaches each mount to the mount that holds its mount
// point. When a mount point already holds a mount, the new mount
// attaches to that mount and covers it. So only the mounts that attach
// to the mount of the working directory can cover a directory between
// the mount point of that mount and the working directory.
// [mountReachable] reports whether a mount covers the mount point
// itself or one of its parent directories.
func mountCovers(mounts []mountEntry, parent uint64, cwd string) bool {
	for _, m := range mounts {
		if m.parent != parent || m.id == parent {
			continue
		}

		if m.point == cwd || m.point == "/" || strings.HasPrefix(cwd, m.point+"/") {
			return true
		}
	}

	return false
}

// coverDevpts mounts a new devpts instance on each devpts mount of the
// calling thread's mount namespace.
//
// Each new instance takes the options of the mount that it covers, so
// new pseudoterminals get the same owner, group, and mode as before.
// [mountEntry.devptsOptions] describes how it translates the owner and
// the group to the user namespace of the thread, and when it leaves
// them out. CoverDevpts returns an error when a new instance then shows
// another owner or group than the mount that it covers.
//
// A mount of the multiplexer node of a covered mount, such as the
// /dev/ptmx that LXC binds from /dev/pts/ptmx, allocates each new
// pseudoterminal in the instance of that node. So coverDevpts binds
// the multiplexer node of the new instance onto each such mount.
//
// CoverDevpts leaves three kinds of devpts mounts as they are:
//
//   - A mount of one node of an instance other than its multiplexer
//     node, such as the console that a container runtime binds to
//     /dev/console. That mount reaches only that node.
//   - A mount of the multiplexer node of an instance that no covered
//     mount shows. Its pseudoterminals do not have a path from the
//     root directory either.
//   - A mount that no path reaches, because another mount covers it or
//     one of its parent directories. [checkWorkingDir] refuses a
//     working directory that such a cover hides, so a relative path
//     does not reach the mount either.
//
// The mounts file of the kernel lists only the mounts under the root
// directory of the thread. So coverDevpts does not cover a devpts mount
// outside the root directory of a caller in a chroot.
func coverDevpts(procRoot string) error {
	path := filepath.Join(procRoot, "thread-self", "mountinfo")

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading the mounts: %w", err)
	}

	mounts, err := parseMountinfo(string(data))
	if err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}

	uids, err := readIDMap(filepath.Join(procRoot, "thread-self", "uid_map"))
	if err != nil {
		return err
	}

	gids, err := readIDMap(filepath.Join(procRoot, "thread-self", "gid_map"))
	if err != nil {
		return err
	}

	// The mount point of the new instance that covers each devpts
	// superblock, by the device number of that superblock.
	covers := make(map[string]string)

	for _, m := range mounts {
		if m.fstype != devptsType || m.root != "/" {
			continue
		}

		reachable, err := mountReachable(m)
		if err != nil {
			return err
		}

		if !reachable {
			continue
		}

		if m.shared {
			return fmt.Errorf("%w: %s", errSharedMount, m.point)
		}

		opts, shown, err := m.devptsOptions(uids, gids)
		if err != nil {
			return fmt.Errorf("reading the options of %s: %w", m.point, err)
		}

		err = unix.Mount(devptsType, m.point, devptsType, unix.MS_NOSUID|unix.MS_NOEXEC, opts)
		if err != nil {
			return fmt.Errorf("mounting a devpts instance on %s: %w", m.point, err)
		}

		err = checkDevptsIDs(procRoot, m.point, shown)
		if err != nil {
			return err
		}

		if _, ok := covers[m.dev]; !ok {
			covers[m.dev] = m.point
		}
	}

	return coverPtmx(mounts, covers)
}

// coverPtmx binds the multiplexer node of a new devpts instance onto
// each mount of the multiplexer node of a covered instance. Covers
// holds the mount point of the new instance for the device number of
// each covered superblock.
//
// The kernel allocates the pseudoterminals of an open of such a mount
// in the instance of the mounted node. Without the bind, the workload
// allocates its pseudoterminals in the instance of the caller. Those
// pseudoterminals do not have a path in the instance of the workload.
func coverPtmx(mounts []mountEntry, covers map[string]string) error {
	for _, m := range mounts {
		if m.fstype != devptsType || m.root != "/"+ptmxNode {
			continue
		}

		cover, ok := covers[m.dev]
		if !ok {
			continue
		}

		reachable, err := mountReachable(m)
		if err != nil {
			return err
		}

		if !reachable {
			continue
		}

		if m.shared {
			return fmt.Errorf("%w: %s", errSharedMount, m.point)
		}

		err = unix.Mount(filepath.Join(cover, ptmxNode), m.point, "", unix.MS_BIND, "")
		if err != nil {
			return fmt.Errorf("binding the multiplexer of %s on %s: %w", cover, m.point, err)
		}
	}

	return nil
}

// checkDevptsIDs returns [errDevptsIDs] when the mount on point does
// not show exactly the uid and gid options of want in mountinfo.
//
// The map of a user namespace translates its IDs to the IDs of its
// parent user namespace. But mountinfo shows the IDs of the initial
// user namespace. The two differ in a user namespace whose parent is
// not the initial one. So a translated ID can name another owner or
// group, and only mountinfo shows whether it did.
func checkDevptsIDs(procRoot, point string, want []string) error {
	var stx unix.Statx_t

	err := unix.Statx(unix.AT_FDCWD, point, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_MNT_ID, &stx)
	if err != nil {
		return fmt.Errorf("reading the mount of %s: %w", point, err)
	}

	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return fmt.Errorf("%w: %s", errNoMountID, point)
	}

	path := filepath.Join(procRoot, "thread-self", "mountinfo")

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading the mounts: %w", err)
	}

	mounts, err := parseMountinfo(string(data))
	if err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}

	for _, m := range mounts {
		if m.id != stx.Mnt_id {
			continue
		}

		got := m.idOptions()
		if !slices.Equal(got, want) {
			return fmt.Errorf("%w: %s shows %q, want %q", errDevptsIDs, point, got, want)
		}

		return nil
	}

	return fmt.Errorf("%w: %s is missing from %s", errDevptsIDs, point, path)
}

// mountReachable reports whether the mount point of m resolves to m.
// It does not when another mount covers m or a parent directory of m.
//
// It calls statx(2) with an empty request mask, so m can be a FUSE
// mount that refuses the caller. The kernel does not check the
// permissions of the root directory of m to reach it. But the kernel
// checks the search permission of each parent directory of the mount
// point. So the call fails with EACCES when a FUSE mount that refuses
// the caller holds one of those directories.
func mountReachable(m mountEntry) (bool, error) {
	var stx unix.Statx_t

	err := unix.Statx(unix.AT_FDCWD, m.point, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, 0, &stx)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("reading the mount of %s: %w", m.point, err)
	}

	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return false, fmt.Errorf("%w: %s", errNoMountID, m.point)
	}

	return stx.Mnt_id == m.id, nil
}

// mountEntry is one line of /proc/<pid>/mountinfo.
type mountEntry struct {
	// The path of the mounted directory or file inside its file
	// system. It is "/" for a mount of the whole file system.
	root string
	// The path of the mount point, relative to the root directory of
	// the process.
	point string
	// The device number of the superblock, such as "0:37". Each devpts
	// instance has a device number of its own.
	dev string
	// The file system type, such as "devpts".
	fstype string
	// The options of the superblock, such as "rw,gid=5,mode=620".
	super string
	// The mount ID, which statx(2) reports as STATX_MNT_ID.
	id uint64
	// The mount ID of the mount that holds the mount point.
	parent uint64
	// Whether the mount propagates its mounts to a peer group.
	shared bool
}

// devptsOptions returns the options of m that configure a devpts
// instance, as mount(2) takes them. It leaves out the options that
// every file system has, such as "rw".
//
// Mountinfo shows the owner and the group of a devpts instance as IDs
// of the initial user namespace. But mount(2) reads them as IDs of the
// user namespace of the caller. DevptsOptions translates each of them
// with uids or gids, the map of that user namespace. It leaves out an
// owner or a group that the map does not hold, because the user
// namespace cannot name it. New pseudoterminals then take the owner or
// the group of the process that allocates them.
//
// It also returns shown, the uid and gid options that the new instance
// shows in mountinfo when each translation names the same owner and
// group as before.
func (m mountEntry) devptsOptions(uids, gids []idMapping) (string, []string, error) {
	var opts, shown []string

	for opt := range strings.SplitSeq(m.super, ",") {
		key, value, _ := strings.Cut(opt, "=")

		switch key {
		case "mode", "ptmxmode", "max":
			opts = append(opts, opt)
		case uidOption, gidOption:
			maps := uids
			if key == gidOption {
				maps = gids
			}

			id, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return "", nil, fmt.Errorf("%w: option %q", errMountinfoSyntax, opt)
			}

			inside, ok := mapID(maps, id)
			if !ok {
				continue
			}

			opts = append(opts, key+"="+strconv.FormatUint(inside, 10))
			shown = append(shown, opt)
		}
	}

	return strings.Join(opts, ","), shown, nil
}

// idOptions returns the uid and gid options of m, in the order of the
// superblock options.
func (m mountEntry) idOptions() []string {
	var opts []string

	for opt := range strings.SplitSeq(m.super, ",") {
		key, _, _ := strings.Cut(opt, "=")
		if key == uidOption || key == gidOption {
			opts = append(opts, opt)
		}
	}

	return opts
}

// idMapping is one line of /proc/<pid>/uid_map or /proc/<pid>/gid_map,
// which user_namespaces(7) describes. It maps the count IDs that start
// at outside, in the parent user namespace, to the IDs that start at
// inside.
type idMapping struct {
	inside  uint64
	outside uint64
	count   uint64
}

// readIDMap reads and parses the uid_map or gid_map file at path.
//
// A kernel without CONFIG_USER_NS does not create the file. Every
// process of such a kernel runs in the initial user namespace, so
// readIDMap then returns the identity map of that namespace.
func readIDMap(path string) ([]idMapping, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return []idMapping{{inside: 0, outside: 0, count: math.MaxUint32}}, nil
	}

	if err != nil {
		return nil, fmt.Errorf("reading the ID map: %w", err)
	}

	maps, err := parseIDMap(string(data))
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}

	return maps, nil
}

// parseIDMap parses the content of a uid_map or gid_map file. Each line
// holds three numbers that spaces separate:
//
//	0 100000 65536
func parseIDMap(data string) ([]idMapping, error) {
	var maps []idMapping

	for line := range strings.SplitSeq(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		if len(fields) != 3 {
			return nil, fmt.Errorf("%w: %q", errIDMapSyntax, line)
		}

		var nums [3]uint64

		for i, field := range fields {
			n, err := strconv.ParseUint(field, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("%w: %q", errIDMapSyntax, line)
			}

			nums[i] = n
		}

		maps = append(maps, idMapping{inside: nums[0], outside: nums[1], count: nums[2]})
	}

	return maps, nil
}

// mapID translates id from the parent user namespace of maps to the
// user namespace of maps. It reports false when no line of maps holds
// id.
func mapID(maps []idMapping, id uint64) (uint64, bool) {
	for _, m := range maps {
		if id >= m.outside && id-m.outside < m.count {
			return m.inside + (id - m.outside), true
		}
	}

	return 0, false
}

// parseMountinfo parses the content of /proc/<pid>/mountinfo, which
// proc_pid_mountinfo(5) describes.
func parseMountinfo(data string) ([]mountEntry, error) {
	var mounts []mountEntry

	for line := range strings.SplitSeq(data, "\n") {
		if line == "" {
			continue
		}

		m, err := parseMountinfoLine(line)
		if err != nil {
			return nil, err
		}

		mounts = append(mounts, m)
	}

	return mounts, nil
}

// parseMountinfoLine parses one line of /proc/<pid>/mountinfo:
//
//	36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw
//
// A "-" ends the optional fields that follow the mount options.
func parseMountinfoLine(line string) (mountEntry, error) {
	fields := strings.Split(line, " ")

	sep := -1

	for i := 6; i < len(fields); i++ {
		if fields[i] == "-" {
			sep = i
			break
		}
	}

	if sep < 0 || len(fields) < sep+4 {
		return mountEntry{}, fmt.Errorf("%w: %q", errMountinfoSyntax, line)
	}

	id, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return mountEntry{}, fmt.Errorf("%w: mount ID in %q", errMountinfoSyntax, line)
	}

	parent, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return mountEntry{}, fmt.Errorf("%w: parent ID in %q", errMountinfoSyntax, line)
	}

	m := mountEntry{
		id:     id,
		parent: parent,
		dev:    fields[2],
		root:   unescapeMountinfo(fields[3]),
		point:  unescapeMountinfo(fields[4]),
		fstype: fields[sep+1],
		super:  fields[sep+3],
	}

	for _, field := range fields[6:sep] {
		if strings.HasPrefix(field, "shared:") {
			m.shared = true
		}
	}

	return m, nil
}

// unescapeMountinfo replaces each octal escape in a mountinfo field,
// such as \040 for a space, with the byte that it names.
func unescapeMountinfo(field string) string {
	var b strings.Builder

	for i := 0; i < len(field); i++ {
		if field[i] == '\\' && i+3 < len(field) {
			v, err := strconv.ParseUint(field[i+1:i+4], 8, 8)
			if err == nil {
				b.WriteByte(byte(v))

				i += 3

				continue
			}
		}

		b.WriteByte(field[i])
	}

	return b.String()
}
