//go:build linux

package jail

import "unsafe"

// Config is a test-only alias for [config].
type Config = config

var (
	// InternalExec is a test-only alias for [exec] that accepts an
	// injected [Config].
	InternalExec = exec

	// CurrentProfile is a test-only alias for [currentProfile].
	CurrentProfile = currentProfile

	// ProfileLoaded is a test-only alias for [profileLoaded].
	ProfileLoaded = profileLoaded

	// CheckInheritedDirs is a test-only alias for [checkInheritedDirs].
	CheckInheritedDirs = checkInheritedDirs

	// CheckWorkingDir is a test-only alias for [checkWorkingDir].
	CheckWorkingDir = checkWorkingDir

	// CoverDevpts is a test-only alias for [coverDevpts].
	CoverDevpts = coverDevpts

	// CheckDevptsIDs is a test-only alias for [checkDevptsIDs].
	CheckDevptsIDs = checkDevptsIDs

	// ErrDevptsIDs is a test-only alias for [errDevptsIDs].
	ErrDevptsIDs = errDevptsIDs

	// IsolateTerminals is a test-only alias for [isolateTerminals].
	IsolateTerminals = isolateTerminals

	// ProtectDevices is a test-only alias for [protectDevices].
	ProtectDevices = protectDevices

	// ProtectSockets is a test-only alias for [protectSockets].
	ProtectSockets = protectSockets

	// CopyAccess is a test-only alias for [copyAccess].
	CopyAccess = copyAccess

	// IDMapped is a test-only alias for [idMapped].
	IDMapped = idMapped

	// ListMounts is a test-only alias for [listMounts].
	ListMounts = listMounts

	// ParseMountinfo is a test-only alias for [parseMountinfo].
	ParseMountinfo = parseMountinfo

	// ErrSharedMount is a test-only alias for [errSharedMount].
	ErrSharedMount = errSharedMount

	// ErrNullDevice is a test-only alias for [errNullDevice].
	ErrNullDevice = errNullDevice

	// ErrMountinfoSyntax is a test-only alias for [errMountinfoSyntax].
	ErrMountinfoSyntax = errMountinfoSyntax

	// ErrIDMapSyntax is a test-only alias for [errIDMapSyntax].
	ErrIDMapSyntax = errIDMapSyntax

	// ParseIDMap is a test-only alias for [parseIDMap].
	ParseIDMap = parseIDMap

	// ReadIDMap is a test-only alias for [readIDMap].
	ReadIDMap = readIDMap

	// MountCovers is a test-only alias for [mountCovers].
	MountCovers = mountCovers

	// MapID is a test-only alias for [mapID].
	MapID = mapID

	// ChangeOnExec is a test-only alias for [changeOnExec].
	ChangeOnExec = changeOnExec

	// DefaultConfig is a test-only alias for [defaultConfig].
	DefaultConfig = defaultConfig
)

// StatmountStringsOffset is the offset of the strings in [statmount].
const StatmountStringsOffset = unsafe.Offsetof(statmount{}.str)

// IDMapping is a test-only alias for [idMapping].
type IDMapping = idMapping

// NewIDMapping builds an [IDMapping] from the fields of one line of a
// uid_map or gid_map file.
func NewIDMapping(inside, outside, count uint64) IDMapping {
	return idMapping{inside: inside, outside: outside, count: count}
}

// MountEntry is a test-only alias for [mountEntry].
type MountEntry = mountEntry

// NewMountEntry builds a [MountEntry] from the mountinfo fields that
// the tests compare.
func NewMountEntry(id, parent uint64, dev, root, point, fstype, super string, shared bool) MountEntry {
	return mountEntry{
		id:     id,
		parent: parent,
		dev:    dev,
		root:   root,
		point:  point,
		fstype: fstype,
		super:  super,
		shared: shared,
	}
}

// DevptsOptions returns the options that a devpts instance takes from
// the superblock options of a [MountEntry], and the uid and gid
// options that the instance shows.
func (m mountEntry) DevptsOptions(uids, gids []IDMapping) (string, []string, error) {
	return m.devptsOptions(uids, gids)
}

// NewConfig builds a [Config] with the given procRoot and
// apparmorRoot. Write and execve are defaulted to stubs the caller
// can override via [Config.SetWrite] and [Config.SetExecve]. The
// terminal isolation does nothing until the caller overrides it via
// [Config.SetIsolate], so a test does not move its thread into a new
// mount namespace. The protection of the device nodes does nothing
// until the caller overrides it via [Config.SetProtect]. The
// protection of the socket paths does nothing until the caller
// overrides it via [Config.SetProtectSockets]. So a test does not
// mount in its mount namespace.
func NewConfig(procRoot, apparmorRoot string) *Config {
	return &config{
		procRoot:       procRoot,
		apparmorRoot:   apparmorRoot,
		isolate:        func(string) error { return nil },
		protect:        func(string) error { return nil },
		protectSockets: func() error { return nil },
	}
}

// SetWrite overrides the exec-attr write function on a test [Config].
func (c *config) SetWrite(fn func(fd int, p []byte) (int, error)) {
	c.write = fn
}

// SetExecve overrides the execve function on a test [Config].
func (c *config) SetExecve(fn func(path string, argv, envv []string) error) {
	c.execve = fn
}

// SetIsolate overrides the terminal isolation function on a test
// [Config].
func (c *config) SetIsolate(fn func(procRoot string) error) {
	c.isolate = fn
}

// DefaultIsolate returns the terminal isolation function that [Exec]
// calls.
func DefaultIsolate() func(procRoot string) error {
	return defaultConfig().isolate
}

// SetProtect overrides the function that protects the device nodes on
// a test [Config].
func (c *config) SetProtect(fn func(procRoot string) error) {
	c.protect = fn
}

// DefaultProtect returns the function that [Exec] calls to protect the
// device nodes.
func DefaultProtect() func(procRoot string) error {
	return defaultConfig().protect
}

// SetProtectSockets overrides the function that protects the socket
// paths on a test [Config].
func (c *config) SetProtectSockets(fn func() error) {
	c.protectSockets = fn
}

// DefaultProtectSockets returns the function that [Exec] calls to
// protect the socket paths.
func DefaultProtectSockets() func() error {
	return defaultConfig().protectSockets
}
