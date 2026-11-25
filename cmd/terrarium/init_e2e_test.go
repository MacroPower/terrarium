//go:build linux

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/eventstore"
	"go.jacobcolvin.com/terrarium/firewall"
)

// requireTransparentSockets skips the test when the process cannot set
// IP_TRANSPARENT on a socket. The catch-all UDP listener of the
// container-mode bootstrap sets the option, and Envoy exits when the
// kernel refuses it.
func requireTransparentSockets(t *testing.T) {
	t.Helper()

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	require.NoError(t, err)

	defer func() {
		assert.NoError(t, syscall.Close(fd))
	}()

	err = syscall.SetsockoptInt(fd, syscall.SOL_IP, syscall.IP_TRANSPARENT, 1)
	if err != nil {
		t.Skipf("IP_TRANSPARENT unavailable: %v", err)
	}
}

// hasIPv6Loopback reports whether the loopback interface of the host
// holds [::1]. The interface does not hold the address when the sysctl
// net.ipv6.conf.all.disable_ipv6 is 1.
func hasIPv6Loopback(t *testing.T) bool {
	t.Helper()

	lc := net.ListenConfig{}

	ln, err := lc.Listen(t.Context(), "tcp6", net.JoinHostPort(loopbackIPv6, "0"))
	if err != nil {
		return false
	}

	require.NoError(t, ln.Close())

	return true
}

// requireFreeListenerPorts skips the test when another process holds
// one of ports on loopback. The container-mode bootstrap binds fixed
// ports on 127.0.0.1 and on [::1], so a terrarium on the host of the
// test holds them. The check leaves out [::1] on a host that does not
// hold the address, where Envoy still binds it with IP_FREEBIND.
func requireFreeListenerPorts(t *testing.T, ports ...int) {
	t.Helper()

	addrs := []string{loopbackIPv4}
	if hasIPv6Loopback(t) {
		addrs = append(addrs, loopbackIPv6)
	}

	for _, port := range ports {
		for _, addr := range addrs {
			err := checkListenAddress(t.Context(), net.JoinHostPort(addr, strconv.Itoa(port)))
			if err != nil {
				t.Skipf("envoy listener port in use: %v", err)
			}
		}
	}
}

// startContainerEnvoy runs Envoy with the container-mode bootstrap at
// bootstrapPath as init does, without the privilege drop. It waits
// until that Envoy answers on its ready socket, as
// [startEnvoyAndWait] does. Envoy has the arguments of
// [initEnvoyArgs] and writes its log to logPath.
func startContainerEnvoy(
	t *testing.T, bootstrapPath, logPath string, startupTimeout time.Duration,
) (*exec.Cmd, *envoyProcess, error) {
	t.Helper()

	ctx := t.Context()

	socket, err := newReadySocket(ctx, shortTempDir(t), os.Getgid())
	require.NoError(t, err)

	overlay, err := readyOverlayYAML(socket)
	require.NoError(t, err)

	cmd := exec.CommandContext(ctx, "envoy", initEnvoyArgs(bootstrapPath, overlay, "info", logPath)...)

	settings := config.EnvoySettings{
		StartupTimeout: config.Duration{Duration: startupTimeout},
		DrainTimeout:   config.Duration{Duration: 15 * time.Second},
	}

	proc, err := startEnvoyAndWait(ctx, cmd, socket, settings)

	return cmd, proc, err
}

// TestContainerBootstrapHTTPRuleLargePatterns checks that Envoy accepts
// the container bootstrap of HTTP rules whose path compiles to a large
// RE2 program. Envoy does not load a regular expression whose program
// holds more than 100 instructions unless the bootstrap raises that
// limit. The bootstrap raises it to [config.MaxRegexProgramSize], and
// the config validation accepts each pattern whose program fits in
// that size.
func TestContainerBootstrapHTTPRuleLargePatterns(t *testing.T) {
	t.Parallel()
	requireEnvoy(t)

	// The bootstrap of an HTTP rule names the CA bundle that verifies
	// the upstream certificates, and Envoy reads that file.
	caPath, _ := e2eCerts(t, "api.example.com")

	patterns := map[string]string{
		"a repetition of 101": "/a{101}",
		// The config validation computes 10000 instructions for this
		// pattern.
		"a program of the maximum size": strings.Repeat("a{1000}", 9) + "a{996}",
	}

	for name, pattern := range patterns {
		t.Run("path with "+name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()

			cfg, err := config.ParseConfig(ctx, []byte("egress:\n"+
				"  - toFQDNs:\n"+
				"      - matchName: api.example.com\n"+
				"    toPorts:\n"+
				"      - ports:\n"+
				"          - port: \"80\"\n"+
				"        rules:\n"+
				"          http:\n"+
				"            - path: \""+pattern+"\"\n"))
			require.NoError(t, err)

			bootstrap, err := GenerateEnvoyFromConfig(ctx, cfg, "", caPath, false)
			require.NoError(t, err)

			bootstrapPath := filepath.Join(t.TempDir(), "envoy.yaml")
			require.NoError(t, os.WriteFile(bootstrapPath, []byte(bootstrap), 0o644))

			// Envoy validates the bootstrap and exits, so it does not
			// open a listener.
			out, err := exec.CommandContext(ctx, "envoy", "--mode", "validate", "-c", bootstrapPath).CombinedOutput()
			require.NoError(t, err, string(out))
		})
	}
}

// unixSocketInodes returns the inode of each Unix domain socket that
// the process pid holds open.
//
// The link of a socket descriptor in /proc/<pid>/fd reads
// socket:[inode] for a socket of every address family. The kernel
// gives the name of the protocol of a socket in the extended attribute
// system.sockprotoname of the descriptor. That name starts with UNIX
// for each type of Unix domain socket, and only for those sockets.
func unixSocketInodes(t *testing.T, pid int) map[string]bool {
	t.Helper()

	fdDir := "/proc/" + strconv.Itoa(pid) + "/fd"

	entries, err := os.ReadDir(fdDir)
	require.NoError(t, err)

	inodes := make(map[string]bool)
	protocol := make([]byte, 64)

	for _, entry := range entries {
		path := filepath.Join(fdDir, entry.Name())

		link, err := os.Readlink(path)
		if err != nil {
			// The process closed the descriptor after the listing.
			continue
		}

		inode, ok := strings.CutPrefix(link, "socket:[")
		if !ok {
			continue
		}

		n, err := syscall.Getxattr(path, "system.sockprotoname", protocol)
		if err != nil {
			// The process closed the descriptor after the read of
			// the link.
			continue
		}

		if strings.HasPrefix(string(protocol[:n]), "UNIX") {
			inodes[strings.TrimSuffix(inode, "]")] = true
		}
	}

	return inodes
}

// unixSocketTableNames reads table, which is the content of
// /proc/net/unix, for the sockets with the inodes of inodes. It
// returns the name of each of those sockets that has a name. It also
// returns each inode of inodes that table does not hold a line for, in
// ascending order of the strings.
//
// The seventh field of each line of table is the inode of a socket.
// The eighth field is the name of the socket, and the line of a socket
// without a name does not have that field.
func unixSocketTableNames(table string, inodes map[string]bool) ([]string, []string) {
	var names, missing []string

	found := make(map[string]bool)

	for line := range strings.Lines(table) {
		fields := strings.Fields(line)
		if len(fields) < 7 || !inodes[fields[6]] {
			continue
		}

		found[fields[6]] = true

		if len(fields) >= 8 {
			names = append(names, fields[7])
		}
	}

	for inode := range inodes {
		if !found[inode] {
			missing = append(missing, inode)
		}
	}

	slices.Sort(missing)

	return names, missing
}

// unixSocketNames returns the name of each Unix domain socket of the
// process pid that has a name, as /proc/net/unix prints it. That file
// prints the path of a socket that a process bound to a path. It
// prints the name of an abstract socket with an @ in place of each NUL
// byte, so that name starts with an @.
//
// The kernel does not print /proc/net/unix from a snapshot of its
// socket table. A program reads the file in several reads. When a
// process closes a socket between two of those reads, the file can
// lack the line of an open socket. The other tests close sockets at
// any time. So unixSocketNames repeats the lookup until the file holds
// a line for each Unix domain socket of the process. It fails the test
// when the file still lacks a line after 10 seconds.
//
// The file lists only the sockets of the network namespace of the
// test. Each Unix domain socket of the process must therefore be in
// that namespace.
func unixSocketNames(t *testing.T, pid int) []string {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)

	for {
		inodes := unixSocketInodes(t, pid)

		table, err := os.ReadFile("/proc/net/unix")
		require.NoError(t, err)

		names, missing := unixSocketTableNames(string(table), inodes)
		if len(missing) == 0 {
			return names
		}

		// The file also lacks the line of a socket that the process
		// closed after the read of its descriptors. The next attempt
		// does not look for that socket.
		require.Falsef(t, time.Now().After(deadline),
			"/proc/net/unix does not list the sockets of process %d with the inodes %v", pid, missing)

		time.Sleep(10 * time.Millisecond)
	}
}

// TestUnixSocketTableNames checks that [unixSocketTableNames] reports
// each socket that a table of /proc/net/unix does not hold a line for.
// The file can lack the line of a socket that a process holds open, so
// [unixSocketNames] reads the file again after such a report.
func TestUnixSocketTableNames(t *testing.T) {
	t.Parallel()

	const (
		header   = "Num       RefCount Protocol Flags    Type St Inode Path\n"
		path     = "0000000000000000: 00000002 00000000 00010000 0001 01 101 /tmp/ready/ready.sock\n"
		abstract = "0000000000000000: 00000002 00000000 00010000 0001 01 102 @envoy_domain_socket_parent_0\n"
		unnamed  = "0000000000000000: 00000003 00000000 00000000 0001 03 103\n"
		other    = "0000000000000000: 00000002 00000000 00010000 0001 01 104 /tmp/other.sock\n"
	)

	inodes := map[string]bool{"101": true, "102": true, "103": true}

	tcs := map[string]struct {
		table       string
		wantNames   []string
		wantMissing []string
	}{
		"a line for each socket": {
			table:     header + other + path + unnamed + abstract,
			wantNames: []string{"/tmp/ready/ready.sock", "@envoy_domain_socket_parent_0"},
		},
		"no line for a socket with a name": {
			table:       header + other + path + unnamed,
			wantNames:   []string{"/tmp/ready/ready.sock"},
			wantMissing: []string{"102"},
		},
		"no line for a socket without a name": {
			table:       header + path + abstract,
			wantNames:   []string{"/tmp/ready/ready.sock", "@envoy_domain_socket_parent_0"},
			wantMissing: []string{"103"},
		},
		"no line for any socket": {
			table:       header + other,
			wantMissing: []string{"101", "102", "103"},
		},
	}

	for name, tc := range tcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			names, missing := unixSocketTableNames(tc.table, inodes)

			assert.Equal(t, tc.wantNames, names)
			assert.Equal(t, tc.wantMissing, missing)
		})
	}
}

// TestInitE2EEnvoyHoldsNoAbstractSocket checks that a real Envoy with
// the arguments of init and of the daemon does not hold an abstract
// Unix domain socket. Abstract sockets have no file permissions, so
// every process in the network namespace of Envoy can send to them.
//
// An Envoy with hot restart binds abstract sockets, and it exits when
// it reads a terminate request from one of them. See [initEnvoyArgs].
//
// The bootstrap of the test does not hold a listener, so the test does
// not need a fixed port. The ready overlay adds the ready listener,
// which binds a socket at a path.
func TestInitE2EEnvoyHoldsNoAbstractSocket(t *testing.T) {
	t.Parallel()
	requireEnvoy(t)

	ctx := t.Context()

	dir := t.TempDir()
	bootstrapPath := filepath.Join(dir, "envoy.yaml")
	logPath := filepath.Join(dir, "envoy.log")

	require.NoError(t, os.WriteFile(bootstrapPath, []byte("static_resources: {}\n"), 0o644))

	t.Cleanup(func() {
		if !t.Failed() {
			return
		}

		envoyLog, readErr := os.ReadFile(logPath)
		if readErr == nil {
			t.Logf("envoy log:\n%s", envoyLog)
		}
	})

	cmd, proc, err := startContainerEnvoy(t, bootstrapPath, logPath, 30*time.Second)
	require.NoError(t, err)

	names := unixSocketNames(t, cmd.Process.Pid)

	stopEnvoy(ctx, proc, 15*time.Second)

	// The ready socket shows that the lookup finds the sockets of
	// Envoy.
	require.NotEmpty(t, names, "envoy must hold its ready socket")

	for _, name := range names {
		assert.Falsef(t, strings.HasPrefix(name, "@"), "envoy holds the abstract socket %s", name)
	}
}

// TestInitE2EEnvoyReady checks the readiness wait of container mode
// against a real Envoy that loads a container-mode bootstrap together
// with the ready overlay.
//
// Envoy answers on the ready socket only after its listeners accept
// connections. When another process holds one of its listener ports,
// Envoy exits, and the wait reports that Envoy is not running. A
// connection to that port still succeeds.
//
//nolint:paralleltest // e2e tests run envoy subprocesses on fixed ports.
func TestInitE2EEnvoyReady(t *testing.T) {
	requireEnvoy(t)
	requireTransparentSockets(t)

	tcpPorts := []int{15443, 15080, config.CatchAllProxyPort}
	requireFreeListenerPorts(t, tcpPorts...)

	ctx := t.Context()

	cfg, err := config.ParseConfig(ctx, []byte("egress:\n"+
		"  - toFQDNs:\n"+
		"      - matchName: api.example.com\n"+
		"    toPorts:\n"+
		"      - ports:\n"+
		"          - port: \"443\"\n"+
		"          - port: \"80\"\n"))
	require.NoError(t, err)

	bootstrap, err := GenerateEnvoyFromConfig(ctx, cfg, "", "", false)
	require.NoError(t, err)

	dir := t.TempDir()
	bootstrapPath := filepath.Join(dir, "envoy.yaml")
	logPath := filepath.Join(dir, "envoy.log")

	require.NoError(t, os.WriteFile(bootstrapPath, []byte(bootstrap), 0o644))

	t.Cleanup(func() {
		if !t.Failed() {
			return
		}

		envoyLog, readErr := os.ReadFile(logPath)
		if readErr == nil {
			t.Logf("envoy log:\n%s", envoyLog)
		}
	})

	start := func(startupTimeout time.Duration) (*exec.Cmd, *envoyProcess, error) {
		return startContainerEnvoy(t, bootstrapPath, logPath, startupTimeout)
	}

	dial := func(port int) error {
		dialer := net.Dialer{Timeout: 2 * time.Second}

		conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", loopbackIPv4, port))
		if err != nil {
			return err
		}

		return conn.Close()
	}

	cmd, proc, err := start(30 * time.Second)
	require.NoError(t, err)

	// One attempt for each port, without a retry. The listeners of the
	// bootstrap file already accept connections when the wait returns.
	for _, port := range tcpPorts {
		require.NoError(t, dial(port), "listener port %d", port)
	}

	stopEnvoy(ctx, proc, 15*time.Second)
	require.NotNil(t, cmd.ProcessState, "envoy must have exited")

	// Another process takes a listener port before Envoy starts. Go
	// does not set SO_REUSEPORT, so Envoy cannot bind the port.
	lc := net.ListenConfig{}

	ln, err := lc.Listen(ctx, "tcp", fmt.Sprintf("%s:%d", loopbackIPv4, 15080))
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, ln.Close())
	})

	// Envoy exits when it cannot bind the port, so the wait ends long
	// before the startup timeout.
	const startupTimeout = 60 * time.Second

	begin := time.Now()

	cmd, proc, err = start(startupTimeout)

	elapsed := time.Since(begin)

	require.ErrorIs(t, err, ErrEnvoyNotRunning)
	require.ErrorIs(t, err, ErrEnvoyExited)
	require.ErrorContains(t, err, "exit status")
	assert.Nil(t, proc)
	assert.Less(t, elapsed, startupTimeout/2, "the wait must not last for the startup timeout")
	require.NotNil(t, cmd.ProcessState, "envoy must have been waited on")
	assert.False(t, cmd.ProcessState.Success())

	// A connection to the port succeeds, so the port does not show
	// whose listener accepts the connection.
	require.NoError(t, dial(15080))
}

// TestInitE2EEnvoyListensOnBothLoopbacks checks that each TCP listener
// of a container-mode bootstrap accepts connections on 127.0.0.1 and
// on [::1], in a real Envoy.
//
// The REDIRECT verdict of the firewall rewrites the destination of
// each workload connection to the loopback address of its address
// family. So the kernel refuses each IPv6 TCP connection of the
// workload when the listener of its port does not listen on [::1].
//
//nolint:paralleltest // e2e tests run envoy subprocesses on fixed ports.
func TestInitE2EEnvoyListensOnBothLoopbacks(t *testing.T) {
	requireEnvoy(t)
	requireTransparentSockets(t)

	if !hasIPv6Loopback(t) {
		t.Skip("the loopback interface does not hold ::1")
	}

	// The policy gives the bootstrap one TCP listener of each kind.
	tcpPorts := map[string]int{
		"tls":            15443,
		"http forward":   15080,
		"tcp forward":    config.ProxyPortBase + 2222,
		"open port":      config.ProxyPortBase + 9090,
		"cidr catch-all": config.CIDRCatchAllPort,
		"cidr http":      config.CIDRHTTPPort,
		"cidr tls":       config.CIDRTLSPort,
		"fqdn tls":       config.FQDNTLSPort,
		"catch-all":      config.CatchAllProxyPort,
	}

	for _, port := range tcpPorts {
		requireFreeListenerPorts(t, port)
	}

	ctx := t.Context()

	cfg, err := config.ParseConfig(ctx, []byte("tcpForwards:\n"+
		"  - port: 2222\n"+
		"    host: git.example.com\n"+
		"egress:\n"+
		"  - toFQDNs:\n"+
		"      - matchName: api.example.com\n"+
		"    toPorts:\n"+
		"      - ports:\n"+
		"          - port: \"443\"\n"+
		"          - port: \"80\"\n"+
		"  - toCIDR:\n"+
		"      - 192.0.2.0/24\n"+
		"  - toCIDR:\n"+
		"      - 198.51.100.0/24\n"+
		"    toPorts:\n"+
		"      - ports:\n"+
		"          - port: \"80\"\n"+
		"            protocol: TCP\n"+
		"        rules:\n"+
		"          http:\n"+
		"            - method: GET\n"+
		"  - toCIDR:\n"+
		"      - 203.0.113.0/24\n"+
		"    toPorts:\n"+
		"      - ports:\n"+
		"          - port: \"443\"\n"+
		"            protocol: TCP\n"+
		"        serverNames:\n"+
		"          - db.example.com\n"+
		"  - toFQDNs:\n"+
		"      - matchName: tls.example.com\n"+
		"    toPorts:\n"+
		"      - serverNames:\n"+
		"          - tls.example.com\n"+
		"  - toPorts:\n"+
		"      - ports:\n"+
		"          - port: \"9090\"\n"+
		"            protocol: TCP\n"))
	require.NoError(t, err)

	bootstrap, err := GenerateEnvoyFromConfig(ctx, cfg, "", "", false)
	require.NoError(t, err)

	dir := t.TempDir()
	bootstrapPath := filepath.Join(dir, "envoy.yaml")
	logPath := filepath.Join(dir, "envoy.log")

	require.NoError(t, os.WriteFile(bootstrapPath, []byte(bootstrap), 0o644))

	t.Cleanup(func() {
		if !t.Failed() {
			return
		}

		envoyLog, readErr := os.ReadFile(logPath)
		if readErr == nil {
			t.Logf("envoy log:\n%s", envoyLog)
		}
	})

	cmd, proc, err := startContainerEnvoy(t, bootstrapPath, logPath, 30*time.Second)
	require.NoError(t, err)

	dialer := net.Dialer{Timeout: 2 * time.Second}

	for name, port := range tcpPorts {
		for _, addr := range []string{loopbackIPv4, loopbackIPv6} {
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
			if !assert.NoErrorf(t, err, "%s listener on %s port %d", name, addr, port) {
				continue
			}

			assert.NoError(t, conn.Close())
		}
	}

	stopEnvoy(ctx, proc, 15*time.Second)
	require.NotNil(t, cmd.ProcessState, "envoy must have exited")
}

// TestInitE2EStatsEventsAtStop checks the stop of Envoy at an init
// exit, at a daemon stop, and at a daemon reload. After each stop, the
// store must hold the events of the requests that Envoy served
// immediately before it. Envoy sends its events one time in each flush
// interval, so each stop must come after that flush.
//
// The reload runs [replaceInfrastructure] up to the install of the CA
// certificate, which fails in this test. It then stops Envoy with
// [replaceEnvoy], as a complete reload does after its other steps.
//
//nolint:paralleltest // e2e tests run envoy subprocesses on fixed ports.
func TestInitE2EStatsEventsAtStop(t *testing.T) {
	requireEnvoy(t)
	requireTransparentSockets(t)
	requireFreeListenerPorts(t, 15443, 15080, config.CatchAllProxyPort)

	stops := map[string]func(t *testing.T, inf *infra){
		"init exit": func(t *testing.T, inf *infra) {
			t.Helper()

			shutdown(t.Context(), inf)
		},
		"daemon stop": func(t *testing.T, inf *infra) {
			t.Helper()

			daemonShutdown(t.Context(), inf)
		},
		"daemon reload": func(t *testing.T, inf *infra) {
			t.Helper()

			// The reload waits for the last events of Envoy before
			// its first change, the install of the CA certificate.
			// That install fails here, so the reload ends before the
			// steps that need root and nftables. The old Envoy still
			// runs.
			err := replaceInfrastructure(t.Context(), caInstallFailingUser(t), firewall.UIDs{}, inf,
				&reloadInputs{cfg: &config.Config{}})
			require.ErrorContains(t, err, "installing CA")
			require.False(t, envoyExited(inf.envoyProc), "envoy must run until the reload stops it")

			// A complete reload stops the old Envoy with
			// replaceEnvoy, which does not wait. A nil start stands
			// for a new config that does not need Envoy, so
			// replaceEnvoy only stops the Envoy of inf.
			require.NoError(t, replaceEnvoy(t.Context(), inf, &config.Config{}, 15*time.Second, nil))

			// The daemon keeps its access log server and its store
			// through a reload. Their shutdown writes the events
			// that the server received.
			daemonShutdown(t.Context(), inf)
		},
	}

	for name, stop := range stops {
		//nolint:paralleltest // the subtests bind the same fixed ports.
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()

			dir := t.TempDir()
			dbPath := filepath.Join(dir, "stats.db")
			bootstrapPath := filepath.Join(dir, "envoy.yaml")
			logPath := filepath.Join(dir, "envoy.log")

			// The config keeps the default flush interval of one
			// second. The test stops Envoy a few milliseconds after
			// the last response, so Envoy still holds the events at
			// that moment.
			cfg, err := config.ParseConfig(ctx, []byte("stats:\n"+
				"  enabled: true\n"+
				"  path: "+dbPath+"\n"+
				"  socket: "+filepath.Join(shortTempDir(t), "accesslog.sock")+"\n"+
				"egress:\n"+
				"  - toFQDNs:\n"+
				"      - matchName: api.example.com\n"+
				"    toPorts:\n"+
				"      - ports:\n"+
				"          - port: \"80\"\n"))
			require.NoError(t, err)

			bootstrap, err := GenerateEnvoyFromConfig(ctx, cfg, "", "", false)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(bootstrapPath, []byte(bootstrap), 0o644))

			t.Cleanup(func() {
				if !t.Failed() {
					return
				}

				envoyLog, readErr := os.ReadFile(logPath)
				if readErr == nil {
					t.Logf("envoy log:\n%s", envoyLog)
				}
			})

			store, err := eventstore.Open(ctx, dbPath)
			require.NoError(t, err)

			t.Cleanup(func() {
				assert.NoError(t, store.Close())
			})

			// The setup of init and of the daemon opens the access
			// log socket before it starts Envoy.
			accessLogSrv := openAccessLog(ctx, cfg, store, uint32(os.Getuid()))
			require.NotNil(t, accessLogSrv)

			t.Cleanup(func() {
				shutdownAccessLog(context.WithoutCancel(ctx), accessLogSrv)
			})

			_, proc, err := startContainerEnvoy(t, bootstrapPath, logPath, 30*time.Second)
			require.NoError(t, err)

			// The setup of init and of the daemon records its Envoy
			// in the same way.
			inf := &infra{
				eventStore: store,
				accessLog:  accessLogSrv,
				boundStats: boundStats{
					enabled: true,
					socket:  cfg.StatsSocket(config.DefaultStatsSocket),
				},
			}
			inf.setEnvoy(proc, cfg, 15*time.Second)

			want := sendUnroutedRequests(t)

			stop(t, inf)

			require.True(t, envoyExited(proc), "envoy must have exited")
			assert.ElementsMatch(t, want, envoyEvents(t, dbPath))
		})
	}
}

// sendUnroutedRequests sends HTTP requests for the host
// denied.example.com to the port 80 listener of a container-mode
// Envoy. The policy of the caller must not name that host, so Envoy
// has no route for the requests. It answers each one with 404 and
// does not connect to an upstream.
//
// sendUnroutedRequests returns the events that Envoy records for the
// requests.
func sendUnroutedRequests(t *testing.T) []proxyEvent {
	t.Helper()

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}

	paths := []string{"/last-1", "/last-2", "/last-3"}
	want := make([]proxyEvent, 0, len(paths))

	for _, path := range paths {
		url := "http://" + net.JoinHostPort(loopbackIPv4, "15080") + path

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
		require.NoError(t, err)

		req.Host = "denied.example.com"

		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusNotFound, resp.StatusCode)

		want = append(want, proxyEvent{
			Decision: eventstore.DecisionError,
			Protocol: eventstore.ProtocolHTTP,
			Domain:   "denied.example.com",
			Method:   "GET",
			Path:     path,
			Status:   http.StatusNotFound,
			Port:     80,
		})
	}

	return want
}

// TestInitE2EStatsEventsAfterReload checks the Envoy that a daemon
// starts for a reload whose config changes stats.socket or
// stats.enabled. The daemon keeps the access log server and the
// socket of its start, so the Envoy of the reload must send its
// events to that socket. After the stop of that Envoy, the store must
// hold the events of the requests that it served immediately before.
//
// The test runs [prepareReload], which writes the bootstrap of the
// reload. It then starts Envoy with that bootstrap and records it with
// [infra.setEnvoy], as [replaceEnvoy] does. It leaves out the steps of
// [replaceInfrastructure] that need root and nftables.
//
//nolint:paralleltest // e2e tests run envoy subprocesses on fixed ports.
func TestInitE2EStatsEventsAfterReload(t *testing.T) {
	requireEnvoy(t)
	requireTransparentSockets(t)
	requireFreeListenerPorts(t, 15443, 15080, config.CatchAllProxyPort)

	// Each value is the stats block of the config of the reload,
	// without stats.path. The start config enables stats.
	reloads := map[string]func(t *testing.T) string{
		"another socket": func(t *testing.T) string {
			t.Helper()

			return "  enabled: true\n" +
				"  socket: " + filepath.Join(shortTempDir(t), "other.sock") + "\n"
		},
		"stats disabled": func(*testing.T) string {
			return "  enabled: false\n"
		},
	}

	for name, reload := range reloads {
		//nolint:paralleltest // the subtests bind the same fixed ports.
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()

			dir := t.TempDir()
			dbPath := filepath.Join(dir, "stats.db")
			logPath := filepath.Join(dir, "envoy.log")

			usr := config.NewUser()
			usr.ConfigPath = filepath.Join(dir, "config.yaml")
			usr.EnvoyConfigPath = filepath.Join(dir, "envoy", "envoy.yaml")
			usr.CADir = filepath.Join(dir, "ca")
			usr.CertsDir = filepath.Join(dir, "certs")

			policy := "egress:\n" +
				"  - toFQDNs:\n" +
				"      - matchName: api.example.com\n" +
				"    toPorts:\n" +
				"      - ports:\n" +
				"          - port: \"80\"\n"

			startCfg, err := config.ParseConfig(ctx, []byte("stats:\n"+
				"  enabled: true\n"+
				"  path: "+dbPath+"\n"+
				"  socket: "+filepath.Join(shortTempDir(t), "accesslog.sock")+"\n"+
				policy))
			require.NoError(t, err)

			t.Cleanup(func() {
				if !t.Failed() {
					return
				}

				envoyLog, readErr := os.ReadFile(logPath)
				if readErr == nil {
					t.Logf("envoy log:\n%s", envoyLog)
				}
			})

			store, err := eventstore.Open(ctx, dbPath)
			require.NoError(t, err)

			t.Cleanup(func() {
				assert.NoError(t, store.Close())
			})

			accessLogSrv := openAccessLog(ctx, startCfg, store, uint32(os.Getuid()))
			require.NotNil(t, accessLogSrv)

			t.Cleanup(func() {
				shutdownAccessLog(context.WithoutCancel(ctx), accessLogSrv)
			})

			// The setup of the daemon records the stats config of its
			// start in the same way.
			inf := &infra{
				eventStore: store,
				accessLog:  accessLogSrv,
				boundStats: boundStats{
					enabled:    true,
					path:       dbPath,
					socket:     startCfg.StatsSocket(config.DefaultStatsSocket),
					nflogGroup: startCfg.StatsFirewallNFLogGroup(),
				},
			}

			// The config keeps the default flush interval of one
			// second. The test stops Envoy a few milliseconds after
			// the last response, so Envoy still holds the events at
			// that moment.
			content := "stats:\n  path: " + dbPath + "\n" + reload(t) + policy
			require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(content), 0o644))

			in, err := prepareReload(ctx, usr, firewall.UIDs{Envoy: uint32(os.Getuid())},
				inf.boundStats, inf.accessLog != nil)
			require.NoError(t, err)

			_, proc, err := startContainerEnvoy(t, usr.EnvoyConfigPath, logPath, 30*time.Second)
			require.NoError(t, err)

			inf.setEnvoy(proc, in.cfg, 15*time.Second)

			want := sendUnroutedRequests(t)

			daemonShutdown(ctx, inf)

			require.True(t, envoyExited(proc), "envoy must have exited")
			assert.ElementsMatch(t, want, envoyEvents(t, dbPath))
		})
	}
}
