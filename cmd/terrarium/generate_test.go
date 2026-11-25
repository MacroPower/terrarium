package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/accesslog"
	"go.jacobcolvin.com/terrarium/certs"
	"go.jacobcolvin.com/terrarium/config"
	"go.jacobcolvin.com/terrarium/envoy"
)

func TestGenerate(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		setup   func(t *testing.T) *config.User
		err     error
		wantMsg string
	}{
		"missing file": {
			setup: func(t *testing.T) *config.User {
				t.Helper()

				return &config.User{
					ConfigPath:      "/nonexistent/path/config.yaml",
					CertsDir:        t.TempDir(),
					CADir:           t.TempDir(),
					EnvoyConfigPath: filepath.Join(t.TempDir(), "envoy.yaml"),
				}
			},
			wantMsg: "reading config",
		},
		"invalid YAML": {
			setup: func(t *testing.T) *config.User {
				t.Helper()

				dir := t.TempDir()
				path := filepath.Join(dir, "config.yaml")
				require.NoError(t, os.WriteFile(path, []byte(":\n  :\n  - [invalid"), 0o644))

				return &config.User{
					ConfigPath:      path,
					CertsDir:        t.TempDir(),
					CADir:           t.TempDir(),
					EnvoyConfigPath: filepath.Join(t.TempDir(), "envoy.yaml"),
				}
			},
			wantMsg: "parsing config",
		},
		"empty FQDN selector": {
			setup: func(t *testing.T) *config.User {
				t.Helper()

				dir := t.TempDir()
				path := filepath.Join(dir, "config.yaml")
				cfg := "egress:\n  - toFQDNs:\n      - {}\n"
				require.NoError(t, os.WriteFile(path, []byte(cfg), 0o644))

				return &config.User{
					ConfigPath:      path,
					CertsDir:        t.TempDir(),
					CADir:           t.TempDir(),
					EnvoyConfigPath: filepath.Join(t.TempDir(), "envoy.yaml"),
				}
			},
			err:     config.ErrFQDNSelectorEmpty,
			wantMsg: "parsing config",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			usr := tt.setup(t)

			cfg, err := Generate(t.Context(), usr, false)
			require.Error(t, err)
			require.Nil(t, cfg)
			require.ErrorContains(t, err, tt.wantMsg)

			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			}
		})
	}
}

// icmpFamilyMismatchPolicy is a policy whose only egress rule has an
// IPv6 ICMP field and an IPv4 CIDR, so the rule allows nothing.
const icmpFamilyMismatchPolicy = "egress:\n" +
	"  - toCIDR:\n" +
	"      - 10.0.0.0/8\n" +
	"    icmps:\n" +
	"      - fields:\n" +
	"          - type: 128\n" +
	"            family: IPv6\n"

// icmpFamilyMismatchWarning is the text that every warning about a
// rule of [icmpFamilyMismatchPolicy] holds.
const icmpFamilyMismatchWarning = "policy: every icmps field of the rule has another address family " +
	"than the destinations of the rule, so the rule allows nothing"

// TestParseConfigICMPFamilyMismatch replaces the default logger, which
// is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestParseConfigICMPFamilyMismatch(t *testing.T) {
	const msg = "policy: every icmps field of the rule has another address family"

	tests := map[string]struct {
		yaml string
		// want lists the parts of each warning in the log, in order.
		// Without entries, the test expects no warning.
		want [][]string
	}{
		"egress rule": {
			yaml: icmpFamilyMismatchPolicy,
			want: [][]string{{
				icmpFamilyMismatchWarning,
				"list=egress", "rule_index=0", "icmp_family=IPv6", "cidr_family=IPv4",
			}},
		},
		"egressDeny rule": {
			yaml: "egress:\n" +
				"  - toCIDR:\n" +
				"      - 10.0.0.0/8\n" +
				"egressDeny:\n" +
				"  - toCIDR:\n" +
				"      - 10.1.0.0/16\n" +
				"  - toEntities:\n" +
				"      - world-ipv6\n" +
				"    icmps:\n" +
				"      - fields:\n" +
				"          - type: EchoRequest\n",
			want: [][]string{{
				"so the rule denies nothing",
				"list=egressDeny", "rule_index=1", "icmp_family=IPv4", "cidr_family=IPv6",
			}},
		},
		"one warning for each rule": {
			yaml: icmpFamilyMismatchPolicy +
				"  - toCIDR:\n" +
				"      - 2001:db8::/32\n" +
				"    icmps:\n" +
				"      - fields:\n" +
				"          - type: EchoRequest\n" +
				"            family: IPv4\n",
			want: [][]string{
				{"list=egress", "rule_index=0", "icmp_family=IPv6", "cidr_family=IPv4"},
				{"list=egress", "rule_index=1", "icmp_family=IPv4", "cidr_family=IPv6"},
			},
		},
		"one field has the family of a CIDR": {
			yaml: "egress:\n" +
				"  - toCIDR:\n" +
				"      - 10.0.0.0/8\n" +
				"    icmps:\n" +
				"      - fields:\n" +
				"          - type: EchoRequest\n" +
				"            family: IPv4\n" +
				"          - type: EchoRequest\n" +
				"            family: IPv6\n",
		},
		"rule without CIDRs": {
			yaml: "egress:\n" +
				"  - icmps:\n" +
				"      - fields:\n" +
				"          - type: EchoRequest\n" +
				"            family: IPv6\n",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)

			cfg, err := parseConfig(t.Context(), []byte(tt.yaml))
			require.NoError(t, err)
			require.NotNil(t, cfg)

			var warnings []string

			for line := range strings.Lines(logs.String()) {
				if strings.Contains(line, msg) {
					warnings = append(warnings, line)
				}
			}

			require.Len(t, warnings, len(tt.want))

			for i, parts := range tt.want {
				assert.Contains(t, warnings[i], "level=WARN")

				for _, part := range parts {
					assert.Contains(t, warnings[i], part)
				}
			}
		})
	}
}

// TestParseConfigInvalid replaces the default logger, which is
// incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestParseConfigInvalid(t *testing.T) {
	logs := captureLogs(t)

	// The icmps of the rule have another family than its CIDR, and
	// validation rejects the rule for its toPorts.
	cfg, err := parseConfig(t.Context(), []byte(icmpFamilyMismatchPolicy+
		"    toPorts:\n"+
		"      - ports:\n"+
		"          - port: \"443\"\n"))
	require.ErrorIs(t, err, config.ErrICMPWithToPorts)
	assert.Nil(t, cfg)
	assert.NotContains(t, logs.String(), "policy: every icmps field")
}

// TestGenerateWarnsICMPFamilyMismatch replaces the default logger,
// which is incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestGenerateWarnsICMPFamilyMismatch(t *testing.T) {
	logs := captureLogs(t)

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(icmpFamilyMismatchPolicy), 0o644))

	usr := &config.User{
		ConfigPath:      path,
		CertsDir:        filepath.Join(dir, "certs"),
		CADir:           filepath.Join(dir, "ca"),
		EnvoyConfigPath: filepath.Join(dir, "envoy.yaml"),
	}

	cfg, err := Generate(t.Context(), usr, false)
	require.NoError(t, err)
	assert.Empty(t, cfg.ResolveICMPRules(), "the rule must allow nothing")

	out := logs.String()
	assert.Contains(t, out, "level=WARN")
	assert.Contains(t, out, icmpFamilyMismatchWarning)
	assert.Contains(t, out, "list=egress rule_index=0 icmp_family=IPv6 cidr_family=IPv4")
}

// mitmDomain is the domain of the rule in [mitmPolicy].
const mitmDomain = "example.com"

// mitmPolicy is a policy with one L7 rule on port 443. [Generate]
// creates a MITM leaf for [mitmDomain] from it.
const mitmPolicy = "egress:\n" +
	"  - toFQDNs:\n" +
	"      - matchName: " + mitmDomain + "\n" +
	"    toPorts:\n" +
	"      - ports:\n" +
	"          - port: \"443\"\n" +
	"        rules:\n" +
	"          http:\n" +
	"            - method: GET\n"

// requireLeafOfCA fails the test when the CA certificate in caPEM did
// not sign the leaf certificate of [mitmDomain] in certsDir. It
// returns the PEM of the leaf.
func requireLeafOfCA(t *testing.T, caPEM []byte, certsDir string) []byte {
	t.Helper()

	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(caPEM), "the CA certificate must parse")

	leafPEM, err := os.ReadFile(filepath.Join(certsDir, mitmDomain, "cert.pem")) //nolint:gosec // test path.
	require.NoError(t, err)

	block, _ := pem.Decode(leafPEM)
	require.NotNil(t, block, "the leaf must hold a PEM block")

	leaf, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: mitmDomain})
	require.NoError(t, err, "the stored CA must sign the leaf")

	return leafPEM
}

// TestGenerateKeepsCA checks that a second [Generate] keeps the CA of
// the first one and creates a new leaf from it. Clients that stored
// the CA certificate after the first call must trust the leaf of the
// second call.
func TestGenerateKeepsCA(t *testing.T) {
	t.Parallel()

	if certs.FindCABundle() == "" {
		t.Skip("no system CA bundle")
	}

	dir := t.TempDir()

	usr := &config.User{
		ConfigPath:      filepath.Join(dir, "config.yaml"),
		CADir:           filepath.Join(dir, "ca"),
		CertsDir:        filepath.Join(dir, "certs"),
		EnvoyConfigPath: filepath.Join(dir, "envoy.yaml"),
	}
	require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(mitmPolicy), 0o600))

	caCertPath := filepath.Join(usr.CADir, "ca.pem")
	caKeyPath := filepath.Join(usr.CADir, "ca-key.pem")

	_, err := Generate(t.Context(), usr, false)
	require.NoError(t, err)

	caCert, err := os.ReadFile(caCertPath) //nolint:gosec // test path.
	require.NoError(t, err)

	caKey, err := os.ReadFile(caKeyPath) //nolint:gosec // test path.
	require.NoError(t, err)

	firstLeaf := requireLeafOfCA(t, caCert, usr.CertsDir)

	_, err = Generate(t.Context(), usr, false)
	require.NoError(t, err)

	got, err := os.ReadFile(caCertPath) //nolint:gosec // test path.
	require.NoError(t, err)
	assert.Equal(t, string(caCert), string(got), "the second call must keep the CA certificate")

	got, err = os.ReadFile(caKeyPath) //nolint:gosec // test path.
	require.NoError(t, err)
	assert.Equal(t, string(caKey), string(got), "the second call must keep the CA key")

	secondLeaf := requireLeafOfCA(t, caCert, usr.CertsDir)
	assert.NotEqual(t, string(firstLeaf), string(secondLeaf), "the second call must create a new leaf")
}

// TestGenerateCommandKeyModes runs `terrarium generate` for a policy
// with L7 rules on port 443 and checks each file with a private key
// that the command writes. Only the owner of such a file can read it.
//
//nolint:paralleltest // The root command replaces the default logger.
func TestGenerateCommandKeyModes(t *testing.T) {
	if certs.FindCABundle() == "" {
		t.Skip("no system CA bundle")
	}

	// The root command replaces the default logger before it runs a
	// command.
	logger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(logger) })

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")

	policy := mitmPolicy +
		"  - toFQDNs:\n" +
		"      - matchPattern: \"*.example.org\"\n" +
		"    toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"443\"\n" +
		"        rules:\n" +
		"          http:\n" +
		"            - method: GET\n"
	require.NoError(t, os.WriteFile(configPath, []byte(policy), 0o600))

	root := newRootCmd()
	root.SetArgs([]string{
		"--config", configPath,
		"generate",
		"--ca-dir", filepath.Join(dir, "ca"),
		"--certs-dir", filepath.Join(dir, "certs"),
		"--envoy-config", filepath.Join(dir, "envoy.yaml"),
	})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)

	require.NoError(t, root.ExecuteContext(t.Context()))

	modes := privateKeyModes(t, dir)
	assert.Equal(t, map[string]os.FileMode{
		filepath.Join("ca", "ca-key.pem"):                  0o600,
		filepath.Join("certs", mitmDomain, "key.pem"):      0o600,
		filepath.Join("certs", "*.example.org", "key.pem"): 0o600,
	}, modes)
}

// privateKeyModes returns the permission bits of each file under dir
// that holds the PEM block of a private key. The keys of the result
// are the paths of the files relative to dir.
func privateKeyModes(t *testing.T, dir string) map[string]os.FileMode {
	t.Helper()

	modes := map[string]os.FileMode{}

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}

		rest, err := os.ReadFile(path) //nolint:gosec // test path.
		if err != nil {
			return err
		}

		for {
			var block *pem.Block

			block, rest = pem.Decode(rest)
			if block == nil {
				return nil
			}

			if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
				continue
			}

			info, err := d.Info()
			if err != nil {
				return err
			}

			rel, err := filepath.Rel(dir, path)
			if err != nil {
				return err
			}

			modes[rel] = info.Mode().Perm()
		}
	})
	require.NoError(t, err)

	return modes
}

// httpL7Policy is a policy with one L7 rule on port 80. [Generate]
// does not create a MITM leaf from it, but the bootstrap still holds
// the cluster that verifies upstream servers.
const httpL7Policy = "egress:\n" +
	"  - toFQDNs:\n" +
	"      - matchName: " + mitmDomain + "\n" +
	"    toPorts:\n" +
	"      - ports:\n" +
	"          - port: \"80\"\n" +
	"        rules:\n" +
	"          http:\n" +
	"            - method: GET\n"

// trustedCAFilenames returns the file of each trusted_ca field in the
// Envoy bootstrap at path.
func trustedCAFilenames(t *testing.T, path string) []string {
	t.Helper()

	bootstrap, err := os.ReadFile(path) //nolint:gosec // test path.
	require.NoError(t, err)

	var files []string

	for _, m := range regexp.MustCompile(`(?m)^ *trusted_ca:\n *filename: (.*)$`).
		FindAllSubmatch(bootstrap, -1) {
		files = append(files, string(m[1]))
	}

	return files
}

// TestGenerateUpstreamRoots checks the roots that verify upstream
// servers in the bootstrap of [Generate]. Container mode and VM mode
// install the CA certificate in the system CA bundle after each
// [Generate]. Roots that hold the CA let a holder of a leaf key
// impersonate a server to Envoy.
//
// TestGenerateUpstreamRoots uses t.Setenv, which does not allow a
// parallel test.
//
//nolint:paralleltest // see comment above.
func TestGenerateUpstreamRoots(t *testing.T) {
	rootPath, _, err := certs.GenerateCA(t.TempDir())
	require.NoError(t, err)

	root, err := os.ReadFile(rootPath) //nolint:gosec // test path.
	require.NoError(t, err)

	// newUser writes policy and a system CA bundle that holds root.
	// It returns the paths of [Generate] and the path of the bundle.
	newUser := func(t *testing.T, policy string) (*config.User, string) {
		t.Helper()

		dir := t.TempDir()

		bundle := filepath.Join(dir, "bundle.pem")
		require.NoError(t, os.WriteFile(bundle, root, 0o600))
		t.Setenv("SSL_CERT_FILE", bundle)
		t.Setenv("NIX_SSL_CERT_FILE", "")

		usr := &config.User{
			ConfigPath:      filepath.Join(dir, "config.yaml"),
			CADir:           filepath.Join(dir, "ca"),
			CertsDir:        filepath.Join(dir, "certs"),
			EnvoyConfigPath: filepath.Join(dir, "envoy", "envoy.yaml"),
		}
		require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(policy), 0o600))

		return usr, bundle
	}

	t.Run("bundle that holds the CA", func(t *testing.T) {
		usr, bundle := newUser(t, mitmPolicy)

		rootsPath := filepath.Join(filepath.Dir(usr.EnvoyConfigPath), "envoy-roots.pem")
		caCertPath := filepath.Join(usr.CADir, "ca.pem")

		// The start of the daemon generates the configs and then
		// installs the CA, and each reload does the same. From the
		// second call on, the bundle holds the CA.
		for call := 1; call <= 3; call++ {
			_, err := Generate(t.Context(), usr, false)
			require.NoError(t, err)

			assert.Equal(t, []string{rootsPath}, trustedCAFilenames(t, usr.EnvoyConfigPath),
				"trusted_ca after call %d", call)

			got, err := os.ReadFile(rootsPath)
			require.NoError(t, err)
			assert.Equal(t, string(root), string(got), "roots after call %d", call)

			require.NoError(t, certs.InstallToBundle(caCertPath))

			ca, err := os.ReadFile(caCertPath) //nolint:gosec // test path.
			require.NoError(t, err)

			installed, err := os.ReadFile(bundle) //nolint:gosec // test path.
			require.NoError(t, err)
			require.Contains(t, string(installed), string(ca), "the bundle must hold the CA after the install")

			got, err = os.ReadFile(rootsPath)
			require.NoError(t, err)
			assert.Equal(t, string(root), string(got), "roots after install %d", call)
		}
	})

	t.Run("L7 rule on port 80", func(t *testing.T) {
		usr, _ := newUser(t, httpL7Policy)

		_, err := Generate(t.Context(), usr, false)
		require.NoError(t, err)

		rootsPath := filepath.Join(filepath.Dir(usr.EnvoyConfigPath), "envoy-roots.pem")
		assert.Equal(t, []string{rootsPath}, trustedCAFilenames(t, usr.EnvoyConfigPath))

		got, err := os.ReadFile(rootsPath)
		require.NoError(t, err)
		assert.Equal(t, string(root), string(got))
	})

	t.Run("policy without L7 rules", func(t *testing.T) {
		usr, _ := newUser(t, "egress:\n"+
			"  - toFQDNs:\n"+
			"      - matchName: "+mitmDomain+"\n")

		_, err := Generate(t.Context(), usr, false)
		require.NoError(t, err)

		assert.Empty(t, trustedCAFilenames(t, usr.EnvoyConfigPath))

		entries, err := os.ReadDir(filepath.Dir(usr.EnvoyConfigPath))
		require.NoError(t, err)
		require.Len(t, entries, 1, "the call wrote another file than the bootstrap")
		assert.Equal(t, "envoy.yaml", entries[0].Name())
	})

	t.Run("relative bootstrap path", func(t *testing.T) {
		usr, _ := newUser(t, mitmPolicy)

		// Envoy resolves a relative roots path against its own
		// working directory, which can differ from the one of the
		// call.
		dir := filepath.Dir(filepath.Dir(usr.EnvoyConfigPath))
		t.Chdir(dir)

		usr.EnvoyConfigPath = filepath.Join("envoy", "envoy.yaml")

		_, err := Generate(t.Context(), usr, false)
		require.NoError(t, err)

		rootsPath := filepath.Join(dir, "envoy", "envoy-roots.pem")
		assert.Equal(t, []string{rootsPath}, trustedCAFilenames(t, usr.EnvoyConfigPath))

		got, err := os.ReadFile(rootsPath) //nolint:gosec // test path.
		require.NoError(t, err)
		assert.Equal(t, string(root), string(got))
	})

	t.Run("bundle without other roots", func(t *testing.T) {
		usr, bundle := newUser(t, mitmPolicy)

		// Envoy refuses roots without a certificate, so Generate
		// fails before it writes a bootstrap that names them.
		require.NoError(t, os.WriteFile(bundle, nil, 0o600))

		_, err := Generate(t.Context(), usr, false)
		require.ErrorIs(t, err, certs.ErrNoRoots)
		require.ErrorContains(t, err, bundle)

		assert.NoFileExists(t, usr.EnvoyConfigPath)
		assert.NoFileExists(t, filepath.Join(filepath.Dir(usr.EnvoyConfigPath), "envoy-roots.pem"))
	})

	t.Run("roots file that cannot be written", func(t *testing.T) {
		usr, _ := newUser(t, mitmPolicy)

		// A directory at the path of the roots file makes the
		// replacement of the file fail.
		rootsPath := filepath.Join(filepath.Dir(usr.EnvoyConfigPath), "envoy-roots.pem")
		require.NoError(t, os.MkdirAll(rootsPath, 0o750))

		_, err := Generate(t.Context(), usr, false)
		require.ErrorContains(t, err, "writing upstream roots")

		assert.NoFileExists(t, usr.EnvoyConfigPath)
	})
}

// TestGeneratedBootstrapsSetRE2ProgramSize checks that the bootstraps
// of container mode and of proxy mode raise the RE2 program size limit
// of Envoy to [config.MaxRegexProgramSize]. Validation accepts each
// pattern of an HTTP rule whose RE2 program fits in that size. Without
// the raised limit, Envoy does not load a regular expression whose
// program holds more than 100 instructions. The test reads the
// generated YAML, so it does not need Envoy.
func TestGeneratedBootstrapsSetRE2ProgramSize(t *testing.T) {
	t.Parallel()

	// The program of the path holds more than 100 instructions.
	cfg, err := config.ParseConfig(t.Context(), []byte("egress:\n"+
		"  - toFQDNs:\n"+
		"      - matchName: api.example.com\n"+
		"    toPorts:\n"+
		"      - ports:\n"+
		"          - port: \"80\"\n"+
		"        rules:\n"+
		"          http:\n"+
		"            - path: \"/a{101}\"\n"))
	require.NoError(t, err)

	// The generator names the CA bundle of an HTTP rule in the bootstrap,
	// and only Envoy reads the file.
	const caBundlePath = "/etc/ssl/bundle.pem"

	generators := map[string]func(ctx context.Context) (string, error){
		"container mode": func(ctx context.Context) (string, error) {
			return GenerateEnvoyFromConfig(ctx, cfg, "", caBundlePath, false)
		},
		"container mode in a VM": func(ctx context.Context) (string, error) {
			return GenerateEnvoyFromConfig(ctx, cfg, "", caBundlePath, true)
		},
		"proxy mode": func(ctx context.Context) (string, error) {
			return GenerateProxyEnvoyFromConfig(ctx, cfg, "", caBundlePath, "127.0.0.1", 8080, nil, "")
		},
	}

	for name, generate := range generators {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			bootstrap, err := generate(t.Context())
			require.NoError(t, err)

			// Envoy reads the limit from a runtime key that holds dots.
			var got struct {
				LayeredRuntime struct {
					Layers []struct {
						StaticLayer map[string]int `yaml:"static_layer"`
					} `yaml:"layers"`
				} `yaml:"layered_runtime"`
			}

			require.NoError(t, yaml.Unmarshal([]byte(bootstrap), &got))
			require.Len(t, got.LayeredRuntime.Layers, 1)
			assert.Equal(t, map[string]int{
				"re2.max_program_size.error_level": config.MaxRegexProgramSize,
			}, got.LayeredRuntime.Layers[0].StaticLayer)
		})
	}
}

func TestGenerateDeterministicOutput(t *testing.T) {
	t.Parallel()

	yamlCfg := []byte("egress:\n" +
		"  - toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"443\"\n" +
		"          - port: \"80\"\n" +
		"    toFQDNs:\n" +
		"      - matchName: api.example.com\n" +
		"      - matchName: cdn.example.com\n" +
		"  - toPorts:\n" +
		"      - ports:\n" +
		"          - port: \"8080\"\n" +
		"    toFQDNs:\n" +
		"      - matchPattern: \"*.example.org\"\n")

	cfg, err := config.ParseConfig(t.Context(), yamlCfg)
	require.NoError(t, err)

	const iterations = 10

	envoyResults := make([]string, iterations)

	for i := range iterations {
		conf, err := GenerateEnvoyFromConfig(t.Context(), cfg, "", "", false)
		require.NoError(t, err)

		envoyResults[i] = conf
	}

	for i := 1; i < iterations; i++ {
		assert.Equal(t, envoyResults[0], envoyResults[i], "envoy config differs on iteration %d", i)
	}
}

func egressRules(rules ...config.EgressRule) *[]config.EgressRule {
	return &rules
}

// lockedBuffer is a [bytes.Buffer] that goroutines can share.
type lockedBuffer struct {
	buf bytes.Buffer
	mu  sync.Mutex
}

// Write appends p to the buffer.
func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

// String returns the buffered text.
func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// captureLogs sends the default [slog.Logger] to a buffer until the
// test ends, and returns the buffer. The default logger is process
// state, so the calling test must not run in parallel.
//
// [slog.SetDefault] also points the standard log package at the new
// handler. It does not undo that redirection when it restores the
// built-in default logger, which writes through the log package. The
// cleanup therefore restores the writer and the flags of the log
// package too.
func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()

	buf := &lockedBuffer{}
	prev := slog.Default()
	prevWriter, prevFlags := log.Writer(), log.Flags()

	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(prevWriter)
		log.SetFlags(prevFlags)
	})

	return buf
}

// TestCaptureLogsRestoresLoggers replaces the default logger, which is
// incompatible with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestCaptureLogsRestoresLoggers(t *testing.T) {
	wantLogger := slog.Default()
	wantWriter, wantFlags := log.Writer(), log.Flags()

	t.Run("capture", func(t *testing.T) {
		logs := captureLogs(t)

		slog.InfoContext(t.Context(), "during capture")
		assert.Contains(t, logs.String(), "during capture")
	})

	// Later tests in the package log through the default logger, so
	// their output must reach the original writer again.
	assert.Same(t, wantLogger, slog.Default())
	assert.Same(t, wantWriter, log.Writer())
	assert.Equal(t, wantFlags, log.Flags())
}

// TestNewALSConfig replaces the default logger, which is incompatible
// with t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestNewALSConfig(t *testing.T) {
	longSocket := "/" + strings.Repeat("a", accesslog.MaxSocketPathLen)

	tests := map[string]struct {
		stats       *config.Stats
		wantEnabled bool
		wantWarning bool
	}{
		"stats disabled": {
			stats: &config.Stats{Socket: longSocket},
		},
		"stats enabled": {
			stats:       &config.Stats{Enabled: true},
			wantEnabled: true,
		},
		"socket past the platform limit": {
			stats:       &config.Stats{Enabled: true, Socket: longSocket},
			wantWarning: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)

			cfg := &config.Config{Stats: tt.stats}
			socket := cfg.StatsSocket(config.DefaultStatsSocket)

			als := newALSConfig(t.Context(), cfg, socket)

			assert.Equal(t, tt.wantEnabled, als.enabled)
			assert.Equal(t, socket, als.socket)

			if !tt.wantWarning {
				assert.NotContains(t, logs.String(), "socket path too long")

				return
			}

			out := logs.String()
			assert.Contains(t, out, "level=WARN")
			assert.Contains(t, out, "stats: socket path too long, envoy access loggers omitted")
			assert.Contains(t, out, "socket="+longSocket)
			assert.Contains(t, out, "limit is "+strconv.Itoa(accesslog.MaxSocketPathLen)+" bytes")
		})
	}
}

// accessLogMarkers are strings that a container-mode bootstrap holds
// only when it holds access loggers or the access log cluster. The
// bootstrap of [portPolicy] holds each of them when stats is enabled.
var accessLogMarkers = []string{
	"terrarium_accesslog",
	"envoy.access_loggers.http_grpc",
	"envoy.access_loggers.tcp_grpc",
}

// accessLogMarkersIn returns the strings of [accessLogMarkers] that
// the Envoy bootstrap at path holds. A test compares the result with
// [accessLogMarkers] or with an empty list, so its failure message
// does not hold the whole bootstrap.
func accessLogMarkersIn(t *testing.T, path string) []string {
	t.Helper()

	bootstrap, err := os.ReadFile(path) //nolint:gosec // test path.
	require.NoError(t, err)

	var found []string

	for _, marker := range accessLogMarkers {
		if strings.Contains(string(bootstrap), marker) {
			found = append(found, marker)
		}
	}

	return found
}

// portPolicy is a policy with one rule for [mitmDomain] on port 443
// and without L7 rules. Its bootstrap names the domain.
const portPolicy = "egress:\n" +
	"  - toFQDNs:\n" +
	"      - matchName: " + mitmDomain + "\n" +
	"    toPorts:\n" +
	"      - ports:\n" +
	"          - port: \"443\"\n"

// TestOmitAccessLoggers checks the bootstrap that
// [generated.omitAccessLoggers] writes for a config that enables
// stats. That bootstrap must equal the bootstrap that [Generate]
// writes for the same config with stats disabled. So it holds neither
// an access logger nor the access log cluster, and it names the same
// leaves and the same roots file.
//
// The call must not write a bootstrap that already lacks the access
// loggers. The test replaces such a bootstrap with other content
// before the call, and that content must remain.
//
// The test replaces the default logger, which is incompatible with
// t.Parallel().
//
//nolint:paralleltest // see comment above.
func TestOmitAccessLoggers(t *testing.T) {
	socket := "/run/terrarium-test/accesslog.sock"
	longSocket := "/" + strings.Repeat("a", accesslog.MaxSocketPathLen)

	tests := map[string]struct {
		policy string
		// stats is the stats block of the config.
		stats string
		// needsBundle is true for a policy whose bootstrap names a
		// roots file, which [Generate] copies from the system CA
		// bundle.
		needsBundle bool
		wantRewrite bool
	}{
		"stats enabled": {
			policy:      portPolicy,
			stats:       "stats:\n  enabled: true\n  socket: " + socket + "\n",
			wantRewrite: true,
		},
		"stats enabled with an L7 rule": {
			policy:      mitmPolicy,
			stats:       "stats:\n  enabled: true\n  socket: " + socket + "\n",
			needsBundle: true,
			wantRewrite: true,
		},
		"stats disabled": {
			policy: portPolicy,
			stats:  "stats:\n  socket: " + socket + "\n",
		},
		"socket past the platform limit": {
			policy: portPolicy,
			stats:  "stats:\n  enabled: true\n  socket: " + longSocket + "\n",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if tt.needsBundle && certs.FindCABundle() == "" {
				t.Skip("no system CA bundle")
			}

			logs := captureLogs(t)

			dir := t.TempDir()

			usr := &config.User{
				ConfigPath:      filepath.Join(dir, "config.yaml"),
				CertsDir:        filepath.Join(dir, "certs"),
				CADir:           filepath.Join(dir, "ca"),
				EnvoyConfigPath: filepath.Join(dir, "envoy.yaml"),
			}

			require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(tt.policy+tt.stats), 0o600))

			gen, err := generate(t.Context(), usr, false, containerALSConfig)
			require.NoError(t, err)

			const warning = "stats: no access log server, envoy access loggers omitted"

			if !tt.wantRewrite {
				require.Empty(t, accessLogMarkersIn(t, usr.EnvoyConfigPath))

				require.NoError(t, os.WriteFile(usr.EnvoyConfigPath, []byte("kept"), 0o600))
				require.NoError(t, gen.omitAccessLoggers(t.Context(), usr))

				after, err := os.ReadFile(usr.EnvoyConfigPath)
				require.NoError(t, err)
				assert.Equal(t, "kept", string(after))
				assert.NotContains(t, logs.String(), warning)

				return
			}

			require.Equal(t, accessLogMarkers, accessLogMarkersIn(t, usr.EnvoyConfigPath))

			require.NoError(t, gen.omitAccessLoggers(t.Context(), usr))

			after, err := os.ReadFile(usr.EnvoyConfigPath)
			require.NoError(t, err)

			out := logs.String()
			assert.Contains(t, out, "level=WARN")
			assert.Contains(t, out, warning)
			assert.Contains(t, out, "socket="+socket)

			// The same directories hold the leaves and the roots file
			// of both configs, so the two bootstraps name the same
			// paths.
			require.NoError(t, os.WriteFile(usr.ConfigPath, []byte(tt.policy), 0o600))

			_, err = Generate(t.Context(), usr, false)
			require.NoError(t, err)

			want, err := os.ReadFile(usr.EnvoyConfigPath)
			require.NoError(t, err)
			assert.Equal(t, string(want), string(after))

			// A second call finds a bootstrap without access loggers.
			require.NoError(t, os.WriteFile(usr.EnvoyConfigPath, []byte("kept"), 0o600))
			require.NoError(t, gen.omitAccessLoggers(t.Context(), usr))

			again, err := os.ReadFile(usr.EnvoyConfigPath)
			require.NoError(t, err)
			assert.Equal(t, "kept", string(again))
		})
	}
}

func TestGenerateEnvoyFromConfig(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg          *config.Config
		certsDir     string
		caBundlePath string
		want         []string
		notWant      []string
		err          error
	}{
		"basic TLS and HTTP": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}, {MatchName: "golang.org"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
			})},
			want: []string{
				"tls_passthrough", "http_forward",
				"github.com", "golang.org",
				"dynamic_forward_proxy_cluster",
			},
		},
		"with tcp forwards": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "golang.org"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				}),
				TCPForwards: []config.TCPForward{{Port: 22, Host: "github.com"}},
			},
			want: []string{
				"tls_passthrough", "http_forward",
				"tcp_forward_22", "github.com",
			},
		},
		"multiple tcp forwards": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				}),
				TCPForwards: []config.TCPForward{
					{Port: 22, Host: "github.com"},
					{Port: 3306, Host: "db.example.com"},
				},
			},
			want: []string{
				"tcp_forward_22", "tcp_forward_3306",
				"github.com", "db.example.com",
			},
		},
		"extra ports with tcp forwards": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}, {MatchName: "golang.org"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "80"}, {Port: "443"}, {Port: "8080"},
					}}},
				}),
				TCPForwards: []config.TCPForward{{Port: 22, Host: "github.com"}},
			},
			want: []string{
				"tls_passthrough", "http_forward",
				"tls_passthrough_8080", "tcp_forward_22",
			},
		},
		"no tcp forwards no extra ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "golang.org"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
			})},
			notWant: []string{"tcp_forward", "STRICT_DNS"},
		},
		"stats enabled emits grpc accesslog cluster": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				}),
				Stats: &config.Stats{Enabled: true},
			},
			want: []string{
				"terrarium_accesslog",
				"envoy.access_loggers.http_grpc",
				"envoy.access_loggers.tcp_grpc",
				"path: /run/terrarium/accesslog.sock",
			},
		},
		"stats socket past the platform limit drops grpc accesslog": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				}),
				Stats: &config.Stats{
					Enabled: true,
					Socket:  "/" + strings.Repeat("a", accesslog.MaxSocketPathLen),
				},
			},
			want: []string{"tls_passthrough", "http_forward"},
			notWant: []string{
				"terrarium_accesslog",
				"envoy.access_loggers.http_grpc",
				"envoy.access_loggers.tcp_grpc",
			},
		},
		"path restricted domain gets direct response": {
			caBundlePath: "/etc/ssl/bundle.pem",
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}, {Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{
							{Path: "/v1/completions"},
							{Path: "/v1/models"},
						}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "cdn.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
			)},
			want: []string{
				"restricted_api.example.com",
				"/v1/completions",
				"/v1/models",
				"direct_response",
				"403",
				"cdn.example.com",
			},
		},
		"MITM filter chain with certs": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}, {Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "cdn.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
			)},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"mitm_forward_proxy_cluster",
				"DownstreamTlsContext",
				"/etc/terrarium/certs/api.example.com/cert.pem",
				"/etc/terrarium/certs/api.example.com/key.pem",
				"UpstreamTlsContext",
				"mitm_api.example.com",
				"dynamic_forward_proxy_cluster",
				"alpn_protocols",
				"h2",
				"http/1.1",
				"auto_config",
				"HttpProtocolOptions",
			},
		},
		"no MITM without certsDir": {
			caBundlePath: "/etc/ssl/bundle.pem",
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
				}},
			})},
			certsDir: "",
			notWant:  []string{"DownstreamTlsContext", "mitm_api.example.com"},
		},
		"MITM rules without CA bundle": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
				}},
			})},
			certsDir: "/etc/terrarium/certs",
			err:      envoy.ErrMITMCABundleMissing,
		},
		"no MITM cluster without path rules": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
			})},
			notWant: []string{"mitm_forward_proxy_cluster", "UpstreamTlsContext"},
		},
		"method-only restriction": {
			caBundlePath: "/etc/ssl/bundle.pem",
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}, {Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "cdn.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
			)},
			want: []string{
				"restricted_api.example.com",
				":method",
				`regex: "GET"`,
				"direct_response",
				"403",
				"cdn.example.com",
			},
		},
		"paths and methods paired not cross-producted": {
			caBundlePath: "/etc/ssl/bundle.pem",
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{
						{Path: "/v1/", Method: "GET"},
						{Path: "/v1/", Method: "POST"},
					}},
				}},
			})},
			want: []string{
				"restricted_api.example.com",
				`regex: "/v1/"`,
				":method",
				`regex: "GET"`,
				`regex: "POST"`,
				"direct_response",
				"403",
			},
			notWant: []string{
				"GET|POST",
			},
		},
		"MITM triggered by methods-only rule": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
				}},
			})},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"mitm_forward_proxy_cluster",
				"DownstreamTlsContext",
				"/etc/terrarium/certs/api.example.com/cert.pem",
				"mitm_api.example.com",
				":method",
				"auto_config",
				"HttpProtocolOptions",
			},
		},
		"no method restriction has no method header": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
			})},
			notWant: []string{":method"},
		},
		"host-only restriction": {
			caBundlePath: "/etc/ssl/bundle.pem",
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{
						{Host: "api.example.com"},
					}},
				}},
			})},
			want: []string{
				"restricted_api.example.com",
				":authority",
				`regex: "^(?:api.example.com)(:[0-9]+)?$"`,
				"direct_response",
				"403",
			},
			notWant: []string{":method"},
		},
		"host and method combined": {
			caBundlePath: "/etc/ssl/bundle.pem",
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{
						{Method: "GET", Host: "api.example.com"},
					}},
				}},
			})},
			want: []string{
				":method",
				`regex: "GET"`,
				":authority",
				`regex: "^(?:api.example.com)(:[0-9]+)?$"`,
			},
		},
		"no host restriction has no authority header": {
			caBundlePath: "/etc/ssl/bundle.pem",
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{
						{Method: "GET"},
					}},
				}},
			})},
			want:    []string{":method"},
			notWant: []string{":authority"},
		},
		"per-port domain scoping": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "always.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{
						{Port: "443"}, {Port: "80"}, {Port: "8080"},
					}}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "only8080.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
				},
			)},
			want: []string{
				"tls_passthrough_8080",
				"only8080.com",
				"always.com",
			},
		},
		"open port gets an open port listener": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
				config.EgressRule{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}}},
			)},
			want: []string{
				"name: open_port_8080",
				"stat_prefix: open_port_8080",
				"name: tls_passthrough",
			},
			notWant: []string{
				"tls_passthrough_8080",
				"name: open_port_443",
			},
		},
		"open port 80 gets catch-all HTTP vhost": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
				config.EgressRule{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}}},
			)},
			want: []string{
				"name: open",
				`- "*"`,
			},
		},
		"open port overrides L7 restrictions": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}, {Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/", Method: "GET"}}},
					}},
				},
				config.EgressRule{ToPorts: []config.PortRule{{Ports: []config.Port{
					{Port: "443"}, {Port: "80"},
				}}}},
			)},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"api.example.com",
				"name: open_port_443",
				"http_forward",
			},
			notWant: []string{
				"tls_passthrough",
				"restricted_",
				"direct_response",
				"403",
				"mitm_api.example.com",
				"DownstreamTlsContext",
			},
		},
		"bare wildcard TLS catch-all passthrough": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			})},
			want: []string{
				"tls_passthrough",
				"tls_passthrough_open",
				"name: passthrough_open",
			},
			notWant: []string{
				"ServerNameInput",
			},
		},
		"bare wildcard HTTP catch-all vhost": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
			})},
			want: []string{
				"http_forward",
				`- "*"`,
			},
		},
		"bare wildcard HTTP no duplicate open vhost": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
				},
				config.EgressRule{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}}},
			)},
			want: []string{
				"http_forward",
				`- "*"`,
			},
			notWant: []string{
				"name: open",
			},
		},
		"nil egress produces open listeners": {
			cfg: &config.Config{},
			want: []string{
				"open_port_443", "open_port_80", "catch_all_tcp",
				"original_dst", "dynamic_forward_proxy_cluster",
			},
			notWant: []string{"tls_passthrough", "http_forward", "http_connection_manager"},
		},
		"empty egress produces blocked output": {
			cfg: &config.Config{Egress: egressRules()},
			want: []string{
				"listeners: []",
			},
			notWant: []string{
				"tls_passthrough", "http_forward", "catch_all_tcp",
				"original_dst", "dynamic_forward_proxy_cluster",
			},
		},
		"nil egress with tcp forwards": {
			cfg: &config.Config{
				TCPForwards: []config.TCPForward{{Port: 22, Host: "github.com"}},
			},
			want: []string{
				"tcp_forward_22", "github.com", "STRICT_DNS",
				"open_port_443", "open_port_80", "catch_all_tcp",
				"original_dst", "dynamic_forward_proxy_cluster",
			},
			notWant: []string{"tls_passthrough", "http_forward", "http_connection_manager"},
		},
		"empty rule with FQDN+L7 generates FQDN listeners": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}, {Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				},
			)},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"tls_passthrough",
				"http_forward",
				"restricted_api.example.com",
				"mitm_api.example.com",
				"DownstreamTlsContext",
				"/v1/",
				"403",
				"dynamic_forward_proxy_cluster",
			},
		},
		"empty HTTP produces passthrough not MITM": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{}},
				}},
			})},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"api.example.com",
				"tls_passthrough",
				"http_forward",
			},
			notWant: []string{
				"restricted_api.example.com",
				"direct_response",
				"mitm_forward_proxy_cluster",
				"DownstreamTlsContext",
			},
		},
		"wildcard gets server name regex": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
			})},
			want: []string{
				"filter_chain_matcher:",
				"envoy.extensions.matching.common_inputs.network.v3.ServerNameInput",
				`^[-a-zA-Z0-9_]+\\.example\\.com$`,
			},
			notWant: []string{"envoy.filters.network.rbac"},
		},
		"double-star wildcard gets multi-label regex": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "**.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
			})},
			want: []string{
				"filter_chain_matcher:",
				"ALLOW",
				`^[-a-zA-Z0-9_]+(\\.[-a-zA-Z0-9_]+)*\\.example\\.com$`,
				"*.example.com",
				"envoy.filters.http.rbac",
				`^[-a-zA-Z0-9_]+(\\.[-a-zA-Z0-9_]+)*\\.example\\.com(:\\d+)?$`,
			},
			notWant: []string{
				"**.example.com",
				"envoy.filters.network.rbac",
			},
		},
		"exact domain no RBAC": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
			})},
			want:    []string{"example.com"},
			notWant: []string{"envoy.filters.network.rbac"},
		},
		"mixed wildcard and exact": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
			)},
			want: []string{
				"exact: github.com",
				"*.example.com",
				`^[-a-zA-Z0-9_]+\\.example\\.com$`,
			},
			notWant: []string{"envoy.filters.network.rbac"},
		},
		"multiple wildcards": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{
					{MatchPattern: "*.a.com"},
					{MatchPattern: "*.b.com"},
				},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
			})},
			want: []string{
				`^[-a-zA-Z0-9_]+\\.a\\.com$`,
				`^[-a-zA-Z0-9_]+\\.b\\.com$`,
			},
			notWant: []string{"envoy.filters.network.rbac"},
		},
		"wildcard on extra port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}},
			})},
			want: []string{
				"tls_passthrough_8080",
				"filter_chain_matcher:",
				`^[-a-zA-Z0-9_]+\\.example\\.com$`,
			},
			notWant: []string{"envoy.filters.network.rbac"},
		},
		"MITM on extra port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "8080"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
				}},
			})},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"tls_passthrough_8080",
				"mitm_api.example.com",
				"/etc/terrarium/certs/api.example.com/cert.pem",
				"DownstreamTlsContext",
			},
		},
		"wildcard HTTP gets RBAC filter on :authority": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
			})},
			want: []string{
				"envoy.filters.http.rbac",
				":authority",
				`^[-a-zA-Z0-9_]+\\.example\\.com(:\\d+)?$`,
				`^[-a-zA-Z0-9_]+\\.example\\.com$`,
			},
			notWant: []string{"envoy.filters.network.rbac"},
		},
		"exact domain HTTP no RBAC": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
			})},
			notWant: []string{"envoy.filters.http.rbac"},
		},
		"mixed wildcard and exact HTTP RBAC includes both": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "github.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
				},
			)},
			want: []string{
				"envoy.filters.http.rbac",
				`^[-a-zA-Z0-9_]+\\.example\\.com(:\\d+)?$`,
				`^github\\.com(:\\d+)?$`,
			},
		},
		"open port 80 no HTTP RBAC despite wildcards": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
				},
				config.EgressRule{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}}},
			)},
			notWant: []string{"envoy.filters.http.rbac"},
		},
		"bare wildcard HTTP no RBAC": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
			})},
			notWant: []string{"envoy.filters.http.rbac"},
		},
		"double-star wildcard HTTP gets multi-label RBAC regex": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchPattern: "**.example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
			})},
			want: []string{
				"envoy.filters.http.rbac",
				":authority",
				`^[-a-zA-Z0-9_]+(\\.[-a-zA-Z0-9_]+)*\\.example\\.com(:\\d+)?$`,
			},
		},
		"multiple wildcards HTTP RBAC": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{
					{MatchPattern: "*.a.com"},
					{MatchPattern: "*.b.com"},
				},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
			})},
			want: []string{
				"envoy.filters.http.rbac",
				`^[-a-zA-Z0-9_]+\\.a\\.com(:\\d+)?$`,
				`^[-a-zA-Z0-9_]+\\.b\\.com(:\\d+)?$`,
			},
		},
		"HTTP forward listener has path normalization": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80"}}}},
			})},
			want: []string{
				"normalize_path: true",
				"merge_slashes: true",
				"path_with_escaped_slashes_action: UNESCAPE_AND_REDIRECT",
			},
		},
		"MITM listener has path normalization": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
				}},
			})},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"mitm_api.example.com",
				"normalize_path: true",
				"merge_slashes: true",
				"path_with_escaped_slashes_action: UNESCAPE_AND_REDIRECT",
			},
		},
		"MITM config with HTTP forward has path normalization": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
				}},
			})},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"mitm_api.example.com",
				"normalize_path: true",
				"merge_slashes: true",
				"path_with_escaped_slashes_action: UNESCAPE_AND_REDIRECT",
				"http_forward",
			},
		},
		"passthrough-only config still has HTTP forward": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			})},
			want: []string{
				"tls_passthrough",
				"http_forward",
				"catch_all_tcp",
			},
		},
		"headers presence check": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{
						{Headers: []string{"X-Custom", "Authorization"}},
					}},
				}},
			})},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"restricted_api.example.com",
				"present_match: true",
				`name: "X-Custom"`,
				`name: "Authorization"`,
				"direct_response",
				"403",
			},
		},
		"headerMatches value check": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{
						{HeaderMatches: []config.HeaderMatch{{Name: "X-Token", Value: "secret"}}},
					}},
				}},
			})},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"restricted_api.example.com",
				"%CEL(request.headers['x-token'])%",
				"clear_route_cache: true",
				"key: terrarium.header_value.x-token",
				`exact: "secret"`,
				"direct_response",
				"403",
			},
			notWant: []string{"present_match", `name: "X-Token"`},
		},
		"headers entry with a value": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{
						{Headers: []string{"X-My-Header: true", "X-Trace"}},
					}},
				}},
			})},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"restricted_api.example.com",
				"%CEL(request.headers['x-my-header'])%",
				"key: terrarium.header_value.x-my-header",
				`exact: "true"`,
				`name: "X-Trace"`,
				"present_match: true",
				"direct_response",
				"403",
			},
			notWant: []string{"X-My-Header"},
		},
		"headers combined with method and path": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
				ToPorts: []config.PortRule{{
					Ports: []config.Port{{Port: "443"}, {Port: "80"}},
					Rules: &config.L7Rules{HTTP: []config.HTTPRule{
						{Method: "GET", Path: "/v1/", Headers: []string{"X-Custom"}},
					}},
				}},
			})},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"restricted_api.example.com",
				":method",
				`regex: "GET"`,
				`regex: "/v1/"`,
				`name: "X-Custom"`,
				"present_match: true",
			},
		},
		"separate FQDN and CIDR generates Envoy for FQDN only": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
				config.EgressRule{
					ToCIDR:  []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
			)},
			want: []string{
				"tls_passthrough", "http_forward",
				"api.example.com",
				"dynamic_forward_proxy_cluster",
			},
			notWant: []string{
				"10.0.0.0",
			},
		},
		"route actions have request timeout": {
			caBundlePath: "/etc/ssl/bundle.pem",
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}, {Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "cdn.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
			)},
			want: []string{
				"timeout: 3600s",
			},
		},
		"HCMs have stream idle timeout": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
			)},
			want: []string{
				"stream_idle_timeout: 300s",
			},
		},
		"HCMs set UseRemoteAddress and SkipXffAppend": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
			)},
			want: []string{
				"use_remote_address: true",
				"skip_xff_append: true",
			},
		},
		"gRPC route match and timeout handling": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
			)},
			want: []string{
				"grpc: {}",
				"grpc_timeout_header_max: 0s",
			},
		},
		"TLS listener has default filter chain for missing SNI": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
			})},
			want: []string{
				"default_filter_chain:",
				"missing_sni_blackhole",
				"tls_passthrough_no_sni",
				"missing_sni src=%DOWNSTREAM_REMOTE_ADDRESS% dst=%DOWNSTREAM_LOCAL_ADDRESS%",
			},
		},
		"TLS filter chain matcher selects by transport protocol": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}, {Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Path: "/v1/"}}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "cdn.example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}, {Port: "80"}}}},
				},
				config.EgressRule{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8080"}}}}},
			)},
			certsDir:     "/etc/terrarium/certs",
			caBundlePath: "/etc/ssl/bundle.pem",
			want: []string{
				"envoy.extensions.matching.common_inputs.network.v3.TransportProtocolInput",
				"tls:",
			},
			notWant: []string{"filter_chain_match:"},
		},
		"clusters have connect timeout": {
			caBundlePath: "/etc/ssl/bundle.pem",
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}, {Port: "80"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET", Path: "/v1/"}}},
					}},
				}),
				TCPForwards: []config.TCPForward{{Port: 22, Host: "github.com"}},
			},
			want: []string{
				"connect_timeout: 5s",
			},
		},
		"custom max downstream connections": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
				Envoy: &config.EnvoySettings{MaxDownstreamConnections: 1024},
			},
			want: []string{
				fmt.Sprintf("max_active_downstream_connections: %d", 1024),
			},
			notWant: []string{
				fmt.Sprintf("max_active_downstream_connections: %d", config.DefaultEnvoyMaxDownstreamConnections),
			},
		},
		"default max downstream connections": {
			cfg: &config.Config{
				Egress: egressRules(config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443"}}}},
				}),
			},
			want: []string{
				fmt.Sprintf("max_active_downstream_connections: %d", config.DefaultEnvoyMaxDownstreamConnections),
			},
		},
		"cidr http rules on port opened by udp rule": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443", Protocol: config.ProtoUDP}},
					}},
				},
				config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
			)},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"cidr http rules on extra port opened by udp rule": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToCIDR: []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8443", Protocol: config.ProtoTCP}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8443", Protocol: config.ProtoUDP}},
					}},
				},
			)},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"cidr http rules on extra port opened by any rule": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToCIDR: []string{"10.1.0.0/24"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8443", Protocol: config.ProtoTCP}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
				config.EgressRule{
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8443", Protocol: config.ProtoAny}},
					}},
				},
			)},
			want:    []string{"name: open_port_8443"},
			notWant: []string{"tls_passthrough_8443"},
		},
		"udp rule does not open the TLS listener of port 443": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443", Protocol: config.ProtoUDP}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443", Protocol: config.ProtoTCP}},
					}},
				},
			)},
			want:    []string{"tls_passthrough", "example.com"},
			notWant: []string{"passthrough_open"},
		},
		"udp rule does not open the TLS listener of an extra port": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8443", Protocol: config.ProtoUDP}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "8443", Protocol: config.ProtoTCP}},
					}},
				},
			)},
			want:    []string{"tls_passthrough_8443", "example.com"},
			notWant: []string{"tls_passthrough_8443_open"},
		},
		"tcp range opens the TLS listener of its first port": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443", EndPort: 450, Protocol: config.ProtoTCP}},
					}},
				},
				config.EgressRule{
					ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443", Protocol: config.ProtoTCP}},
					}},
				},
			)},
			want: []string{"tls_passthrough", "name: passthrough_open"},
		},
		"cidr http rules beside toPorts entry without ports": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{}},
				},
				config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
			)},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"cidr http rules beside toPorts entry with port 0": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: config.ProtoTCP}}}},
				},
				config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
			)},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
		"cidr http rules beside toPorts entry with port 0 for UDP": {
			cfg: &config.Config{Egress: egressRules(
				config.EgressRule{
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: config.ProtoUDP}}}},
				},
				config.EgressRule{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "443"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
			)},
			err: config.ErrCIDRL7RequiresHTTPPort,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			conf, err := GenerateEnvoyFromConfig(t.Context(), tt.cfg, tt.certsDir, tt.caBundlePath, false)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)

				return
			}

			require.NoError(t, err)

			for _, s := range tt.want {
				assert.Contains(t, conf, s)
			}

			for _, s := range tt.notWant {
				assert.NotContains(t, conf, s)
			}
		})
	}
}

func TestGenerateEnvoyFromConfigCIDRCatchAllListener(t *testing.T) {
	t.Parallel()

	fqdn := func(ports ...config.Port) config.EgressRule {
		rule := config.EgressRule{ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}}}
		if len(ports) > 0 {
			rule.ToPorts = []config.PortRule{{Ports: ports}}
		}

		return rule
	}

	tests := map[string]struct {
		cfg  *config.Config
		want bool
		// otherWait states that another listener of the policy stops
		// the wait of its listener filters.
		otherWait bool
	}{
		"FQDN rule without toPorts": {
			cfg:  &config.Config{Egress: egressRules(fqdn())},
			want: true,
		},
		"FQDN rule with a toPorts entry without ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{}},
			})},
			want: true,
		},
		"FQDN rule with a wildcard port": {
			cfg:  &config.Config{Egress: egressRules(fqdn(config.Port{Port: "0"}))},
			want: true,
		},
		"FQDN rule with a wildcard TCP port": {
			cfg:  &config.Config{Egress: egressRules(fqdn(config.Port{Port: "0", Protocol: "TCP"}))},
			want: true,
		},
		"FQDN rule with a wildcard UDP port": {
			cfg: &config.Config{Egress: egressRules(fqdn(config.Port{Port: "0", Protocol: "UDP"}))},
		},
		// The listener does not check the server name, so a
		// serverNames entry does not get it.
		"FQDN rule with a wildcard port and serverNames": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{
					Ports:       []config.Port{{Port: "0"}},
					ServerNames: []string{"allowed.example.com"},
				}},
			})},
		},
		"FQDN rule with serverNames and without ports": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{ServerNames: []string{"allowed.example.com"}}},
			})},
		},
		"FQDN rule with serverNames beside a wildcard port": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{
					{
						Ports:       []config.Port{{Port: "0"}},
						ServerNames: []string{"allowed.example.com"},
					},
					{Ports: []config.Port{{Port: "0"}}},
				},
			})},
			want: true,
		},
		"FQDN rule with a port": {
			cfg: &config.Config{Egress: egressRules(fqdn(config.Port{Port: "443", Protocol: "TCP"}))},
		},
		"FQDN rule with a port beside an FQDN rule without toPorts": {
			cfg: &config.Config{Egress: egressRules(
				fqdn(config.Port{Port: "443", Protocol: "TCP"}),
				fqdn(),
			)},
			want: true,
		},
		"ICMP rule with toFQDNs": {
			cfg: &config.Config{Egress: egressRules(config.EgressRule{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ICMPs:   []config.ICMPRule{{Fields: []config.ICMPField{{Family: "IPv4", Type: "8"}}}},
			})},
		},
		"CIDR rule": {
			cfg:  &config.Config{Egress: egressRules(config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}})},
			want: true,
		},
		// The listeners of ports 80 and 443 of an unrestricted policy
		// stop the wait of their listener filters.
		"unrestricted": {
			cfg:       &config.Config{},
			otherWait: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			conf, err := GenerateEnvoyFromConfig(t.Context(), tt.cfg, "", "", false)
			require.NoError(t, err)

			// Only the CIDR catch-all listener binds this port. The
			// original_dst cluster serves that listener and the
			// listeners of an unrestricted policy.
			listener := "name: cidr_catch_all"
			port := "port_value: " + strconv.Itoa(config.CIDRCatchAllPort)
			cluster := "name: original_dst"

			// The CIDR catch-all listener stops the wait of its
			// listener filters, so that a server can send first. Of
			// these policies, only the unrestricted policy has other
			// listeners that stop that wait.
			timeout := "listener_filters_timeout: 1s"
			proceed := "continue_on_listener_filters_timeout: true"

			if !tt.want {
				assert.NotContains(t, conf, listener)
				assert.NotContains(t, conf, port)

				if !tt.otherWait {
					assert.NotContains(t, conf, timeout)
					assert.NotContains(t, conf, proceed)
				}

				return
			}

			assert.Contains(t, conf, listener)
			assert.Contains(t, conf, port)
			assert.Contains(t, conf, cluster)
			assert.Contains(t, conf, timeout)
			assert.Contains(t, conf, proceed)
		})
	}
}

// bootstrapListener holds the fields of one listener of an Envoy
// bootstrap that the tests check.
type bootstrapListener struct {
	// Chains holds the first network filter of each filter chain of
	// the listener, in the order of the chains.
	Chains []bootstrapChain
	// Port is the port of the address of the listener.
	Port int
	// DefaultChain reports whether the listener has a default filter
	// chain.
	DefaultChain bool
}

// bootstrapChain holds the first network filter of one filter chain
// of an Envoy bootstrap.
type bootstrapChain struct {
	// Filter is the name of the filter.
	Filter string
	// Cluster is the cluster of the filter. It is empty when the
	// filter does not name a cluster, such as an HTTP connection
	// manager.
	Cluster string
}

// bootstrapListeners returns each listener of the Envoy bootstrap
// conf, by the name of the listener.
func bootstrapListeners(t *testing.T, conf string) map[string]bootstrapListener {
	t.Helper()

	type filterChain struct {
		Filters []struct {
			Name        string `yaml:"name"`
			TypedConfig struct {
				Cluster string `yaml:"cluster"`
			} `yaml:"typed_config"`
		} `yaml:"filters"`
	}

	var bootstrap struct {
		StaticResources struct {
			Listeners []struct {
				DefaultFilterChain *filterChain `yaml:"default_filter_chain"`
				Name               string       `yaml:"name"`
				Address            struct {
					SocketAddress struct {
						PortValue int `yaml:"port_value"`
					} `yaml:"socket_address"`
				} `yaml:"address"`
				FilterChains []filterChain `yaml:"filter_chains"`
			} `yaml:"listeners"`
		} `yaml:"static_resources"`
	}

	require.NoError(t, yaml.Unmarshal([]byte(conf), &bootstrap))

	listeners := map[string]bootstrapListener{}

	for _, l := range bootstrap.StaticResources.Listeners {
		got := bootstrapListener{
			Port:         l.Address.SocketAddress.PortValue,
			DefaultChain: l.DefaultFilterChain != nil,
		}

		for _, fc := range l.FilterChains {
			require.NotEmpty(t, fc.Filters, "filters of a filter chain of listener %s", l.Name)

			got.Chains = append(got.Chains, bootstrapChain{
				Filter:  fc.Filters[0].Name,
				Cluster: fc.Filters[0].TypedConfig.Cluster,
			})
		}

		listeners[l.Name] = got
	}

	return listeners
}

func TestGenerateEnvoyFromConfigOpenPortListener(t *testing.T) {
	t.Parallel()

	open := func(ports ...config.Port) config.EgressRule {
		return config.EgressRule{ToPorts: []config.PortRule{{Ports: ports}}}
	}

	fqdn := func(ports ...config.Port) config.EgressRule {
		return config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: []config.PortRule{{Ports: ports}},
		}
	}

	tests := map[string]struct {
		cfg *config.Config
		// want holds the port of each listener that the bootstrap
		// must hold, by the name of the listener.
		want map[string]int
		// notWant holds the names of the listeners that the
		// bootstrap must not hold.
		notWant []string
	}{
		"TCP ports": {
			cfg: &config.Config{Egress: egressRules(open(
				config.Port{Port: "2525", Protocol: "TCP"},
				config.Port{Port: "8080", Protocol: "TCP"},
			))},
			want:    map[string]int{"open_port_2525": 17525, "open_port_8080": 23080},
			notWant: []string{"tls_passthrough_2525", "tls_passthrough_8080"},
		},
		"port without a protocol": {
			cfg:     &config.Config{Egress: egressRules(open(config.Port{Port: "8080"}))},
			want:    map[string]int{"open_port_8080": 23080},
			notWant: []string{"tls_passthrough_8080"},
		},
		"protocol ANY": {
			cfg:     &config.Config{Egress: egressRules(open(config.Port{Port: "8080", Protocol: "ANY"}))},
			want:    map[string]int{"open_port_8080": 23080},
			notWant: []string{"tls_passthrough_8080"},
		},
		// The open port listener takes the place of the TLS
		// passthrough listener of port 443.
		"port 443": {
			cfg:     &config.Config{Egress: egressRules(open(config.Port{Port: "443", Protocol: "TCP"}))},
			want:    map[string]int{"open_port_443": 15443},
			notWant: []string{"tls_passthrough"},
		},
		// Port 80 stays with the HTTP forward listener.
		"port 80": {
			cfg:     &config.Config{Egress: egressRules(open(config.Port{Port: "80", Protocol: "TCP"}))},
			want:    map[string]int{"http_forward": 15080, "tls_passthrough": 15443},
			notWant: []string{"open_port_80"},
		},
		// A UDP port does not open TCP, and Envoy does not get the
		// TCP of a port range.
		"UDP port": {
			cfg:     &config.Config{Egress: egressRules(open(config.Port{Port: "5353", Protocol: "UDP"}))},
			want:    map[string]int{"tls_passthrough": 15443},
			notWant: []string{"open_port_5353", "tls_passthrough_5353"},
		},
		"port range": {
			cfg: &config.Config{Egress: egressRules(open(
				config.Port{Port: "9000", EndPort: 9010, Protocol: "TCP"},
			))},
			want:    map[string]int{"tls_passthrough": 15443},
			notWant: []string{"open_port_9000", "tls_passthrough_9000"},
		},
		// The port-only rule allows every destination, so the
		// domains of the FQDN rule do not limit the port.
		"port of an FQDN rule too": {
			cfg: &config.Config{Egress: egressRules(
				fqdn(config.Port{Port: "8080", Protocol: "TCP"}),
				open(config.Port{Port: "8080", Protocol: "TCP"}),
			)},
			want:    map[string]int{"open_port_8080": 23080},
			notWant: []string{"tls_passthrough_8080"},
		},
		"port of an FQDN rule only": {
			cfg: &config.Config{Egress: egressRules(
				fqdn(config.Port{Port: "8080", Protocol: "TCP"}),
				open(config.Port{Port: "2525", Protocol: "TCP"}),
			)},
			want:    map[string]int{"tls_passthrough_8080": 23080, "open_port_2525": 17525},
			notWant: []string{"open_port_8080", "tls_passthrough_2525"},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			conf, err := GenerateEnvoyFromConfig(t.Context(), tt.cfg, "", "", false)
			require.NoError(t, err)

			got := bootstrapListeners(t, conf)

			for listener, port := range tt.want {
				require.Contains(t, got, listener)
				assert.Equal(t, port, got[listener].Port, "port of listener %s", listener)
			}

			for _, listener := range tt.notWant {
				assert.NotContains(t, got, listener)
			}

			// Each open port listener has one filter chain and no
			// default chain. The TCP proxy of that chain forwards
			// through the original_dst cluster.
			want := []bootstrapChain{{Filter: "envoy.filters.network.tcp_proxy", Cluster: "original_dst"}}

			for name, listener := range got {
				if !strings.HasPrefix(name, "open_port_") {
					continue
				}

				assert.Equal(t, want, listener.Chains, "filter chains of listener %s", name)
				assert.False(t, listener.DefaultChain, "default filter chain of listener %s", name)
			}
		})
	}
}

// TestGenerateEnvoyFromConfigUnrestrictedListeners checks the
// listeners of ports 443 and 80 in the bootstrap of an unrestricted
// policy. Such a policy allows every TCP connection. So each of the
// two listeners is the listener of an open port, which forwards the
// bytes of every connection to its original destination. Both
// listeners stop the wait of their listener filters, so that a server
// can send first.
//
// No listener of the bootstrap holds an HTTP connection manager. That
// filter changes the requests that it forwards, and it answers some
// requests itself. So an HTTP request on port 80 reaches the server
// as the client sent it, as it does on every other port.
func TestGenerateEnvoyFromConfigUnrestrictedListeners(t *testing.T) {
	t.Parallel()

	for _, vmMode := range []bool{false, true} {
		mode := "container mode"
		if vmMode {
			mode = "VM mode"
		}

		t.Run(mode, func(t *testing.T) {
			t.Parallel()

			conf, err := GenerateEnvoyFromConfig(t.Context(), &config.Config{}, "", "", vmMode)
			require.NoError(t, err)

			got := bootstrapListeners(t, conf)

			assert.NotContains(t, got, "tls_passthrough")
			assert.NotContains(t, got, "http_forward")

			tcpProxy := bootstrapChain{Filter: "envoy.filters.network.tcp_proxy", Cluster: "original_dst"}

			text := bootstrapListenerYAML(t, conf)

			for name, port := range map[string]int{
				"open_port_443": 15443,
				"open_port_80":  15080,
			} {
				require.Contains(t, got, name)
				assert.Equal(t, bootstrapListener{
					Chains: []bootstrapChain{tcpProxy},
					Port:   port,
				}, got[name])

				for _, part := range []string{
					"envoy.filters.listener.original_dst",
					"envoy.filters.listener.tls_inspector",
					"listener_filters_timeout: 1s\n",
					"continue_on_listener_filters_timeout: true\n",
				} {
					assert.Contains(t, text[name], part, "listener %s", name)
				}
			}

			assert.NotContains(t, conf, "http_connection_manager")
			assert.NotContains(t, conf, "http_inspector")
		})
	}
}

// bootstrapVirtualHosts returns, for each listener of the Envoy
// bootstrap conf, the names of the virtual hosts of each filter chain
// of the listener. The result holds the listeners by their name and
// the chains in their order. A chain whose first network filter has no
// route config has no virtual hosts.
func bootstrapVirtualHosts(t *testing.T, conf string) map[string][][]string {
	t.Helper()

	var bootstrap struct {
		StaticResources struct {
			Listeners []struct {
				Name         string `yaml:"name"`
				FilterChains []struct {
					Filters []struct {
						TypedConfig struct {
							RouteConfig struct {
								VirtualHosts []struct {
									Name string `yaml:"name"`
								} `yaml:"virtual_hosts"`
							} `yaml:"route_config"`
						} `yaml:"typed_config"`
					} `yaml:"filters"`
				} `yaml:"filter_chains"`
			} `yaml:"listeners"`
		} `yaml:"static_resources"`
	}

	require.NoError(t, yaml.Unmarshal([]byte(conf), &bootstrap))

	listeners := map[string][][]string{}

	for _, l := range bootstrap.StaticResources.Listeners {
		chains := make([][]string, 0, len(l.FilterChains))

		for _, fc := range l.FilterChains {
			require.NotEmpty(t, fc.Filters, "filters of a filter chain of listener %s", l.Name)

			names := []string{}
			for _, vhost := range fc.Filters[0].TypedConfig.RouteConfig.VirtualHosts {
				names = append(names, vhost.Name)
			}

			chains = append(chains, names)
		}

		listeners[l.Name] = chains
	}

	return listeners
}

// TestGenerateEnvoyFromConfigCIDRHTTPListener checks which bootstraps
// hold the listener that applies the HTTP rules of a rule with toCIDR
// or toCIDRSet on port 80. Only that listener holds the virtual host
// of those rules, which forwards to the original destination of a
// connection. The HTTP forward listener serves the TCP of port 80 to
// an address of the host, so it holds only the virtual hosts of the
// toFQDNs rules.
func TestGenerateEnvoyFromConfigCIDRHTTPListener(t *testing.T) {
	t.Parallel()

	tcp := func(port string) []config.Port {
		return []config.Port{{Port: port, Protocol: "TCP"}}
	}

	http := func(method string) config.PortRule {
		return config.PortRule{
			Ports: tcp("80"),
			Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: method}}},
		}
	}

	fqdn := config.EgressRule{
		ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
		ToPorts: []config.PortRule{{Ports: tcp("80")}},
	}

	tests := map[string]struct {
		// want holds the names of the virtual hosts of each filter
		// chain of the CIDR HTTP listener. It is nil when the
		// bootstrap must not hold the listener.
		want [][]string
		// wantForward holds the names of the virtual hosts of the
		// HTTP forward listener.
		wantForward []string
		egress      []config.EgressRule
		vmMode      bool
	}{
		"CIDR rule with HTTP rules": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{http("GET")},
			}},
			want:        [][]string{{}, {"cidr"}},
			wantForward: []string{},
		},
		"CIDR rule with HTTP rules in VM mode": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{http("GET")},
			}},
			vmMode:      true,
			want:        [][]string{{}, {"cidr"}},
			wantForward: []string{},
		},
		"CIDR rule with HTTP rules beside an FQDN rule": {
			egress: []config.EgressRule{
				fqdn,
				{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.1.0.0/24", Except: []string{"10.1.0.3/32"}}},
					ToPorts:   []config.PortRule{http("GET")},
				},
			},
			want:        [][]string{{"allowed"}, {"allowed", "cidr"}},
			wantForward: []string{"allowed"},
		},
		"CIDR rules with nested CIDRs": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.0.0.0/8"}, ToPorts: []config.PortRule{http("GET")}},
				{ToCIDR: []string{"10.1.0.0/16"}, ToPorts: []config.PortRule{http("POST")}},
			},
			want:        [][]string{{}, {"cidr"}, {"cidr"}},
			wantForward: []string{},
		},
		"world CIDRs": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"0.0.0.0/0", "::/0"},
				ToPorts: []config.PortRule{http("GET")},
			}},
			want:        [][]string{{"cidr"}},
			wantForward: []string{},
		},
		// In VM mode, the NAT prerouting chain sends the forwarded
		// TCP of port 80 to the CIDR HTTP listener, whatever CIDR
		// holds its destination. So the listener forwards every
		// request to the CIDR of a rule without HTTP rules.
		"CIDR rule without toPorts beside a CIDR rule with HTTP rules in VM mode": {
			egress: []config.EgressRule{
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
				{ToCIDR: []string{"10.2.0.0/24"}},
			},
			vmMode:      true,
			want:        [][]string{{}, {"cidr"}, {"cidr"}},
			wantForward: []string{},
		},
		"CIDR rule without HTTP rules": {
			egress: []config.EgressRule{
				fqdn,
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{{Ports: tcp("80")}}},
			},
			wantForward: []string{"allowed"},
		},
		// Every HTTP request of port 80 passes, so the HTTP rules
		// do not deny a request.
		"rule with toPorts and no L3 selector opens port 80": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: tcp("80")}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			wantForward: []string{"open"},
		},
		"rule with toPorts and no L3 selector opens port 0": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: tcp("0")}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			wantForward: []string{"open"},
		},
		"rule with toPorts and no L3 selector has an entry without ports": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			wantForward: []string{"open"},
		},
		"matchPattern star allows every domain on port 80": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: tcp("80")}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			wantForward: []string{"allowed"},
		},
		"matchPattern star without toPorts": {
			egress: []config.EgressRule{
				{ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			wantForward: []string{"allowed"},
		},
		"matchPattern star with an entry without ports": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			wantForward: []string{"allowed"},
		},
		"matchPattern star on port 0": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0"}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			wantForward: []string{"allowed"},
		},
		"matchPattern star on a range that holds port 80": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "70", EndPort: 90}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			wantForward: []string{"allowed"},
		},
		// A rule that lists port 80 only for UDP does not allow the
		// TCP of the port. So it does not open the HTTP forward
		// listener, and the HTTP rules of the CIDR rule apply.
		"rule with toPorts and no L3 selector opens port 80 for UDP": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "UDP"}}}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			want:        [][]string{{}, {"cidr"}},
			wantForward: []string{},
		},
		"rule with toPorts and no L3 selector opens port 0 for UDP": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "0", Protocol: "UDP"}}}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			want:        [][]string{{}, {"cidr"}},
			wantForward: []string{},
		},
		"matchPattern star on port 80 for UDP": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchPattern: "*"}},
					ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "UDP"}}}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{http("GET")}},
			},
			want:        [][]string{{}, {"cidr"}},
			wantForward: []string{},
		},
		// The entry without HTTP rules allows every connection to
		// port 80 of the CIDR. The CIDR catch-all listener forwards
		// that TCP, and no listener applies the HTTP rules.
		"entry without HTTP rules for port 80 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{http("GET"), {Ports: tcp("80")}},
			}},
			wantForward: []string{},
		},
		"entry without ports in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{http("GET"), {}},
			}},
			wantForward: []string{},
		},
		"entry for port 0 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{http("GET"), {Ports: []config.Port{{Port: "0"}}}},
			}},
			wantForward: []string{},
		},
		"entry for a range that holds port 80 in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{http("GET"), {Ports: []config.Port{{Port: "70", EndPort: 90}}}},
			}},
			wantForward: []string{},
		},
	}

	for name, tt := range tests {
		// The cases share rules and their subtests run in parallel,
		// and the validation normalizes a policy in place.
		cfg := &config.Config{Egress: egressRules(tt.egress...)}
		require.NoError(t, cfg.Validate(t.Context()))

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			conf, err := GenerateEnvoyFromConfig(t.Context(), cfg, "", "", tt.vmMode)
			require.NoError(t, err)

			vhosts := bootstrapVirtualHosts(t, conf)

			require.Contains(t, vhosts, "http_forward")
			require.Len(t, vhosts["http_forward"], 1)
			assert.Equal(t, tt.wantForward, vhosts["http_forward"][0])

			// No other listener holds the virtual host that forwards
			// to the original destination.
			for listener, chains := range vhosts {
				if listener == "cidr_http" {
					continue
				}

				for _, chain := range chains {
					assert.NotContains(t, chain, "cidr", "virtual hosts of listener %s", listener)
				}
			}

			if tt.want == nil {
				assert.NotContains(t, vhosts, "cidr_http")

				return
			}

			require.Contains(t, vhosts, "cidr_http")
			assert.Equal(t, tt.want, vhosts["cidr_http"])
			assert.Equal(t, config.CIDRHTTPPort, bootstrapListeners(t, conf)["cidr_http"].Port)
		})
	}
}

// bootstrapListenerYAML returns the YAML text of each listener of the
// Envoy bootstrap conf, by the name of the listener.
func bootstrapListenerYAML(t *testing.T, conf string) map[string]string {
	t.Helper()

	var bootstrap struct {
		StaticResources struct {
			Listeners []map[string]any `yaml:"listeners"`
		} `yaml:"static_resources"`
	}

	require.NoError(t, yaml.Unmarshal([]byte(conf), &bootstrap))

	listeners := map[string]string{}

	for _, l := range bootstrap.StaticResources.Listeners {
		name, ok := l["name"].(string)
		require.True(t, ok)

		out, err := yaml.Marshal(l)
		require.NoError(t, err)

		listeners[name] = string(out)
	}

	return listeners
}

// TestGenerateEnvoyFromConfigCIDRTLSListener checks which bootstraps
// hold the listener that applies the serverNames of a rule with
// toCIDR or toCIDRSet. Only that listener names those serverNames,
// and only that listener forwards a connection that passes them to
// its original destination. The listener of the port serves the TCP
// to an address of the host, so it applies only the toFQDNs rules.
func TestGenerateEnvoyFromConfigCIDRTLSListener(t *testing.T) {
	t.Parallel()

	tcp := func(port string) []config.Port {
		return []config.Port{{Port: port, Protocol: "TCP"}}
	}

	sni := func(ports ...string) config.PortRule {
		pr := config.PortRule{ServerNames: []string{"db.internal.test"}}
		for _, port := range ports {
			pr.Ports = append(pr.Ports, tcp(port)...)
		}

		return pr
	}

	fqdn := config.EgressRule{
		ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
		ToPorts: []config.PortRule{{Ports: tcp("443")}},
	}

	tests := map[string]struct {
		// want holds the texts that the CIDR TLS listener must
		// hold. It is nil when the bootstrap must not hold the
		// listener.
		want []string
		// wantAbsent holds the texts that the CIDR TLS listener must
		// not hold.
		wantAbsent []string
		// wantListeners holds the names of other listeners that the
		// bootstrap must hold.
		wantListeners []string
		egress        []config.EgressRule
		certsDir      string
		vmMode        bool
	}{
		"no rule with serverNames": {
			egress: []config.EgressRule{
				fqdn,
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{{Ports: tcp("443")}}},
			},
			wantListeners: []string{"tls_passthrough"},
		},
		"FQDN rule with serverNames": {
			egress: []config.EgressRule{{
				ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
				ToPorts: []config.PortRule{{Ports: tcp("443"), ServerNames: []string{"sni.example.com"}}},
			}},
			wantListeners: []string{"tls_passthrough"},
		},
		"CIDR rule with serverNames": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{sni("443")},
			}},
			want: []string{
				"exact: db.internal.test",
				"name: 443_original_dst",
				"cluster: original_dst",
				"address_prefix: 10.1.0.0",
				"name: reject",
			},
			wantAbsent:    []string{"443_passthrough"},
			wantListeners: []string{"tls_passthrough"},
		},
		"CIDR rule with serverNames in VM mode": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{sni("443")},
			}},
			vmMode:        true,
			want:          []string{"exact: db.internal.test", "transparent: true"},
			wantListeners: []string{"tls_passthrough"},
		},
		"CIDR rule with serverNames on two ports beside an FQDN rule": {
			egress: []config.EgressRule{
				fqdn,
				{
					ToCIDRSet: []config.CIDRRule{{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}}},
					ToPorts:   []config.PortRule{sni("443", "8443")},
				},
			},
			want: []string{
				"exact: db.internal.test",
				"exact: example.com",
				"name: 443_original_dst",
				"name: 443_passthrough",
				"name: 8443_original_dst",
				"name: reject",
			},
			wantAbsent:    []string{"8443_passthrough"},
			wantListeners: []string{"tls_passthrough", "tls_passthrough_8443"},
		},
		"FQDN rule with HTTP rules beside a CIDR rule with serverNames": {
			egress: []config.EgressRule{
				{
					ToFQDNs: []config.FQDNSelector{{MatchName: "api.example.com"}},
					ToPorts: []config.PortRule{{
						Ports: tcp("443"),
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{sni("443")}},
			},
			certsDir: "/certs",
			want: []string{
				"exact: db.internal.test",
				"name: 443_original_dst",
				"name: 443_mitm_api.example.com",
				"filename: /certs/api.example.com/cert.pem",
			},
			wantAbsent:    []string{"name: reject"},
			wantListeners: []string{"tls_passthrough"},
		},
		// The listener of an open port forwards every connection.
		"rule with toPorts and no L3 selector opens the port": {
			egress: []config.EgressRule{
				{ToPorts: []config.PortRule{{Ports: tcp("443")}}},
				{ToCIDR: []string{"10.1.0.0/24"}, ToPorts: []config.PortRule{sni("443")}},
			},
			wantListeners: []string{"open_port_443"},
		},
		// The entry without serverNames allows every connection to
		// the port of the CIDR. The CIDR catch-all listener forwards
		// that TCP, and no listener applies the serverNames.
		"entry without serverNames for the port in the same rule": {
			egress: []config.EgressRule{{
				ToCIDR:  []string{"10.1.0.0/24"},
				ToPorts: []config.PortRule{sni("443"), {Ports: tcp("443")}},
			}},
			wantListeners: []string{"tls_passthrough", "cidr_catch_all"},
		},
	}

	for name, tt := range tests {
		// The cases share rules and their subtests run in parallel,
		// and the validation normalizes a policy in place.
		cfg := &config.Config{Egress: egressRules(tt.egress...)}
		require.NoError(t, cfg.Validate(t.Context()))

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			caBundle := ""
			if tt.certsDir != "" {
				caBundle = "/etc/ssl/bundle.pem"
			}

			conf, err := GenerateEnvoyFromConfig(t.Context(), cfg, tt.certsDir, caBundle, tt.vmMode)
			require.NoError(t, err)

			listeners := bootstrapListenerYAML(t, conf)

			for _, listener := range tt.wantListeners {
				assert.Contains(t, listeners, listener)
			}

			// No other listener names the serverNames of the CIDR
			// rule.
			for listener, text := range listeners {
				if listener == "cidr_tls" {
					continue
				}

				assert.NotContains(t, text, "db.internal.test", "listener %s", listener)
			}

			if tt.want == nil {
				assert.NotContains(t, listeners, "cidr_tls")

				return
			}

			require.Contains(t, listeners, "cidr_tls")
			assert.Equal(t, config.CIDRTLSPort, bootstrapListeners(t, conf)["cidr_tls"].Port)

			for _, want := range tt.want {
				assert.Contains(t, listeners["cidr_tls"], want)
			}

			for _, absent := range tt.wantAbsent {
				assert.NotContains(t, listeners["cidr_tls"], absent)
			}
		})
	}
}

// TestGenerateEnvoyFromConfigFQDNTLSListener checks which bootstraps
// hold the listener that applies the serverNames that a rule with
// toFQDNs applies on every port. The listener forwards each
// connection that passes those serverNames to its original
// destination. The CIDR catch-all listener and the blackhole listener
// do not check a server name, so neither names one. The HTTP forward
// listener and the CIDR HTTP listener read plain HTTP, and the
// serverNames allow only TLS. So those listeners do not name a server
// name either.
func TestGenerateEnvoyFromConfigFQDNTLSListener(t *testing.T) {
	t.Parallel()

	fqdn := func(name string, toPorts ...config.PortRule) config.EgressRule {
		return config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: name}},
			ToPorts: toPorts,
		}
	}

	sni := func(port string, names ...string) config.PortRule {
		pr := config.PortRule{ServerNames: names}
		if port != "" {
			pr.Ports = []config.Port{{Port: port, Protocol: "TCP"}}
		}

		return pr
	}

	tests := map[string]struct {
		egress []config.EgressRule
		// want holds the texts that the listener must hold. It is
		// nil for a policy whose bootstrap must not hold the
		// listener.
		want []string
		// wantListeners holds the names of the other listeners that
		// must name "allowed.example.test".
		wantListeners []string
		vmMode        bool
	}{
		"serverNames without ports": {
			egress: []config.EgressRule{fqdn("example.test", sni("", "allowed.example.test"))},
			want:   []string{"exact: allowed.example.test", "cluster: original_dst"},
		},
		"serverNames without ports in VM mode": {
			egress: []config.EgressRule{fqdn("example.test", sni("", "allowed.example.test"))},
			want:   []string{"exact: allowed.example.test", "cluster: original_dst"},
			vmMode: true,
		},
		"serverNames on port 0": {
			egress: []config.EgressRule{fqdn("example.test", sni("0", "allowed.example.test"))},
			want:   []string{"exact: allowed.example.test", "cluster: original_dst"},
		},
		// The listener of port 443 also allows the server name.
		"serverNames without ports beside a rule with a port": {
			egress: []config.EgressRule{
				fqdn("api.example.test", config.PortRule{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}),
				fqdn("example.test", sni("", "allowed.example.test")),
			},
			want:          []string{"exact: allowed.example.test", "cluster: original_dst"},
			wantListeners: []string{"tls_passthrough"},
		},
		"serverNames of two rules": {
			egress: []config.EgressRule{
				fqdn("a.example.test", sni("", "allowed.example.test")),
				fqdn("b.example.test", sni("0", "*.b.example.test")),
			},
			want: []string{
				"exact: allowed.example.test",
				// The YAML holds the regex in double quotes.
				"regex: " + strconv.Quote(envoy.WildcardToSNIRegex("*.b.example.test")),
				"cluster: original_dst",
			},
		},
		// The listener of the port applies the server name.
		"serverNames on a port": {
			egress:        []config.EgressRule{fqdn("example.test", sni("443", "allowed.example.test"))},
			wantListeners: []string{"tls_passthrough"},
		},
		// Envoy reads plain HTTP on port 80. So the HTTP forward
		// listener does not allow a request for the server name.
		"serverNames on port 80": {
			egress: []config.EgressRule{fqdn("example.test", sni("80", "allowed.example.test"))},
		},
		"serverNames without ports beside a rule with port 80": {
			egress: []config.EgressRule{
				fqdn("api.example.test", config.PortRule{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}),
				fqdn("example.test", sni("", "allowed.example.test")),
			},
			want: []string{"exact: allowed.example.test", "cluster: original_dst"},
		},
		"serverNames on port 0 beside a rule with port 80": {
			egress: []config.EgressRule{
				fqdn("api.example.test", config.PortRule{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}),
				fqdn("example.test", sni("0", "allowed.example.test")),
			},
			want: []string{"exact: allowed.example.test", "cluster: original_dst"},
		},
		// The CIDR HTTP listener serves the virtual hosts of the
		// toFQDNs rules for port 80, so it does not allow a request
		// for the server name either.
		"serverNames on port 80 beside a CIDR rule with HTTP rules": {
			egress: []config.EgressRule{
				fqdn("example.test", sni("80", "allowed.example.test")),
				{
					ToCIDR: []string{"10.0.0.0/8"},
					ToPorts: []config.PortRule{{
						Ports: []config.Port{{Port: "80", Protocol: "TCP"}},
						Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "GET"}}},
					}},
				},
			},
		},
		// The entry without serverNames allows every TCP connection
		// to the domain, so the CIDR catch-all listener forwards
		// that TCP.
		"serverNames beside an entry without ports": {
			egress: []config.EgressRule{
				fqdn("example.test", sni("", "allowed.example.test"), config.PortRule{}),
			},
		},
		"rule without toPorts": {
			egress: []config.EgressRule{fqdn("example.test")},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{Egress: egressRules(tt.egress...)}
			require.NoError(t, cfg.Validate(t.Context()))

			conf, err := GenerateEnvoyFromConfig(t.Context(), cfg, "", "", tt.vmMode)
			require.NoError(t, err)

			listeners := bootstrapListenerYAML(t, conf)

			// No other listener names the server name, except the
			// listener of a port that the policy names.
			for listener, text := range listeners {
				if listener == "fqdn_tls" {
					continue
				}

				if slices.Contains(tt.wantListeners, listener) {
					assert.Contains(t, text, "allowed.example.test", "listener %s", listener)

					continue
				}

				assert.NotContains(t, text, "allowed.example.test", "listener %s", listener)
			}

			if tt.want == nil {
				assert.NotContains(t, listeners, "fqdn_tls")
				assert.NotContains(t, conf, "port_value: "+strconv.Itoa(config.FQDNTLSPort))

				return
			}

			require.Contains(t, listeners, "fqdn_tls")
			assert.Equal(t, config.FQDNTLSPort, bootstrapListeners(t, conf)["fqdn_tls"].Port)
			assert.True(t, bootstrapListeners(t, conf)["fqdn_tls"].DefaultChain,
				"the listener must close each connection that the matcher gives no chain")

			for _, want := range tt.want {
				assert.Contains(t, listeners["fqdn_tls"], want)
			}

			// The bootstrap holds the cluster that the listener
			// forwards to.
			assert.Contains(t, conf, "name: original_dst")
		})
	}
}

// TestGenerateEnvoyFromConfigOriginalDstListenersLoad checks that the
// envoy on PATH loads the bootstraps with the listeners that forward
// to the original destination of a connection. One policy gives the
// CIDR catch-all listener, one gives open port listeners, one gives
// the CIDR HTTP listener, one gives the CIDR TLS listener, and one
// gives the FQDN TLS listener. The unrestricted policy gives the
// listeners of ports 443 and 80 that forward every connection. No
// proxy bootstrap holds those listeners, so
// [TestProxyCoverageBootstraps] does not load their fields.
func TestGenerateEnvoyFromConfigOriginalDstListenersLoad(t *testing.T) {
	t.Parallel()

	cidr := &config.Config{Egress: egressRules(
		config.EgressRule{ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}}},
		config.EgressRule{ToCIDR: []string{"10.0.0.0/8"}},
	)}

	openPorts := &config.Config{Egress: egressRules(
		config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "8443", Protocol: "TCP"}}}},
		},
		config.EgressRule{ToPorts: []config.PortRule{{Ports: []config.Port{
			{Port: "443", Protocol: "TCP"},
			{Port: "2525", Protocol: "TCP"},
			{Port: "8080", Protocol: "TCP"},
		}}}},
	)}

	// The HTTP rules of the CIDR rules compare a header value, and the
	// FQDN rule has a wildcard domain. One CIDR rule has no HTTP
	// rules, so one chain forwards every request. So the chains of the
	// CIDR HTTP listener hold every filter, every per-filter config,
	// and every route that the listener can hold.
	cidrHTTP := &config.Config{Egress: egressRules(
		config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.example.com"}},
			ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "80", Protocol: "TCP"}}}},
		},
		config.EgressRule{
			ToCIDRSet: []config.CIDRRule{
				{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}},
				{CIDR: "fd00::/8", Except: []string{"fd00:1::/32"}},
			},
			ToPorts: []config.PortRule{{
				Ports: []config.Port{{Port: "80", Protocol: "TCP"}},
				Rules: &config.L7Rules{HTTP: []config.HTTPRule{{
					Method: "GET",
					Path:   "/api/.*",
					HeaderMatches: []config.HeaderMatch{
						{Name: "X-Token", Value: "secret"},
						{Name: "X-Trace", Value: "on", Mismatch: config.MismatchLOG},
					},
				}}},
			}},
		},
		config.EgressRule{
			ToCIDR: []string{"10.1.2.0/24"},
			ToPorts: []config.PortRule{{
				Ports: []config.Port{{Port: "80", Protocol: "TCP"}},
				Rules: &config.L7Rules{HTTP: []config.HTTPRule{{Method: "POST"}}},
			}},
		},
		config.EgressRule{ToCIDR: []string{"192.168.0.0/16"}},
	)}

	// The FQDN rule has an exact domain and a wildcard domain, and so
	// have the serverNames of the CIDR rule. One CIDR rule has no
	// serverNames, so one region forwards every connection. Port 8443
	// has no FQDN rule, so its other regions close each connection.
	// So the matcher of the CIDR TLS listener holds every input, every
	// matcher, and every result that it can hold.
	cidrTLS := &config.Config{Egress: egressRules(
		config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}, {MatchPattern: "*.example.com"}},
			ToPorts: []config.PortRule{{Ports: []config.Port{{Port: "443", Protocol: "TCP"}}}},
		},
		config.EgressRule{
			ToCIDRSet: []config.CIDRRule{
				{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}},
				{CIDR: "fd00::/8", Except: []string{"fd00:1::/32"}},
			},
			ToPorts: []config.PortRule{{
				Ports: []config.Port{
					{Port: "443", Protocol: "TCP"},
					{Port: "8443", Protocol: "TCP"},
				},
				ServerNames: []string{"db.internal.test", "*.db.internal.test"},
			}},
		},
		config.EgressRule{ToCIDR: []string{"192.168.0.0/16"}},
	)}

	// The serverNames of the FQDN rules hold an exact name and a
	// wildcard name. So the matcher of the FQDN TLS listener holds
	// every matcher that it can hold.
	fqdnTLS := &config.Config{Egress: egressRules(
		config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchName: "example.com"}},
			ToPorts: []config.PortRule{{ServerNames: []string{"example.com", "*.example.com"}}},
		},
		config.EgressRule{
			ToFQDNs: []config.FQDNSelector{{MatchPattern: "*.db.internal.test"}},
			ToPorts: []config.PortRule{{
				Ports:       []config.Port{{Port: "0", Protocol: "TCP"}},
				ServerNames: []string{"**.db.internal.test"},
			}},
		},
	)}

	unrestricted := &config.Config{}

	// The subtests share the policies and run in parallel, and the
	// validation normalizes a policy in place.
	for _, cfg := range []*config.Config{cidr, openPorts, cidrHTTP, cidrTLS, fqdnTLS, unrestricted} {
		require.NoError(t, cfg.Validate(t.Context()))
	}

	tests := map[string]struct {
		cfg *config.Config
		// want holds the names of the listeners that the bootstrap
		// must hold.
		want   []string
		vmMode bool
	}{
		"CIDR HTTP listener in container mode": {
			cfg:  cidrHTTP,
			want: []string{"cidr_http", "http_forward"},
		},
		"CIDR HTTP listener in VM mode": {
			cfg:    cidrHTTP,
			want:   []string{"cidr_http", "http_forward"},
			vmMode: true,
		},
		"CIDR TLS listener in container mode": {
			cfg:  cidrTLS,
			want: []string{"cidr_tls", "tls_passthrough", "tls_passthrough_8443"},
		},
		"CIDR TLS listener in VM mode": {
			cfg:    cidrTLS,
			want:   []string{"cidr_tls", "tls_passthrough", "tls_passthrough_8443"},
			vmMode: true,
		},
		"FQDN TLS listener in container mode": {
			cfg:  fqdnTLS,
			want: []string{"fqdn_tls"},
		},
		"FQDN TLS listener in VM mode": {
			cfg:    fqdnTLS,
			want:   []string{"fqdn_tls"},
			vmMode: true,
		},
		"CIDR catch-all listener in container mode": {
			cfg:  cidr,
			want: []string{"cidr_catch_all"},
		},
		"CIDR catch-all listener in VM mode": {
			cfg:    cidr,
			want:   []string{"cidr_catch_all"},
			vmMode: true,
		},
		"open port listeners in container mode": {
			cfg:  openPorts,
			want: []string{"open_port_443", "open_port_2525", "open_port_8080"},
		},
		"open port listeners in VM mode": {
			cfg:    openPorts,
			want:   []string{"open_port_443", "open_port_2525", "open_port_8080"},
			vmMode: true,
		},
		"unrestricted listeners in container mode": {
			cfg:  unrestricted,
			want: []string{"open_port_443", "open_port_80", "catch_all_tcp"},
		},
		"unrestricted listeners in VM mode": {
			cfg:    unrestricted,
			want:   []string{"open_port_443", "open_port_80", "catch_all_tcp"},
			vmMode: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireEnvoy(t)

			conf, err := GenerateEnvoyFromConfig(t.Context(), tt.cfg, "", "", tt.vmMode)
			require.NoError(t, err)

			listeners := bootstrapListeners(t, conf)
			for _, listener := range tt.want {
				require.Contains(t, listeners, listener)
			}

			path := filepath.Join(t.TempDir(), "envoy.yaml")
			require.NoError(t, os.WriteFile(path, []byte(conf), 0o600))

			out, err := exec.CommandContext(t.Context(), envoyCommand,
				"--mode", "validate", "--disable-hot-restart", "-c", path,
			).CombinedOutput()
			require.NoError(t, err, string(out))
		})
	}
}

// TestGenerateEnvoyFromConfigTCPForwardOnBuiltInPort checks the
// bootstrap of a policy with a TCP forward on port 443 or on port 80.
// The listener of the forward listens on the port of the listener of
// port 443 or of port 80. So it takes the place of that listener.
// Envoy does not load a bootstrap that holds two listeners on one
// address.
func TestGenerateEnvoyFromConfigTCPForwardOnBuiltInPort(t *testing.T) {
	t.Parallel()

	fqdnRule := func(port string) string {
		return "egress:\n" +
			"  - toFQDNs:\n" +
			"      - matchName: b.example.com\n" +
			"    toPorts:\n" +
			"      - ports:\n" +
			"          - port: \"" + port + "\"\n"
	}

	forward := func(port int) string {
		return "  - port: " + strconv.Itoa(port) + "\n" +
			"    host: example.com\n"
	}

	tests := map[string]struct {
		// want holds the port of each listener that the bootstrap
		// must hold, by the name of the listener.
		want map[string]int
		// policy is the YAML text of the policy.
		policy string
		// notWant holds the names of the listeners that the bootstrap
		// must not hold.
		notWant []string
	}{
		"port 443 beside a rule on another port": {
			policy:  fqdnRule("8080") + "tcpForwards:\n" + forward(443),
			want:    map[string]int{"tcp_forward_443": 15443, "http_forward": 15080, "tls_passthrough_8080": 23080},
			notWant: []string{"tls_passthrough"},
		},
		"port 80 beside a rule on another port": {
			policy:  fqdnRule("8080") + "tcpForwards:\n" + forward(80),
			want:    map[string]int{"tcp_forward_80": 15080, "tls_passthrough": 15443, "tls_passthrough_8080": 23080},
			notWant: []string{"http_forward"},
		},
		"port 443 beside a rule on port 80": {
			policy:  fqdnRule("80") + "tcpForwards:\n" + forward(443),
			want:    map[string]int{"tcp_forward_443": 15443, "http_forward": 15080},
			notWant: []string{"tls_passthrough"},
		},
		"port 80 beside a rule on port 443": {
			policy:  fqdnRule("443") + "tcpForwards:\n" + forward(80),
			want:    map[string]int{"tcp_forward_80": 15080, "tls_passthrough": 15443},
			notWant: []string{"http_forward"},
		},
		"port 443 without egress rules": {
			policy:  "tcpForwards:\n" + forward(443),
			want:    map[string]int{"tcp_forward_443": 15443, "open_port_80": 15080},
			notWant: []string{"tls_passthrough", "open_port_443", "http_forward"},
		},
		"port 80 without egress rules": {
			policy:  "tcpForwards:\n" + forward(80),
			want:    map[string]int{"tcp_forward_80": 15080, "open_port_443": 15443},
			notWant: []string{"http_forward", "open_port_80", "tls_passthrough"},
		},
		"ports 443 and 80 without egress rules": {
			policy:  "tcpForwards:\n" + forward(443) + forward(80),
			want:    map[string]int{"tcp_forward_443": 15443, "tcp_forward_80": 15080},
			notWant: []string{"tls_passthrough", "open_port_443", "http_forward", "open_port_80"},
		},
		"ports 443 and 80": {
			policy:  fqdnRule("8080") + "tcpForwards:\n" + forward(443) + forward(80),
			want:    map[string]int{"tcp_forward_443": 15443, "tcp_forward_80": 15080},
			notWant: []string{"tls_passthrough", "http_forward"},
		},
	}

	for name, tt := range tests {
		for _, vmMode := range []bool{false, true} {
			mode := "container mode"
			if vmMode {
				mode = "VM mode"
			}

			t.Run(name+" in "+mode, func(t *testing.T) {
				t.Parallel()

				cfg, err := config.ParseConfig(t.Context(), []byte(tt.policy))
				require.NoError(t, err)

				conf, err := GenerateEnvoyFromConfig(t.Context(), cfg, "", "", vmMode)
				require.NoError(t, err)

				got := bootstrapListeners(t, conf)

				for listener, port := range tt.want {
					require.Contains(t, got, listener)
					assert.Equal(t, port, got[listener].Port, "port of listener %s", listener)
				}

				for _, listener := range tt.notWant {
					assert.NotContains(t, got, listener)
				}

				// The listener of each forward has one filter chain,
				// whose TCP proxy forwards to the cluster of the
				// forward. The listeners of the bootstrap listen on
				// different ports.
				names := map[int]string{}

				for listener, l := range got {
					assert.NotContains(t, names, l.Port, "port of listener %s", listener)

					names[l.Port] = listener

					if !strings.HasPrefix(listener, "tcp_forward_") {
						continue
					}

					want := []bootstrapChain{{Filter: "envoy.filters.network.tcp_proxy", Cluster: listener}}

					assert.Equal(t, want, l.Chains, "filter chains of listener %s", listener)
					assert.False(t, l.DefaultChain, "default filter chain of listener %s", listener)
				}

				t.Run("envoy loads the bootstrap", func(t *testing.T) {
					t.Parallel()
					requireEnvoy(t)

					path := filepath.Join(t.TempDir(), "envoy.yaml")
					require.NoError(t, os.WriteFile(path, []byte(conf), 0o600))

					out, err := exec.CommandContext(t.Context(), envoyCommand,
						"--mode", "validate", "--disable-hot-restart", "-c", path,
					).CombinedOutput()
					require.NoError(t, err, string(out))
				})
			})
		}
	}
}
