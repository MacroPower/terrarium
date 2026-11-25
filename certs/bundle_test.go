package certs_test

import (
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/certs"
)

// writeTempBundle creates a file standing in for a CA bundle and
// returns its path.
func writeTempBundle(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "bundle.pem")
	require.NoError(t, os.WriteFile(path, []byte("test bundle"), 0o600))

	return path
}

// TestFindCABundle cannot use t.Parallel: t.Setenv forbids it.
func TestFindCABundle(t *testing.T) {
	t.Run("SSL_CERT_FILE takes precedence", func(t *testing.T) {
		bundle := writeTempBundle(t)
		t.Setenv("SSL_CERT_FILE", bundle)
		t.Setenv("NIX_SSL_CERT_FILE", "")

		assert.Equal(t, bundle, certs.FindCABundle())
	})

	t.Run("NIX_SSL_CERT_FILE when SSL_CERT_FILE unset", func(t *testing.T) {
		bundle := writeTempBundle(t)
		t.Setenv("SSL_CERT_FILE", "")
		t.Setenv("NIX_SSL_CERT_FILE", bundle)

		assert.Equal(t, bundle, certs.FindCABundle())
	})

	t.Run("missing env var path falls through", func(t *testing.T) {
		bogus := filepath.Join(t.TempDir(), "does-not-exist.pem")
		t.Setenv("SSL_CERT_FILE", bogus)
		t.Setenv("NIX_SSL_CERT_FILE", "")

		// The result is whatever system bundle exists on the host (or
		// "" when none does); it must never be the nonexistent path.
		assert.NotEqual(t, bogus, certs.FindCABundle())
	})

	t.Run("excluded file falls through", func(t *testing.T) {
		excluded := writeTempBundle(t)
		fallback := writeTempBundle(t)
		t.Setenv("SSL_CERT_FILE", excluded)
		t.Setenv("NIX_SSL_CERT_FILE", fallback)

		assert.Equal(t, fallback, certs.FindCABundle("", excluded))
	})

	t.Run("excluded file through a symlink falls through", func(t *testing.T) {
		excluded := writeTempBundle(t)
		fallback := writeTempBundle(t)
		link := filepath.Join(t.TempDir(), "link.pem")
		require.NoError(t, os.Symlink(excluded, link))
		t.Setenv("SSL_CERT_FILE", link)
		t.Setenv("NIX_SSL_CERT_FILE", fallback)

		assert.Equal(t, fallback, certs.FindCABundle(excluded))
	})

	t.Run("missing excluded path is ignored", func(t *testing.T) {
		bundle := writeTempBundle(t)
		t.Setenv("SSL_CERT_FILE", bundle)
		t.Setenv("NIX_SSL_CERT_FILE", "")

		assert.Equal(t, bundle, certs.FindCABundle(filepath.Join(t.TempDir(), "absent.pem")))
	})
}

// generateCAPEM creates a CA with [certs.GenerateCA] and returns the
// path and the content of its certificate file.
func generateCAPEM(t *testing.T) (string, string) {
	t.Helper()

	path, _, err := certs.GenerateCA(t.TempDir())
	require.NoError(t, err)

	data, err := os.ReadFile(path)
	require.NoError(t, err)

	return path, string(data)
}

// bundleSection returns the lines that [certs.InstallToBundle] writes
// for the CA certificate caPEM.
func bundleSection(caPEM string) string {
	return "# BEGIN terrarium CA\n" + caPEM + "# END terrarium CA\n"
}

// TestInstallToBundle cannot use t.Parallel: t.Setenv forbids it.
func TestInstallToBundle(t *testing.T) {
	caPath, ca := generateCAPEM(t)
	_, replaced := generateCAPEM(t)
	_, root := generateCAPEM(t)
	_, otherRoot := generateCAPEM(t)

	tests := map[string]struct {
		before string
		want   string
	}{
		"empty bundle": {
			before: "",
			want:   bundleSection(ca),
		},
		"bundle of system roots": {
			before: root + otherRoot,
			want:   root + otherRoot + bundleSection(ca),
		},
		"bundle without a final newline": {
			before: strings.TrimSuffix(root, "\n"),
			want:   root + bundleSection(ca),
		},
		"section of the same CA": {
			before: root + bundleSection(ca),
			want:   root + bundleSection(ca),
		},
		"section of a replaced CA": {
			before: root + bundleSection(replaced),
			want:   root + bundleSection(ca),
		},
		"section of a replaced CA before another certificate": {
			before: root + bundleSection(replaced) + otherRoot,
			want:   root + otherRoot + bundleSection(ca),
		},
		"copies of the CA after a blank line each": {
			before: root + "\n" + ca + "\n" + ca + "\n" + ca,
			want:   root + bundleSection(ca),
		},
		"copy of the CA before another certificate": {
			before: ca + root,
			want:   root + bundleSection(ca),
		},
		"copy of the CA and its section": {
			before: root + ca + bundleSection(ca),
			want:   root + bundleSection(ca),
		},
		"text outside the certificates": {
			before: "Root\n====\n" + root + "\nA note\n",
			want:   "Root\n====\n" + root + "\nA note\n" + bundleSection(ca),
		},
		"begin line without an end line": {
			before: root + "# BEGIN terrarium CA\n" + otherRoot,
			want:   root + "# BEGIN terrarium CA\n" + otherRoot + bundleSection(ca),
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			bundle := filepath.Join(t.TempDir(), "bundle.pem")
			require.NoError(t, os.WriteFile(bundle, []byte(tc.before), 0o600))
			t.Setenv("SSL_CERT_FILE", bundle)
			t.Setenv("NIX_SSL_CERT_FILE", "")

			// Every start and every reload of the daemon installs
			// the CA again.
			for call := 1; call <= 3; call++ {
				require.NoError(t, certs.InstallToBundle(caPath))

				got, err := os.ReadFile(bundle)
				require.NoError(t, err)
				assert.Equal(t, tc.want, string(got), "bundle after call %d", call)
			}

			assert.Equal(t, bundle, os.Getenv("SSL_CERT_FILE"))
		})
	}

	t.Run("bundle that holds the CA stays the same file", func(t *testing.T) {
		bundle := filepath.Join(t.TempDir(), "bundle.pem")
		require.NoError(t, os.WriteFile(bundle, []byte(root), 0o600))
		t.Setenv("SSL_CERT_FILE", bundle)
		t.Setenv("NIX_SSL_CERT_FILE", "")

		require.NoError(t, certs.InstallToBundle(caPath))

		installed, err := os.Stat(bundle)
		require.NoError(t, err)

		require.NoError(t, certs.InstallToBundle(caPath))

		again, err := os.Stat(bundle)
		require.NoError(t, err)
		assert.True(t, os.SameFile(installed, again), "the second call replaced the bundle")
	})

	t.Run("regular file keeps its mode", func(t *testing.T) {
		bundle := filepath.Join(t.TempDir(), "bundle.pem")
		require.NoError(t, os.WriteFile(bundle, []byte(root), 0o600))
		require.NoError(t, os.Chmod(bundle, 0o640))
		t.Setenv("SSL_CERT_FILE", bundle)
		t.Setenv("NIX_SSL_CERT_FILE", "")

		require.NoError(t, certs.InstallToBundle(caPath))

		info, err := os.Stat(bundle)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())

		entries, err := os.ReadDir(filepath.Dir(bundle))
		require.NoError(t, err)
		assert.Len(t, entries, 1, "the call left a temporary file next to the bundle")
	})

	t.Run("symlink becomes a regular file", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "store.pem")
		require.NoError(t, os.WriteFile(target, []byte(root), 0o400))

		bundle := filepath.Join(t.TempDir(), "bundle.pem")
		require.NoError(t, os.Symlink(target, bundle))
		t.Setenv("SSL_CERT_FILE", bundle)
		t.Setenv("NIX_SSL_CERT_FILE", "")

		require.NoError(t, certs.InstallToBundle(caPath))

		info, err := os.Lstat(bundle)
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular(), "the bundle has mode %s", info.Mode())
		assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())

		got, err := os.ReadFile(bundle)
		require.NoError(t, err)
		assert.Equal(t, root+bundleSection(ca), string(got))

		kept, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, root, string(kept), "the call changed the target of the symlink")
	})

	t.Run("file without a certificate", func(t *testing.T) {
		bundle := filepath.Join(t.TempDir(), "bundle.pem")
		require.NoError(t, os.WriteFile(bundle, []byte(root), 0o600))
		t.Setenv("SSL_CERT_FILE", bundle)
		t.Setenv("NIX_SSL_CERT_FILE", "")

		keyPath := filepath.Join(filepath.Dir(caPath), "ca-key.pem")
		require.ErrorIs(t, certs.InstallToBundle(keyPath), certs.ErrInvalidCA)

		got, err := os.ReadFile(bundle)
		require.NoError(t, err)
		assert.Equal(t, root, string(got))
	})

	t.Run("missing CA file", func(t *testing.T) {
		bundle := filepath.Join(t.TempDir(), "bundle.pem")
		require.NoError(t, os.WriteFile(bundle, []byte(root), 0o600))
		t.Setenv("SSL_CERT_FILE", bundle)
		t.Setenv("NIX_SSL_CERT_FILE", "")

		err := certs.InstallToBundle(filepath.Join(t.TempDir(), "absent.pem"))
		require.ErrorIs(t, err, fs.ErrNotExist)

		got, err := os.ReadFile(bundle)
		require.NoError(t, err)
		assert.Equal(t, root, string(got))
	})
}

// TestExportRoots checks that [certs.ExportRoots] copies a CA bundle
// without the CA of terrarium. Envoy verifies upstream servers against
// the copy, so a copy that holds the CA lets a holder of a leaf key
// impersonate a server.
func TestExportRoots(t *testing.T) {
	t.Parallel()

	caPath, ca := generateCAPEM(t)
	_, replaced := generateCAPEM(t)
	_, root := generateCAPEM(t)
	_, otherRoot := generateCAPEM(t)

	absent := filepath.Join(t.TempDir(), "absent.pem")

	tests := map[string]struct {
		caPath string
		before string
		want   string
	}{
		"bundle of system roots": {
			caPath: caPath,
			before: root + otherRoot,
			want:   root + otherRoot,
		},
		"bundle without a final newline": {
			caPath: caPath,
			before: strings.TrimSuffix(root, "\n"),
			want:   strings.TrimSuffix(root, "\n"),
		},
		"section of the CA": {
			caPath: caPath,
			before: root + bundleSection(ca),
			want:   root,
		},
		"section of a replaced CA": {
			caPath: caPath,
			before: root + bundleSection(replaced),
			want:   root,
		},
		"section before another certificate": {
			caPath: caPath,
			before: root + bundleSection(ca) + otherRoot,
			want:   root + otherRoot,
		},
		"copies of the CA outside a section": {
			caPath: caPath,
			before: ca + root + ca + otherRoot + ca,
			want:   root + otherRoot,
		},
		"copy of the CA and its section": {
			caPath: caPath,
			before: root + ca + bundleSection(ca),
			want:   root,
		},
		"certificate of another CA outside a section": {
			caPath: caPath,
			before: root + replaced,
			want:   root + replaced,
		},
		"text outside the certificates": {
			caPath: caPath,
			before: "Root\n====\n" + root + "\nA note\n" + bundleSection(ca),
			want:   "Root\n====\n" + root + "\nA note\n",
		},
		"begin line without an end line": {
			caPath: caPath,
			before: root + "# BEGIN terrarium CA\n" + otherRoot,
			want:   root + "# BEGIN terrarium CA\n" + otherRoot,
		},
		"section without a CA file": {
			caPath: absent,
			before: root + bundleSection(ca) + otherRoot,
			want:   root + otherRoot,
		},
		"certificate outside a section without a CA file": {
			caPath: absent,
			before: root + ca,
			want:   root + ca,
		},
		"section with a CA file that holds a key": {
			caPath: filepath.Join(filepath.Dir(caPath), "ca-key.pem"),
			before: root + bundleSection(ca) + otherRoot,
			want:   root + otherRoot,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			bundle := filepath.Join(dir, "bundle.pem")
			require.NoError(t, os.WriteFile(bundle, []byte(tc.before), 0o600))

			dst := filepath.Join(dir, "roots.pem")
			require.NoError(t, certs.ExportRoots(bundle, tc.caPath, dst))

			got, err := os.ReadFile(dst)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(got))

			kept, err := os.ReadFile(bundle)
			require.NoError(t, err)
			assert.Equal(t, tc.before, string(kept), "the call changed the bundle")
		})
	}

	// Envoy refuses roots without a certificate.
	noRoots := map[string]struct {
		before string
	}{
		"empty bundle": {
			before: "",
		},
		"only the CA": {
			before: ca,
		},
		"only the section of the CA": {
			before: bundleSection(ca),
		},
		"text and a key outside the CA": {
			before: "A note\n" + bundleSection(ca) + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
		},
	}

	for name, tc := range noRoots {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			bundle := filepath.Join(dir, "bundle.pem")
			require.NoError(t, os.WriteFile(bundle, []byte(tc.before), 0o600))

			// A file of an earlier call stays in place.
			dst := filepath.Join(dir, "roots.pem")
			require.NoError(t, os.WriteFile(dst, []byte(root), 0o600))

			require.ErrorIs(t, certs.ExportRoots(bundle, caPath, dst), certs.ErrNoRoots)

			got, err := os.ReadFile(dst)
			require.NoError(t, err)
			assert.Equal(t, root, string(got), "the call changed the roots file")
		})
	}

	t.Run("replaces the file of an earlier call", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		bundle := filepath.Join(dir, "bundle.pem")
		require.NoError(t, os.WriteFile(bundle, []byte(root+bundleSection(ca)), 0o600))

		// An earlier call copied a bundle that held more roots.
		dst := filepath.Join(dir, "roots.pem")
		require.NoError(t, os.WriteFile(dst, []byte(root+otherRoot+ca), 0o600))

		require.NoError(t, certs.ExportRoots(bundle, caPath, dst))

		got, err := os.ReadFile(dst)
		require.NoError(t, err)
		assert.Equal(t, root, string(got))

		// Envoy runs as its own user in container mode.
		info, err := os.Stat(dst)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Len(t, entries, 2, "the call left a temporary file next to the roots")
	})

	t.Run("CA file that cannot be read", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		bundle := filepath.Join(dir, "bundle.pem")
		require.NoError(t, os.WriteFile(bundle, []byte(root), 0o600))

		// A read of a directory fails with another error than
		// [fs.ErrNotExist].
		dst := filepath.Join(dir, "roots.pem")
		require.Error(t, certs.ExportRoots(bundle, dir, dst))
		assert.NoFileExists(t, dst)
	})

	t.Run("missing bundle", func(t *testing.T) {
		t.Parallel()

		dst := filepath.Join(t.TempDir(), "roots.pem")
		require.ErrorIs(t, certs.ExportRoots(absent, caPath, dst), fs.ErrNotExist)
		assert.NoFileExists(t, dst)
	})
}

// TestInstallInBundleReplaceFails covers a replacement of the bundle
// file that fails. A bind mount over the bundle refuses the rename,
// and a read-only directory refuses the temporary file.
func TestInstallInBundleReplaceFails(t *testing.T) {
	t.Parallel()

	_, ca := generateCAPEM(t)
	_, root := generateCAPEM(t)
	_, replaced := generateCAPEM(t)

	block, _ := pem.Decode([]byte(ca))
	require.NotNil(t, block)

	tests := map[string]struct {
		createTempErr error
		renameErr     error
		before        string
		want          string
		err           error
	}{
		"busy bundle grows": {
			renameErr: syscall.EBUSY,
			before:    root,
			want:      root + bundleSection(ca),
		},
		"busy bundle shrinks": {
			renameErr: syscall.EBUSY,
			before:    root + strings.Repeat(bundleSection(replaced), 3),
			want:      root + bundleSection(ca),
		},
		"other rename error leaves the bundle": {
			renameErr: syscall.EXDEV,
			before:    root,
			want:      root,
			err:       syscall.EXDEV,
		},
		"read-only directory": {
			createTempErr: syscall.EROFS,
			before:        root,
			want:          root + bundleSection(ca),
		},
		"directory without write access": {
			createTempErr: syscall.EACCES,
			before:        root + strings.Repeat(bundleSection(replaced), 3),
			want:          root + bundleSection(ca),
		},
		"directory that refuses the operation": {
			createTempErr: syscall.EPERM,
			before:        root,
			want:          root + bundleSection(ca),
		},
		"other temp file error leaves the bundle": {
			createTempErr: syscall.ENOSPC,
			before:        root,
			want:          root,
			err:           syscall.ENOSPC,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			bundle := filepath.Join(t.TempDir(), "bundle.pem")
			require.NoError(t, os.WriteFile(bundle, []byte(tc.before), 0o600))
			require.NoError(t, os.Chmod(bundle, 0o640))

			before, err := os.Stat(bundle)
			require.NoError(t, err)

			createTemp := os.CreateTemp
			if tc.createTempErr != nil {
				createTemp = func(dir, pattern string) (*os.File, error) {
					return nil, &os.PathError{Op: "open", Path: filepath.Join(dir, pattern), Err: tc.createTempErr}
				}
			}

			rename := os.Rename
			if tc.renameErr != nil {
				rename = func(oldpath, newpath string) error {
					return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: tc.renameErr}
				}
			}

			err = certs.InstallInBundle(bundle, block.Bytes, createTemp, rename)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}

			got, err := os.ReadFile(bundle)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(got))

			after, err := os.Stat(bundle)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after), "the call replaced the bundle")
			assert.Equal(t, os.FileMode(0o640), after.Mode().Perm())

			entries, err := os.ReadDir(filepath.Dir(bundle))
			require.NoError(t, err)
			assert.Len(t, entries, 1, "the call left a temporary file next to the bundle")
		})
	}
}
