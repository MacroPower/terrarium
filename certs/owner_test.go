//go:build unix

package certs_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/certs"
	"go.jacobcolvin.com/terrarium/config"
)

// TestGenerateLeavesKeyOwner checks the owner of the key files that
// [certs.GenerateLeaves] writes with and without [certs.WithKeyOwner].
//
// Only a process with the capability CAP_CHOWN can give a file to
// another user. For the case of another user, a test process with the
// capability checks the owner of each key file. A test process without
// the capability checks that the call fails and does not leave a key
// file with another owner.
func TestGenerateLeavesKeyOwner(t *testing.T) {
	t.Parallel()

	own := os.Geteuid()

	tests := map[string]struct {
		opts []certs.LeafOption
		want int
	}{
		"no option": {
			want: own,
		},
		"calling user": {
			opts: []certs.LeafOption{certs.WithKeyOwner(own)},
			want: own,
		},
		"another user": {
			opts: []certs.LeafOption{certs.WithKeyOwner(own + 1)},
			want: own + 1,
		},
	}

	rules := []config.ResolvedRule{
		{Domain: "api.example.com", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v1/"}}},
		{Domain: "**.example.org", HTTPRules: []config.ResolvedHTTPRule{{Path: "/v1/"}}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			caDir := t.TempDir()
			certsDir := t.TempDir()

			_, _, err := certs.GenerateCA(caDir)
			require.NoError(t, err)

			err = certs.GenerateLeaves(rules, caDir, certsDir, tt.opts...)
			if tt.want != own && (errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EINVAL)) {
				// The kernel returns EINVAL in a user namespace that
				// does not map the user.
				entries, globErr := filepath.Glob(filepath.Join(certsDir, "*", "*"))
				require.NoError(t, globErr)
				assert.Equal(t, []string{filepath.Join(certsDir, "api.example.com", "cert.pem")}, entries)

				return
			}

			require.NoError(t, err)

			for _, domain := range []string{"api.example.com", "*.example.org"} {
				keyPath := filepath.Join(certsDir, domain, "key.pem")

				assertOwnerOnly(t, keyPath)

				info, err := os.Stat(keyPath)
				require.NoError(t, err)

				stat, ok := info.Sys().(*syscall.Stat_t)
				require.True(t, ok)
				assert.Equal(t, tt.want, int(stat.Uid), keyPath)
			}
		})
	}
}
