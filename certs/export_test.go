package certs

import "os"

// InstallInBundle exposes installInBundle to the tests, so that they
// can make the creation or the rename of the new bundle file fail.
func InstallInBundle(
	bundle string,
	der []byte,
	createTemp func(dir, pattern string) (*os.File, error),
	rename func(oldpath, newpath string) error,
) error {
	return installInBundle(bundle, der, fileOps{createTemp: createTemp, rename: rename})
}
