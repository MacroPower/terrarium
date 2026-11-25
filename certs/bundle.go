package certs

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
)

const (
	// The type of the PEM blocks that hold certificates.
	certificateBlock = "CERTIFICATE"

	// The owner argument of [replaceFile] that leaves the new file to
	// the user of the calling process.
	keepOwner = -1

	// [InstallToBundle] writes the CA certificate between these two
	// lines. The lines are text outside a PEM block, which the readers
	// of a bundle skip.
	bundleSectionBegin = "# BEGIN terrarium CA"
	bundleSectionEnd   = "# END terrarium CA"
)

// fileOps holds the calls that replace a bundle file. Tests replace
// them to make a call fail.
type fileOps struct {
	createTemp func(dir, pattern string) (*os.File, error)
	rename     func(oldpath, newpath string) error
}

var (
	// Marks an error of [replaceFile] that comes from the creation of
	// the temporary file, before the bundle changes.
	errTempFile = errors.New("creating temp file")

	// The calls of package os.
	osFileOps = fileOps{createTemp: os.CreateTemp, rename: os.Rename}

	// ErrNoRoots means that a CA bundle does not hold a certificate
	// other than the CA of terrarium. Envoy refuses roots without a
	// certificate, so [ExportRoots] returns ErrNoRoots instead of
	// writing such roots.
	ErrNoRoots = errors.New("CA bundle does not hold a certificate other than the terrarium CA")
)

// FindCABundle returns the path to the system CA certificate bundle.
// Checks SSL_CERT_FILE and NIX_SSL_CERT_FILE env vars first, then
// well-known filesystem paths covering Linux and macOS/BSD.
//
// FindCABundle skips a candidate that is the same file as a path in
// exclude. Callers pass the files that they write from the MITM CA.
// Terrarium then never trusts its own CA for upstream servers, even
// when SSL_CERT_FILE points at one of those files.
//
// Container mode and VM mode install the MITM CA in the bundle itself,
// with [InstallToBundle]. They verify upstream servers against the
// copy of the bundle that [ExportRoots] writes.
func FindCABundle(exclude ...string) string {
	candidates := []string{
		os.Getenv("SSL_CERT_FILE"),
		os.Getenv("NIX_SSL_CERT_FILE"),
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/ssl/certs/ca-bundle.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/cert.pem",
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}

		info, err := os.Stat(c) //nolint:gosec // G703: paths are hardcoded candidates.
		if err != nil {
			continue
		}

		if sameFileAsAny(info, exclude) {
			//nolint:gosec // G706: path from env or hardcoded candidates.
			slog.Warn("skipping CA bundle that terrarium writes",
				slog.String("path", c),
			)

			continue
		}

		return c
	}

	return ""
}

// sameFileAsAny reports whether info describes the same file as one of
// paths. It ignores empty and missing paths.
func sameFileAsAny(info os.FileInfo, paths []string) bool {
	for _, p := range paths {
		if p == "" {
			continue
		}

		other, err := os.Stat(p) //nolint:gosec // G703: path from caller.
		if err == nil && os.SameFile(info, other) {
			return true
		}
	}

	return false
}

// InstallToBundle installs the CA certificate in the system CA bundle
// and points SSL_CERT_FILE at that bundle. It serves systems without
// update-ca-certificates, such as NixOS. On NixOS, the bundle is a
// symlink into the read-only Nix store, and SSL_CERT_FILE can name that
// symlink.
//
// InstallToBundle writes the certificate at the end of the bundle,
// between two comment lines that mark the section of terrarium. It
// first removes the section that an earlier call wrote and every other
// copy of the certificate. The bundle therefore holds the certificate
// one time after every call. It also does not hold the certificate of
// another CA that an earlier call installed. InstallToBundle does not
// remove the certificate of another CA outside that section. A call
// that does not change the content of the bundle does not write the
// bundle.
//
// InstallToBundle replaces the bundle with a rename, so a reader never
// finds a partial bundle. The new file has mode 0o644 when it replaces
// a symlink, and the mode of the replaced file otherwise. A bind mount
// that covers a regular bundle file, such as a CA bundle that a
// container runtime mounts from the host, refuses the rename with
// EBUSY. A directory that the caller cannot write, such as one on a
// read-only root file system, refuses the temporary file with EROFS,
// EACCES, or EPERM. In both cases, InstallToBundle writes the new
// content into the regular bundle file in place. A reader can then
// find a partial bundle during that write.
//
// InstallToBundle returns an error that wraps [ErrInvalidCA] when the
// file at caCertPath does not hold a certificate.
func InstallToBundle(caCertPath string) error {
	der, err := readCertificate(caCertPath)
	if err != nil {
		return err
	}

	// Collect candidate bundle paths: SSL_CERT_FILE first (what TLS
	// clients actually use), then well-known system paths.
	var candidates []string

	if env := os.Getenv("SSL_CERT_FILE"); env != "" {
		candidates = append(candidates, env)
	}

	if env := os.Getenv("NIX_SSL_CERT_FILE"); env != "" {
		candidates = append(candidates, env)
	}

	candidates = append(candidates,
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/ssl/certs/ca-bundle.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
	)

	// Deduplicate while preserving order.
	seen := make(map[string]bool)

	var bundles []string

	for _, c := range candidates {
		if c != "" && !seen[c] {
			seen[c] = true
			bundles = append(bundles, c)
		}
	}

	for _, bundle := range bundles {
		_, statErr := os.Stat(bundle) //nolint:gosec // G703: paths from hardcoded candidates.
		if statErr != nil {
			continue
		}

		err := installInBundle(bundle, der, osFileOps)
		if err != nil {
			slog.Warn("installing CA in bundle", //nolint:gosec // G706: bundle path from hardcoded candidates.
				slog.String("bundle", bundle),
				slog.Any("err", err),
			)

			continue
		}

		// Point SSL_CERT_FILE to the writable bundle so child
		// processes (running as uid 1000) pick it up.
		envErr := os.Setenv("SSL_CERT_FILE", bundle)
		if envErr != nil {
			slog.Debug("setting SSL_CERT_FILE", slog.Any("err", envErr))
		}

		return nil
	}

	return fmt.Errorf("no system CA bundle found")
}

// ExportRoots writes the content of the CA bundle at bundlePath to dst,
// without the CA of terrarium. Envoy verifies upstream servers against
// dst in container mode and in VM mode. In those modes,
// [InstallToBundle] writes the CA certificate into the bundle, and the
// workload can read the keys of the leaves that the CA signed. Envoy
// therefore must not trust the CA for an upstream server.
//
// ExportRoots leaves out each section that [InstallToBundle] wrote,
// whichever CA certificate the section holds. It also leaves out every
// other copy of the certificate at caCertPath. It leaves out only the
// sections when caCertPath does not name a file, or names a file that
// does not hold a certificate. [InstallToBundle] does not install such
// a file. ExportRoots keeps every other byte of the bundle, including
// the certificate of another CA outside a section.
//
// ExportRoots returns [ErrNoRoots], and leaves dst as it was, when the
// copy does not hold a certificate.
//
// ExportRoots replaces dst with a rename, so a reader never finds a
// partial file. The new file has mode 0o644.
func ExportRoots(bundlePath, caCertPath, dst string) error {
	roots, err := os.ReadFile(bundlePath) //nolint:gosec // G304: path from caller.
	if err != nil {
		return fmt.Errorf("reading CA bundle: %w", err)
	}

	roots = withoutSection(roots)

	der, err := readCertificate(caCertPath)

	switch {
	case err == nil:
		roots = withoutCertificate(roots, der)

	case errors.Is(err, fs.ErrNotExist), errors.Is(err, ErrInvalidCA):
		// [InstallToBundle] does not install such a file, so the
		// bundle does not hold a copy of its content.

	default:
		return err
	}

	if !holdsCertificate(roots) {
		return ErrNoRoots
	}

	return replaceFile(dst, roots, 0o644, keepOwner, osFileOps)
}

// holdsCertificate reports whether bundle holds a PEM block of a
// certificate. A block of another type, such as a key, does not count.
func holdsCertificate(bundle []byte) bool {
	rest := bundle

	for {
		block, after := pem.Decode(rest)
		if block == nil {
			return false
		}

		if block.Type == certificateBlock {
			return true
		}

		rest = after
	}
}

// readCertificate returns the DER of the first PEM block in the file
// at path. It returns an error that wraps [ErrInvalidCA] when that
// block is not a certificate or the file does not hold a PEM block.
func readCertificate(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: path from caller.
	if err != nil {
		return nil, fmt.Errorf("reading CA cert: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil || block.Type != certificateBlock {
		return nil, fmt.Errorf("%w: %s holds no certificate", ErrInvalidCA, path)
	}

	return block.Bytes, nil
}

// installInBundle makes the bundle file hold the certificate der one
// time, in the section of terrarium. It replaces the file only when
// the content changes. The new file also replaces a symlink, such as
// one into the read-only Nix store. The calls of ops create the new
// file next to the bundle and move it over the bundle. When the bundle
// is a regular file and [canWriteInPlace] accepts the error of that
// replacement, installInBundle writes the content in place.
func installInBundle(bundle string, der []byte, ops fileOps) error {
	fi, err := os.Lstat(bundle) //nolint:gosec // G703: path from caller.
	if err != nil {
		return fmt.Errorf("stat %s: %w", bundle, err)
	}

	existing, err := os.ReadFile(bundle) //nolint:gosec // G703: path from caller.
	if err != nil {
		return fmt.Errorf("reading %s: %w", bundle, err)
	}

	updated := bundleWithCA(existing, der)
	if bytes.Equal(existing, updated) {
		return nil
	}

	if !fi.Mode().IsRegular() {
		return replaceFile(bundle, updated, 0o644, keepOwner, ops)
	}

	err = replaceFile(bundle, updated, fi.Mode().Perm(), keepOwner, ops)
	if canWriteInPlace(err) {
		slog.Debug("writing CA bundle in place", //nolint:gosec // G706: bundle path from hardcoded candidates.
			slog.String("bundle", bundle),
			slog.Any("err", err),
		)

		return writeInPlace(bundle, updated)
	}

	return err
}

// canWriteInPlace reports whether err of [replaceFile] leaves a write
// into the bundle file as the only way to change the bundle. A bind
// mount that covers the bundle refuses the rename with EBUSY. A
// directory that the caller cannot write refuses the temporary file
// with EROFS, EACCES, or EPERM. A writable bundle file can sit in such
// a directory, such as a file that a container runtime mounts into a
// read-only root file system.
func canWriteInPlace(err error) bool {
	if errors.Is(err, syscall.EBUSY) {
		return true
	}

	return errors.Is(err, errTempFile) &&
		(errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM))
}

// bundleWithCA returns the content of bundle with the certificate der
// as its only terrarium CA. The result holds every other byte of
// bundle up to its trailing white space, and then the section of
// terrarium with the certificate.
func bundleWithCA(bundle, der []byte) []byte {
	updated := withoutCertificate(withoutSection(bundle), der)

	updated = bytes.TrimRight(updated, " \t\r\n")
	if len(updated) > 0 {
		updated = append(updated, '\n')
	}

	updated = append(updated, bundleSectionBegin+"\n"...)
	updated = append(updated, pem.EncodeToMemory(&pem.Block{Type: certificateBlock, Bytes: der})...)
	updated = append(updated, bundleSectionEnd+"\n"...)

	return updated
}

// withoutSection returns bundle without each section of terrarium. A
// section runs from a [bundleSectionBegin] line to the next
// [bundleSectionEnd] line and does not hold another begin line. The
// result therefore keeps a begin line that does not have an end line,
// also after a later call wrote a section behind it.
func withoutSection(bundle []byte) []byte {
	kept := make([]byte, 0, len(bundle))

	// The lines from the last begin line that does not have an end
	// line yet.
	var section []byte

	for line := range bytes.Lines(bundle) {
		text := string(bytes.TrimRight(line, "\r\n"))

		switch {
		case text == bundleSectionBegin:
			kept = append(kept, section...)
			section = append(section[:0], line...)

		case len(section) > 0 && text == bundleSectionEnd:
			section = section[:0]

		case len(section) > 0:
			section = append(section, line...)

		default:
			kept = append(kept, line...)
		}
	}

	return append(kept, section...)
}

// withoutCertificate returns bundle without each PEM block that holds
// the certificate der. It keeps every other byte of bundle.
func withoutCertificate(bundle, der []byte) []byte {
	kept := make([]byte, 0, len(bundle))
	rest := bundle

	for {
		block, after := pem.Decode(rest)
		if block == nil {
			return append(kept, rest...)
		}

		// The text before the block, and then the block.
		decoded := rest[:len(rest)-len(after)]

		// A block without headers holds only its two marker lines and
		// base64 text, so its begin line is the last one in decoded.
		if block.Type == certificateBlock && len(block.Headers) == 0 && bytes.Equal(block.Bytes, der) {
			decoded = decoded[:bytes.LastIndex(decoded, []byte("-----BEGIN "))]
		}

		kept = append(kept, decoded...)
		rest = after
	}
}

// replaceFile writes data to a temporary file next to path with the
// mode perm, then moves it over path. The calls of ops create the
// temporary file and move it. An error from the creation of the
// temporary file wraps [errTempFile]. The rename replaces a symlink at
// path and leaves the target of the symlink in place. The temporary
// file reaches the disk before the rename, so a crash leaves path with
// its old content or with data.
//
// The user with the ID owner owns the new file. With [keepOwner], the
// user of the calling process owns it. The owner changes before the
// rename, so path names the new file only after that user owns it.
func replaceFile(path string, data []byte, perm os.FileMode, owner int, ops fileOps) error {
	f, err := ops.createTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("%w: %w", errTempFile, err)
	}

	tmp := f.Name()

	_, err = f.Write(data)
	if err == nil {
		// CreateTemp creates the file with mode 0o600.
		err = f.Chmod(perm)
	}

	// The mode changes first. A process with the right to change the
	// owner of a file does not always have the right to change the
	// mode of a file that another user owns.
	if err == nil && owner != keepOwner {
		err = f.Chown(owner, -1)
	}

	if err == nil {
		err = f.Sync()
	}

	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}

	if err == nil {
		err = ops.rename(tmp, path)
	}

	if err != nil {
		removeErr := os.Remove(tmp) //nolint:gosec // G703: path from CreateTemp.
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			slog.Debug("removing temp file",
				slog.String("path", tmp),
				slog.Any("err", removeErr),
			)
		}

		return fmt.Errorf("writing %s: %w", path, err)
	}

	return nil
}

// writeInPlace writes data into the existing file at path and cuts the
// file to the length of data. It does not truncate the file before the
// write, so a write that fails partway does not leave an empty file.
func writeInPlace(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0) //nolint:gosec // G304: path from caller.
	if err != nil {
		return fmt.Errorf("opening %s: %w", path, err)
	}

	_, err = f.Write(data)
	if err == nil {
		err = f.Truncate(int64(len(data)))
	}

	if err == nil {
		err = f.Sync()
	}

	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}

	if err != nil {
		return fmt.Errorf("writing %s in place: %w", path, err)
	}

	return nil
}
