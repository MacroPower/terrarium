// Package certs generates MITM certificates for L7-restricted egress rules
// and manages the system CA trust bundle.
//
// When an egress rule constrains HTTP paths or methods, Envoy must terminate
// TLS to inspect the request. This package creates the certificate chain
// that makes that possible: an ECDSA P-256 CA and per-domain leaf
// certificates signed by that CA. Only domains with L7 restrictions
// receive leaf certs, and unrestricted domains pass through without MITM.
//
// Terrarium calls [LoadOrGenerateCA] and then [GenerateLeaves] in
// every mode. [LoadOrGenerateCA] reuses a stored CA, because clients
// keep the CA in their trust stores. Such clients include the tools on
// the host of a proxy and the container images that hold the CA of a
// daemon. [GenerateLeaves] creates new leaves on every call.
//
// Only the owner of a key file can read it. The user of the calling
// process owns the CA key file, because only terrarium signs leaves.
// Envoy reads the leaf keys to terminate TLS. Container mode and VM
// mode run Envoy as a user of its own. So they make that user the owner
// of the leaf key files with [WithKeyOwner]. The workload of container
// mode runs as a third user and cannot read a key.
//
// To make the CA trusted inside the container, [InstallToBundle] finds
// the system CA bundle through SSL_CERT_FILE, NIX_SSL_CERT_FILE, and
// well-known paths. It writes the CA certificate at the end of the
// bundle, in a section that two comment lines mark. Container mode and
// VM mode call it on every start, and a daemon calls it on every reload
// that has a CA. Each call replaces the section, so the bundle holds
// the CA certificate one time. A replaced CA certificate leaves the
// bundle when an earlier call wrote it in the section. A certificate
// that terrarium v0.7.0 or earlier appended without the section stays.
// On systems where the bundle is a symlink to a read-only file, such as
// NixOS, the call replaces the symlink with a writable file.
//
// The bundle then holds the CA, so Envoy must not verify upstream
// servers against it. A party that holds the key of a leaf can
// otherwise impersonate a server to Envoy. [ExportRoots] writes a copy
// of the bundle without the CA. The Envoy of container mode and of VM
// mode verifies upstream servers against that copy. Proxy mode does
// not write into the system bundle. It passes the files that it writes
// from the CA to [FindCABundle], which skips them.
package certs
