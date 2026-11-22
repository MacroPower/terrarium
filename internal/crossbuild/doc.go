// Package crossbuild holds the tests of the go:cross-build task in
// .taskfiles/go/Taskfile.yaml, and it has no code outside its tests. The
// task builds every package of the root module for each system of
// CROSS_GOOS. The tests check that task lint runs the task. They also
// check that CROSS_GOOS holds a system for each set of files that the
// build constraints of the root module tell apart.
package crossbuild
