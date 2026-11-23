package re2

// Release names the release of RE2 that the package ports. Envoy names
// the release of RE2 that it builds with in the re2 entry of its
// MODULE.bazel. The envoy workflow fails when the Envoy version of a pin
// of the repository names another release there. Before you change
// Release, port the changes that RE2 made to the code of each step of
// [ProgramSize] between the two releases.
const Release = "2025-11-05"
