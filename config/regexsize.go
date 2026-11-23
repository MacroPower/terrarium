package config

// MaxRegexProgramSize is the largest RE2 program size that Envoy
// accepts for one regular expression of the bootstrap. Envoy compiles
// each regular expression to an RE2 program, and it does not start
// when a program holds more instructions than its runtime value
// re2.max_program_size.error_level. The default of that runtime value
// is 100, which a literal path of 97 characters exceeds. The bootstrap
// sets the runtime value to this constant. Validation computes the
// program size of each pattern of an HTTP rule the way RE2 computes it
// in Envoy. It rejects each pattern whose program is larger.
const MaxRegexProgramSize = 10000
