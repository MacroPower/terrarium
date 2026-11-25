// Package re2 computes the size of the program that the RE2 library
// compiles for a regular expression of an Envoy bootstrap. It also
// builds an automaton for the texts that such a regular expression
// matches.
//
// Envoy compiles each regular expression with RE2 in Latin-1 mode, in
// which each byte of the pattern is one character. Envoy does not start
// when the program of a regular expression holds more instructions
// than its runtime value re2.max_program_size.error_level. It also does
// not start when RE2 rejects a pattern. RE2 rejects a pattern that it
// does not parse, and a pattern whose program needs more instructions
// than the memory budget of RE2 holds. The size is not a function of
// the length of the pattern. A counted repetition copies its operand,
// and RE2 copies parts of a loop when it flattens the program.
//
// The package takes the same steps as the release of RE2 that [Release]
// names, which Envoy 1.40 uses. It parses the pattern and removes a
// literal prefix that follows a leading "^". It simplifies the result,
// compiles it to instructions within the memory budget of RE2, and
// removes the no-op instructions. Then it flattens the program into
// lists of instructions. Each step ports the code of RE2 for the
// options of Envoy. [ProgramSize] therefore rejects each pattern that RE2 rejects.
// For each other pattern, it returns the size that RE2 reports to
// Envoy, unless flattening the program takes more than 20 million
// steps. RE2 does not limit those steps.
//
// [NewAutomaton] parses and simplifies a pattern with the same steps,
// and then it builds an [Automaton] for the texts that the pattern
// matches in full. The automaton reads bytes, because RE2 compares the
// bytes of a text in Latin-1 mode. A pattern with a character outside
// ASCII therefore matches other texts than the same pattern in the
// regexp package of Go, which compares UTF-8 characters. To find
// whether two patterns of an Envoy bootstrap match a common text, walk
// the states of their automatons together.
package re2
