package re2

import (
	"errors"
	"fmt"
)

var (
	// ErrTooLarge marks a pattern whose program is too large. RE2 does
	// not compile a pattern whose program needs more instructions than
	// its memory budget holds, and [ProgramSize] stops at the same
	// limit. ProgramSize also stops when flattening the program takes
	// more than 20 million steps, a limit that RE2 does not have.
	// [NewAutomaton] stops when the automaton needs more states than
	// the memory budget holds instructions.
	ErrTooLarge = errors.New("program too large")

	// ErrOverBudget is the error of a pattern that RE2 does not compile.
	errOverBudget = fmt.Errorf("%w for the memory budget of RE2", ErrTooLarge)

	// ErrTooManySteps is the error of a program that takes more than
	// [maxSteps] steps to flatten.
	errTooManySteps = fmt.Errorf("%w to flatten in %d steps", ErrTooLarge, maxSteps)
)

const (
	// MaxMem is the memory budget of RE2 for one regular expression,
	// which is RE2::Options::kDefaultMaxMem. Envoy keeps the default.
	maxMem = 8 << 20

	// ProgSize is sizeof(Prog) of RE2 on a 64-bit system, and instSize
	// is sizeof(Prog::Inst).
	progSize = 432
	instSize = 8

	// MaxInst is the largest number of instructions that the compiler
	// allocates, like max_ninst_ of the Compiler class of RE2. RE2 gives
	// two thirds of the memory budget to the program that matches
	// forward, and the Prog object takes part of that share. The
	// compiler counts the no-op instructions too, which RE2 removes
	// before it reports the size. RE2 2025-11-05 in Envoy 1.40.2
	// compiles a pattern with 698996 instructions and fails on a
	// pattern with one more.
	maxInst = (maxMem*2/3 - progSize) / instSize

	// MaxVisits is the largest number of nodes that the compiler
	// visits. RE2 visits at most twice [maxInst] nodes.
	maxVisits = 2 * maxInst

	// MaxSteps is the largest number of steps of the walks over the
	// program when it flattens the program. RE2 does not limit them. In
	// random patterns, the walks took fewer than three steps for each
	// instruction that the compiler allocated or that the flattened
	// program holds. At that rate, a program within [maxInst] whose
	// flattened size is at most 10000 takes about 2.1 million steps.
	maxSteps = 20000000
)

// ProgramSize returns the number of instructions of the program that
// RE2 compiles for pattern in Latin-1 mode with the options of Envoy.
// Envoy compares that number with its runtime value
// re2.max_program_size.error_level.
//
// The error wraps [ErrSyntax] when RE2 does not parse pattern. Its
// message then ends with the message that RE2 gives and that Envoy
// reports for pattern. The error wraps [ErrTooLarge] when RE2 does not
// compile pattern within its memory budget, and when flattening the
// program takes more than 20 million steps.
func ProgramSize(pattern string) (int, error) {
	re, err := parse(pattern)
	if err != nil {
		return 0, err
	}

	// RE2 matches a literal prefix after a leading "^" with a string
	// comparison, so the program leaves it out.
	if suffix, ok := requiredPrefix(re); ok {
		re = suffix
	}

	p, err := compileProgram(re)
	if err != nil {
		return 0, err
	}

	p.optimize()

	return p.flatten()
}

// requiredPrefix returns re without the anchors and the literal string
// at its start when re starts with "^" and a literal, like
// Regexp::RequiredPrefix.
func requiredPrefix(re *regexp) (*regexp, bool) {
	if re.op != opConcat {
		return nil, false
	}

	i := 0
	for i < len(re.sub) && re.sub[i].op == opBeginText {
		i++
	}

	if i == 0 || i >= len(re.sub) {
		return nil, false
	}

	if lit := re.sub[i].op; lit != opLiteral && lit != opLiteralString {
		return nil, false
	}

	i++

	if i < len(re.sub) {
		return concat(re.sub[i:], re.flags), true
	}

	return newRegexp(opEmptyMatch, re.flags), true
}
