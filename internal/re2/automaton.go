package re2

import (
	"slices"
	"strings"
)

// ByteSet is a set of bytes. The zero value is the empty set.
type ByteSet [4]uint64

// Contains reports whether the set holds b.
func (s ByteSet) Contains(b byte) bool {
	return s[b>>6]&(1<<(b&63)) != 0
}

// Intersects reports whether one byte is in both sets.
func (s ByteSet) Intersects(other ByteSet) bool {
	for i := range s {
		if s[i]&other[i] != 0 {
			return true
		}
	}

	return false
}

// single returns the byte of a set that holds one byte. It reports
// false for every other set.
func (s ByteSet) single() (byte, bool) {
	var (
		found byte
		n     int
	)

	for b := byte(0); ; b++ {
		if s.Contains(b) {
			found = b
			n++
		}

		if b == maxLatin1 {
			break
		}
	}

	return found, n == 1
}

// StateOp is the kind of a [State].
type StateOp uint8

const (
	// StateFail is the kind of a state that does not accept any text.
	StateFail StateOp = iota
	// StateAlt is the kind of a state that continues at the state Out
	// and at the state Alt without a byte.
	StateAlt
	// StateBytes is the kind of a state that reads one byte of Bytes
	// and continues at the state Out.
	StateBytes
	// StateMatch is the kind of a state that accepts the end of the
	// text.
	StateMatch
)

// State is one state of an [Automaton]. Out and Alt hold indexes of
// states of that automaton, and Op tells which fields the state uses.
type State struct {
	Bytes ByteSet
	Out   int
	Alt   int
	Op    StateOp
}

const (
	// FailState is the index of the state of each automaton that does
	// not accept any text.
	failState = 0
	// MatchState is the index of the state of each automaton that
	// accepts the end of the text.
	matchState = 1
)

// Automaton is a finite automaton for the texts that a regular
// expression matches in full in Envoy. Create instances with
// [NewAutomaton].
//
// The automaton reads a text one byte at a time, as RE2 does in
// Latin-1 mode. A character outside ASCII in the pattern is therefore
// one character for each byte of its UTF-8 form. The pattern "[é]"
// matches the byte 0xC3 and the byte 0xA9, and it does not match the
// two bytes of the text "é". In "é+", the operator repeats only the
// byte 0xA9. A flag for case folds only the ASCII letters.
//
// A text matches when a walk from the state [Automaton.Start] reads
// every byte of the text and ends in a [StateMatch] state. The
// automaton treats every empty-width assertion, such as "^", "$", and
// `\b`, as passed. It therefore accepts each text that the pattern
// matches in full, and it can accept a text that fails an assertion.
type Automaton struct {
	prefix   string
	states   []State
	start    int
	complete bool
}

// NewAutomaton creates a new [Automaton] for pattern, which it parses
// in Latin-1 mode with the options of Envoy.
//
// The error wraps [ErrSyntax] when RE2 does not parse pattern. It wraps
// [ErrTooLarge] when the automaton needs more states than the memory
// budget of RE2 holds instructions. RE2 compiles one instruction or
// more for each state, so each pattern that [ProgramSize] accepts has
// an automaton.
func NewAutomaton(pattern string) (*Automaton, error) {
	re, err := parse(pattern)
	if err != nil {
		return nil, err
	}

	b := &automatonBuilder{states: []State{{Op: StateFail}, {Op: StateMatch}}}

	start := b.emit(simplifyRegexp(re), matchState)
	if b.failed {
		return nil, errOverBudget
	}

	a := &Automaton{states: b.states, start: start}
	a.prefix, a.complete = a.literalPrefix()

	return a, nil
}

// Len returns the number of states of the automaton. Each state has an
// index that is less than that number.
func (a *Automaton) Len() int {
	return len(a.states)
}

// Start returns the index of the state at which each walk starts.
func (a *Automaton) Start() int {
	return a.start
}

// State returns the state at the index i.
func (a *Automaton) State(i int) State {
	return a.states[i]
}

// Prefix returns the bytes with which every text of the automaton
// starts. The second result reports whether the automaton accepts only
// the text of those bytes. The prefix ends before the first byte that
// the pattern does not fix, such as a letter of a pattern that ignores
// case.
func (a *Automaton) Prefix() (string, bool) {
	return a.prefix, a.complete
}

// literalPrefix computes the results of [Automaton.Prefix]. A state
// that reads one fixed byte has one next state, so the walk ends at
// the first state of another kind.
func (a *Automaton) literalPrefix() (string, bool) {
	var b strings.Builder

	i := a.start

	for a.states[i].Op == StateBytes {
		c, ok := a.states[i].Bytes.single()
		if !ok {
			break
		}

		b.WriteByte(c)

		i = a.states[i].Out
	}

	return b.String(), a.states[i].Op == StateMatch
}

// automatonBuilder builds the states of an [Automaton] from a
// simplified regular expression. It fails when it needs more than
// [maxInst] states, or when it visits more than [maxVisits] nodes.
// The compiler of RE2 has the same two limits.
type automatonBuilder struct {
	states []State
	visits int
	failed bool
}

// add appends s to the states and returns its index. It returns the
// index of the fail state after the builder failed.
func (b *automatonBuilder) add(s State) int {
	if b.failed || len(b.states) >= maxInst {
		b.failed = true

		return failState
	}

	b.states = append(b.states, s)

	return len(b.states) - 1
}

// bytes returns a state that reads one byte of set and continues at
// next.
func (b *automatonBuilder) bytes(set ByteSet, next int) int {
	if set == (ByteSet{}) || next == failState {
		return failState
	}

	return b.add(State{Op: StateBytes, Bytes: set, Out: next})
}

// alt returns a state that continues at x and at y.
func (b *automatonBuilder) alt(x, y int) int {
	switch {
	case x == y, y == failState:
		return x
	case x == failState:
		return y
	default:
		return b.add(State{Op: StateAlt, Out: x, Alt: y})
	}
}

// loop builds the states of one or more repetitions of sub before the
// texts of the state next. It returns the first state of sub, and the
// state after sub, which continues at sub and at next.
//
// The first result is the fail state when sub does not match any text.
// The two results are the same state when sub matches only the empty
// text. In both cases, the state after sub keeps its zero value, so
// the caller must not continue at it.
func (b *automatonBuilder) loop(sub *regexp, next int) (int, int) {
	again := b.add(State{Op: StateAlt})

	body := b.emit(sub, again)
	if b.failed || body == failState || body == again {
		return body, again
	}

	b.states[again].Out = body
	b.states[again].Alt = next

	return body, again
}

// emit returns the first state for the texts that re matches before
// the texts of the state next. The node re must come from
// [simplifyRegexp], which expands each counted repetition.
//
//nolint:gocyclo,cyclop // One case for each operator of a regular expression.
func (b *automatonBuilder) emit(re *regexp, next int) int {
	b.visits++
	if b.visits > maxVisits {
		b.failed = true
	}

	// The fail state does not accept any text, and neither do the
	// states of re before it.
	if b.failed || next == failState {
		return failState
	}

	switch re.op {
	case opEmptyMatch, opBeginLine, opEndLine, opBeginText, opEndText, opWordBoundary, opNoWordBoundary:
		return next

	case opLiteral:
		return b.bytes(literalBytes(re.rune, re.flags), next)

	case opLiteralString:
		for _, r := range slices.Backward(re.runes) {
			next = b.bytes(literalBytes(r, re.flags), next)
		}

		return next

	case opAnyChar, opAnyByte:
		var all charClass

		all.negate()

		return b.bytes(ByteSet(all), next)

	case opCharClass:
		return b.bytes(ByteSet(*re.cc), next)

	case opCapture:
		return b.emit(re.sub[0], next)

	case opConcat:
		for _, sub := range slices.Backward(re.sub) {
			next = b.emit(sub, next)
		}

		return next

	case opAlternate:
		first := failState
		for _, sub := range slices.Backward(re.sub) {
			first = b.alt(b.emit(sub, next), first)
		}

		return first

	case opQuest:
		return b.alt(b.emit(re.sub[0], next), next)

	case opStar:
		// The repetitions of an operand without a text, or with only
		// the empty text, match only the empty text.
		body, again := b.loop(re.sub[0], next)
		if body == failState || body == again {
			return next
		}

		return again

	case opPlus:
		body, again := b.loop(re.sub[0], next)
		if body == again {
			return next
		}

		return body

	default:
		// The node is opNoMatch.
		return failState
	}
}

// literalBytes returns the bytes that the literal r of a node with
// flags matches, like Prog::Inst::Matches of RE2. An instruction that
// folds case compares the lower case form of each ASCII letter of the
// text with r. An upper case letter r with the flag therefore has no
// byte, and the parser does not build such a literal.
func literalBytes(r rune, flags parseFlags) ByteSet {
	var cc charClass

	cc.addRange(r, r)

	if flags&foldCase == 0 {
		return ByteSet(cc)
	}

	switch {
	case 'a' <= r && r <= 'z':
		cc.addRange(r-'a'+'A', r-'a'+'A')
	case 'A' <= r && r <= 'Z':
		return ByteSet{}
	}

	return ByteSet(cc)
}
