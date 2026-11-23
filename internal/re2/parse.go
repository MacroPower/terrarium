package re2

import (
	"errors"
	"fmt"
	"unicode"
)

var (
	// ErrSyntax marks the error of a pattern that RE2 does not parse in
	// Latin-1 mode with the options of Envoy.
	ErrSyntax = errors.New("RE2 does not parse the regex")

	// Each of these errors names the RegexpStatusCode of RE2 that a
	// syntax error carries. Its message is the text of the code in
	// RegexpStatus::CodeText.
	errBadEscape       = errors.New("invalid escape sequence")
	errBadCharRange    = errors.New("invalid character class range")
	errMissingBracket  = errors.New("missing ]")
	errMissingParen    = errors.New("missing )")
	errUnexpectedParen = errors.New("unexpected )")
	errTrailingSlash   = errors.New("trailing \\")
	errRepeatArgument  = errors.New("no argument for repetition operator")
	errRepeatSize      = errors.New("invalid repetition size")
	errRepeatOp        = errors.New("bad repetition operator")
	errBadPerlOp       = errors.New("invalid perl operator")
	errBadUTF8         = errors.New("invalid UTF-8")
	errBadNamedCapture = errors.New("invalid named capture group")
)

// syntaxError returns the error of a pattern that RE2 does not parse.
// Arg is the part of the pattern that the error names. The message
// after the text of [ErrSyntax] is the one that RegexpStatus::Text
// gives, and Envoy reports that message when RE2 rejects a pattern.
//
// RE2 converts the pattern from Latin-1 to UTF-8 before it parses it,
// and most errors name a part of the converted pattern. The parser
// holds one rune for each byte of the pattern, so the conversion of
// those runes to a string gives that part. The errors of unbalanced
// parentheses name the pattern as Envoy passed it.
func syntaxError(code error, arg string) error {
	if arg == "" {
		return fmt.Errorf("%w: %w", ErrSyntax, code)
	}

	return fmt.Errorf("%w: %w: %s", ErrSyntax, code, arg)
}

// parser holds the state of a parse, like Regexp::ParseState. The
// stack holds the regular expressions and the markers that the parser
// has not yet combined. Its last element is the top of the stack.
type parser struct {
	// The field whole holds the pattern, which the errors of
	// unbalanced parentheses name.
	whole string
	stack []*regexp
	ncap  int
	flags parseFlags
}

// parse parses pattern like Regexp::Parse with the flags of Envoy. It
// reads each byte of pattern as one Latin-1 character.
//
//nolint:gocognit,gocyclo,cyclop,funlen // A port of the parse loop of RE2.
func parse(pattern string) (*regexp, error) {
	t := make([]rune, len(pattern))
	for i := range len(pattern) {
		t[i] = rune(pattern[i])
	}

	p := &parser{whole: pattern, flags: envoyFlags}

	var err error

	lastUnary := []rune(nil)

	for len(t) > 0 {
		var isUnary []rune

		switch t[0] {
		default:
			p.pushLiteral(t[0])

			t = t[1:]

		case '(':
			// "(?" introduces a Perl flag group.
			if p.flags&perlX != 0 && len(t) >= 2 && t[1] == '?' {
				t, err = p.parsePerlFlags(t)
				if err != nil {
					return nil, err
				}

				break
			}

			p.doLeftParen(nil)

			t = t[1:]

		case '|':
			p.doVerticalBar()

			t = t[1:]

		case ')':
			err = p.doRightParen()
			if err != nil {
				return nil, err
			}

			t = t[1:]

		case '^':
			p.pushCaret()

			t = t[1:]

		case '$':
			p.pushDollar()

			t = t[1:]

		case '.':
			p.pushDot()

			t = t[1:]

		case '[':
			var re *regexp

			re, t, err = p.parseCharClass(t)
			if err != nil {
				return nil, err
			}

			p.pushRegexp(re)

		case '*', '+', '?':
			o := opStar

			switch t[0] {
			case '+':
				o = opPlus
			case '?':
				o = opQuest
			}

			opstr := t
			t = t[1:]
			nongreedy := false

			if p.flags&perlX != 0 {
				if len(t) > 0 && t[0] == '?' {
					nongreedy = true
					t = t[1:]
				}

				if lastUnary != nil {
					return nil, syntaxError(errRepeatOp, string(lastUnary[:len(lastUnary)-len(t)]))
				}
			}

			// The error of a stacked repetition names both operators.
			isUnary = opstr
			opstr = opstr[:len(opstr)-len(t)]

			err = p.pushRepeatOp(o, opstr, nongreedy)
			if err != nil {
				return nil, err
			}

		case '{':
			lo, hi, rest, ok := maybeParseRepetition(t)
			if !ok {
				p.pushLiteral('{')

				t = t[1:]

				break
			}

			opstr := t
			t = rest
			nongreedy := false

			if p.flags&perlX != 0 {
				if len(t) > 0 && t[0] == '?' {
					nongreedy = true
					t = t[1:]
				}

				if lastUnary != nil {
					return nil, syntaxError(errRepeatOp, string(lastUnary[:len(lastUnary)-len(t)]))
				}
			}

			isUnary = opstr
			opstr = opstr[:len(opstr)-len(t)]

			err = p.pushRepetition(lo, hi, opstr, nongreedy)
			if err != nil {
				return nil, err
			}

		case '\\':
			t, err = p.parseBackslash(t)
			if err != nil {
				return nil, err
			}
		}

		lastUnary = isUnary
	}

	return p.doFinish()
}

// parseBackslash parses the escape sequence or the Perl sequence at
// the start of t and returns the rest of t.
func (p *parser) parseBackslash(t []rune) ([]rune, error) {
	// \b and \B: word boundary or not.
	if p.flags&perlB != 0 && len(t) >= 2 && (t[1] == 'b' || t[1] == 'B') {
		o := opNoWordBoundary
		if t[1] == 'b' {
			o = opWordBoundary
		}

		p.pushSimpleOp(o)

		return t[2:], nil
	}

	if p.flags&perlX != 0 && len(t) >= 2 {
		switch t[1] {
		case 'A':
			p.pushSimpleOp(opBeginText)

			return t[2:], nil

		case 'z':
			p.pushSimpleOp(opEndText)

			return t[2:], nil

		case 'C':
			p.pushSimpleOp(opAnyByte)

			return t[2:], nil

		case 'Q':
			// \Q ... \E: the ... Is always literals.
			t = t[2:]
			for len(t) > 0 {
				if len(t) >= 2 && t[0] == '\\' && t[1] == 'E' {
					return t[2:], nil
				}

				p.pushLiteral(t[0])

				t = t[1:]
			}

			return t, nil
		}
	}

	if len(t) >= 2 && (t[1] == 'p' || t[1] == 'P') {
		cc := new(charClass)

		rest, ok, err := parseUnicodeGroup(t, p.flags, cc)
		if err != nil {
			return nil, err
		}

		if ok {
			p.pushRegexp(newCharClass(cc, p.flags&^foldCase))

			return rest, nil
		}
	}

	if g, ok := perlGroups[string(t[:min(2, len(t))])]; ok && p.flags&perlClasses != 0 {
		cc := new(charClass)
		g.addTo(cc, p.flags)
		p.pushRegexp(newCharClass(cc, p.flags&^foldCase))

		return t[2:], nil
	}

	r, rest, err := parseEscape(t)
	if err != nil {
		return nil, err
	}

	p.pushLiteral(r)

	return rest, nil
}

func (p *parser) top() *regexp {
	if len(p.stack) == 0 {
		return nil
	}

	return p.stack[len(p.stack)-1]
}

func isMarker(o op) bool {
	return o >= opLeftParen
}

// pushRegexp pushes re onto the stack, like ParseState::PushRegexp. A
// parsed class of one character becomes a literal. So does a parsed
// class of an ASCII letter in both cases.
func (p *parser) pushRegexp(re *regexp) {
	p.maybeConcatString(-1, 0)

	if re.op == opCharClass && !re.merged {
		switch re.cc.size() {
		case 1:
			re = newLiteral(re.cc.first(), p.flags)
		case 2:
			r := re.cc.first()
			if 'A' <= r && r <= 'Z' && re.cc.contains(r+'a'-'A') {
				re = newLiteral(r+'a'-'A', p.flags|foldCase)
			}
		}
	}

	p.stack = append(p.stack, re)
}

// pushLiteral pushes the literal r, like ParseState::PushLiteral. In
// Latin-1 mode, only the ASCII letters fold case.
func (p *parser) pushLiteral(r rune) {
	if p.flags&foldCase != 0 && p.flags&latin1 != 0 &&
		('A' <= r && r <= 'Z' || 'a' <= r && r <= 'z') {
		cc := new(charClass)
		cc.addFoldedRangeLatin1(r, r)
		p.pushRegexp(newCharClass(cc, p.flags&^foldCase))

		return
	}

	if p.maybeConcatString(r, p.flags) {
		return
	}

	p.pushRegexp(newLiteral(r, p.flags))
}

func (p *parser) pushCaret() {
	if p.flags&oneLine != 0 {
		p.pushSimpleOp(opBeginText)

		return
	}

	p.pushSimpleOp(opBeginLine)
}

func (p *parser) pushDollar() {
	if p.flags&oneLine != 0 {
		// The flag records that the end of the text was a "$" and not
		// a "\z".
		saved := p.flags
		p.flags |= wasDollar
		p.pushSimpleOp(opEndText)

		p.flags = saved

		return
	}

	p.pushSimpleOp(opEndLine)
}

func (p *parser) pushDot() {
	if p.flags&dotNL != 0 {
		p.pushSimpleOp(opAnyChar)

		return
	}

	// Rewrite . Into [^\n].
	cc := new(charClass)
	cc.addRange(0, '\n'-1)
	cc.addRange('\n'+1, maxLatin1)
	p.pushRegexp(newCharClass(cc, p.flags&^foldCase))
}

func (p *parser) pushSimpleOp(o op) {
	p.pushRegexp(newRegexp(o, p.flags))
}

// pushRepeatOp applies the repetition o to the top of the stack, like
// ParseState::PushRepeatOp. A repetition of a repetition with the same
// flags squashes into one repetition.
func (p *parser) pushRepeatOp(o op, opstr []rune, nongreedy bool) error {
	top := p.top()
	if top == nil || isMarker(top.op) {
		return syntaxError(errRepeatArgument, string(opstr))
	}

	fl := p.flags
	if nongreedy {
		fl ^= nonGreedy
	}

	// Squash **, ++ and ??.
	if o == top.op && fl == top.flags {
		return nil
	}

	// Squash *+, *?, +*, +?, ?* and ?+. They all squash to *.
	if isRepeatOp(top.op) && fl == top.flags {
		top.op = opStar

		return nil
	}

	re := newRegexp(o, fl)
	re.sub = []*regexp{top}
	p.stack[len(p.stack)-1] = re

	return nil
}

// pushRepetition applies the counted repetition {lo,hi} to the top of
// the stack, like ParseState::PushRepetition.
func (p *parser) pushRepetition(lo, hi int, opstr []rune, nongreedy bool) error {
	if hi != -1 && hi < lo || lo > maxRepeat || hi > maxRepeat {
		return syntaxError(errRepeatSize, string(opstr))
	}

	top := p.top()
	if top == nil || isMarker(top.op) {
		return syntaxError(errRepeatArgument, string(opstr))
	}

	fl := p.flags
	if nongreedy {
		fl ^= nonGreedy
	}

	re := newRegexp(opRepeat, fl)
	re.min = lo
	re.max = hi
	re.sub = []*regexp{top}
	p.stack[len(p.stack)-1] = re

	if (lo >= 2 || hi >= 2) && repetitionBudget(re, maxRepeat) == 0 {
		return syntaxError(errRepeatSize, string(opstr))
	}

	return nil
}

// repetitionBudget divides budget by the count of each repetition on
// the path to each node of re, and returns the smallest result, like
// RepetitionWalker of RE2. A result of zero means that the nested
// repetitions copy their innermost operand more than budget times.
func repetitionBudget(re *regexp, budget int) int {
	if re.op == opRepeat {
		m := re.max
		if m < 0 {
			m = re.min
		}

		if m > 0 {
			budget /= m
		}
	}

	least := budget
	for _, sub := range re.sub {
		least = min(least, repetitionBudget(sub, budget))
	}

	return least
}

// doLeftParen pushes the marker of a capture group.
func (p *parser) doLeftParen(name *string) {
	p.ncap++
	re := newRegexp(opLeftParen, p.flags)
	re.cap = p.ncap
	re.name = name
	p.pushRegexp(re)
}

// doLeftParenNoCapture pushes the marker of a group that does not
// capture.
func (p *parser) doLeftParenNoCapture() {
	re := newRegexp(opLeftParen, p.flags)
	re.cap = -1
	p.pushRegexp(re)
}

// doVerticalBar finishes the alternative before a "|", like
// ParseState::DoVerticalBar. The parser keeps the finished
// alternatives below a vertical bar marker.
func (p *parser) doVerticalBar() {
	p.maybeConcatString(-1, 0)
	p.doConcatenation()

	n := len(p.stack)
	if n < 2 || p.stack[n-2].op != opVerticalBar {
		p.pushSimpleOp(opVerticalBar)

		return
	}

	r1 := p.stack[n-1]
	r2 := p.stack[n-2]

	if n >= 3 && p.subsumeAnyChar(r1, p.stack[n-3]) {
		return
	}

	// Swap r1 below the vertical bar.
	p.stack[n-2] = r1
	p.stack[n-1] = r2
}

// subsumeAnyChar drops the alternative r1 on top of the stack or the
// alternative r3 below the vertical bar when the other one is a dot
// that matches a line feed. Such a dot subsumes a literal, a class, or
// another such dot. It reports whether it dropped one.
func (p *parser) subsumeAnyChar(r1, r3 *regexp) bool {
	n := len(p.stack)
	subsumed := func(re *regexp) bool {
		return re.op == opLiteral || re.op == opCharClass || re.op == opAnyChar
	}

	if r3.op == opAnyChar && subsumed(r1) {
		p.stack = p.stack[:n-1]

		return true
	}

	if r1.op == opAnyChar && subsumed(r3) {
		p.stack[n-3] = r1
		p.stack = p.stack[:n-1]

		return true
	}

	return false
}

// doRightParen finishes a group, like ParseState::DoRightParen.
func (p *parser) doRightParen() error {
	p.doAlternation()

	n := len(p.stack)
	if n < 2 || p.stack[n-2].op != opLeftParen {
		return syntaxError(errUnexpectedParen, p.whole)
	}

	r1 := p.stack[n-1]
	r2 := p.stack[n-2]
	p.stack = p.stack[:n-2]

	// Restore the flags from when the group opened.
	p.flags = r2.flags

	re := r1
	if r2.cap > 0 {
		re = capture(r1, r2.flags, r2.cap)
		re.name = r2.name
	}

	p.pushRegexp(re)

	return nil
}

// doFinish finishes the parse and returns the regular expression, like
// ParseState::DoFinish.
func (p *parser) doFinish() (*regexp, error) {
	p.doAlternation()

	if len(p.stack) != 1 {
		return nil, syntaxError(errMissingParen, p.whole)
	}

	return p.stack[0], nil
}

// doConcatenation collapses the nodes on top of the stack, down to the
// first marker, into one concatenation.
func (p *parser) doConcatenation() {
	top := p.top()
	if top == nil || isMarker(top.op) {
		p.pushRegexp(newRegexp(opEmptyMatch, p.flags))
	}

	p.doCollapse(opConcat)
}

// doAlternation collapses the alternatives below the vertical bar
// marker into one alternation.
func (p *parser) doAlternation() {
	p.doVerticalBar()

	// The top of the stack is now the vertical bar marker.
	p.stack = p.stack[:len(p.stack)-1]
	p.doCollapse(opAlternate)
}

// doCollapse collapses the nodes on top of the stack, down to the
// first marker, into one node of op o, like ParseState::DoCollapse. It
// flattens each operand of the same op.
func (p *parser) doCollapse(o op) {
	start := len(p.stack)
	for start > 0 && !isMarker(p.stack[start-1].op) {
		start--
	}

	// A concatenation or alternation of one node is that node.
	if len(p.stack)-start == 1 {
		return
	}

	var subs []*regexp

	for _, sub := range p.stack[start:] {
		if sub.op == o {
			subs = append(subs, sub.sub...)
		} else {
			subs = append(subs, sub)
		}
	}

	re := concatOrAlternate(o, subs, p.flags, true)
	p.stack = append(p.stack[:start], re)
}

// maybeConcatString joins the two literals on top of the stack into a
// string when they have the same case folding, like
// ParseState::MaybeConcatString. When r is not negative, it then
// reuses the top node for the literal r and reports true.
func (p *parser) maybeConcatString(r rune, flags parseFlags) bool {
	n := len(p.stack)
	if n < 2 {
		return false
	}

	re1 := p.stack[n-1]
	re2 := p.stack[n-2]

	if re1.op != opLiteral && re1.op != opLiteralString {
		return false
	}

	if re2.op != opLiteral && re2.op != opLiteralString {
		return false
	}

	if (re1.flags^re2.flags)&foldCase != 0 {
		return false
	}

	if re2.op == opLiteral {
		re2.op = opLiteralString
		re2.runes = []rune{re2.rune}
		re2.rune = 0
	}

	if re1.op == opLiteral {
		re2.runes = append(re2.runes, re1.rune)
	} else {
		re2.runes = append(re2.runes, re1.runes...)
	}

	if r >= 0 {
		*re1 = regexp{op: opLiteral, rune: r, flags: flags}

		return true
	}

	p.stack = p.stack[:n-1]

	return false
}

// parsePerlFlags parses a group that starts with "(?", like
// ParseState::ParsePerlFlags, and returns the rest of t.
func (p *parser) parsePerlFlags(t []rune) ([]rune, error) {
	s := t

	// RE2 does not support look-around assertions.
	if len(t) > 3 && (t[2] == '=' || t[2] == '!') {
		return nil, syntaxError(errBadPerlOp, string(t[:3]))
	}

	if len(t) > 4 && t[2] == '<' && (t[3] == '=' || t[3] == '!') {
		return nil, syntaxError(errBadPerlOp, string(t[:4]))
	}

	if len(t) > 4 && t[2] == 'P' && t[3] == '<' || len(t) > 3 && t[2] == '<' {
		begin := 3
		if t[2] == 'P' {
			begin = 4
		}

		end := -1

		for i := begin; i < len(t); i++ {
			if t[i] == '>' {
				end = i

				break
			}
		}

		if end < 0 {
			return nil, syntaxError(errBadNamedCapture, string(t))
		}

		name := t[begin:end]
		if !isValidCaptureName(name) {
			return nil, syntaxError(errBadNamedCapture, string(t[:end+1]))
		}

		s := string(name)
		p.doLeftParen(&s)

		return t[end+1:], nil
	}

	t = t[2:]
	negated := false
	sawFlags := false
	flags := p.flags

	for done := false; !done; {
		if len(t) == 0 {
			return nil, syntaxError(errBadPerlOp, string(s[:len(s)-len(t)]))
		}

		c := t[0]
		t = t[1:]

		var bit parseFlags

		switch c {
		default:
			return nil, syntaxError(errBadPerlOp, string(s[:len(s)-len(t)]))

		case 'i':
			bit = foldCase
		case 'm':
			// The m flag is the opposite of oneLine.
			bit = oneLine
		case 's':
			bit = dotNL
		case 'U':
			bit = nonGreedy

		case '-':
			if negated {
				return nil, syntaxError(errBadPerlOp, string(s[:len(s)-len(t)]))
			}

			negated = true
			sawFlags = false

			continue

		case ':':
			p.doLeftParenNoCapture()

			done = true

			continue

		case ')':
			done = true

			continue
		}

		sawFlags = true

		if negated == (bit == oneLine) {
			flags |= bit
		} else {
			flags &^= bit
		}
	}

	if negated && !sawFlags {
		return nil, syntaxError(errBadPerlOp, string(s[:len(s)-len(t)]))
	}

	p.flags = flags

	return t, nil
}

// isValidCaptureName reports whether RE2 accepts name as the name of a
// capture group. RE2 accepts the letters, the digits, the connector
// punctuation, and the marks.
func isValidCaptureName(name []rune) bool {
	if len(name) == 0 {
		return false
	}

	tables := []*unicode.RangeTable{
		unicode.Lu, unicode.Ll, unicode.Lt, unicode.Lm, unicode.Lo,
		unicode.Nl, unicode.Mn, unicode.Mc, unicode.Nd, unicode.Pc,
	}

	for _, r := range name {
		if !unicode.In(r, tables...) {
			return false
		}
	}

	return true
}

// maybeParseRepetition parses a counted repetition like {1,2}, {2}, or
// {2,} at the start of t, like MaybeParseRepetition of RE2. A max of -1
// stands for {2,}. It reports false when t does not start with a
// counted repetition.
func maybeParseRepetition(t []rune) (int, int, []rune, bool) {
	if len(t) == 0 || t[0] != '{' {
		return 0, 0, nil, false
	}

	lo, s, ok := parseInteger(t[1:])
	if !ok || len(s) == 0 {
		return 0, 0, nil, false
	}

	hi := lo

	switch {
	case s[0] != ',':
		// {2} means exactly two.
	case len(s) == 1:
		return 0, 0, nil, false
	case s[1] == '}':
		// {2,} means at least two.
		hi = -1
		s = s[1:]

	default:
		hi, s, ok = parseInteger(s[1:])
		if !ok {
			return 0, 0, nil, false
		}
	}

	if len(s) == 0 || s[0] != '}' {
		return 0, 0, nil, false
	}

	return lo, hi, s[1:], true
}

// parseInteger parses a decimal integer without leading zeros, like
// ParseInteger of RE2.
func parseInteger(s []rune) (int, []rune, bool) {
	if len(s) == 0 || !isDigit(s[0]) {
		return 0, nil, false
	}

	if len(s) >= 2 && s[0] == '0' && isDigit(s[1]) {
		return 0, nil, false
	}

	n := 0

	for len(s) > 0 && isDigit(s[0]) {
		if n >= 100000000 {
			return 0, nil, false
		}

		n = n*10 + int(s[0]-'0')
		s = s[1:]
	}

	return n, s, true
}

func isDigit(c rune) bool {
	return '0' <= c && c <= '9'
}

func isHex(c rune) bool {
	return isDigit(c) || 'A' <= c && c <= 'F' || 'a' <= c && c <= 'f'
}

func unhex(c rune) rune {
	switch {
	case isDigit(c):
		return c - '0'
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10
	default:
		return c - 'a' + 10
	}
}

func isASCIIAlnum(c rune) bool {
	return isDigit(c) || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
}

// parseEscape parses the escape sequence at the start of t, like
// ParseEscape of RE2 in Latin-1 mode, and returns its character and
// the rest of t.
//
//nolint:gocognit,gocyclo,cyclop // A port of ParseEscape of RE2.
func parseEscape(t []rune) (rune, []rune, error) {
	begin := t

	if len(t) == 1 {
		return 0, nil, syntaxError(errTrailingSlash, "")
	}

	c := t[1]
	t = t[2:]

	bad := func() (rune, []rune, error) {
		return 0, nil, syntaxError(errBadEscape, string(begin[:len(begin)-len(t)]))
	}

	switch c {
	case '1', '2', '3', '4', '5', '6', '7', '0':
		// A single non-zero digit is a backreference, which RE2 does
		// not support.
		if c != '0' && (len(t) == 0 || t[0] < '0' || t[0] > '7') {
			return bad()
		}

		code := c - '0'

		for range 2 {
			if len(t) == 0 || t[0] < '0' || t[0] > '7' {
				break
			}

			code = code*8 + t[0] - '0'
			t = t[1:]
		}

		if code > maxLatin1 {
			return bad()
		}

		return code, t, nil

	case 'x':
		if len(t) == 0 {
			return bad()
		}

		c = t[0]
		t = t[1:]

		if c == '{' {
			// Any number of hex digits in braces, and at least one.
			// RE2 reads the character after the brace without a check
			// for the end of the pattern. It reports the missing
			// character as invalid UTF-8.
			if len(t) == 0 {
				return 0, nil, syntaxError(errBadUTF8, "")
			}

			c = t[0]
			t = t[1:]
			nhex := 0
			code := rune(0)

			for isHex(c) {
				nhex++

				code = code*16 + unhex(c)
				if code > maxLatin1 || len(t) == 0 {
					return bad()
				}

				c = t[0]
				t = t[1:]
			}

			if c != '}' || nhex == 0 {
				return bad()
			}

			return code, t, nil
		}

		if len(t) == 0 {
			return bad()
		}

		c1 := t[0]
		t = t[1:]

		if !isHex(c) || !isHex(c1) {
			return bad()
		}

		return unhex(c)*16 + unhex(c1), t, nil

	case 'n':
		return '\n', t, nil
	case 'r':
		return '\r', t, nil
	case 't':
		return '\t', t, nil
	case 'a':
		return '\a', t, nil
	case 'f':
		return '\f', t, nil
	case 'v':
		return '\v', t, nil
	}

	// Escaped non-word characters are always themselves.
	if c < 0x80 && !isASCIIAlnum(c) {
		return c, t, nil
	}

	return bad()
}

// parseCharClass parses a character class like [^abx-z[:digit:]] at
// the start of t, like ParseState::ParseCharClass, and returns the
// class and the rest of t.
//
//nolint:gocognit,cyclop // A port of ParseCharClass of RE2.
func (p *parser) parseCharClass(t []rune) (*regexp, []rune, error) {
	whole := t
	cc := new(charClass)
	negated := false
	t = t[1:]

	if len(t) > 0 && t[0] == '^' {
		t = t[1:]
		negated = true
	}

	// A "]" is a literal as the first character of the class.
	first := true

	for len(t) > 0 && (t[0] != ']' || first) {
		first = false

		// Look for [:alnum:] and the other POSIX names.
		if len(t) > 2 && t[0] == '[' && t[1] == ':' {
			rest, ok, err := parseCCName(t, p.flags, cc)
			if err != nil {
				return nil, nil, err
			}

			if ok {
				t = rest

				continue
			}
		}

		// Look for a Unicode group like \p{Han}.
		if len(t) > 2 && t[0] == '\\' && (t[1] == 'p' || t[1] == 'P') {
			rest, ok, err := parseUnicodeGroup(t, p.flags, cc)
			if err != nil {
				return nil, nil, err
			}

			if ok {
				t = rest

				continue
			}
		}

		// Look for a Perl class like \d.
		if len(t) >= 2 && t[0] == '\\' && p.flags&perlClasses != 0 {
			if g, ok := perlGroups[string(t[:2])]; ok {
				g.addTo(cc, p.flags)

				t = t[2:]

				continue
			}
		}

		// Otherwise a single character or a range.
		lo, hi, rest, err := parseCCRange(t, whole)
		if err != nil {
			return nil, nil, err
		}

		t = rest

		// An explicit range or character matches a line feed, so the
		// parser adds it with the flags of the parse.
		cc.addRangeFlags(lo, hi, p.flags|classNL)
	}

	if len(t) == 0 {
		return nil, nil, syntaxError(errMissingBracket, string(whole))
	}

	t = t[1:]

	if negated {
		cc.negate()
	}

	return newCharClass(cc, p.flags&^foldCase), t, nil
}

// parseCCRange parses a character or a range like a-z inside a class,
// like ParseState::ParseCCRange.
func parseCCRange(t, whole []rune) (rune, rune, []rune, error) {
	start := t

	lo, t, err := parseCCCharacter(t, whole)
	if err != nil {
		return 0, 0, nil, err
	}

	// [a-] means (a|-), so check for a final ].
	if len(t) >= 2 && t[0] == '-' && t[1] != ']' {
		var hi rune

		hi, t, err = parseCCCharacter(t[1:], whole)
		if err != nil {
			return 0, 0, nil, err
		}

		if hi < lo {
			return 0, 0, nil, syntaxError(errBadCharRange, string(start[:len(start)-len(t)]))
		}

		return lo, hi, t, nil
	}

	return lo, lo, t, nil
}

func parseCCCharacter(t, whole []rune) (rune, []rune, error) {
	if len(t) == 0 {
		return 0, nil, syntaxError(errMissingBracket, string(whole))
	}

	if t[0] == '\\' {
		return parseEscape(t)
	}

	return t[0], t[1:], nil
}

// parseCCName parses a POSIX class name like [:alnum:] at the start of
// t and adds its characters to cc, like ParseCCName of RE2. It reports
// false when t does not start with a closed name.
func parseCCName(t []rune, flags parseFlags, cc *charClass) ([]rune, bool, error) {
	end := -1

	for q := 2; q+1 < len(t); q++ {
		if t[q] == ':' && t[q+1] == ']' {
			end = q + 2

			break
		}
	}

	if end < 0 {
		return nil, false, nil
	}

	g, ok := posixGroups[string(t[:end])]
	if !ok {
		return nil, false, syntaxError(errBadCharRange, string(t[:end]))
	}

	g.addTo(cc, flags)

	return t[end:], true, nil
}

// parseUnicodeGroup parses a Unicode group like \p{Han} or \pL at the
// start of t and adds its characters to cc, like ParseUnicodeGroup of
// RE2. It reports false when t does not start with \p or \P.
func parseUnicodeGroup(t []rune, flags parseFlags, cc *charClass) ([]rune, bool, error) {
	if flags&unicodeGroups == 0 || len(t) < 2 || t[0] != '\\' || t[1] != 'p' && t[1] != 'P' {
		return nil, false, nil
	}

	seq := t
	sign := 1

	if t[1] == 'P' {
		sign = -1
	}

	t = t[2:]
	if len(t) == 0 {
		// RE2 reads past the end of the pattern as invalid UTF-8.
		return nil, false, syntaxError(errBadCharRange, string(seq))
	}

	var name []rune

	c := t[0]
	t = t[1:]

	if c != '{' {
		name = []rune{c}
	} else {
		end := -1

		for i, r := range t {
			if r == '}' {
				end = i

				break
			}
		}

		if end < 0 {
			return nil, false, syntaxError(errBadCharRange, string(seq))
		}

		name = t[:end]
		t = t[end+1:]
	}

	seq = seq[:len(seq)-len(t)]

	if len(name) > 0 && name[0] == '^' {
		sign = -sign
		name = name[1:]
	}

	g, ok := lookupUnicodeGroup(string(name))
	if !ok {
		return nil, false, syntaxError(errBadCharRange, string(seq))
	}

	g.sign = sign
	g.addTo(cc, flags)

	return t, true, nil
}
