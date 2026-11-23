package re2

import "math/bits"

// op is the operator of a [regexp] node. The names follow the
// RegexpOp values of RE2.
type op uint8

const (
	opNoMatch op = iota + 1
	opEmptyMatch
	opLiteral
	opLiteralString
	opConcat
	opAlternate
	opStar
	opPlus
	opQuest
	opRepeat
	opCapture
	opAnyChar
	opAnyByte
	opBeginLine
	opEndLine
	opWordBoundary
	opNoWordBoundary
	opBeginText
	opEndText
	opCharClass

	// The parse stack holds the operators from here on, and no
	// finished regular expression holds them.
	opLeftParen
	opVerticalBar
)

// parseFlags holds the ParseFlags of RE2 that the parser of Envoy's
// options can set.
type parseFlags uint16

const (
	foldCase parseFlags = 1 << iota
	classNL
	dotNL
	oneLine
	latin1
	nonGreedy
	perlClasses
	perlB
	perlX
	unicodeGroups
	wasDollar
)

// envoyFlags are the flags that RE2::Options gives the parser for the
// options of Envoy: Latin-1 encoding and the Perl syntax of RE2.
const envoyFlags = classNL | oneLine | perlClasses | perlB | perlX | unicodeGroups | latin1

// maxRepeat is the largest count of a repetition, and the largest
// product of the counts of nested repetitions.
const maxRepeat = 1000

// maxLatin1 is the largest character of the Latin-1 encoding.
const maxLatin1 = 0xFF

// maxRune is the largest Unicode code point.
const maxRune = 0x10FFFF

// regexp is a node of a parsed regular expression, like the Regexp
// class of RE2.
type regexp struct {
	cc     *charClass
	name   *string
	runes  []rune
	sub    []*regexp
	min    int
	max    int
	cap    int
	rune   rune
	flags  parseFlags
	op     op
	merged bool
}

func newRegexp(o op, flags parseFlags) *regexp {
	return &regexp{op: o, flags: flags}
}

func newLiteral(r rune, flags parseFlags) *regexp {
	re := newRegexp(opLiteral, flags)
	re.rune = r

	return re
}

func newCharClass(cc *charClass, flags parseFlags) *regexp {
	re := newRegexp(opCharClass, flags)
	re.cc = cc

	return re
}

// literalString returns the node of the characters runes, like
// Regexp::LiteralString.
func literalString(runes []rune, flags parseFlags) *regexp {
	switch len(runes) {
	case 0:
		return newRegexp(opEmptyMatch, flags)
	case 1:
		return newLiteral(runes[0], flags)
	}

	re := newRegexp(opLiteralString, flags)

	re.runes = append([]rune(nil), runes...)

	return re
}

// starPlusOrQuest returns the repetition o of sub, like
// Regexp::StarPlusOrQuest. It squashes a repetition of a repetition
// with the same flags.
func starPlusOrQuest(o op, sub *regexp, flags parseFlags) *regexp {
	if o == sub.op && flags == sub.flags {
		return sub
	}

	if isRepeatOp(sub.op) && flags == sub.flags {
		if sub.op == opStar {
			return sub
		}

		re := newRegexp(opStar, flags)
		re.sub = []*regexp{sub.sub[0]}

		return re
	}

	re := newRegexp(o, flags)
	re.sub = []*regexp{sub}

	return re
}

// isRepeatOp reports whether o is opStar, opPlus, or opQuest.
func isRepeatOp(o op) bool {
	return o == opStar || o == opPlus || o == opQuest
}

// concatOrAlternate returns the concatenation or the alternation of
// subs, like Regexp::ConcatOrAlternate. It factors the alternatives of
// an alternation when factor is true.
func concatOrAlternate(o op, subs []*regexp, flags parseFlags, factor bool) *regexp {
	if len(subs) == 1 {
		return subs[0]
	}

	if len(subs) == 0 {
		if o == opAlternate {
			return newRegexp(opNoMatch, flags)
		}

		return newRegexp(opEmptyMatch, flags)
	}

	if o == opAlternate && factor {
		subs = factorAlternation(append([]*regexp(nil), subs...), flags)
		if len(subs) == 1 {
			return subs[0]
		}
	}

	re := newRegexp(o, flags)

	re.sub = append([]*regexp(nil), subs...)

	return re
}

func concat(subs []*regexp, flags parseFlags) *regexp {
	return concatOrAlternate(opConcat, subs, flags, false)
}

// concat2 returns a concatenation of two nodes. Unlike concat, it
// builds the node for any operands.
func concat2(re1, re2 *regexp, flags parseFlags) *regexp {
	re := newRegexp(opConcat, flags)
	re.sub = []*regexp{re1, re2}

	return re
}

func capture(sub *regexp, flags parseFlags, index int) *regexp {
	re := newRegexp(opCapture, flags)
	re.sub = []*regexp{sub}
	re.cap = index

	return re
}

// topEqual reports whether a and b are equal apart from their
// operands, like TopEqual of RE2.
func topEqual(a, b *regexp) bool {
	if a.op != b.op {
		return false
	}

	switch a.op {
	case opEndText:
		return (a.flags^b.flags)&wasDollar == 0

	case opLiteral:
		return a.rune == b.rune && (a.flags^b.flags)&foldCase == 0

	case opLiteralString:
		if (a.flags^b.flags)&foldCase != 0 || len(a.runes) != len(b.runes) {
			return false
		}

		for i := range a.runes {
			if a.runes[i] != b.runes[i] {
				return false
			}
		}

		return true

	case opAlternate, opConcat:
		return len(a.sub) == len(b.sub)

	case opStar, opPlus, opQuest:
		return (a.flags^b.flags)&nonGreedy == 0

	case opRepeat:
		return (a.flags^b.flags)&nonGreedy == 0 && a.min == b.min && a.max == b.max

	case opCapture:
		if a.name == nil || b.name == nil {
			return a.cap == b.cap && a.name == b.name
		}

		return a.cap == b.cap && *a.name == *b.name

	case opCharClass:
		return *a.cc == *b.cc

	default:
		return true
	}
}

// equal reports whether a and b are equal, like Regexp::Equal.
func equal(a, b *regexp) bool {
	if a == nil || b == nil {
		return a == b
	}

	if !topEqual(a, b) {
		return false
	}

	for i := range a.sub {
		if !equal(a.sub[i], b.sub[i]) {
			return false
		}
	}

	return true
}

// charClass is a set of Latin-1 characters. RE2 removes each character
// greater than 0xFF from a class in Latin-1 mode, so the set holds the whole
// class.
type charClass [4]uint64

// addRange adds the characters from lo to hi to c. It leaves out each
// character greater than 0xFF.
func (c *charClass) addRange(lo, hi rune) {
	if lo > hi || lo > maxLatin1 {
		return
	}

	hi = min(hi, maxLatin1)

	for r := lo; r <= hi; r++ {
		c[r>>6] |= 1 << (r & 63)
	}
}

func (c *charClass) contains(r rune) bool {
	if r < 0 || r > maxLatin1 {
		return false
	}

	return c[r>>6]&(1<<(r&63)) != 0
}

// add adds the characters of d to c.
func (c *charClass) add(d *charClass) {
	for i := range c {
		c[i] |= d[i]
	}
}

func (c *charClass) negate() {
	for i := range c {
		c[i] = ^c[i]
	}
}

// size returns the number of characters in c.
func (c *charClass) size() int {
	n := 0
	for _, w := range c {
		n += bits.OnesCount64(w)
	}

	return n
}

// first returns the smallest character in c, or -1 when c is empty.
func (c *charClass) first() rune {
	for r := rune(0); r <= maxLatin1; r++ {
		if c.contains(r) {
			return r
		}
	}

	return -1
}

// ranges returns the ranges of consecutive characters in c, in
// ascending order.
func (c *charClass) ranges() [][2]rune {
	var out [][2]rune

	for r := rune(0); r <= maxLatin1; r++ {
		if !c.contains(r) {
			continue
		}

		lo := r
		for r < maxLatin1 && c.contains(r+1) {
			r++
		}

		out = append(out, [2]rune{lo, r})
	}

	return out
}

// foldsASCII reports whether c holds the upper case form of each ASCII
// letter exactly when it holds its lower case form.
func (c *charClass) foldsASCII() bool {
	for r := rune('A'); r <= 'Z'; r++ {
		if c.contains(r) != c.contains(r+'a'-'A') {
			return false
		}
	}

	return true
}

// addFoldedRangeLatin1 adds the characters from lo to hi to c, and the
// other case of each ASCII letter among them, like
// AddFoldedRangeLatin1 of RE2.
func (c *charClass) addFoldedRangeLatin1(lo, hi rune) {
	hi = min(hi, maxLatin1)

	for r := lo; r <= hi; r++ {
		c.addRange(r, r)

		switch {
		case 'A' <= r && r <= 'Z':
			c.addRange(r+'a'-'A', r+'a'-'A')
		case 'a' <= r && r <= 'z':
			c.addRange(r-'a'+'A', r-'a'+'A')
		}
	}
}

// addRangeFlags adds the characters from lo to hi to c, and their
// other case when flags fold case, like CharClassBuilder::AddRangeFlags.
// The flags of Envoy always allow a class to match a line feed.
func (c *charClass) addRangeFlags(lo, hi rune, flags parseFlags) {
	if flags&foldCase != 0 {
		c.addFoldedRangeLatin1(lo, hi)

		return
	}

	c.addRange(lo, hi)
}
