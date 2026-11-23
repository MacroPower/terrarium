package re2

// instOp is the opcode of an instruction, like InstOp of RE2.
type instOp uint8

const (
	instFail instOp = iota
	instAlt
	instAltMatch
	instByteRange
	instCapture
	instEmptyWidth
	instMatch
	instNop
)

// inst is an instruction of a program. An alt instruction branches to
// out and out1. A byte range instruction matches the bytes from lo to
// hi.
type inst struct {
	out  int
	out1 int
	lo   rune
	hi   rune
	op   instOp
}

// patch names the out field, or with the low bit set the out1 field,
// of the instruction whose index is the patch shifted right by one.
type patch int

func outPatch(id int) patch {
	return patch(id) << 1
}

func out1Patch(id int) patch {
	return patch(id)<<1 | 1
}

// frag is a fragment of a program, like the Frag struct of RE2. Begin
// is the index of its first instruction, and end lists the fields that
// the next fragment patches. A begin of zero, which is the index of
// the fail instruction, marks a fragment that never matches.
//
// The compiler uses each fragment once. A fragment that it builds from
// another fragment appends to the end list of that fragment in place,
// like PatchList::Append of RE2. With a copy of the list for each new
// fragment, the compiler takes time and memory that grow with the
// square of the depth of nested loops.
type frag struct {
	end      []patch
	begin    int
	nullable bool
}

// compiler compiles a simplified regular expression into instructions,
// like the Compiler class of RE2 in Latin-1 mode. It allocates the
// instructions in the order of RE2, because the flattening depends on
// that order.
type compiler struct {
	inst      []inst
	runeRange frag
	visits    int
	failed    bool
}

func newCompiler() *compiler {
	c := &compiler{}

	// Instruction zero is the fail instruction.
	c.inst = append(c.inst, inst{op: instFail})

	return c
}

// alloc allocates n instructions and returns the index of the first.
// It returns -1 and marks the compiler as failed when the program then
// holds more than [maxInst] instructions.
func (c *compiler) alloc(n int) int {
	if c.failed || len(c.inst)+n > maxInst {
		c.failed = true

		return -1
	}

	id := len(c.inst)
	for range n {
		c.inst = append(c.inst, inst{})
	}

	return id
}

func (c *compiler) patch(l []patch, val int) {
	for _, p := range l {
		ip := &c.inst[p>>1]
		if p&1 != 0 {
			ip.out1 = val
		} else {
			ip.out = val
		}
	}
}

func isNoMatch(f frag) bool {
	return f.begin == 0
}

// cat returns the fragment of a followed by b.
func (c *compiler) cat(a, b frag) frag {
	if isNoMatch(a) || isNoMatch(b) {
		return frag{}
	}

	// Elide a leading no-op.
	begin := &c.inst[a.begin]
	if begin.op == instNop && len(a.end) == 1 && a.end[0] == outPatch(a.begin) && begin.out == 0 {
		c.patch(a.end, b.begin)

		return b
	}

	c.patch(a.end, b.begin)

	return frag{begin: a.begin, end: b.end, nullable: a.nullable && b.nullable}
}

// alt returns the fragment of a or b.
func (c *compiler) alt(a, b frag) frag {
	if isNoMatch(a) {
		return b
	}

	if isNoMatch(b) {
		return a
	}

	id := c.alloc(1)
	if id < 0 {
		return frag{}
	}

	c.inst[id] = inst{op: instAlt, out: a.begin, out1: b.begin}

	return frag{begin: id, end: append(a.end, b.end...), nullable: a.nullable || b.nullable}
}

// loop allocates the alt instruction of a repetition of a. The
// instruction branches to a first unless nongreedy is true.
func (c *compiler) loop(a frag, nongreedy bool) (int, []patch) {
	id := c.alloc(1)
	if id < 0 {
		return id, nil
	}

	if nongreedy {
		c.inst[id] = inst{op: instAlt, out1: a.begin}

		return id, []patch{outPatch(id)}
	}

	c.inst[id] = inst{op: instAlt, out: a.begin}

	return id, []patch{out1Patch(id)}
}

// plus returns the fragment of one or more repetitions of a.
func (c *compiler) plus(a frag, nongreedy bool) frag {
	id, pl := c.loop(a, nongreedy)
	if id < 0 {
		return frag{}
	}

	c.patch(a.end, id)

	return frag{begin: a.begin, end: pl, nullable: a.nullable}
}

// star returns the fragment of zero or more repetitions of a. RE2
// compiles the star of a fragment that matches the empty string as an
// optional plus.
func (c *compiler) star(a frag, nongreedy bool) frag {
	if a.nullable {
		return c.quest(c.plus(a, nongreedy), nongreedy)
	}

	id, pl := c.loop(a, nongreedy)
	if id < 0 {
		return frag{}
	}

	c.patch(a.end, id)

	return frag{begin: id, end: pl, nullable: true}
}

// quest returns the fragment of zero or one repetition of a.
func (c *compiler) quest(a frag, nongreedy bool) frag {
	if isNoMatch(a) {
		return c.nop()
	}

	id, pl := c.loop(a, nongreedy)
	if id < 0 {
		return frag{}
	}

	return frag{begin: id, end: append(a.end, pl...), nullable: true}
}

func (c *compiler) single(i inst, nullable bool) frag {
	id := c.alloc(1)
	if id < 0 {
		return frag{}
	}

	c.inst[id] = i

	return frag{begin: id, end: []patch{outPatch(id)}, nullable: nullable}
}

func (c *compiler) byteRange(lo, hi rune) frag {
	return c.single(inst{op: instByteRange, lo: lo, hi: hi}, false)
}

func (c *compiler) nop() frag {
	return c.single(inst{op: instNop}, true)
}

func (c *compiler) emptyWidth() frag {
	return c.single(inst{op: instEmptyWidth}, true)
}

func (c *compiler) match() frag {
	id := c.alloc(1)
	if id < 0 {
		return frag{}
	}

	c.inst[id] = inst{op: instMatch}

	return frag{begin: id}
}

// capture returns the fragment of a between the two instructions that
// record the bounds of a capture group.
func (c *compiler) capture(a frag) frag {
	if isNoMatch(a) {
		return frag{}
	}

	id := c.alloc(2)
	if id < 0 {
		return frag{}
	}

	c.inst[id] = inst{op: instCapture, out: a.begin}
	c.inst[id+1] = inst{op: instCapture}
	c.patch(a.end, id+1)

	return frag{begin: id, end: []patch{outPatch(id + 1)}, nullable: a.nullable}
}

// addRuneRange adds a byte range instruction for the characters from
// lo to hi to the fragment of a class, like AddRuneRangeLatin1 of RE2.
// An alt instruction joins it to the instructions of the class before
// it.
func (c *compiler) addRuneRange(lo, hi rune) {
	if lo > hi || lo > maxLatin1 {
		return
	}

	f := c.byteRange(lo, min(hi, maxLatin1))
	c.runeRange.end = append(c.runeRange.end, f.end...)

	if c.failed {
		return
	}

	if c.runeRange.begin == 0 {
		c.runeRange.begin = f.begin

		return
	}

	id := c.alloc(1)
	if id < 0 {
		c.runeRange.begin = 0

		return
	}

	c.inst[id] = inst{op: instAlt, out: c.runeRange.begin, out1: f.begin}
	c.runeRange.begin = id
}

// charClass returns the fragment of a class. A class can hold both
// cases of each ASCII letter that it holds. RE2 then matches both
// cases with the instructions of the lower case letters, and it leaves
// out each range of upper case letters.
func (c *compiler) charClass(cc *charClass) frag {
	if cc.size() == 0 {
		c.failed = true

		return frag{}
	}

	foldASCII := cc.foldsASCII()
	c.runeRange = frag{}

	for _, rg := range cc.ranges() {
		if foldASCII && 'A' <= rg[0] && rg[1] <= 'Z' {
			continue
		}

		c.addRuneRange(rg[0], rg[1])
	}

	return c.runeRange
}

// walk compiles re, like the walk of RE2 with Compiler::PostVisit. It
// compiles the operands first, from left to right, and it compiles a
// shared operand once for each place that holds it.
func (c *compiler) walk(re *regexp) frag {
	c.visits++
	if c.visits > maxVisits {
		c.failed = true
	}

	if c.failed {
		return frag{}
	}

	subs := make([]frag, len(re.sub))
	for i, sub := range re.sub {
		subs[i] = c.walk(sub)
	}

	if c.failed {
		return frag{}
	}

	return c.postVisit(re, subs)
}

//nolint:gocyclo,cyclop // A port of Compiler::PostVisit of RE2.
func (c *compiler) postVisit(re *regexp, subs []frag) frag {
	nongreedy := re.flags&nonGreedy != 0

	switch re.op {
	case opNoMatch:
		return frag{}

	case opEmptyMatch:
		return c.nop()

	case opConcat:
		if len(subs) == 0 {
			return c.nop()
		}

		f := subs[0]
		for _, sub := range subs[1:] {
			f = c.cat(f, sub)
		}

		return f

	case opAlternate:
		f := subs[0]
		for _, sub := range subs[1:] {
			f = c.alt(f, sub)
		}

		return f

	case opStar:
		return c.star(subs[0], nongreedy)

	case opPlus:
		return c.plus(subs[0], nongreedy)

	case opQuest:
		return c.quest(subs[0], nongreedy)

	case opLiteral:
		return c.byteRange(re.rune, re.rune)

	case opLiteralString:
		if len(re.runes) == 0 {
			return c.nop()
		}

		f := c.byteRange(re.runes[0], re.runes[0])
		for _, r := range re.runes[1:] {
			f = c.cat(f, c.byteRange(r, r))
		}

		return f

	case opAnyChar:
		c.runeRange = frag{}
		c.addRuneRange(0, maxRune)

		return c.runeRange

	case opAnyByte:
		return c.byteRange(0, maxLatin1)

	case opCharClass:
		return c.charClass(re.cc)

	case opCapture:
		if re.cap < 0 {
			return subs[0]
		}

		return c.capture(subs[0])

	case opBeginLine, opEndLine, opBeginText, opEndText, opWordBoundary, opNoWordBoundary:
		return c.emptyWidth()

	default:
		// The simplifier removes each counted repetition.
		c.failed = true

		return frag{}
	}
}

// isAnchorStart reports whether *pre starts with a "^" that matches
// only at the start of the text, like IsAnchorStart of RE2. It
// replaces that "^" with an empty match in a copy of *pre. It looks at
// most four levels deep into concatenations and capture groups.
func isAnchorStart(pre **regexp, depth int) bool {
	return isAnchor(pre, depth, opBeginText, func(re *regexp) int { return 0 })
}

// isAnchorEnd reports whether *pre ends with a "$" that only matches
// at the end of the text, like IsAnchorEnd of RE2. It replaces that
// "$" with an empty match in a copy of *pre.
func isAnchorEnd(pre **regexp, depth int) bool {
	return isAnchor(pre, depth, opEndText, func(re *regexp) int { return len(re.sub) - 1 })
}

func isAnchor(pre **regexp, depth int, anchor op, index func(*regexp) int) bool {
	re := *pre
	if re == nil || depth >= 4 {
		return false
	}

	switch re.op {
	case opConcat:
		if len(re.sub) == 0 {
			return false
		}

		i := index(re)

		sub := re.sub[i]
		if !isAnchor(&sub, depth+1, anchor, index) {
			return false
		}

		subs := append([]*regexp(nil), re.sub...)
		subs[i] = sub
		*pre = concat(subs, re.flags)

		return true

	case opCapture:
		sub := re.sub[0]
		if !isAnchor(&sub, depth+1, anchor, index) {
			return false
		}

		*pre = capture(sub, re.flags, re.cap)

		return true

	case anchor:
		*pre = literalString(nil, re.flags)

		return true

	default:
		return false
	}
}

// compileProgram compiles re like Compiler::Compile of RE2, and returns
// the program before RE2 optimizes and flattens it. A program that
// does not anchor at the start of the text starts with a loop that
// skips any bytes.
func compileProgram(re *regexp) (*program, error) {
	re = simplifyRegexp(re)
	anchorStart := isAnchorStart(&re, 0)
	isAnchorEnd(&re, 0)

	c := newCompiler()

	all := c.walk(re)
	if c.failed {
		return nil, errOverBudget
	}

	all = c.cat(all, c.match())
	start := all.begin

	if !anchorStart {
		all = c.cat(c.star(c.byteRange(0, maxLatin1), true), all)
	}

	if c.failed {
		return nil, errOverBudget
	}

	p := &program{inst: c.inst, start: start, startUnanchored: all.begin}
	if p.start == 0 && p.startUnanchored == 0 {
		// The program never matches, so it keeps the fail instruction
		// only.
		p.inst = p.inst[:1]
	}

	return p, nil
}
