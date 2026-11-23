package re2

// simplifyRegexp rewrites re with the operators that the compiler
// handles, like Regexp::Simplify. It first coalesces runs of
// repetitions of the same node, and then it expands each counted
// repetition into copies of its operand.
func simplifyRegexp(re *regexp) *regexp {
	re, _ = coalesce(re)
	re, _ = simplify(re)

	return re
}

// coalesce coalesces each repetition of a literal, a class, or a dot
// with the same node or a repetition of it that follows in a
// concatenation, like CoalesceWalker of RE2. It reports whether the
// result is a new node.
//
//nolint:gocognit // A port of CoalesceWalker::PostVisit of RE2.
func coalesce(re *regexp) (*regexp, bool) {
	if len(re.sub) == 0 {
		return re, false
	}

	subs := make([]*regexp, len(re.sub))
	changed := false

	for i, sub := range re.sub {
		var subChanged bool

		subs[i], subChanged = coalesce(sub)
		changed = changed || subChanged
	}

	if re.op != opConcat {
		if !changed {
			return re, false
		}

		nre := newRegexp(re.op, re.flags)
		nre.sub = subs

		switch re.op {
		case opRepeat:
			nre.min = re.min
			nre.max = re.max

		case opCapture:
			nre.cap = re.cap

		default:
			// The other operators hold no data besides their operands.
		}

		return nre, true
	}

	can := false

	for i := 0; i+1 < len(subs); i++ {
		if canCoalesce(subs[i], subs[i+1]) {
			can = true

			break
		}
	}

	if !can {
		if !changed {
			return re, false
		}

		nre := newRegexp(re.op, re.flags)
		nre.sub = subs

		return nre, true
	}

	for i := 0; i+1 < len(subs); i++ {
		if canCoalesce(subs[i], subs[i+1]) {
			subs[i], subs[i+1] = doCoalesce(subs[i], subs[i+1])
		}
	}

	// Drop the empty matches, including those that the coalescing
	// left.
	nre := newRegexp(re.op, re.flags)

	for _, sub := range subs {
		if sub.op != opEmptyMatch {
			nre.sub = append(nre.sub, sub)
		}
	}

	return nre, true
}

// isRepetition reports whether o is a repetition operator, including a
// counted repetition.
func isRepetition(o op) bool {
	return isRepeatOp(o) || o == opRepeat
}

// canCoalesce reports whether r1 and r2 coalesce, like
// CoalesceWalker::CanCoalesce. The node r1 must be a repetition of a
// literal, a class, or a dot. The node r2 must be a repetition of the
// same node with the same greediness, the same node, or a literal
// string that starts with the same literal.
func canCoalesce(r1, r2 *regexp) bool {
	if !isRepetition(r1.op) {
		return false
	}

	sub := r1.sub[0]

	switch sub.op {
	case opLiteral, opCharClass, opAnyChar, opAnyByte:
	default:
		return false
	}

	if isRepetition(r2.op) && equal(sub, r2.sub[0]) && (r1.flags^r2.flags)&nonGreedy == 0 {
		return true
	}

	if equal(sub, r2) {
		return true
	}

	return sub.op == opLiteral && r2.op == opLiteralString &&
		r2.runes[0] == sub.rune && (sub.flags^r2.flags)&foldCase == 0
}

// doCoalesce coalesces r1 and r2 into one counted repetition, like
// CoalesceWalker::DoCoalesce. It returns an empty match and the
// repetition, or the repetition and the rest of a literal string.
func doCoalesce(r1, r2 *regexp) (*regexp, *regexp) {
	nre := newRegexp(opRepeat, r1.flags)
	nre.sub = []*regexp{r1.sub[0]}

	switch r1.op {
	case opStar:
		nre.min, nre.max = 0, -1
	case opPlus:
		nre.min, nre.max = 1, -1
	case opQuest:
		nre.min, nre.max = 0, 1
	default:
		nre.min, nre.max = r1.min, r1.max
	}

	switch r2.op {
	case opStar:
		nre.max = -1

	case opPlus:
		nre.min++
		nre.max = -1

	case opQuest:
		if nre.max != -1 {
			nre.max++
		}

	case opRepeat:
		nre.min += r2.min

		switch {
		case r2.max == -1:
			nre.max = -1
		case nre.max != -1:
			nre.max += r2.max
		}

	case opLiteralString:
		// Remove the copies of the literal from the start of the
		// string.
		r := r1.sub[0].rune
		n := 1

		for n < len(r2.runes) && r2.runes[n] == r {
			n++
		}

		nre.min += n
		if nre.max != -1 {
			nre.max += n
		}

		if n < len(r2.runes) {
			return nre, literalString(r2.runes[n:], r2.flags)
		}

	default:
		// The literal, the class, or the dot of r1.
		nre.min++
		if nre.max != -1 {
			nre.max++
		}
	}

	return newRegexp(opEmptyMatch, 0), nre
}

// simplify expands each counted repetition of re and removes the
// repetitions of an empty match, like SimplifyWalker of RE2. It
// reports whether the result is a new node. A star, a plus, or a quest
// of a new node squashes into that node when both are the same
// operator with the same flags.
//
//nolint:gocognit,cyclop // A port of SimplifyWalker::PostVisit of RE2.
func simplify(re *regexp) (*regexp, bool) {
	switch re.op {
	case opConcat, opAlternate:
		subs := make([]*regexp, len(re.sub))
		changed := false

		for i, sub := range re.sub {
			var subChanged bool

			subs[i], subChanged = simplify(sub)
			changed = changed || subChanged
		}

		if !changed {
			return re, false
		}

		nre := newRegexp(re.op, re.flags)
		nre.sub = subs

		return nre, true

	case opCapture:
		sub, changed := simplify(re.sub[0])
		if !changed {
			return re, false
		}

		return capture(sub, re.flags, re.cap), true

	case opStar, opPlus, opQuest:
		sub, changed := simplify(re.sub[0])

		// A repetition of the empty string is the empty string.
		if sub.op == opEmptyMatch {
			return sub, true
		}

		if !changed {
			return re, false
		}

		if re.op == sub.op && re.flags == sub.flags {
			return sub, true
		}

		nre := newRegexp(re.op, re.flags)
		nre.sub = []*regexp{sub}

		return nre, true

	case opRepeat:
		sub, _ := simplify(re.sub[0])
		if sub.op == opEmptyMatch {
			return sub, true
		}

		return simplifyRepeat(sub, re.min, re.max, re.flags), true

	case opCharClass:
		// RE2 removes each character greater than 0xFF from a class, so
		// a class is never full, but it can be empty.
		if re.cc.size() == 0 {
			return newRegexp(opNoMatch, re.flags), true
		}

		return re, false

	default:
		return re, false
	}
}

// isEmptyOp reports whether re is an empty-width assertion.
func isEmptyOp(re *regexp) bool {
	switch re.op {
	case opBeginLine, opEndLine, opWordBoundary, opNoWordBoundary, opBeginText, opEndText:
		return true
	default:
		return false
	}
}

// simplifyRepeat expands re{lo,hi} into copies of re, like
// SimplifyWalker::SimplifyRepeat. RE2 builds "x{2,5}" as
// "xx(x(x(x)?)?)?", and "x{2,}" as "xx+".
func simplifyRepeat(re *regexp, lo, hi int, flags parseFlags) *regexp {
	// An empty-width assertion matches at most once.
	empty := isEmptyOp(re)
	if re.op == opConcat || re.op == opAlternate {
		empty = true

		for _, sub := range re.sub {
			empty = empty && isEmptyOp(sub)
		}
	}

	if empty {
		lo = min(lo, 1)
		hi = min(hi, 1)
	}

	if hi == -1 {
		switch lo {
		case 0:
			return starPlusOrQuest(opStar, re, flags)
		case 1:
			return starPlusOrQuest(opPlus, re, flags)
		}

		subs := make([]*regexp, 0, lo)
		for range lo - 1 {
			subs = append(subs, re)
		}

		subs = append(subs, starPlusOrQuest(opPlus, re, flags))

		return concat(subs, flags)
	}

	if lo == 0 && hi == 0 {
		return newRegexp(opEmptyMatch, flags)
	}

	if lo == 1 && hi == 1 {
		return re
	}

	var nre *regexp

	if lo > 0 {
		subs := make([]*regexp, lo)
		for i := range subs {
			subs[i] = re
		}

		nre = concat(subs, flags)
	}

	if hi > lo {
		suffix := starPlusOrQuest(opQuest, re, flags)
		for i := lo + 1; i < hi; i++ {
			suffix = starPlusOrQuest(opQuest, concat2(re, suffix, flags), flags)
		}

		if nre == nil {
			nre = suffix
		} else {
			nre = concat2(nre, suffix, flags)
		}
	}

	if nre == nil {
		return newRegexp(opNoMatch, flags)
	}

	return nre
}
