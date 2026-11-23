package re2

import "slices"

// splice is the result of one run of one round of factoring, like the
// Splice struct of RE2. It replaces the alternatives sub[start:end]
// with prefix, or with the concatenation of prefix and the alternation
// of suffixes.
type splice struct {
	prefix   *regexp
	suffixes []*regexp
	start    int
	end      int
}

// factorAlternation factors the common prefixes of the alternatives of
// sub, like Regexp::FactorAlternation, and returns the new list of
// alternatives. Round 1 factors common literal prefixes, round 2
// factors a common simple first node, and round 3 merges runs of
// literals and classes into one class. Rounds 1 and 2 factor the
// suffixes of each run again.
func factorAlternation(sub []*regexp, flags parseFlags) []*regexp {
	for round := 1; round <= 3; round++ {
		var splices []splice

		switch round {
		case 1:
			splices = factorRound1(sub)
		case 2:
			splices = factorRound2(sub)
		default:
			splices = factorRound3(sub, flags)
		}

		if len(splices) == 0 {
			continue
		}

		if round != 3 {
			for i := range splices {
				sp := &splices[i]
				sp.suffixes = factorAlternation(append([]*regexp(nil), sub[sp.start:sp.end]...), flags)
			}
		}

		var out []*regexp

		i := 0

		for _, sp := range splices {
			out = append(out, sub[i:sp.start]...)

			if round == 3 {
				out = append(out, sp.prefix)
			} else {
				suffix := concatOrAlternate(opAlternate, sp.suffixes, flags, false)
				out = append(out, concat([]*regexp{sp.prefix, suffix}, flags))
			}

			i = sp.end
		}

		sub = append(out, sub[i:]...)
	}

	return sub
}

// factorRound1 finds the runs of alternatives that start with a common
// literal string, and removes that string from them.
func factorRound1(sub []*regexp) []splice {
	var (
		splices   []splice
		runes     []rune
		runeFlags parseFlags
	)

	start := 0

	for i := 0; i <= len(sub); i++ {
		var (
			runesI []rune
			flagsI parseFlags
		)

		if i < len(sub) {
			runesI, flagsI = leadingString(sub[i])
			if flagsI == runeFlags {
				same := 0
				for same < len(runes) && same < len(runesI) && runes[same] == runesI[same] {
					same++
				}

				if same > 0 {
					// The alternative shares at least one character
					// with the run.
					runes = runes[:same]

					continue
				}
			}
		}

		// The run sub[start:i] ends here.
		if i-start >= 2 {
			prefix := literalString(runes, runeFlags)
			for j := start; j < i; j++ {
				sub[j] = removeLeadingString(sub[j], len(runes))
			}

			splices = append(splices, splice{prefix: prefix, start: start, end: i})
		}

		if i < len(sub) {
			start = i

			runes = append([]rune(nil), runesI...)
			runeFlags = flagsI
		}
	}

	return splices
}

// factorRound2 finds the runs of alternatives that start with a common
// node that [isFactorablePrefix] accepts. It removes that node from
// them.
func factorRound2(sub []*regexp) []splice {
	var (
		splices []splice
		first   *regexp
	)

	start := 0

	for i := 0; i <= len(sub); i++ {
		var firstI *regexp

		if i < len(sub) {
			firstI = leadingRegexp(sub[i])
			if first != nil && isFactorablePrefix(first) && equal(first, firstI) {
				continue
			}
		}

		// The run sub[start:i] ends here.
		if i-start >= 2 {
			prefix := first

			for j := start; j < i; j++ {
				sub[j] = removeLeadingRegexp(sub[j])
			}

			splices = append(splices, splice{prefix: prefix, start: start, end: i})
		}

		if i < len(sub) {
			start = i
			first = firstI
		}
	}

	return splices
}

// isFactorablePrefix reports whether round 2 of factoring can factor
// the node re. RE2 factors an empty-width assertion, a class, a dot
// that matches any character, and a repetition of a fixed count of a
// literal or of such a node.
func isFactorablePrefix(re *regexp) bool {
	switch re.op {
	case opBeginLine, opEndLine, opWordBoundary, opNoWordBoundary,
		opBeginText, opEndText, opCharClass, opAnyChar, opAnyByte:
		return true

	case opRepeat:
		if re.min != re.max {
			return false
		}

		switch re.sub[0].op {
		case opLiteral, opCharClass, opAnyChar, opAnyByte:
			return true
		default:
			return false
		}

	default:
		return false
	}
}

// factorRound3 finds the runs of alternatives that are literals or
// classes. It replaces each run with one class of their characters.
func factorRound3(sub []*regexp, flags parseFlags) []splice {
	var splices []splice

	start := 0

	for i := 0; i <= len(sub); i++ {
		if i < len(sub) && i > start && isLiteralOrClass(sub[start]) && isLiteralOrClass(sub[i]) {
			continue
		}

		// The run sub[start:i] ends here.
		if i-start >= 2 {
			cc := new(charClass)

			for _, re := range sub[start:i] {
				if re.op == opCharClass {
					for _, rg := range re.cc.ranges() {
						cc.addRangeFlags(rg[0], rg[1], re.flags)
					}

					continue
				}

				cc.addRangeFlags(re.rune, re.rune, re.flags)
			}

			merged := newCharClass(cc, flags&^foldCase)
			merged.merged = true

			splices = append(splices, splice{prefix: merged, start: start, end: i})
		}

		start = i
	}

	return splices
}

func isLiteralOrClass(re *regexp) bool {
	return re.op == opLiteral || re.op == opCharClass
}

// leadingString returns the literal characters that re starts with and
// their case folding, like Regexp::LeadingString.
func leadingString(re *regexp) ([]rune, parseFlags) {
	for re.op == opConcat && len(re.sub) > 0 {
		re = re.sub[0]
	}

	flags := re.flags & (foldCase | latin1)

	switch re.op {
	case opLiteral:
		return []rune{re.rune}, flags
	case opLiteralString:
		return re.runes, flags
	default:
		return nil, flags
	}
}

// removeLeadingString removes the first n literal characters from re,
// like Regexp::RemoveLeadingString. It edits re in place, and it
// returns re.
func removeLeadingString(re *regexp, n int) *regexp {
	// RE2 records at most four levels of concatenation.
	var stk []*regexp

	node := re
	for node.op == opConcat {
		if len(stk) < 4 {
			stk = append(stk, node)
		}

		node = node.sub[0]
	}

	switch node.op {
	case opLiteral:
		node.rune = 0
		node.op = opEmptyMatch

	case opLiteralString:
		switch {
		case n >= len(node.runes):
			node.runes = nil
			node.op = opEmptyMatch

		case n == len(node.runes)-1:
			node.rune = node.runes[len(node.runes)-1]
			node.runes = nil
			node.op = opLiteral

		default:
			node.runes = append([]rune(nil), node.runes[n:]...)
		}

	default:
		// The node does not start with a literal.
	}

	// If the literal is now empty, the concatenations might simplify
	// too.
	for _, c := range slices.Backward(stk) {
		if c.sub[0].op != opEmptyMatch {
			continue
		}

		if len(c.sub) == 2 {
			*c = *c.sub[1]

			continue
		}

		c.sub = append([]*regexp(nil), c.sub[1:]...)
	}

	return re
}

// leadingRegexp returns the node that re starts with, like
// Regexp::LeadingRegexp, or nil for an empty match.
func leadingRegexp(re *regexp) *regexp {
	if re.op == opEmptyMatch {
		return nil
	}

	if re.op == opConcat && len(re.sub) >= 2 {
		if re.sub[0].op == opEmptyMatch {
			return nil
		}

		return re.sub[0]
	}

	return re
}

// removeLeadingRegexp removes the node that re starts with, like
// Regexp::RemoveLeadingRegexp, and returns what is left.
func removeLeadingRegexp(re *regexp) *regexp {
	if re.op == opEmptyMatch {
		return re
	}

	if re.op == opConcat && len(re.sub) >= 2 {
		if re.sub[0].op == opEmptyMatch {
			return re
		}

		if len(re.sub) == 2 {
			return re.sub[1]
		}

		re.sub = append([]*regexp(nil), re.sub[1:]...)

		return re
	}

	return newRegexp(opEmptyMatch, re.flags)
}
