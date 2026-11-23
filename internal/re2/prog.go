package re2

import "slices"

// program is a compiled regular expression, like the Prog class of
// RE2. Start is the first instruction of a match that anchors at the
// start of the text. StartUnanchored is the first instruction of a
// match anywhere in the text.
type program struct {
	inst            []inst
	start           int
	startUnanchored int
	steps           int
}

// step counts one step of a walk over the program. It reports false
// when the walks take more than [maxSteps] steps.
func (p *program) step() bool {
	p.steps++

	return p.steps <= maxSteps
}

// sparseSet is a set of instruction indexes that iterates in the order
// of insertion, like the SparseSet class of RE2.
type sparseSet struct {
	dense  []int
	sparse []int
}

func newSparseSet(n int) *sparseSet {
	return &sparseSet{sparse: make([]int, n)}
}

func (s *sparseSet) contains(i int) bool {
	j := s.sparse[i]

	return j < len(s.dense) && s.dense[j] == i
}

func (s *sparseSet) insert(i int) {
	if s.contains(i) {
		return
	}

	s.sparse[i] = len(s.dense)
	s.dense = append(s.dense, i)
}

func (s *sparseSet) clear() {
	s.dense = s.dense[:0]
}

// isMatch reports whether the instruction id matches at the end of the
// text. The path to the match can record the bounds of capture groups.
func (p *program) isMatch(id int) bool {
	for range len(p.inst) {
		ip := &p.inst[id]

		switch ip.op {
		case instCapture, instNop:
			id = ip.out
		case instMatch:
			return true
		default:
			return false
		}
	}

	return false
}

// skipNops returns the first instruction from id on that is not a
// no-op instruction.
func (p *program) skipNops(id int) int {
	for id != 0 && p.inst[id].op == instNop {
		id = p.inst[id].out
	}

	return id
}

// optimize removes the no-op instructions from the branches of the
// program, like Prog::Optimize. It also marks each loop that matches
// any byte until the end of the text as an alt match instruction.
func (p *program) optimize() {
	q := newSparseSet(len(p.inst))
	add := func(id int) {
		if id != 0 {
			q.insert(id)
		}
	}

	add(p.start)

	// The queue grows while the loop walks it, so the loop reads its
	// length again after each instruction.
	for next := 0; next < len(q.dense); {
		ip := &p.inst[q.dense[next]]
		next++
		ip.out = p.skipNops(ip.out)
		add(ip.out)

		if ip.op == instAlt {
			ip.out1 = p.skipNops(ip.out1)
			add(ip.out1)
		}
	}

	q.clear()
	add(p.start)

	for next := 0; next < len(q.dense); {
		id := q.dense[next]
		next++
		ip := &p.inst[id]
		add(ip.out)

		if ip.op != instAlt {
			continue
		}

		add(ip.out1)

		j := &p.inst[ip.out]
		k := &p.inst[ip.out1]

		if j.op == instByteRange && j.out == id && j.lo == 0x00 && j.hi == maxLatin1 && p.isMatch(ip.out1) ||
			p.isMatch(ip.out) && k.op == instByteRange && k.out == id && k.lo == 0x00 && k.hi == maxLatin1 {
			ip.op = instAltMatch
		}
	}
}

// flattener holds the state of [program.flatten].
type flattener struct {
	p         *program
	reachable *sparseSet
	// Roots maps the index of each root instruction to the order in
	// which the flattener found it.
	roots     map[int]int
	rootOrder []int
	// Preds maps the index of each instruction to the alt instructions
	// that branch to it.
	preds map[int][]int
	stk   []int
}

func (f *flattener) markRoot(id int) {
	if _, ok := f.roots[id]; ok {
		return
	}

	f.roots[id] = len(f.rootOrder)
	f.rootOrder = append(f.rootOrder, id)
}

func (f *flattener) isRoot(id int) bool {
	_, ok := f.roots[id]

	return ok
}

// flatten returns the number of instructions of the program after RE2
// flattens it, like Prog::Flatten. RE2 splits the program at its
// roots. The roots are the fail instruction, the start instructions,
// and the instruction after each instruction that consumes a byte or
// checks a condition. Each instruction that two parts of the program
// reach is a root too. Each root becomes a list of the instructions
// that it reaches without a byte. The list refers to each other root
// that it reaches with one instruction. An instruction that the lists
// of several roots reach is in each of these lists.
func (p *program) flatten() (int, error) {
	f := &flattener{
		p:         p,
		reachable: newSparseSet(len(p.inst)),
		roots:     make(map[int]int),
		preds:     make(map[int][]int),
	}

	if !f.markSuccessors() {
		return 0, errTooManySteps
	}

	sorted := slices.Clone(f.rootOrder)
	slices.Sort(sorted)

	// RE2 skips the smallest root, which is the fail instruction.
	for i := len(sorted) - 1; i > 0; i-- {
		id := sorted[i]
		if id != p.startUnanchored && id != p.start && !f.markDominator(id) {
			return 0, errTooManySteps
		}
	}

	size := 0

	for i := range len(f.rootOrder) {
		n, ok := f.emitList(f.rootOrder[i])
		if !ok {
			return 0, errTooManySteps
		}

		size += n
	}

	return size, nil
}

// markSuccessors marks the start instructions and the instruction
// after each instruction that consumes a byte or checks a condition as
// roots, like Prog::MarkSuccessors. It also records the alt
// instructions that branch to each instruction. It reports false when
// it runs out of steps.
func (f *flattener) markSuccessors() bool {
	p := f.p

	f.markRoot(0)
	f.markRoot(p.startUnanchored)
	f.markRoot(p.start)

	f.reachable.clear()

	f.stk = append(f.stk[:0], p.startUnanchored)

	for len(f.stk) > 0 {
		id := f.stk[len(f.stk)-1]
		f.stk = f.stk[:len(f.stk)-1]

	loop:
		for !f.reachable.contains(id) {
			if !p.step() {
				return false
			}

			f.reachable.insert(id)

			ip := &p.inst[id]

			switch ip.op {
			case instAlt, instAltMatch:
				f.preds[ip.out] = append(f.preds[ip.out], id)
				f.preds[ip.out1] = append(f.preds[ip.out1], id)
				f.stk = append(f.stk, ip.out1)
				id = ip.out

			case instByteRange, instCapture, instEmptyWidth:
				f.markRoot(ip.out)

				id = ip.out

			case instNop:
				id = ip.out

			default:
				// A match or a fail instruction ends the path.
				break loop
			}
		}
	}

	return true
}

// markDominator marks each instruction that root reaches without a
// byte as a root when an instruction that root does not reach branches
// to it, like Prog::MarkDominator. It reports false when it runs out
// of steps.
//
// Unlike RE2, it skips each instruction that is a root already, and it
// stops at the first such branch. The roots stay the same. The loop
// then checks at most four instructions or branches for each step of
// the walk, so [maxSteps] also limits the loop. RE2 checks each branch
// to each instruction for each root. When many loops branch to one
// instruction, its time grows with the product of the roots and the
// branches.
func (f *flattener) markDominator(root int) bool {
	if !f.walkList(root, nil) {
		return false
	}

	for _, id := range f.reachable.dense {
		if f.isRoot(id) {
			continue
		}

		for _, pred := range f.preds[id] {
			if !f.reachable.contains(pred) {
				f.markRoot(id)

				break
			}
		}
	}

	return true
}

// emitList returns the number of instructions of the list of root,
// like Prog::EmitList. The list holds the instructions that root
// reaches without a byte and without another root. Of these, it holds
// each instruction that consumes a byte, checks a condition, matches,
// or fails, and each alt match instruction. It also holds one
// instruction for each other root that root reaches. It reports false
// when it runs out of steps.
func (f *flattener) emitList(root int) (int, bool) {
	n := 0
	ok := f.walkList(root, &n)

	return n, ok
}

// walkList walks from root over the instructions that do not consume a
// byte, like the loops of Prog::MarkDominator and Prog::EmitList. It
// stops at each other root. It leaves the instructions that it reaches
// in f.reachable. When n is not nil, it adds the number of
// instructions of the list of root to *n.
func (f *flattener) walkList(root int, n *int) bool {
	p := f.p
	count := func() {
		if n != nil {
			*n++
		}
	}

	f.reachable.clear()

	f.stk = append(f.stk[:0], root)

	for len(f.stk) > 0 {
		id := f.stk[len(f.stk)-1]
		f.stk = f.stk[:len(f.stk)-1]

	loop:
		for !f.reachable.contains(id) {
			if !p.step() {
				return false
			}

			f.reachable.insert(id)

			if id != root && f.isRoot(id) {
				// The list refers to the other root with a no-op.
				count()

				break
			}

			ip := &p.inst[id]

			switch ip.op {
			case instAltMatch:
				count()

				f.stk = append(f.stk, ip.out1)
				id = ip.out

			case instAlt:
				f.stk = append(f.stk, ip.out1)
				id = ip.out

			case instNop:
				id = ip.out

			default:
				// The instruction consumes a byte, checks a condition,
				// records a bound, matches, or fails.
				count()

				break loop
			}
		}
	}

	return true
}
