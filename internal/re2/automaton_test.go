package re2_test

import (
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/internal/re2"
)

// accepts reports whether a walk of the automaton reads every byte of
// text and ends in a match state.
func accepts(a *re2.Automaton, text string) bool {
	var (
		seen  = make([]int, a.Len())
		stamp = 0
	)

	// The closure function returns the states that read a byte or
	// match, and that the states reach without a byte.
	closure := func(states []int) []int {
		var out []int

		stamp++

		for len(states) > 0 {
			i := states[len(states)-1]
			states = states[:len(states)-1]

			if seen[i] == stamp {
				continue
			}

			seen[i] = stamp

			switch s := a.State(i); s.Op {
			case re2.StateAlt:
				states = append(states, s.Out, s.Alt)
			case re2.StateBytes, re2.StateMatch:
				out = append(out, i)
			case re2.StateFail:
			}
		}

		return out
	}

	current := closure([]int{a.Start()})

	for i := range len(text) {
		var next []int

		for _, j := range current {
			if s := a.State(j); s.Op == re2.StateBytes && s.Bytes.Contains(text[i]) {
				next = append(next, s.Out)
			}
		}

		current = closure(next)
	}

	for _, j := range current {
		if a.State(j).Op == re2.StateMatch {
			return true
		}
	}

	return false
}

// automatonTest is a pattern, texts that it matches in full, and texts
// that it does not match in full.
type automatonTest struct {
	pattern string
	accept  []string
	reject  []string
}

// envoyAutomatonTests returns the patterns of [TestAutomaton] by name
// for which Envoy 1.40.2 gave the same results. The path regex of a
// route of that Envoy held "/" and then the pattern in a group. For
// each text of the accept field, the route matched an HTTP/2 request
// whose path held "/" and then the text. It did not match that request
// for any text of the reject field.
func envoyAutomatonTests() map[string]automatonTest {
	return map[string]automatonTest{
		"class of a character outside ASCII": {
			pattern: "[é]",
			accept:  []string{"\xc3", "\xa9"},
			reject:  []string{"é", "\xe9", ""},
		},
		"negated class of a character outside ASCII": {
			pattern: "[^é]",
			accept:  []string{"a", "\xe9", "\xc4"},
			reject:  []string{"é", "\xc3", "\xa9"},
		},
		"range between two characters outside ASCII": {
			pattern: "[à-ÿ]",
			accept:  []string{"\xa0", "\xb5", "\xc3", "\xbf"},
			reject:  []string{"\xe0", "\xff", "\xc4", "à"},
		},
		"character outside ASCII": {
			pattern: "é",
			accept:  []string{"é"},
			reject:  []string{"\xe9", "\xc3", "éé"},
		},
		"repetition of a character outside ASCII": {
			pattern: "é+",
			accept:  []string{"é", "é\xa9", "é\xa9\xa9"},
			reject:  []string{"éé", "\xc3"},
		},
		"counted repetition of a character outside ASCII": {
			pattern: "é{2}",
			accept:  []string{"é\xa9"},
			reject:  []string{"éé", "é"},
		},
		"optional character outside ASCII": {
			pattern: "é?",
			accept:  []string{"\xc3", "é"},
			reject:  []string{"", "\xa9"},
		},
		"hex escape of a byte outside ASCII": {
			pattern: `\xC3`,
			accept:  []string{"\xc3"},
			reject:  []string{"é", "\xa9"},
		},
		"hex escapes of the bytes of a character": {
			pattern: `\xC3\xA9`,
			accept:  []string{"é"},
			reject:  []string{"\xc3", "\xe9"},
		},
		"dot": {
			pattern: ".",
			accept:  []string{"a", "\xc3", "\xff"},
			reject:  []string{"é", ""},
		},
		"negated class": {
			pattern: "[^a]",
			accept:  []string{"b", "\xc3"},
			reject:  []string{"a", "é"},
		},
		"any byte": {
			pattern: `\C`,
			accept:  []string{"a", "\xff"},
			reject:  []string{"é", ""},
		},
		"case of ASCII letters": {
			pattern: "(?i)ab1",
			accept:  []string{"ab1", "AB1", "aB1"},
			reject:  []string{"ab", "bb1"},
		},
		"case of a character outside ASCII": {
			pattern: "(?i)é",
			accept:  []string{"é"},
			reject:  []string{"É", "\xe3\xa9"},
		},
		"case of a Latin-1 letter": {
			pattern: `(?i)\xE9`,
			accept:  []string{"\xe9"},
			reject:  []string{"\xc9"},
		},
		"case of a class": {
			pattern: `(?i)[b-d\xE9]`,
			accept:  []string{"b", "D", "\xe9"},
			reject:  []string{"a", "E", "\xc9"},
		},
		"Unicode class": {
			pattern: `\pL`,
			accept:  []string{"a", "\xe9", "\xb5"},
			reject:  []string{"\xd7", "é", "1"},
		},
		"negated Unicode class": {
			pattern: `\PL`,
			accept:  []string{"\xd7", "1"},
			reject:  []string{"a", "\xe9", "é"},
		},
		"alternation with an empty alternative": {
			pattern: "ab|cd|",
			accept:  []string{"ab", "cd", ""},
			reject:  []string{"a", "abcd"},
		},
		"star of a group": {
			pattern: "(ab)*",
			accept:  []string{"", "ab", "abab"},
			reject:  []string{"a", "aba"},
		},
		"plus of an optional operand": {
			pattern: "(a?)+b",
			accept:  []string{"b", "ab", "aab"},
			reject:  []string{"", "a"},
		},
		"counted repetition": {
			pattern: "a{2,3}",
			accept:  []string{"aa", "aaa"},
			reject:  []string{"a", "aaaa"},
		},
		"quoted text": {
			pattern: `\Qa.b\E`,
			accept:  []string{"a.b"},
			reject:  []string{"axb"},
		},
		"repetition of an assertion": {
			pattern: `(?:^)*(\b)+a`,
			accept:  []string{"a"},
			reject:  []string{"", "aa"},
		},
		"class without a byte": {
			pattern: `[^\x00-\xff]`,
			reject:  []string{"", "a", "\xff"},
		},
		"alternative with a class without a byte": {
			pattern: `a[^\x00-\xff]|b`,
			accept:  []string{"b"},
			reject:  []string{"a", ""},
		},
		"star of a class without a byte": {
			pattern: `(?:[^\x00-\xff])*a`,
			accept:  []string{"a"},
			reject:  []string{"", "aa"},
		},
		"plus of a class without a byte": {
			pattern: `(?:[^\x00-\xff])+a`,
			reject:  []string{"a", ""},
		},
	}
}

// automatonTests returns the patterns of [TestAutomaton] by name. They
// hold the patterns of [envoyAutomatonTests]. They also hold patterns
// with a line feed in a text, and the path of a request cannot hold a
// line feed. The other patterns hold an assertion whose result depends
// on the text around the match.
func automatonTests() map[string]automatonTest {
	tests := envoyAutomatonTests()

	tests["dot and a line feed"] = automatonTest{
		pattern: ".",
		reject:  []string{"\n"},
	}
	tests["dot with the s flag and a line feed"] = automatonTest{
		pattern: "(?s).",
		accept:  []string{"\n", "a", "\xc3"},
		reject:  []string{"é"},
	}
	tests["negated class and a line feed"] = automatonTest{
		pattern: "[^a]",
		accept:  []string{"\n"},
	}
	tests["anchors at both ends"] = automatonTest{
		pattern: "^a$",
		accept:  []string{"a"},
		reject:  []string{"aa", ""},
	}
	// RE2 does not match the text "ab", because the "$" fails before
	// the "b". The automaton treats the assertion as passed.
	tests["assertion that fails"] = automatonTest{
		pattern: `a$b`,
		accept:  []string{"ab"},
		reject:  []string{"a", "b"},
	}
	tests["word boundary that fails"] = automatonTest{
		pattern: `a\bb`,
		accept:  []string{"ab"},
	}

	return tests
}

// TestAutomaton checks the texts that the automaton of each pattern of
// [automatonTests] accepts.
func TestAutomaton(t *testing.T) {
	t.Parallel()

	for name, tt := range automatonTests() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			a, err := re2.NewAutomaton(tt.pattern)
			require.NoError(t, err)

			for _, text := range tt.accept {
				assert.True(t, accepts(a, text), "text %q", text)
			}

			for _, text := range tt.reject {
				assert.False(t, accepts(a, text), "text %q", text)
			}
		})
	}
}

// The pieces of the random patterns of
// [TestAutomatonMatchesLatin1Regexp]. They leave out each empty-width
// assertion, because the automaton treats it as passed. They also
// leave out each case flag for a character outside ASCII. The [regexp]
// package folds the case of such a character, and RE2 in Latin-1 mode
// does not.
var (
	latin1Atoms = []string{
		"a", "b", "k", "K", "é", "ÿ", ".", "(?s:.)", "[a-z]", "[^a]", `[^\n]`, `\d`, `\w`, `\W`, `\s`, `\pL`,
		`\PS`, `\pP`, "[[:alpha:]]", "[[:^punct:]]", "(?i:a)", "(?i:k)", "(?i:[a-z])", "(?i:[k-s])", `\xff`,
		`[\x00-\xff]`, "[à-ÿ]", "[é]", "[^é]", `\Qa.b\E`, "", "[ab]", "[Aa]", "[Kk]", "[a]", "(?i:[1])", "1",
		`\x{e9}`, `\351`, `[\pL\d]`, "ab", "abc", "é1",
	}
	latin1Groups = []string{"(", "(?:", "(?s:", "(?U:", "(?-s:"}

	// The bytes of the texts of the test.
	latin1Bytes = []byte{'a', 'k', 'K', '1', '\n', '.', 0xc3, 0xa9, 0xe9, 0xff}
)

// latin1Pattern returns a random pattern of nested groups,
// alternations, and repetitions of [latin1Atoms].
func latin1Pattern(rnd *rand.Rand, depth int) string {
	pick := func(s []string) string { return s[rnd.IntN(len(s))] }

	r := rnd.Float64()
	if depth <= 0 || r < 0.3 {
		atom := pick(latin1Atoms)

		q := pick(randomQuantifiers)
		if q != "" && atom != "" {
			atom = "(?:" + atom + ")"
		}

		return atom + q
	}

	parts := make([]string, 2+rnd.IntN(3))
	for i := range parts {
		parts[i] = latin1Pattern(rnd, depth-1)
	}

	sep := ""
	if r < 0.65 {
		sep = "|"
	}

	return pick(latin1Groups) + strings.Join(parts, sep) + ")" + pick(randomQuantifiers)
}

// latin1 returns the UTF-8 text whose characters are the bytes of s.
func latin1(s string) string {
	runes := make([]rune, len(s))
	for i := range len(s) {
		runes[i] = rune(s[i])
	}

	return string(runes)
}

// latin1Texts returns every text of up to two of [latin1Bytes], and
// random texts of three to eight of them.
func latin1Texts(rnd *rand.Rand) []string {
	texts := []string{""}

	for from, n := 0, 0; n < 2; n++ {
		end := len(texts)

		for _, text := range texts[from:end] {
			for _, b := range latin1Bytes {
				texts = append(texts, text+string([]byte{b}))
			}
		}

		from = end
	}

	for range 400 {
		text := make([]byte, 3+rnd.IntN(6))
		for i := range text {
			text[i] = latin1Bytes[rnd.IntN(len(latin1Bytes))]
		}

		texts = append(texts, string(text))
	}

	return texts
}

// TestAutomatonMatchesLatin1Regexp compares the automaton with
// [regexp] for random patterns from a fixed seed. A pattern in Latin-1
// mode matches a text when the pattern and the text match after the
// conversion of each of their bytes to one UTF-8 character. The test
// fails when the automaton of a pattern accepts another set of texts
// than the regexp of the converted pattern matches in full.
func TestAutomatonMatchesLatin1Regexp(t *testing.T) {
	t.Parallel()

	rnd := rand.New(rand.NewPCG(3, 4))
	texts := latin1Texts(rnd)
	seen := make(map[string]bool)

	for compared := 0; compared < 200; {
		pattern := latin1Pattern(rnd, 1+rnd.IntN(4))
		if seen[pattern] {
			continue
		}

		seen[pattern] = true

		// RE2 and regexp each limit the nested repetitions of a pattern
		// in their own way. The test therefore skips a pattern that
		// either of them rejects.
		a, err := re2.NewAutomaton(pattern)
		if err != nil {
			continue
		}

		want, err := regexp.Compile("^(?:" + latin1(pattern) + ")$")
		if err != nil {
			continue
		}

		compared++

		for _, text := range texts {
			if got := accepts(a, text); got != want.MatchString(latin1(text)) {
				assert.Failf(t, "automaton differs from regexp", "pattern %q text %q automaton %t", pattern, text, got)

				break
			}
		}
	}
}

// TestAutomatonPrefix checks the bytes with which every text of a
// pattern starts.
func TestAutomatonPrefix(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		pattern  string
		want     string
		complete bool
	}{
		"literal": {
			pattern:  "/items/1",
			want:     "/items/1",
			complete: true,
		},
		"literal before a repetition": {
			pattern: "/a/.*",
			want:    "/a/",
		},
		"literal between anchors": {
			pattern:  "^abc$",
			want:     "abc",
			complete: true,
		},
		"literal in a group": {
			pattern:  "(a)(?:b)",
			want:     "ab",
			complete: true,
		},
		"letter that ignores case": {
			pattern: "(?i)/1a",
			want:    "/1",
		},
		"character outside ASCII": {
			pattern:  "/é",
			want:     "/\xc3\xa9",
			complete: true,
		},
		"hex escapes of the bytes of a character": {
			pattern:  `/\xC3\xA9`,
			want:     "/\xc3\xa9",
			complete: true,
		},
		"class of a character outside ASCII": {
			pattern: "/[é]",
			want:    "/",
		},
		"repetition of a character outside ASCII": {
			pattern: "/é+",
			want:    "/\xc3\xa9",
		},
		"class of one character": {
			pattern:  "[.]",
			want:     ".",
			complete: true,
		},
		"alternation": {
			pattern: "a|b",
		},
		"empty pattern": {
			complete: true,
		},
		"class without a byte": {
			pattern: `a[^\x00-\xff]`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			a, err := re2.NewAutomaton(tt.pattern)
			require.NoError(t, err)

			got, complete := a.Prefix()
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.complete, complete)
		})
	}
}

// TestNewAutomatonSyntax checks that NewAutomaton rejects each pattern
// of [syntaxTests] that RE2 does not parse, with the message of RE2,
// and accepts each other pattern.
func TestNewAutomatonSyntax(t *testing.T) {
	t.Parallel()

	for name, tt := range syntaxTests() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := re2.NewAutomaton(tt.pattern)
			if tt.err == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, re2.ErrSyntax)
			assert.EqualError(t, err, re2.ErrSyntax.Error()+": "+tt.err)
		})
	}
}

// TestNewAutomatonAcceptsProgramSizePatterns checks that each pattern
// of [sizeTests], which RE2 compiles, has an automaton.
func TestNewAutomatonAcceptsProgramSizePatterns(t *testing.T) {
	t.Parallel()

	for name, tt := range sizeTests() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := re2.NewAutomaton(tt.pattern)
			require.NoError(t, err)
		})
	}
}

// TestNewAutomatonTooLarge checks that NewAutomaton rejects a pattern
// whose automaton needs more states than the memory budget of RE2
// holds instructions.
func TestNewAutomatonTooLarge(t *testing.T) {
	t.Parallel()

	// RE2 joins the repetitions of one character that follow each
	// other, and it does not join the repetitions of two characters.
	// The automaton needs one state for each of the 700000 characters.
	_, err := re2.NewAutomaton(strings.Repeat("a{1000}b{1000}", 350))
	require.ErrorIs(t, err, re2.ErrTooLarge)
}

// TestByteSet checks the two operations of a set of bytes on the sets
// of the first states of two automatons.
func TestByteSet(t *testing.T) {
	t.Parallel()

	first := func(pattern string) re2.ByteSet {
		a, err := re2.NewAutomaton(pattern)
		require.NoError(t, err)

		s := a.State(a.Start())
		require.Equal(t, re2.StateBytes, s.Op)

		return s.Bytes
	}

	lower, digits, hex := first("[a-z]"), first("[0-9]"), first("[0-9a-f]")

	assert.True(t, lower.Contains('a'))
	assert.True(t, lower.Contains('z'))
	assert.False(t, lower.Contains('A'))
	assert.False(t, lower.Contains(0xff))
	assert.True(t, first(`[\x00\xff]`).Contains(0xff))
	assert.True(t, first(`[\x00\xff]`).Contains(0x00))

	assert.False(t, lower.Intersects(digits))
	assert.True(t, lower.Intersects(hex))
	assert.True(t, hex.Intersects(digits))
	assert.False(t, lower.Intersects(re2.ByteSet{}))
}
