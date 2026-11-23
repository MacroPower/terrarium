package re2_test

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.jacobcolvin.com/terrarium/internal/re2"
)

var (
	// class64 is a class of 64 single characters, so its program holds
	// 64 instructions that match a byte.
	class64 = func() string {
		var b strings.Builder

		b.WriteString("[")

		for i := range 64 {
			fmt.Fprintf(&b, `\x%02x`, 0x80+2*i)
		}

		b.WriteString("]")

		return b.String()
	}()

	// atBudget is a pattern for which the compiler of RE2 allocates
	// 698996 instructions, the most that the memory budget of RE2
	// holds. The class at its end does not match a byte in Latin-1
	// mode, so the instructions before the class are unreachable.
	atBudget = strings.Repeat(`\PS{1000}`, 22) + `\PS{548}aaaa[^\x00-\xff]`
)

// sizeTest is a pattern and the size of the program that RE2 compiles
// for it.
type sizeTest struct {
	pattern string
	want    int
}

// sizeTests returns the patterns of [TestProgramSize] by name. Envoy
// 1.40.2 reported each size in the want field, with the runtime value
// re2.max_program_size.warn_level set to zero.
func sizeTests() map[string]sizeTest {
	nested := "(?:|x|" + class64 + ")*"
	for _, v := range "uvwxyz" {
		nested = "(?:(?:" + string(v) + "+?|" + nested + ")+?|)*"
	}

	return map[string]sizeTest{
		"one literal character": {
			pattern: "a",
			want:    5,
		},
		"literal path of 97 characters": {
			pattern: strings.Repeat("a", 97),
			want:    101,
		},
		"literal path of 151 characters": {
			pattern: "/" + strings.Repeat("a", 150),
			want:    155,
		},
		"repetition with a count": {
			pattern: "/a{101}",
			want:    106,
		},
		// RE2 matches a literal after "^" with a string comparison, and
		// it drops the anchors.
		"repetition with a count between anchors": {
			pattern: "^/a{101}$",
			want:    105,
		},
		"literal prefix before an alternation": {
			pattern: "^abc(?:d|e)",
			want:    5,
		},
		"repetition of a class": {
			pattern: "[a-z]{1000}",
			want:    1004,
		},
		"nested repetitions in capture groups": {
			pattern: "^(((a{10}){10}){10})$",
			want:    1224,
		},
		"host with the port suffix": {
			pattern: "^a{1000}(:[0-9]+)?$",
			want:    1008,
		},
		"repetition with a lower count": {
			pattern: "a{3,}",
			want:    8,
		},
		"repetition with two counts": {
			pattern: "a{1,3}",
			want:    9,
		},
		"repetition with a count of zero": {
			pattern: "a{0}",
			want:    4,
		},
		"star of a dot": {
			pattern: ".*",
			want:    6,
		},
		"star of a dot that matches a line feed": {
			pattern: "(?s).*",
			want:    6,
		},
		"loop that matches any byte until the end": {
			pattern: "a(?s:.*)",
			want:    7,
		},
		"star of a group that matches the empty string": {
			pattern: "(a*)*",
			want:    11,
		},
		"alternation of methods": {
			pattern: "^(GET|POST|PUT)$",
			want:    13,
		},
		"alternation of any character and a line feed": {
			pattern: `(.|\n){900}`,
			want:    2704,
		},
		"alternation with a common prefix": {
			pattern: "ab|a|b",
			want:    8,
		},
		"alternation with a duplicate": {
			pattern: "a|a|b",
			want:    7,
		},
		"alternation of anchored literals": {
			pattern: "^a|^b",
			want:    3,
		},
		"negated class": {
			pattern: "[^a]",
			want:    6,
		},
		"Unicode class": {
			pattern: `\pP{600}`,
			want:    9004,
		},
		"Unicode class without Latin-1 characters": {
			pattern: `\p{Greek}`,
			want:    1,
		},
		"POSIX class": {
			pattern: "[[:alpha:]]{10}",
			want:    14,
		},
		"word boundaries": {
			pattern: `\bfoo\b`,
			want:    9,
		},
		"capture groups": {
			pattern: "(a)(b)",
			want:    10,
		},
		"named capture group": {
			pattern: "(?P<n>a)+",
			want:    8,
		},
		"quoted text": {
			pattern: `\Qa.b\E`,
			want:    7,
		},
		"octal escapes": {
			pattern: `\101\351`,
			want:    6,
		},
		// Envoy reads each byte of a pattern as one character, and this
		// character takes two bytes.
		"character of two bytes": {
			pattern: "\u00e9",
			want:    6,
		},
		"class of a character of two bytes": {
			pattern: "[\u00e9]{1000}",
			want:    2004,
		},
		"character of two bytes without case": {
			pattern: "(?i)\u00e9",
			want:    6,
		},
		"ASCII letter without case": {
			pattern: "(?i)k",
			want:    5,
		},
		// In Latin-1 mode, RE2 folds the case of the ASCII letters only.
		"negated class without case": {
			pattern: "(?i)[^\u00e9]",
			want:    7,
		},
		"repetitions that fill the longest pattern": {
			pattern: strings.Repeat("a{1000}", 142),
			want:    142004,
		},
		"class with the most ranges in the longest pattern": {
			pattern: strings.Repeat(`\PS`, 333),
			want:    5332,
		},
		// RE2 coalesces a repetition of a node with the same node that
		// follows it.
		"star and a literal": {
			pattern: "a*a",
			want:    6,
		},
		"two plus repetitions": {
			pattern: "a+a+",
			want:    7,
		},
		"star and a class": {
			pattern: "[a-z]*[a-z]",
			want:    6,
		},
		"star of an alternation and a literal": {
			pattern: "(?:a|a)*a",
			want:    7,
		},
		// RE2 does not squash two loops with other flags or another
		// greediness. When it flattens the program, it copies the class
		// of the inner loop into the list of each outer loop.
		"loops with other flags": {
			pattern: `(?s:(?:|\PS)*)*`,
			want:    42,
		},
		"loops with another greediness": {
			pattern: `(?:(?:|\PS)*?)*`,
			want:    42,
		},
		"loops with other flags in a repetition": {
			pattern: `(?:(?s:(?:|\PS)*)*){300}`,
			want:    11404,
		},
		"loops with other flags in a repetition after a literal": {
			pattern: `/(?:(?s:(?:|\PS)*)*){300}`,
			want:    11405,
		},
		"loop with a lower count around a loop": {
			pattern: "(?:(?:|" + class64 + ")*?){2,}",
			want:    204,
		},
		"loop with a lower count in a repetition with two counts": {
			pattern: `(?:(?:(?s:\PS|\PS)??){2,}){0,2}`,
			want:    96,
		},
		"loops nested two deep": {
			pattern: "(?:(?:x+?|(?:|x|" + class64 + ")*)+?|)*",
			want:    213,
		},
		"loops nested seven deep": {
			pattern: nested,
			want:    608,
		},
		// RE2 compiles each empty group to a no-op instruction, and it
		// removes the no-op instructions before it reports the size.
		"empty groups in a repetition": {
			pattern: "(?:" + strings.Repeat("(?:)", 201) + "){1000}",
			want:    4,
		},
		"literal and empty groups in a repetition": {
			pattern: "(?:x" + strings.Repeat("(?:)", 199) + "){1000}",
			want:    1004,
		},
		"empty groups at the memory budget": {
			pattern: "(?:" + strings.Repeat("(?:)", 698) + "){1000}" + strings.Repeat("(?:)", 992),
			want:    4,
		},
		// A program that never matches keeps the fail instruction only.
		"unreachable instructions at the memory budget": {
			pattern: atBudget,
			want:    1,
		},
	}
}

// TestProgramSize checks the size of the program that RE2 compiles for
// each pattern of [sizeTests].
func TestProgramSize(t *testing.T) {
	t.Parallel()

	for name, tt := range sizeTests() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := re2.ProgramSize(tt.pattern)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestProgramSizeLongRepetitions checks the size of patterns that RE2
// coalesces into one repetition of more than 1000 copies. The program
// of such a pattern nests a loop for each copy. The test also checks
// that ProgramSize allocates less than 1 GiB and returns within 10
// seconds for each pattern. A step that is quadratic in the number of
// loops takes minutes and tens of GiB for these patterns.
//
// The test does not call t.Parallel, so no other test of the package
// allocates memory while it reads the memory statistics.
//
//nolint:paralleltest // see comment above.
func TestProgramSizeLongRepetitions(t *testing.T) {
	tests := map[string]sizeTest{
		// Envoy 1.40.2 reported this size. Each loop branches to the
		// match instruction, so the flattening checks 100000
		// instructions that branch to it.
		"repetitions of a loop with two counts": {
			pattern: strings.Repeat("a{0,1000}", 100),
			want:    200004,
		},
		// The class does not match a byte in Latin-1 mode, so the
		// program never matches. The compiler still compiles each loop.
		"repetitions of a loop with two counts before a class that matches no byte": {
			pattern: strings.Repeat("a{0,1000}", 109) + `[^\x00-\xff]`,
			want:    1,
		},
		"repetitions of a loop of an alternation": {
			pattern: strings.Repeat("(?:a|b){0,1000}", 60),
			want:    120004,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats

			runtime.ReadMemStats(&before)

			start := time.Now()

			done := make(chan struct{})

			var (
				got int
				err error
			)

			go func() {
				defer close(done)

				got, err = re2.ProgramSize(tt.pattern)
			}()

			select {
			case <-done:
			case <-time.After(10 * time.Second):
				require.FailNow(t, "ProgramSize did not return within 10 seconds")
			}

			elapsed := time.Since(start)

			runtime.ReadMemStats(&after)

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<30), "bytes allocated")
			t.Logf("ProgramSize took %s", elapsed)
		})
	}
}

// syntaxTest is a pattern and the message of RE2 for it. The message
// is empty for a pattern that RE2 parses.
type syntaxTest struct {
	pattern string
	err     string
}

// syntaxTests returns the patterns of [TestProgramSizeSyntax] by name.
// For each pattern that RE2 does not parse in the Latin-1 mode of
// Envoy, Envoy 1.40.2 reported the message in the err field.
func syntaxTests() map[string]syntaxTest {
	return map[string]syntaxTest{
		"escape of a character greater than 0xFF": {
			pattern: `\x{100}`,
			err:     `invalid escape sequence: \x{100`,
		},
		"class of characters greater than 0xFF": {
			pattern: `[\x{100}-\x{200}]`,
			err:     `invalid escape sequence: \x{100`,
		},
		"escape of 0xFF": {
			pattern: `\x{FF}`,
		},
		"hex escape that ends after its brace": {
			pattern: `\x{`,
			err:     "invalid UTF-8",
		},
		"octal escape greater than 0xFF": {
			pattern: `\400`,
			err:     `invalid escape sequence: \400`,
		},
		"Unicode class of a name that RE2 does not know": {
			pattern: `\p{Letter}`,
			err:     `invalid character class range: \p{Letter}`,
		},
		"Unicode class of a script of Unicode 15": {
			pattern: `\p{Kawi}`,
		},
		"Unicode class of a script of Unicode 16": {
			pattern: `\p{Garay}`,
			err:     `invalid character class range: \p{Garay}`,
		},
		"Unicode class of a category": {
			pattern: `\pL`,
		},
		"any byte": {
			pattern: `\C`,
		},
		"end of text before a line feed": {
			pattern: `\Z`,
			err:     `invalid escape sequence: \Z`,
		},
		"look-ahead assertion": {
			pattern: "(?=a)",
			err:     "invalid perl operator: (?=",
		},
		"stacked repetitions": {
			pattern: "a**",
			err:     "bad repetition operator: **",
		},
		"repetition of more than 1000": {
			pattern: "a{1001}",
			err:     "invalid repetition size: {1001}",
		},
		"nested repetitions of more than 1000": {
			pattern: "(a{2}){501}",
			err:     "invalid repetition size: {501}",
		},
		"open group": {
			pattern: "(",
			err:     "missing ): (",
		},
		"open group after a Latin-1 character": {
			pattern: "\u00e9(",
			err:     "missing ): \u00e9(",
		},
		"unexpected parenthesis": {
			pattern: ")",
			err:     "unexpected ): )",
		},
		"open class": {
			pattern: "[a",
			err:     "missing ]: [a",
		},
		"trailing backslash": {
			pattern: `a\`,
			err:     `trailing \`,
		},
		"unknown POSIX class": {
			pattern: "[[:foo:]]",
			err:     "invalid character class range: [:foo:]",
		},
		"reversed range": {
			pattern: "[b-a]",
			err:     "invalid character class range: b-a",
		},
		"negated flags without a flag": {
			pattern: "(?-)",
			err:     "invalid perl operator: (?-)",
		},
		"open named capture group": {
			pattern: "(?P<n",
			err:     "invalid named capture group: (?P<n",
		},
		"brace that does not start a repetition": {
			pattern: "a{,3}",
		},
	}
}

// TestProgramSizeSyntax checks that ProgramSize rejects each pattern of
// [syntaxTests] that RE2 does not parse, with the message of RE2, and
// accepts each other pattern.
func TestProgramSizeSyntax(t *testing.T) {
	t.Parallel()

	for name, tt := range syntaxTests() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := re2.ProgramSize(tt.pattern)
			if tt.err == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, re2.ErrSyntax)
			assert.EqualError(t, err, re2.ErrSyntax.Error()+": "+tt.err)
		})
	}
}

// tooLargeTests returns the patterns of [TestProgramSizeTooLarge] by
// name. RE2 does not compile any of them, and Envoy 1.40.2 rejects each
// of them with the error "pattern too large - compile failed".
func tooLargeTests() map[string]string {
	return map[string]string{
		// The compiler of RE2 allocates one instruction more than the
		// memory budget of RE2 holds, and the unreachable instructions
		// do not change that count.
		"unreachable instructions past the memory budget": strings.Replace(atBudget, "aaaa", "aaaaa", 1),
		"empty groups past the memory budget": "(?:" + strings.Repeat("(?:)", 698) + "){1000}" +
			strings.Repeat("(?:)", 993),
		// RE2 needs about 3.4 million instructions for this pattern.
		"repetitions of a class with many ranges": strings.Repeat(`\PS{1000}`, 111),
	}
}

// TestProgramSizeTooLarge checks that ProgramSize rejects each pattern
// of [tooLargeTests], because RE2 does not compile it within its memory
// budget.
func TestProgramSizeTooLarge(t *testing.T) {
	t.Parallel()

	for name, pattern := range tooLargeTests() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := re2.ProgramSize(pattern)
			require.ErrorIs(t, err, re2.ErrTooLarge)
			assert.EqualError(t, err, "program too large for the memory budget of RE2")
		})
	}
}
