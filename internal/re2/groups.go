package re2

import "unicode"

// group is a named class of characters, like the UGroup struct of RE2.
// It holds the Latin-1 characters of the class, because RE2 removes the
// others in Latin-1 mode.
type group struct {
	members charClass
	// Sign is -1 for the negation of the class, such as \D.
	sign int
}

// addTo adds the characters of g to cc, like AddUGroup of RE2. When
// flags fold case, a group also adds the other case of each ASCII
// letter that it holds. A negated group then leaves out both cases of
// each ASCII letter that its class holds.
func (g group) addTo(cc *charClass, flags parseFlags) {
	tmp := new(charClass)
	for _, rg := range g.members.ranges() {
		tmp.addRangeFlags(rg[0], rg[1], flags)
	}

	if g.sign < 0 {
		tmp.negate()
	}

	cc.add(tmp)
}

func newGroup(sign int, ranges ...[2]rune) group {
	g := group{sign: sign}
	for _, rg := range ranges {
		g.members.addRange(rg[0], rg[1])
	}

	return g
}

// groupPair adds the group of the given ranges to groups under name,
// and its negation under negated.
func groupPair(groups map[string]group, name, negated string, ranges ...[2]rune) {
	groups[name] = newGroup(1, ranges...)
	groups[negated] = newGroup(-1, ranges...)
}

var (
	// PerlGroups are the Perl classes of RE2, such as \d.
	perlGroups = newPerlGroups()

	// PosixGroups are the POSIX classes of RE2, such as [:alnum:].
	posixGroups = newPOSIXGroups()

	// UnicodeGroupNames are the names of the Unicode groups of RE2, from
	// unicode_groups.cc of release 2025-11-05. RE2 also accepts the name
	// "Any".
	unicodeGroupNames = []string{
		"Adlam", "Ahom", "Anatolian_Hieroglyphs", "Arabic", "Armenian",
		"Avestan", "Balinese", "Bamum", "Bassa_Vah", "Batak", "Bengali",
		"Bhaiksuki", "Bopomofo", "Brahmi", "Braille", "Buginese", "Buhid",
		"C", "Canadian_Aboriginal", "Carian", "Caucasian_Albanian", "Cc",
		"Cf", "Chakma", "Cham", "Cherokee", "Chorasmian", "Co", "Common",
		"Coptic", "Cs", "Cuneiform", "Cypriot", "Cypro_Minoan", "Cyrillic",
		"Deseret", "Devanagari", "Dives_Akuru", "Dogra", "Duployan",
		"Egyptian_Hieroglyphs", "Elbasan", "Elymaic", "Ethiopic", "Georgian",
		"Glagolitic", "Gothic", "Grantha", "Greek", "Gujarati",
		"Gunjala_Gondi", "Gurmukhi", "Han", "Hangul", "Hanifi_Rohingya",
		"Hanunoo", "Hatran", "Hebrew", "Hiragana", "Imperial_Aramaic",
		"Inherited", "Inscriptional_Pahlavi", "Inscriptional_Parthian",
		"Javanese", "Kaithi", "Kannada", "Katakana", "Kawi", "Kayah_Li",
		"Kharoshthi", "Khitan_Small_Script", "Khmer", "Khojki", "Khudawadi",
		"L", "Lao", "Latin", "Lepcha", "Limbu", "Linear_A", "Linear_B",
		"Lisu", "Ll", "Lm", "Lo", "Lt", "Lu", "Lycian", "Lydian", "M",
		"Mahajani", "Makasar", "Malayalam", "Mandaic", "Manichaean",
		"Marchen", "Masaram_Gondi", "Mc", "Me", "Medefaidrin",
		"Meetei_Mayek", "Mende_Kikakui", "Meroitic_Cursive",
		"Meroitic_Hieroglyphs", "Miao", "Mn", "Modi", "Mongolian", "Mro",
		"Multani", "Myanmar", "N", "Nabataean", "Nag_Mundari", "Nandinagari",
		"Nd", "New_Tai_Lue", "Newa", "Nko", "Nl", "No", "Nushu",
		"Nyiakeng_Puachue_Hmong", "Ogham", "Ol_Chiki", "Old_Hungarian",
		"Old_Italic", "Old_North_Arabian", "Old_Permic", "Old_Persian",
		"Old_Sogdian", "Old_South_Arabian", "Old_Turkic", "Old_Uyghur",
		"Oriya", "Osage", "Osmanya", "P", "Pahawh_Hmong", "Palmyrene",
		"Pau_Cin_Hau", "Pc", "Pd", "Pe", "Pf", "Phags_Pa", "Phoenician",
		"Pi", "Po", "Ps", "Psalter_Pahlavi", "Rejang", "Runic", "S",
		"Samaritan", "Saurashtra", "Sc", "Sharada", "Shavian", "Siddham",
		"SignWriting", "Sinhala", "Sk", "Sm", "So", "Sogdian",
		"Sora_Sompeng", "Soyombo", "Sundanese", "Syloti_Nagri", "Syriac",
		"Tagalog", "Tagbanwa", "Tai_Le", "Tai_Tham", "Tai_Viet", "Takri",
		"Tamil", "Tangsa", "Tangut", "Telugu", "Thaana", "Thai", "Tibetan",
		"Tifinagh", "Tirhuta", "Toto", "Ugaritic", "Vai", "Vithkuqi",
		"Wancho", "Warang_Citi", "Yezidi", "Yi", "Z", "Zanabazar_Square",
		"Zl", "Zp", "Zs",
	}

	// UnicodeGroupTable holds the Unicode groups of RE2 by name.
	unicodeGroupTable = newUnicodeGroupTable()
)

// newPerlGroups returns the Perl classes of RE2, such as \d.
func newPerlGroups() map[string]group {
	groups := make(map[string]group)
	groupPair(groups, `\d`, `\D`, [2]rune{'0', '9'})
	groupPair(groups, `\s`, `\S`, [2]rune{'\t', '\n'}, [2]rune{'\f', '\r'}, [2]rune{' ', ' '})
	groupPair(groups, `\w`, `\W`, [2]rune{'0', '9'}, [2]rune{'A', 'Z'}, [2]rune{'_', '_'}, [2]rune{'a', 'z'})

	return groups
}

// newPOSIXGroups returns the POSIX classes of RE2, such as [:alnum:].
func newPOSIXGroups() map[string]group {
	groups := make(map[string]group)
	add := func(name string, ranges ...[2]rune) {
		groupPair(groups, "[:"+name+":]", "[:^"+name+":]", ranges...)
	}

	add("alnum", [2]rune{'0', '9'}, [2]rune{'A', 'Z'}, [2]rune{'a', 'z'})
	add("alpha", [2]rune{'A', 'Z'}, [2]rune{'a', 'z'})
	add("ascii", [2]rune{0, 0x7F})
	add("blank", [2]rune{'\t', '\t'}, [2]rune{' ', ' '})
	add("cntrl", [2]rune{0, 0x1F}, [2]rune{0x7F, 0x7F})
	add("digit", [2]rune{'0', '9'})
	add("graph", [2]rune{'!', '~'})
	add("lower", [2]rune{'a', 'z'})
	add("print", [2]rune{' ', '~'})
	add("punct", [2]rune{'!', '/'}, [2]rune{':', '@'}, [2]rune{'[', '`'}, [2]rune{'{', '~'})
	add("space", [2]rune{'\t', '\r'}, [2]rune{' ', ' '})
	add("upper", [2]rune{'A', 'Z'})
	add("word", [2]rune{'0', '9'}, [2]rune{'A', 'Z'}, [2]rune{'_', '_'}, [2]rune{'a', 'z'})
	add("xdigit", [2]rune{'0', '9'}, [2]rune{'A', 'F'}, [2]rune{'a', 'f'})

	return groups
}

// newUnicodeGroupTable maps the name of each Unicode group of RE2 to
// its Latin-1 characters. The Unicode tables of Go and of RE2 agree on
// the Latin-1 characters of each category and each script.
func newUnicodeGroupTable() map[string]group {
	groups := make(map[string]group, len(unicodeGroupNames)+1)

	for _, name := range unicodeGroupNames {
		table := unicode.Categories[name]
		if table == nil {
			table = unicode.Scripts[name]
		}

		g := group{sign: 1}

		for r := rune(0); r <= maxLatin1 && table != nil; r++ {
			if unicode.Is(table, r) {
				g.members.addRange(r, r)
			}
		}

		groups[name] = g
	}

	groups["Any"] = newGroup(1, [2]rune{0, maxRune})

	return groups
}

// lookupUnicodeGroup returns the Unicode group of RE2 with the given
// name.
func lookupUnicodeGroup(name string) (group, bool) {
	g, ok := unicodeGroupTable[name]

	return g, ok
}
