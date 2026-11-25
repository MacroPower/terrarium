package config

// MaxRuleSetCacheWeight is the weight limit of the memo of
// [MismatchRuleSets].
const MaxRuleSetCacheWeight = maxRuleSetCacheWeight

// RuleSetMisses returns the number of rule lists that a new memo of
// [MismatchRuleSets] compares when it gets each of the rules in order.
// The entries of the memo hold up to limit units of weight.
func RuleSetMisses(rules []ResolvedRule, limit int) int {
	m := newRuleSetMemo(limit)

	for _, rule := range rules {
		m.entry(rule).setsFor(rule)
	}

	return m.misses
}

// MemoRuleSets returns the sets of [MismatchRuleSets] for each of the
// rules, which a new memo of [MismatchRuleSets] gets in order.
func MemoRuleSets(rules []ResolvedRule) [][][]int {
	m := newRuleSetMemo(maxRuleSetCacheWeight)

	sets := make([][][]int, 0, len(rules))
	for _, rule := range rules {
		sets = append(sets, m.entry(rule).setsFor(rule))
	}

	return sets
}
