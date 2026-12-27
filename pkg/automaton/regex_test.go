package automaton

import (
	"slices"
	"testing"

	"github.com/TomTonic/filterlist/pkg/regexnfa"
)

// TestAlphabetMatchesRegexnfa verifies that regular expressions of users are
// matched against the characters they name.
//
// This test covers the interface between the automaton and regexnfa packages,
// which define the same alphabet independently.
//
// It asserts that both number the characters alike.
func TestAlphabetMatchesRegexnfa(t *testing.T) {
	if got := string(dnsAlphabet[:]); got != regexnfa.Alphabet {
		t.Errorf("alphabet = %q, regexnfa has %q", got, regexnfa.Alphabet)
	}
}

// TestCompileRegexes verifies that users can combine several regular expressions
// and still see which of them matched.
//
// This test covers the DFA compiled from regular expressions in the automaton
// package and its two ways to match forward.
//
// It asserts the rule IDs of expressions with open end through MatchPrefix and
// with anchored end through Match, in both upper and lower case.
func TestCompileRegexes(t *testing.T) {
	compile := func(exprs ...string) *DFA {
		t.Helper()
		var patterns []Pattern
		for i, expr := range exprs {
			patterns = append(patterns, Pattern{Expr: expr, RuleID: uint32(i), Regex: true}) //nolint:gosec // small test index
		}
		dfa, err := Compile(patterns, CompileOptions{})
		if err != nil {
			t.Fatalf("Compile error: %v", err)
		}
		return dfa
	}
	open := compile(`ads[0-9]`, `\.track`, `^2001:db8:`, `s1`)
	anchored := compile(`ads$`, `[xy]\.ads$`, `:1$`)

	tests := []struct {
		name  string
		match func(string) (bool, []uint32)
		input string
		want  []uint32
	}{
		{"open: one match", open.MatchPrefix, "myads7.example", []uint32{0}},
		{"open: matches at several positions", open.MatchPrefix, "ADS1.track.ads2", []uint32{0, 1, 3}},
		{"open: IPv6 address", open.MatchPrefix, "2001:db8::1", []uint32{2}},
		{"open: no match", open.MatchPrefix, "example.com", nil},
		{"open: match before an unknown character", open.MatchPrefix, "ads1.a/b", []uint32{0, 3}},
		{"anchored: two matches", anchored.Match, "x.ADS", []uint32{0, 1}},
		{"anchored: IPv6 address", anchored.Match, "2001:db8::1", []uint32{2}},
		{"anchored: match is not at the end", anchored.Match, "ads.com", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for range 2 { // The first call must not change the stored rule IDs.
				matched, ids := tt.match(tt.input)
				got := slices.Sorted(slices.Values(ids))
				if matched != (len(tt.want) > 0) || !slices.Equal(got, tt.want) {
					t.Errorf("%q: got %v %v, want %v", tt.input, matched, got, tt.want)
				}
			}
		})
	}
	if _, err := Compile([]Pattern{{Expr: "(", Regex: true}}, CompileOptions{}); err == nil {
		t.Error("expected an error for an invalid expression")
	}
}

// TestMatchPrefixOfEmptyInputs verifies that a server without regular expressions
// or with one that matches everything answers correctly.
//
// This test covers the edge cases of MatchPrefix in the automaton package.
//
// It asserts that nil and empty DFAs match nothing, and that an expression that
// matches the empty text matches every input.
func TestMatchPrefixOfEmptyInputs(t *testing.T) {
	var none *DFA
	if matched, _ := none.MatchPrefix("a"); matched {
		t.Error("nil DFA matched")
	}
	if matched, _ := (&DFA{}).MatchPrefix("a"); matched {
		t.Error("empty DFA matched")
	}
	all, err := Compile([]Pattern{{Expr: "x*", RuleID: 7, Regex: true}}, CompileOptions{})
	if err != nil {
		t.Fatalf("Compile error: %v", err)
	}
	for _, input := range []string{"", "a.example", "/"} {
		if matched, ids := all.MatchPrefix(input); !matched || !slices.Equal(ids, []uint32{7}) {
			t.Errorf("input %q: got %v %v, want rule 7", input, matched, ids)
		}
	}
}
