package regexnfa

import (
	"errors"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// accepts runs the NFA on text the way a DFA would: at any position if the
// expression is open at its end, otherwise at the end of the text.
func accepts(n *NFA, text string) bool {
	accepting := func(set []uint32) bool {
		return slices.ContainsFunc(set, func(id uint32) bool { return n.States[id].Accept })
	}
	set := n.closure([]uint32{n.Start})
	for _, c := range strings.ToLower(text) {
		if n.OpenEnd && accepting(set) {
			return true
		}
		bit := uint64(1) << strings.IndexRune(Alphabet, c)
		var next []uint32
		for _, id := range set {
			if n.States[id].Class&bit != 0 {
				next = append(next, n.States[id].To)
			}
		}
		set = n.closure(next)
	}
	return accepting(set)
}

// TestParseAgreesWithRegexp verifies that users get exactly the matches that
// their regular expression describes, wherever its anchors are.
//
// This test covers the regexnfa package, whose NFAs become part of the matcher.
//
// For each expression, it asserts the shape and compares the NFA with Go's regexp
// package for texts that match at different positions or not at all.
func TestParseAgreesWithRegexp(t *testing.T) {
	texts := []string{
		"", "ads", "ads.com", "ADS1.com", "x.ads.com", "xads.com", "ads.com.x", "myads12.net", "bads-1.a_b",
		"tracker.ads", "a.b", "2001:db8::1", "192.0.2.1", "mon12.ab1234wxyz.com", "stats.example.com", "x-stat.y",
	}
	tests := []struct {
		expr  string
		shape Shape
	}{
		{`ads`, Shape{OpenStart: true, OpenEnd: true}},
		{`^ads[0-9]*\.`, Shape{OpenEnd: true}},
		{`ads$`, Shape{OpenStart: true}},
		{`^ads\d?\.com$`, Shape{}},
		{`(^|\.)ads\.`, Shape{OpenStart: true, OpenEnd: true}},
		{`^ads(\.|$)`, Shape{}},
		{`(^ads|stat)(s|$)`, Shape{OpenStart: true}},
		{`^(mon|tue)\d{1,2}\.\w{2}\d{1,6}\w{4}\.com$`, Shape{}},
		{`[^a-z.]+\.`, Shape{OpenStart: true, OpenEnd: true}},
		{`^AdS`, Shape{OpenEnd: true}},
		{`.*`, Shape{OpenStart: true, OpenEnd: true}},
		{`^$|ads`, Shape{OpenStart: true}},
		{`(?m)^x.*m$`, Shape{}},
		{`:db8:`, Shape{OpenStart: true, OpenEnd: true}},
		{`x$y|a^b|ads`, Shape{OpenStart: true, OpenEnd: true}},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			n, err := Parse(tt.expr)
			if err != nil {
				t.Fatalf("Parse error: %v", err)
			}
			if n.Shape != tt.shape {
				t.Errorf("shape = %+v, want %+v", n.Shape, tt.shape)
			}
			reference := regexp.MustCompile("(?i)" + tt.expr)
			for _, text := range texts {
				if got, want := accepts(n, text), reference.MatchString(text); got != want {
					t.Errorf("text %q: match = %v, want %v", text, got, want)
				}
			}
		})
	}
}

// TestParseAgreesWithRegexpOnRandomExpressions verifies that users can rely on
// unusual combinations of operators as well.
//
// This test covers the regexnfa package with generated input.
//
// It builds random expressions from a few operators and asserts that random texts
// match exactly if they match with Go's regexp package.
func TestParseAgreesWithRegexpOnRandomExpressions(t *testing.T) {
	rng := rand.New(rand.NewSource(1)) //nolint:gosec // reproducible test data, not security relevant
	parts := []string{"a", "b", ".", `\.`, "[ab]", "[^a]", "(a|b.)", "(^|b)", "(a|$)", "^", "$", "a*", "b?", "(ab)+", "a{2}", "|"}
	const letters = "ab.-"
	checked := 0
	for range 3000 {
		var expr strings.Builder
		for range 1 + rng.Intn(5) {
			expr.WriteString(parts[rng.Intn(len(parts))])
		}
		reference := regexp.MustCompile(expr.String())
		n, err := Parse(expr.String())
		if err != nil && !errors.Is(err, ErrNoTarget) {
			t.Fatalf("Parse(%q) error: %v", expr.String(), err)
		}
		for range 30 {
			text := make([]byte, rng.Intn(7))
			for i := range text {
				text[i] = letters[rng.Intn(len(letters))]
			}
			got := err == nil && accepts(n, string(text))
			if want := reference.Match(text); got != want {
				t.Fatalf("expression %q, text %q: match = %v, want %v", expr.String(), text, got, want)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no expression was checked")
	}
}

// TestUnusableExpressions verifies that users get a reason for a rule that cannot
// work, and that such a rule cannot exhaust the memory of the server.
//
// This test covers the validation in the regexnfa package, which the listparser
// package uses to skip single rules.
//
// It asserts the error for unsupported, oversized, and pointless expressions, and
// none for expressions from real lists.
func TestUnusableExpressions(t *testing.T) {
	tests := []struct {
		name, expr, wantErr string
	}{
		{"lookahead", `^(?!www)ads`, "unsupported"},
		{"backreference", `(a)\1`, "unsupported"},
		{"word boundary", `\bads\b`, "word boundary"},
		{"missing parenthesis", `(ads`, "unsupported"},
		{"empty expression", ``, "empty"},
		{"too many elements", `((abcdefghij){30}){30}`, "elements"},
		{"too many states", `(a|b).{20}c`, "DFA states"},
		{"URL", `^https?:\/\/ads\.`, ErrNoTarget.Error()},
		{"address with port", `^192\.0\.2\.[12]:443$`, ErrNoTarget.Error()},
		{"nothing can match", `a^b`, ErrNoTarget.Error()},
		{"hash value", `^(a|c)\.[0-9a-f]{56}\.com$`, ""},
		{"address range", `^192\.0\.2\.\d{1,3}`, ""},
		{"optional colon", `^ads[:.]`, ""},
		{"POSIX class", `^ad([sxv]?[0-9]*|system)[_.-]([^.[:space:]]+\.){1,}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, err := Parse(tt.expr)
			if err == nil {
				err = n.Check(2000)
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("error = %v, want none", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

// FuzzParse verifies that no filter list can crash the server through a regular
// expression.
//
// This test covers the regexnfa package, which receives text from downloaded
// lists.
//
// It asserts that every accepted expression agrees with Go's regexp package on a
// fuzzed text.
func FuzzParse(f *testing.F) {
	f.Add(`^ads[0-9]+\.`, "ads1.example.com")
	f.Add(`(^|\.)x(\.|$)`, "a.x")
	f.Add(`(a|b).{20}c`, "abc")
	f.Add(`((a{9}){9}){9}`, "aaa")
	f.Fuzz(func(t *testing.T, expr, text string) {
		n, err := Parse(expr)
		if err != nil || n.Check(200) != nil {
			return
		}
		text = strings.ToLower(text)
		if strings.Trim(text, Alphabet) != "" {
			return
		}
		reference, err := regexp.Compile("(?i:" + expr + ")")
		if err != nil {
			t.Skip("flags inside the expression")
		}
		for _, c := range text {
			if !strings.ContainsRune(Alphabet, c) {
				return
			}
		}
		if got, want := accepts(n, text), reference.MatchString(text); got != want {
			t.Errorf("expression %q, text %q: match = %v, want %v", expr, text, got, want)
		}
	})
}
