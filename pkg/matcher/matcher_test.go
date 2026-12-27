package matcher

import (
	"fmt"
	"math/rand"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TomTonic/filterlist/pkg/listparser"
)

// TestCompileRulesEmpty verifies that users can safely compile an empty rule set
// through the matcher package by asserting that the result never matches.
func TestCompileRulesEmpty(t *testing.T) {
	m, err := CompileRules(nil, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if matched, _ := m.Match("anything"); matched {
		t.Error("empty matcher should not match")
	}
	if m.StateCount() != 0 {
		t.Errorf("empty matcher state count = %d, want 0", m.StateCount())
	}
	if m.LiteralCount() != 0 {
		t.Errorf("empty matcher literal count = %d, want 0", m.LiteralCount())
	}
}

// TestCompileRulesNilMatcher verifies that a nil Matcher is safe to use
// by asserting that Match, StateCount, and LiteralCount return zero values.
func TestCompileRulesNilMatcher(t *testing.T) {
	var m *Matcher
	if matched, _ := m.Match("anything"); matched {
		t.Error("nil matcher should not match")
	}
	if m.StateCount() != 0 {
		t.Error("nil matcher state count should be 0")
	}
	if m.LiteralCount() != 0 {
		t.Error("nil matcher literal count should be 0")
	}
}

// TestLiteralOnlyMatch verifies that users get exact domain blocking for
// literal-only rule sets through the matcher package by asserting that
// literal domains and their subdomains match while unrelated names do not.
func TestLiteralOnlyMatch(t *testing.T) {
	rules := []listparser.Rule{
		{Pattern: "ads.example.com"},
		{Pattern: "tracker.example.com"},
	}
	m, err := CompileRules(rules, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if m.LiteralCount() != 2 {
		t.Errorf("literal count = %d, want 2", m.LiteralCount())
	}
	if m.StateCount() != 0 {
		t.Errorf("state count = %d, want 0 (no wildcards)", m.StateCount())
	}

	tests := []struct {
		input string
		match bool
	}{
		{"ads.example.com", true},
		{"tracker.example.com", true},
		{"sub.ads.example.com", true}, // subdomain match
		{"deep.sub.ads.example.com", true},
		{"example.com", false},
		{"other.example.com", false},
		{"notads.example.com", false},
	}
	for _, tt := range tests {
		matched, _ := m.Match(tt.input)
		if matched != tt.match {
			t.Errorf("Match(%q) = %v, want %v", tt.input, matched, tt.match)
		}
	}
}

// TestWildcardOnlyMatch verifies that users get pattern-based blocking for
// wildcard-only rule sets through the matcher package by asserting that
// wildcard patterns match expected inputs.
func TestWildcardOnlyMatch(t *testing.T) {
	rules := []listparser.Rule{
		{Pattern: "*.ad.example.com"},
	}
	m, err := CompileRules(rules, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if m.LiteralCount() != 0 {
		t.Errorf("literal count = %d, want 0", m.LiteralCount())
	}
	if m.StateCount() < 2 {
		t.Errorf("state count = %d, want >= 2", m.StateCount())
	}

	tests := []struct {
		input string
		match bool
	}{
		{"foo.ad.example.com", true},
		{"bar.ad.example.com", true},
		{"ad.example.com", false}, // '*' must match at least empty
		{"example.com", false},
	}
	for _, tt := range tests {
		matched, _ := m.Match(tt.input)
		if matched != tt.match {
			t.Errorf("Match(%q) = %v, want %v", tt.input, matched, tt.match)
		}
	}
}

// TestMixedRules verifies that users get correct results when combining
// literal and wildcard rules through the matcher package by asserting
// that both kinds of patterns match independently.
func TestMixedRules(t *testing.T) {
	rules := []listparser.Rule{
		{Pattern: "ads.example.com"},       // literal → suffix map
		{Pattern: "*.tracker.example.com"}, // wildcard → DFA
	}
	m, err := CompileRules(rules, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if m.LiteralCount() != 1 {
		t.Errorf("literal count = %d, want 1", m.LiteralCount())
	}
	if m.StateCount() < 2 {
		t.Errorf("state count = %d, want >= 2", m.StateCount())
	}

	tests := []struct {
		input string
		match bool
	}{
		{"ads.example.com", true},
		{"sub.ads.example.com", true},     // subdomain of literal
		{"foo.tracker.example.com", true}, // wildcard match
		{"tracker.example.com", false},    // wildcard needs prefix
		{"example.com", false},
		{"safe.example.com", false},
	}
	for _, tt := range tests {
		matched, _ := m.Match(tt.input)
		if matched != tt.match {
			t.Errorf("Match(%q) = %v, want %v", tt.input, matched, tt.match)
		}
	}
}

// TestRuleAttribution verifies that users can trace matches back to their
// original rule indices through the matcher package by asserting that
// returned rule IDs correspond to input positions.
func TestRuleAttribution(t *testing.T) {
	rules := []listparser.Rule{
		{Pattern: "a.com"},   // index 0 → literal
		{Pattern: "b.com"},   // index 1 → literal
		{Pattern: "*.c.com"}, // index 2 → wildcard
	}
	m, err := CompileRules(rules, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	matched, ids := m.Match("a.com")
	if !matched || len(ids) != 1 || ids[0] != 0 {
		t.Errorf("Match(a.com) = %v, %v; want true, [0]", matched, ids)
	}

	matched, ids = m.Match("b.com")
	if !matched || len(ids) != 1 || ids[0] != 1 {
		t.Errorf("Match(b.com) = %v, %v; want true, [1]", matched, ids)
	}

	matched, ids = m.Match("x.c.com")
	if !matched || len(ids) != 1 || ids[0] != 2 {
		t.Errorf("Match(x.c.com) = %v, %v; want true, [2]", matched, ids)
	}
}

// TestCaseInsensitive verifies that the matcher normalizes input to lowercase
// by asserting that mixed-case queries match lowercase patterns.
func TestCaseInsensitive(t *testing.T) {
	rules := []listparser.Rule{
		{Pattern: "Ads.Example.COM"},
	}
	m, err := CompileRules(rules, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	for _, input := range []string{"ads.example.com", "ADS.EXAMPLE.COM", "Ads.Example.Com"} {
		matched, _ := m.Match(input)
		if !matched {
			t.Errorf("Match(%q) should match", input)
		}
	}
}

// TestLargeScale verifies correctness at scale by combining many literal
// and wildcard patterns.
func TestLargeScale(t *testing.T) {
	var rules []listparser.Rule
	nLiteral := 500
	nWildcard := 50
	for i := range nLiteral {
		rules = append(rules, listparser.Rule{
			Pattern: fmt.Sprintf("host%d.example.com", i),
		})
	}
	for i := range nWildcard {
		rules = append(rules, listparser.Rule{
			Pattern: fmt.Sprintf("*.ad%d.example.com", i),
		})
	}

	m, err := CompileRules(rules, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("literals=%d wildcardStates=%d", m.LiteralCount(), m.StateCount())

	// Verify literal matches (exact + subdomain)
	for i := range nLiteral {
		name := fmt.Sprintf("host%d.example.com", i)
		if matched, _ := m.Match(name); !matched {
			t.Fatalf("expected literal match for %q", name)
		}
		sub := fmt.Sprintf("sub.host%d.example.com", i)
		if matched, _ := m.Match(sub); !matched {
			t.Fatalf("expected subdomain match for %q", sub)
		}
	}

	// Verify wildcard matches
	for i := range nWildcard {
		name := fmt.Sprintf("foo.ad%d.example.com", i)
		if matched, _ := m.Match(name); !matched {
			t.Fatalf("expected wildcard match for %q", name)
		}
	}

	// Verify non-matches
	for _, name := range []string{"safe.example.com", "example.com", "nothere.test"} {
		if matched, _ := m.Match(name); matched {
			t.Errorf("unexpected match for %q", name)
		}
	}
}

// TestCompileRulesPureDFAPreservesLiteralSuffixSemantics verifies that users
// can switch to the pure-DFA matcher mode without losing ||domain^ semantics.
//
// This test covers the matcher package's full-DFA compilation path.
//
// It asserts that a literal domain rule still matches both the exact domain
// and deeper subdomains when CompileRules runs in ModeDFA.
func TestCompileRulesPureDFAPreservesLiteralSuffixSemantics(t *testing.T) {
	rules := []listparser.Rule{{Pattern: "ads.example.com"}}

	m, err := CompileRules(rules, CompileOptions{Mode: ModeDFA})
	if err != nil {
		t.Fatal(err)
	}

	if m.LiteralCount() != 1 {
		t.Fatalf("LiteralCount() = %d, want 1", m.LiteralCount())
	}
	if m.StateCount() == 0 {
		t.Fatal("expected DFA states in pure DFA mode")
	}

	for _, input := range []string{"ads.example.com", "sub.ads.example.com", "a.b.ads.example.com"} {
		matched, _ := m.Match(input)
		if !matched {
			t.Fatalf("expected Match(%q) to succeed in pure DFA mode", input)
		}
	}

	matched, _ := m.Match("safe.example.com")
	if matched {
		t.Fatal("expected safe.example.com not to match in pure DFA mode")
	}
}

// TestCompileRulesPureDFAMatchesHybrid verifies that users get the same match
// decisions from the hybrid and pure-DFA modes for a mixed rule set.
//
// This test covers semantic equivalence between the two matcher runtime modes.
//
// It asserts that exact literals, subdomains of literals, wildcard hits, and
// non-matches produce the same boolean results in both modes.
func TestCompileRulesPureDFAMatchesHybrid(t *testing.T) {
	rules := []listparser.Rule{
		{Pattern: "ads.example.com"},
		{Pattern: "*.tracker.example.com"},
		{Pattern: "malware.example.org"},
	}

	hybrid, err := CompileRules(rules, CompileOptions{Mode: ModeHybrid})
	if err != nil {
		t.Fatal(err)
	}
	pure, err := CompileRules(rules, CompileOptions{Mode: ModeDFA})
	if err != nil {
		t.Fatal(err)
	}

	for _, input := range []string{
		"ads.example.com",
		"sub.ads.example.com",
		"foo.tracker.example.com",
		"malware.example.org",
		"safe.example.com",
		"tracker.example.com",
	} {
		hybridMatched, _ := hybrid.Match(input)
		pureMatched, _ := pure.Match(input)
		if hybridMatched != pureMatched {
			t.Fatalf("hybrid/pure mismatch for %q: hybrid=%v pure=%v", input, hybridMatched, pureMatched)
		}
	}
}

// TestCompileRulesWildcardSuffixSemantics verifies that wildcard host rules
// keep the repository's suffix semantics in the default hybrid matcher mode.
//
// This test covers DFA-backed wildcard matching in the matcher package.
//
// It asserts that a parsed rule equivalent to ||www.ad*.example.com^ matches
// both the exact hostname branch and deeper subdomains such as
// 123.www.adxxx.example.com.
func TestCompileRulesWildcardSuffixSemantics(t *testing.T) {
	rules := []listparser.Rule{{Pattern: "www.ad*.example.com"}}

	m, err := CompileRules(rules, CompileOptions{Mode: ModeHybrid})
	if err != nil {
		t.Fatal(err)
	}

	for _, input := range []string{"www.adxxx.example.com", "123.www.adxxx.example.com"} {
		matched, _ := m.Match(input)
		if !matched {
			t.Fatalf("expected Match(%q) to succeed in hybrid mode", input)
		}
	}

	for _, input := range []string{"adxxx.example.com", "www.safe.example.com"} {
		matched, _ := m.Match(input)
		if matched {
			t.Fatalf("expected Match(%q) to fail in hybrid mode", input)
		}
	}
}

// TestCompileRulesPureDFAWildcardSuffixSemantics verifies that wildcard host
// rules keep the same suffix semantics in pure DFA mode.
//
// This test covers the full-DFA matcher compilation path for anchored wildcard
// host rules.
//
// It asserts that the pure DFA matcher agrees with the hybrid matcher for a
// rule equivalent to ||www.ad*.example.com^, including deeper subdomains.
func TestCompileRulesPureDFAWildcardSuffixSemantics(t *testing.T) {
	rules := []listparser.Rule{{Pattern: "www.ad*.example.com"}}

	m, err := CompileRules(rules, CompileOptions{Mode: ModeDFA})
	if err != nil {
		t.Fatal(err)
	}

	for _, input := range []string{"www.adxxx.example.com", "123.www.adxxx.example.com"} {
		matched, _ := m.Match(input)
		if !matched {
			t.Fatalf("expected Match(%q) to succeed in pure DFA mode", input)
		}
	}

	for _, input := range []string{"adxxx.example.com", "www.safe.example.com"} {
		matched, _ := m.Match(input)
		if matched {
			t.Fatalf("expected Match(%q) to fail in pure DFA mode", input)
		}
	}
}

// TestPartialNameRules verifies that users get the blocking that list authors
// intend with rules naming only part of a domain, such as "||countly.".
//
// This test covers the path from a filter list line through the listparser
// package to a lookup in the matcher package.
//
// It asserts for each rule form, as block and as exception rule and in both
// matcher modes, which names match and which do not.
func TestPartialNameRules(t *testing.T) {
	tests := []struct {
		rule    string
		match   []string
		noMatch []string
	}{
		{
			rule:    "||countly.",
			match:   []string{"countly.com", "countly.example.co.uk", "x.countly.com"},
			noMatch: []string{"countly", "x.countly", "mycountly.com", "countlyx.com"},
		},
		{
			rule:    "||aan.amazon.*^",
			match:   []string{"aan.amazon.de", "x.aan.amazon.co.uk"},
			noMatch: []string{"aan.amazon", "amazon.de", "xaan.amazon.de"},
		},
		{
			rule:    "-ads1.",
			match:   []string{"x-ads1.com", "a.x-ads1.example.com"},
			noMatch: []string{"ads1.com", "x-ads1", "x-ads12.com"},
		},
		{
			rule:    "||countly-",
			match:   []string{"countly-x.example.com", "a.countly-x.com", "countly-x"},
			noMatch: []string{"countly.com", "mycountly-x.com"},
		},
		{
			rule:    "-ad123-",
			match:   []string{"x-ad123-y.com", "a.x-ad123-y.example.com"},
			noMatch: []string{"ad123-y.com", "x-ad123.com", "x-ad1234-y.com"},
		},
		{
			rule:    "-telemetry.officeapps.live.com^",
			match:   []string{"x-telemetry.officeapps.live.com", "a.x-telemetry.officeapps.live.com"},
			noMatch: []string{"telemetry.officeapps.live.com", "officeapps.live.com", "x-telemetry.officeapps.live.com.example"},
		},
		{
			// Not a partial name, but the same question: '*' also covers dots.
			rule:    "||xyz*.example.com^",
			match:   []string{"xyz.example.com", "xyz1.example.com", "xyz1.foo.example.com", "a.xyz1.foo.example.com"},
			noMatch: []string{"axyz1.example.com", "foo.example.com"},
		},
		{
			rule:    "|a.klaviyo.com^",
			match:   []string{"a.klaviyo.com", "A.Klaviyo.com"},
			noMatch: []string{"x.a.klaviyo.com", "xa.klaviyo.com", "klaviyo.com", "a.klaviyo.com.example"},
		},
		{
			rule:    "|piwik.",
			match:   []string{"piwik.example.com", "piwik.org"},
			noMatch: []string{"x.piwik.example.com", "xpiwik.example.com", "piwik"},
		},
		{
			rule:    "|c.blue.*.com^|",
			match:   []string{"c.blue.example.com", "c.blue.a.b.com"},
			noMatch: []string{"x.c.blue.example.com", "c.blue.example.org"},
		},
		{
			// The '*' already covers any beginning, so the anchor changes nothing.
			rule:    "|*-ads.example.com^",
			match:   []string{"x-ads.example.com", "a.x-ads.example.com"},
			noMatch: []string{"ads.example.com"},
		},
		{
			rule:    ".bbelements.com^",
			match:   []string{"x.bbelements.com", "a.b.bbelements.com"},
			noMatch: []string{"bbelements.com", "xbbelements.com", "x.bbelements.com.example"},
		},
	}
	for _, tt := range tests {
		for _, prefix := range []string{"", "@@"} {
			for _, mode := range []Mode{ModeHybrid, ModeDFA} {
				t.Run(fmt.Sprintf("%s%s in %s mode", prefix, tt.rule, mode), func(t *testing.T) {
					rule, err := listparser.ParseLine(prefix + tt.rule)
					if err != nil {
						t.Fatalf("ParseLine error: %v", err)
					}
					if rule.IsAllow != (prefix == "@@") {
						t.Errorf("IsAllow = %v", rule.IsAllow)
					}
					m, err := CompileRules([]listparser.Rule{rule}, CompileOptions{Mode: mode})
					if err != nil {
						t.Fatalf("CompileRules error: %v", err)
					}
					for _, name := range tt.match {
						if matched, _ := m.Match(name); !matched {
							t.Errorf("%s should match", name)
						}
					}
					for _, name := range tt.noMatch {
						if matched, _ := m.Match(name); matched {
							t.Errorf("%s should not match", name)
						}
					}
				})
			}
		}
	}
}

// TestUnderscoreNames verifies that users can block and allow DNS names with
// underscores, such as those of service discovery or DMARC, and that wildcards
// cover them like any other name.
//
// This test covers the path from a filter list line through the listparser
// package to a lookup in the matcher package.
//
// It asserts matching and non-matching names for literal, wildcard, and hosts
// rules in both matcher modes.
func TestUnderscoreNames(t *testing.T) {
	tests := []struct {
		rule    string
		match   string
		noMatch string
	}{
		{"||_dns-sd._udp.home.arpa^", "lb._dns-sd._udp.home.arpa", "lb._dns-sd._tcp.home.arpa"},
		{"0.0.0.0 tracker_cdn.example.com", "tracker_cdn.example.com", "tracker-cdn.example.com"},
		{"||*.example.com^", "_dmarc.example.com", "_dmarc.example.org"},
		{"||ads*.example.com^", "ads_1.example.com", "my_ads.example.com"},
		{"@@||sel*._domainkey.example.com^", "sel_1._domainkey.example.com", "sel1.domainkey.example.com"},
		{"||_track.", "a._track.example.com", "a_track.example.com"},
	}
	for _, tt := range tests {
		for _, mode := range []Mode{ModeHybrid, ModeDFA} {
			t.Run(fmt.Sprintf("%s in %s mode", tt.rule, mode), func(t *testing.T) {
				rule, err := listparser.ParseLine(tt.rule)
				if err != nil {
					t.Fatalf("ParseLine error: %v", err)
				}
				m, err := CompileRules([]listparser.Rule{rule}, CompileOptions{Mode: mode})
				if err != nil {
					t.Fatalf("CompileRules error: %v", err)
				}
				if matched, _ := m.Match(tt.match); !matched {
					t.Errorf("%s should match", tt.match)
				}
				if matched, _ := m.Match(tt.noMatch); matched {
					t.Errorf("%s should not match", tt.noMatch)
				}
			})
		}
	}
}

// TestManyPartialNameRulesStayWithinStateLimit verifies that users can load
// large lists that mix all kinds of wildcard rules with the default limits.
//
// This test covers the separation of pattern groups in the matcher package.
//
// It asserts that 400 rules with open starts and ends compile within 200,000
// states and report the right rule. In one common DFA they would exceed it.
func TestManyPartialNameRulesStayWithinStateLimit(t *testing.T) {
	var rules []listparser.Rule
	for i := range 100 {
		rules = append(rules,
			listparser.Rule{Pattern: fmt.Sprintf("ads%d*.example%d.com", i, i)},
			listparser.Rule{Pattern: fmt.Sprintf("*-metrics%d.example.org", i)},
			listparser.Rule{Pattern: fmt.Sprintf("tracker%d.*", i)},
			listparser.Rule{Pattern: fmt.Sprintf("*-banner%d.*", i)},
		)
	}
	m, err := CompileRules(rules, CompileOptions{MaxStates: 200000})
	if err != nil {
		t.Fatalf("CompileRules error: %v", err)
	}
	for id, name := range []string{"ads0x.example0.com", "x-metrics0.example.org", "tracker0.net", "x-banner0.net"} {
		if _, ids := m.Match(name); !slices.Equal(ids, []uint32{uint32(id)}) {
			t.Errorf("Match(%s) rule IDs = %v, want [%d]", name, ids, id)
		}
	}
}

// TestLimitsApplyToAllDFAsTogether verifies that operators can rely on the
// configured state limit as a bound for the whole rule set.
//
// This test covers the shared compile budget in the matcher package.
//
// It asserts that two pattern groups fail together under a limit that each of
// them satisfies alone.
func TestLimitsApplyToAllDFAsTogether(t *testing.T) {
	openEnd := listparser.Rule{Pattern: "tracker.*"}
	openStart := listparser.Rule{Pattern: "*-ads.example.com"}
	// Wide enough for either pattern, but not for both. "tracker.*" reversed
	// needs 9 states and "-ads.example.com" 18.
	opts := CompileOptions{MaxStates: 20}
	for _, rule := range []listparser.Rule{openEnd, openStart} {
		if _, err := CompileRules([]listparser.Rule{rule}, opts); err != nil {
			t.Fatalf("CompileRules(%s) error: %v", rule.Pattern, err)
		}
	}
	if _, err := CompileRules([]listparser.Rule{openEnd, openStart}, opts); err == nil {
		t.Error("expected state limit error for both patterns together")
	}
}

// TestMatchAgreesWithRegexpReference verifies that users get exactly the
// blocking their wildcard rules describe, however the rules are combined.
//
// This test covers the matcher package across pattern groups and modes.
//
// It asserts that random patterns over a small alphabet, with and without start
// anchor, report the same rule IDs as equivalent regular expressions.
func TestMatchAgreesWithRegexpReference(t *testing.T) {
	rng := rand.New(rand.NewSource(1)) //nolint:gosec // reproducible test data, not security relevant
	randomString := func(alphabet string, maxLen int) string {
		b := make([]byte, 1+rng.Intn(maxLen))
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(b)
	}

	for range 200 {
		rules := make([]listparser.Rule, 6)
		reference := make([]*regexp.Regexp, len(rules))
		for i := range rules {
			rules[i].Pattern = randomString("a_.-*", 6)
			expr := strings.ReplaceAll(regexp.QuoteMeta(rules[i].Pattern), `\*`, ".*")
			subdomains := `(.*\.)?`
			if rng.Intn(2) == 0 {
				rules[i].StartAnchored = true
				subdomains = ""
			}
			reference[i] = regexp.MustCompile("^" + subdomains + expr + "$")
		}
		for _, mode := range []Mode{ModeHybrid, ModeDFA} {
			m, err := CompileRules(rules, CompileOptions{Mode: mode})
			if err != nil {
				t.Fatalf("CompileRules error: %v", err)
			}
			for range 100 {
				// Names never start with a dot: an empty first label is invalid.
				name := randomString("a_-", 1) + randomString("a_.-", 10)
				var want []uint32
				for i, re := range reference {
					if re.MatchString(name) {
						want = append(want, uint32(i))
					}
				}
				matched, got := m.Match(name)
				got = slices.Sorted(slices.Values(got))
				if matched != (len(want) > 0) || !slices.Equal(got, want) {
					t.Fatalf("mode %s, name %q, rules %v: got %v %v, want %v", mode, name, rules, matched, got, want)
				}
			}
		}
	}
}

// TestBadfilterRulesDoNotBlock verifies that users of the AdGuard DNS filter
// can reach the domains that the list unblocks with $badfilter, while the
// domains it blocks with ordinary rules stay blocked.
//
// This test covers the path from a filter list line through the listparser
// package to a lookup in the matcher package.
//
// It parses lines of the AdGuard DNS filter, compiles the rules that parse,
// and asserts the lookups for block and exception rules in both matcher modes.
func TestBadfilterRulesDoNotBlock(t *testing.T) {
	lines := []string{
		"||pl.ua^$badfilter",
		"wykop.pl$badfilter",
		"@@||safe.example^$badfilter",
		"||linksprf.com^$badfilter",
		"||linksprf.com^",
		"@@||ok.example^",
	}
	var rules []listparser.Rule
	for _, line := range lines {
		if rule, err := listparser.ParseLine(line); err == nil {
			rules = append(rules, rule)
		}
	}
	for _, mode := range []Mode{ModeHybrid, ModeDFA} {
		t.Run(string(mode), func(t *testing.T) {
			m, err := CompileRules(rules, CompileOptions{Mode: mode})
			if err != nil {
				t.Fatalf("CompileRules error: %v", err)
			}
			for _, name := range []string{"linksprf.com", "ok.example"} {
				if matched, _ := m.Match(name); !matched {
					t.Errorf("%s should match", name)
				}
			}
			for _, name := range []string{"pl.ua", "shop.pl.ua", "wykop.pl", "safe.example"} {
				if matched, _ := m.Match(name); matched {
					t.Errorf("%s should not match", name)
				}
			}
		})
	}
}

// TestExceptionsInDenylist verifies that users can reach names that the author of
// a block list excludes, without weakening the other lists they use.
//
// This test covers the precedence of blocking rules and exceptions in the matcher
// package.
//
// It compiles the lines of one or two lists in both matcher modes and asserts
// which names are blocked. No exception may show up among the matching rules.
func TestExceptionsInDenylist(t *testing.T) {
	tests := []struct {
		name    string
		lists   [][]string
		blocked []string
		free    []string
	}{
		{
			"exception frees its domain only",
			[][]string{{"||example.com^", "@@||ok.example.com^"}},
			[]string{"example.com", "ads.example.com"},
			[]string{"ok.example.com", "a.ok.example.com", "example.org"},
		},
		{
			"start-anchored exception does not free subdomains",
			[][]string{{"||taboola.com^", "@@|api.taboola.com^|"}},
			[]string{"taboola.com", "x.api.taboola.com"},
			[]string{"api.taboola.com"},
		},
		{
			"exception cancels all rules of its list",
			[][]string{{"||example.com^", "||ok.example.com^", "ok*.example.com", "@@||ok.example.com^"}},
			[]string{"ok1.example.com"},
			[]string{"ok.example.com"},
		},
		{
			"wildcard exception",
			[][]string{{"||ads*.example.com^", "@@||ads*.ok.example.com^"}},
			[]string{"ads1.example.com"},
			[]string{"ads1.ok.example.com"},
		},
		{
			"exception does not affect other list",
			[][]string{{"||example.com^"}, {"||example.com^", "||example.org^", "@@||ok.example.com^", "@@||example.org^"}},
			[]string{"example.com", "ok.example.com"},
			[]string{"example.org"},
		},
		{
			"important rule overrides exception",
			[][]string{{"||example.com^$important", "@@||ok.example.com^"}},
			[]string{"example.com", "ok.example.com"},
			nil,
		},
		{
			"important exception overrides important rule",
			[][]string{{"||example.com^$important", "@@||ok.example.com^$important"}},
			[]string{"example.com"},
			[]string{"ok.example.com"},
		},
		{
			"exception alone blocks nothing",
			[][]string{{"||example.org^", "@@||example.com^"}},
			[]string{"example.org"},
			[]string{"example.com"},
		},
	}
	for _, tt := range tests {
		var rules []listparser.Rule
		for i, lines := range tt.lists {
			for _, line := range lines {
				rule, err := listparser.ParseLine(line)
				if err != nil {
					t.Fatalf("ParseLine(%q) error: %v", line, err)
				}
				rule.List = fmt.Sprintf("list%d.txt", i)
				rules = append(rules, rule)
			}
		}
		for _, mode := range []Mode{ModeHybrid, ModeDFA} {
			t.Run(fmt.Sprintf("%s in %s mode", tt.name, mode), func(t *testing.T) {
				m, err := CompileRules(rules, CompileOptions{Mode: mode, Exceptions: true})
				if err != nil {
					t.Fatalf("CompileRules error: %v", err)
				}
				for _, name := range tt.blocked {
					matched, ids := m.Match(name)
					if !matched || len(ids) == 0 {
						t.Errorf("%s should be blocked", name)
					}
					if slices.ContainsFunc(ids, func(id uint32) bool { return rules[id].IsAllow }) {
						t.Errorf("%s: exception reported as matching rule: %v", name, ids)
					}
				}
				for _, name := range tt.free {
					if matched, ids := m.Match(name); matched || len(ids) != 0 {
						t.Errorf("%s should not be blocked, got rules %v", name, ids)
					}
				}
			})
		}
	}
}

// TestMatchTarget verifies that an exception for a name keeps it reachable even
// if it is an alias of a blocked name, as list authors intend it.
//
// This test covers the lookup of CNAME targets in the matcher package.
//
// It asserts in both matcher modes whether the target of an alias is blocked, and
// that only the rule for the target is reported.
func TestMatchTarget(t *testing.T) {
	rules := []listparser.Rule{
		{Pattern: "tracker.example", List: "a"},
		{Pattern: "ok.shop.example", List: "a", IsAllow: true},
		{Pattern: "other.shop.example", List: "b", IsAllow: true},
		{Pattern: "vip.example", List: "a", Important: true},
		{Pattern: "denied.shop.example", List: "a"},
	}
	tests := []struct {
		name, target, alias string
		want                []uint32
	}{
		{"blocks target of ordinary name", "x.tracker.example", "metrics.shop.example", []uint32{0}},
		{"frees target of excepted name", "x.tracker.example", "ok.shop.example", nil},
		{"ignores exception of other list", "x.tracker.example", "other.shop.example", []uint32{0}},
		{"blocks target of important rule", "vip.example", "ok.shop.example", []uint32{3}},
		{"does not report rules for the alias", "x.tracker.example", "denied.shop.example", []uint32{0}},
		{"does not block for the alias alone", "cdn.example", "denied.shop.example", nil},
	}
	for _, mode := range []Mode{ModeHybrid, ModeDFA} {
		m, err := CompileRules(rules, CompileOptions{Mode: mode, Exceptions: true})
		if err != nil {
			t.Fatalf("CompileRules error: %v", err)
		}
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s in %s mode", tt.name, mode), func(t *testing.T) {
				matched, ids := m.MatchTarget(tt.target, tt.alias)
				if matched != (tt.want != nil) || !slices.Equal(ids, tt.want) {
					t.Errorf("MatchTarget(%q, %q) = %v %v, want %v", tt.target, tt.alias, matched, ids, tt.want)
				}
			})
		}
	}
	m, err := CompileRules(rules, CompileOptions{Exceptions: true})
	if err != nil {
		t.Fatalf("CompileRules error: %v", err)
	}
	if matched, _ := m.MatchTarget("x.tracker.example", "cdn.example", "ok.shop.example"); matched {
		t.Error("the exception for the second alias should apply")
	}
	var none *Matcher
	if matched, _ := none.MatchTarget("x.example", "y.example"); matched {
		t.Error("nil matcher should not match")
	}
}

// TestRegexRules verifies that users can block and allow names with regular
// expressions, together with all other kinds of rules.
//
// This test covers the path from a filter list line through the listparser
// package to a lookup in the matcher package.
//
// It compiles a list with expressions of all shapes, exceptions, and $important,
// and asserts for both matcher modes which rules block a name.
func TestRegexRules(t *testing.T) {
	lines := []string{
		`/^ads[0-9]+\./`,              // 0
		`/(^|\.)track(er)?\./`,        // 1
		`/\.(top|zip)$/`,              // 2
		`/^(a|c)\.[0-9a-f]{8}\.com$/`, // 3
		`||example.com^`,              // 4
		`@@/^ads1\.good\./`,           // 5
		`@@||fine.top^`,               // 6
		`/^ads7\./$important`,         // 7
		`||*-cdn.example.net^`,        // 8
	}
	var rules []listparser.Rule
	for _, line := range lines {
		rule, err := listparser.ParseLine(line)
		if err != nil {
			t.Fatalf("ParseLine(%q) error: %v", line, err)
		}
		rules = append(rules, rule)
	}
	tests := []struct {
		name string
		want []uint32
	}{
		{"ads12.example.org", []uint32{0}},
		{"ADS12.Example.com", []uint32{0, 4}},
		{"myads12.example.org", nil},
		{"x.tracker.example.org", []uint32{1}},
		{"backtrack.example.org", nil},
		{"shop.zip", []uint32{2}},
		{"shop.zip.example.org", nil},
		{"a.0123abcd.com", []uint32{3}},
		{"a.0123abcg.com", nil},
		{"ads1.good.example.org", nil},
		{"ads1.good.top", nil},
		{"www.fine.top", nil},
		{"ads7.fine.top", []uint32{7}},
		{"x-cdn.example.net", []uint32{8}},
	}
	for _, mode := range []Mode{ModeHybrid, ModeDFA} {
		m, err := CompileRules(rules, CompileOptions{Mode: mode, Exceptions: true})
		if err != nil {
			t.Fatalf("CompileRules error: %v", err)
		}
		for _, tt := range tests {
			matched, ids := m.Match(tt.name)
			got := slices.Sorted(slices.Values(ids))
			if matched != (len(tt.want) > 0) || !slices.Equal(got, tt.want) {
				t.Errorf("mode %s, %s: got %v %v, want %v", mode, tt.name, matched, got, tt.want)
			}
		}
	}
	if _, err := CompileRules([]listparser.Rule{{Pattern: "(", Regex: true}}, CompileOptions{}); err == nil {
		t.Error("expected an error for an invalid expression")
	}
}

// TestManyRegexesStaySmall verifies that users can load a long list of regular
// expressions without reaching the state limit.
//
// This test covers the separate DFAs per shape in the matcher package.
//
// It compiles 60 unanchored expressions. A DFA that remembered which of them have
// already matched would need up to 2^60 states; the test asserts a small number.
func TestManyRegexesStaySmall(t *testing.T) {
	var rules []listparser.Rule
	for i := range 20 {
		c, d := string(rune('a'+i)), string(rune('b'+i))
		rules = append(rules,
			listparser.Rule{Regex: true, Pattern: c + "x" + d + "[0-9]+"},
			listparser.Rule{Regex: true, Pattern: "^" + c + d + "[0-9]*[_.-]"},
			listparser.Rule{Regex: true, Pattern: c + "q" + d + `\.(com|net)$`})
	}
	m, err := CompileRules(rules, CompileOptions{MaxStates: 2000})
	if err != nil {
		t.Fatalf("CompileRules error: %v", err)
	}
	if matched, ids := m.Match("ab1.cxd7.eqf.net"); !matched || len(ids) != 3 {
		t.Errorf("got %v %v, want 3 matching rules", matched, ids)
	}
}

// TestMatchAddr verifies that users can block IP addresses with single addresses
// and regular expressions, and that rules for names do not block addresses.
//
// This test covers the path from a filter list line through the listparser
// package to an address lookup in the matcher package.
//
// It compiles two lists with rules of all kinds and asserts for both matcher modes
// which rules block an address, also with exceptions for the names that lead to it.
func TestMatchAddr(t *testing.T) {
	lists := [][]string{{
		`||192.0.2.1^`,             // 0
		`||2001:DB8::1^`,           // 1
		`/^192\.0\.2\.[1-3]$/`,     // 2
		`/^10\./`,                  // 3
		`/^2001:db8:5:/`,           // 4
		`/^[0-9]+\./`,              // 5: for names only
		`||0.2.7^`,                 // 6: for names only
		`||198.51.100.*`,           // 7: for names only
		`@@||192.0.2.3^`,           // 8
		`@@||good.example^`,        // 9
		`||203.0.113.9^$important`, // 10
		`@@/^2001:db8:5:.*:1$/`,    // 11
	}, {
		`0.0.0.0 192.0.2.3`, // 12
		`||192.0.2.1^`,      // 13
	}}
	var rules []listparser.Rule
	for i, lines := range lists {
		for _, line := range lines {
			rule, err := listparser.ParseLine(line)
			if err != nil {
				t.Fatalf("ParseLine(%q) error: %v", line, err)
			}
			rule.List = string(rune('a' + i))
			rules = append(rules, rule)
		}
	}
	tests := []struct {
		addr  string
		names []string
		want  []uint32
	}{
		{"192.0.2.1", nil, []uint32{0, 2, 13}},
		{"::ffff:192.0.2.1", nil, []uint32{0, 2, 13}},
		{"192.0.2.1", []string{"x.example", "www.good.example"}, []uint32{13}},
		{"192.0.2.3", nil, []uint32{12}},
		{"192.0.2.7", nil, nil},
		{"198.51.100.7", nil, nil},
		{"8.8.8.8", nil, nil},
		{"10.1.2.3", nil, []uint32{3}},
		{"2001:db8::1", nil, []uint32{1}},
		{"2001:db8:5::2", nil, []uint32{4}},
		{"2001:db8:5::1", nil, nil},
		{"203.0.113.9", []string{"good.example"}, []uint32{10}},
	}
	for _, mode := range []Mode{ModeHybrid, ModeDFA} {
		m, err := CompileRules(rules, CompileOptions{Mode: mode, Exceptions: true})
		if err != nil {
			t.Fatalf("CompileRules error: %v", err)
		}
		for range 2 { // The first pass must not change the stored rule IDs.
			for _, tt := range tests {
				matched, ids := m.MatchAddr(netip.MustParseAddr(tt.addr), tt.names...)
				got := slices.Sorted(slices.Values(ids))
				if matched != (len(tt.want) > 0) || !slices.Equal(got, tt.want) {
					t.Errorf("mode %s, %s for %v: got %v %v, want %v", mode, tt.addr, tt.names, matched, got, tt.want)
				}
			}
		}
		if matched, _ := m.Match("192.0.2.2.nip.example"); !matched {
			t.Errorf("mode %s: a name with digits does not match the rule for such names", mode)
		}
	}
	var none *Matcher
	if matched, _ := none.MatchAddr(netip.MustParseAddr("192.0.2.1")); matched {
		t.Error("nil matcher matched")
	}
}

// TestAddressRegexLeavesNameLookupAlone verifies that users do not pay for rules
// about IP addresses with slower lookups of names.
//
// This test covers the assignment of regular expressions in the matcher package.
//
// It asserts that an expression for a few addresses needs no DFA.
func TestAddressRegexLeavesNameLookupAlone(t *testing.T) {
	m, err := CompileRules([]listparser.Rule{{Pattern: "62.76.25.2(7|8)", Regex: true}}, CompileOptions{})
	if err != nil {
		t.Fatalf("CompileRules error: %v", err)
	}
	if states := m.StateCount(); states != 0 {
		t.Errorf("StateCount() = %d, want 0", states)
	}
	if matched, _ := m.MatchAddr(netip.MustParseAddr("62.76.25.27")); !matched {
		t.Error("the address does not match")
	}
}
