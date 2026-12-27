package listparser

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestParseLineSkip verifies that users can keep comments and blank lines in filter lists without creating bogus rules in the listparser package by asserting that such lines are skipped silently.
func TestParseLineSkip(t *testing.T) {
	skips := []string{
		"",
		"   ",
		"! This is a comment",
		"# hosts comment",
		"# comment with ## inside",
		"[Adblock Plus 2.0]",
	}
	for _, line := range skips {
		_, err := ParseLine(line)
		if !errors.Is(err, errSkip) {
			t.Errorf("ParseLine(%q) error = %v, want errSkip", line, err)
		}
	}
}

// TestParseLineAdGuardDomain verifies that users can import standard AdGuard host rules in the listparser package by asserting that anchored domain syntax becomes the expected canonical pattern.
func TestParseLineAdGuardDomain(t *testing.T) {
	tests := []struct {
		input   string
		pattern string
		isAllow bool
	}{
		{"||example.com^", "example.com", false},
		{"||sub.example.com^", "sub.example.com", false},
		{"||ADS.Example.COM^", "ads.example.com", false},
		{"||example.com^|", "example.com", false},
		{"||example.com", "example.com", false},
		{"example.com", "example.com", false},
		// Wildcards
		{"||*.ads.example.com^", "*.ads.example.com", false},
		{"||ads*.example.com^", "ads*.example.com", false},
	}
	for _, tt := range tests {
		rule, err := ParseLine(tt.input)
		if err != nil {
			t.Errorf("ParseLine(%q) unexpected error: %v", tt.input, err)
			continue
		}
		if rule.Pattern != tt.pattern {
			t.Errorf("ParseLine(%q) pattern = %q, want %q", tt.input, rule.Pattern, tt.pattern)
		}
		if rule.IsAllow != tt.isAllow {
			t.Errorf("ParseLine(%q) isAllow = %v, want %v", tt.input, rule.IsAllow, tt.isAllow)
		}
	}
}

// TestParseLineStartAnchor verifies that users can block or allow a single name
// without its subdomains, as the exceptions of the AdGuard DNS filter do.
//
// This test covers the pattern normalization of the listparser package.
//
// It asserts that only a single leading '|' in front of a literal character
// anchors the rule at the beginning of the name.
func TestParseLineStartAnchor(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		pattern  string
		anchored bool
	}{
		{"anchors a name", "|example.com^", "example.com", true},
		{"anchors a name with end anchor", "|example.com^|", "example.com", true},
		{"anchors an exception", "@@|example.com^|", "example.com", true},
		{"anchors a partial name", "|piwik.", "piwik.*", true},
		{"anchors a single label", "|router^", "router", true},
		{"anchors a name with open end", "|ads*^", "ads*", true},
		{"anchors a rule with modifier", "|example.com^$important", "example.com", true},
		{"does not anchor a domain", "||example.com^", "example.com", false},
		{"does not anchor a domain with end anchor", "||example.com^|", "example.com", false},
		{"does not anchor a plain name", "example.com", "example.com", false},
		{"does not anchor a hosts entry", "0.0.0.0 example.com", "example.com", false},
		{"does not anchor a leading wildcard", "|*.example.com^", "*.example.com", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule, err := ParseLine(tt.input)
			if err != nil {
				t.Fatalf("ParseLine(%q) unexpected error: %v", tt.input, err)
			}
			if rule.Pattern != tt.pattern || rule.StartAnchored != tt.anchored {
				t.Errorf("ParseLine(%q) = %q, anchored %v; want %q, %v",
					tt.input, rule.Pattern, rule.StartAnchored, tt.pattern, tt.anchored)
			}
		})
	}
}

// TestParseLinePartialNames verifies that users can import list rules that name
// only part of a domain, as the AdGuard DNS filter contains them.
//
// This test covers the pattern normalization of the listparser package.
//
// It asserts that the open side of such a rule becomes a wildcard, and that
// rules which are ambiguous or would match nearly every name are rejected.
func TestParseLinePartialNames(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		pattern string // empty if the rule must be rejected
	}{
		{"opens the end after an anchored trailing dot", "||countly.", "countly.*"},
		{"opens the end after a start anchor", "|countly.", "countly.*"},
		{"keeps modifiers working", "||countly.$third-party", "countly.*"},
		{"keeps a trailing wildcard before the end marker", "||aan.amazon.*^", "aan.amazon.*"},
		{"keeps a trailing wildcard after a letter", "||buzzer.xhamster*", "buzzer.xhamster*"},
		{"keeps a trailing wildcard after a digit before the end marker", "||ads1*^", "ads1*"},
		{"keeps a trailing wildcard without anchor", "ads*", "ads*"},
		{"ignores a wildcard after the end marker", "||example.com^*", "example.com"},
		{"rejects an unanchored wildcard rule that is too short", "a*", ""},
		{"keeps inner wildcards", "||sax*.sina.", "sax*.sina.*"},
		{"opens the start before a dot", ".bbelements.com^", "*.bbelements.com"},
		{"opens the start before a hyphen", "-telemetry.live.com^", "*-telemetry.live.com"},
		{"opens the start without end marker", ".stape.net", "*.stape.net"},
		{"opens both sides", "-ads1.", "*-ads1.*"},
		{"opens both sides around dots", ".1080.x.90.", "*.1080.x.90.*"},
		{"opens the end after a leading wildcard", "*ads.", "*ads.*"},
		{"opens the end after an anchored trailing hyphen", "||countly-", "countly-*"},
		{"keeps a trailing wildcard after a hyphen", "||countly-*^", "countly-*"},
		{"opens both sides around hyphens", "-ad123-", "*-ad123-*"},
		{"rejects a closed trailing hyphen", "||example-^", ""},
		{"rejects an unanchored trailing hyphen", "example-", ""},
		{"rejects an unanchored trailing hyphen after a dot", "www.example-", ""},
		{"rejects a partial label without open end", "-ads", ""},
		{"rejects only hyphens", "--", ""},
		{"converts international names", "||münchen.", "xn--mnchen-3ya.*"},
		{"rejects an unanchored fully qualified name", "example.com.", ""},
		{"rejects a closed trailing dot", "||example.com.^", ""},
		{"rejects an anchored leading dot", "||.example.com^", ""},
		{"rejects an anchored leading hyphen", "||-ads.example.com^", ""},
		{"rejects a lone dot", ".", ""},
		{"rejects a lone hyphen and dot", "-.", ""},
		{"rejects only wildcards and dots", "||*.*^", ""},
		{"rejects only underscores and dots", "||_.", ""},
		{"rejects partial names in hosts entries", "0.0.0.0 .example.com", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule, err := ParseLine(tt.input)
			if tt.pattern == "" {
				if err == nil || errors.Is(err, errSkip) {
					t.Fatalf("ParseLine(%q) = %q, %v; want a parse error", tt.input, rule.Pattern, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseLine(%q) error: %v", tt.input, err)
			}
			if rule.Pattern != tt.pattern {
				t.Errorf("ParseLine(%q) pattern = %q, want %q", tt.input, rule.Pattern, tt.pattern)
			}
		})
	}
}

// TestParseLineException verifies that users can declare allow-list exceptions in the filterlist parser by asserting that @@ rules are marked as allow rules with the expected pattern.
func TestParseLineException(t *testing.T) {
	tests := []struct {
		input   string
		pattern string
	}{
		{"@@||example.com^", "example.com"},
		{"@@||safe.example.com^", "safe.example.com"},
		{"@@example.com", "example.com"},
	}
	for _, tt := range tests {
		rule, err := ParseLine(tt.input)
		if err != nil {
			t.Errorf("ParseLine(%q) unexpected error: %v", tt.input, err)
			continue
		}
		if !rule.IsAllow {
			t.Errorf("ParseLine(%q) isAllow = false, want true", tt.input)
		}
		if rule.Pattern != tt.pattern {
			t.Errorf("ParseLine(%q) pattern = %q, want %q", tt.input, rule.Pattern, tt.pattern)
		}
	}
}

// TestParseLineHosts verifies that users can import classic hosts-file deny entries in the filterlist parser by asserting that supported IP-plus-domain lines become canonical rules.
func TestParseLineHosts(t *testing.T) {
	tests := []struct {
		input   string
		pattern string
	}{
		{"0.0.0.0 example.com", "example.com"},
		{"127.0.0.1 example.com", "example.com"},
		{"::1 example.com", "example.com"},
		{"0.0.0.0 ADS.Example.COM", "ads.example.com"},
		{"0.0.0.0 tracker.example.com # comment ignored by hosts", "tracker.example.com"},
	}
	for _, tt := range tests {
		rule, err := ParseLine(tt.input)
		if err != nil {
			t.Errorf("ParseLine(%q) unexpected error: %v", tt.input, err)
			continue
		}
		if rule.Pattern != tt.pattern {
			t.Errorf("ParseLine(%q) pattern = %q, want %q", tt.input, rule.Pattern, tt.pattern)
		}
		if rule.IsAllow {
			t.Errorf("ParseLine(%q) isAllow = true, want false", tt.input)
		}
	}
}

// TestParseLineHostsSkipLocalhost verifies that users do not accidentally block loopback aliases in the filterlist parser by asserting that localhost-style hosts entries are skipped.
func TestParseLineHostsSkipLocalhost(t *testing.T) {
	lines := []string{
		"127.0.0.1 localhost",
		"0.0.0.0 localhost.localdomain",
		"::1 ip6-localhost",
		"255.255.255.255 broadcasthost",
		"ff00::0 ip6-localnet",
		"ff02::1 ip6-allnodes",
		"ff02::3 ip6-allhosts",
	}
	for _, line := range lines {
		_, err := ParseLine(line)
		if !errors.Is(err, errSkip) {
			t.Errorf("ParseLine(%q) expected errSkip for localhost entry, got %v", line, err)
		}
	}
}

// TestParseLineUnsupported verifies that users get explicit feedback for rule families that cannot be represented at DNS time in the filterlist parser by asserting that unsupported lines return non-skip errors.
func TestParseLineUnsupported(t *testing.T) {
	unsupported := []string{
		"$$script[tag-content=\"banner\"]",
		"example.com##.ad-banner",
		"example.com#@#.ad-banner",
		"example.com#?#.ad-banner",
		"||example.com^$script",
		"||example.com^$domain=other.com",
		"/ads/banner",
		"||example.com/path^",
	}
	for _, line := range unsupported {
		_, err := ParseLine(line)
		if err == nil || errors.Is(err, errSkip) {
			t.Errorf("ParseLine(%q) expected non-skip error, got %v", line, err)
		}
	}
}

// TestParseLineReportsSkipReason verifies that users learn the actual reason
// why a rule of their block list is not active.
//
// This test covers the classification of unsupported rules in the listparser
// package.
//
// It asserts the reason for rules of real lists that were once misreported,
// and for one rule of every other kind.
func TestParseLineReportsSkipReason(t *testing.T) {
	tests := []struct {
		line string
		want skipReason
	}{
		{`/^139\.45\.197\.2(4[0-9]|5[0-4]):/`, skipRegexNoTarget},
		{"||192.0.2.1:443^", skipPath},
		{"||2001:db8:*", skipPath},
		{"||[2001:db8::1]:443^", skipPath},
		{"||fe80::1%eth0^", skipPath},
		{`/^https:\/\/anon1.gt\d{6}.com/`, skipRegexNoTarget},
		{`@@/\.(gif|png)#(\/ad-)/`, skipRegexNoTarget},
		{`/^(?!www\.)ads/`, skipRegex},
		{`/(a|b).{20}c/`, skipRegex},
		{`//`, skipRegex},
		{`/^ads\./$script`, skipModifier},
		{"/ads/banner", skipPath},
		{"||example.com/path^", skipPath},
		{"://example.com/path", skipPath},
		{"||example.com^$script", skipModifier},
		{"||example.com^$~badfilter", skipModifier},
		{"example.com##.banner", skipNonNetwork},
		{"192.168.1.5 nas.example.com", skipHostsIP},
		{"0.0.0.0 exam!ple.com", skipInvalidName},
		{"||exam!ple.com^", skipInvalidName},
		{"ads", skipInvalidName},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			_, err := ParseLine(tt.line)
			if err == nil || errors.Is(err, errSkip) {
				t.Fatalf("ParseLine(%q) error = %v, want a parse error", tt.line, err)
			}
			if got := reasonOf(err); got != tt.want {
				t.Errorf("ParseLine(%q) reason = %q, want %q", tt.line, got, tt.want)
			}
		})
	}
}

// TestParseLineIPv6Address verifies that users can write rules for IPv6 addresses
// in any common notation.
//
// This test covers the pattern normalization of the listparser package.
//
// It asserts the canonical text of the address, by which the matcher finds it.
func TestParseLineIPv6Address(t *testing.T) {
	tests := []struct{ line, pattern string }{
		{"||2001:db8::1^", "2001:db8::1"},
		{"2001:DB8:0:0::0001", "2001:db8::1"},
		{"||[2001:db8::1]^", "2001:db8::1"},
		{"@@||2001:db8::^", "2001:db8::"},
		{"||::ffff:192.0.2.1^", "192.0.2.1"},
	}
	for _, tt := range tests {
		rule, err := ParseLine(tt.line)
		if err != nil || rule.Pattern != tt.pattern || rule.Regex {
			t.Errorf("ParseLine(%q) = %+v, %v; want pattern %q", tt.line, rule, err, tt.pattern)
		}
	}
}

// TestParseLineRegexRule verifies that users can write rules as regular
// expressions and disable them again.
//
// This test covers the parsing of /regex/ rules in the listparser package.
//
// It asserts the fields of the rule for the possible forms, that the expression
// keeps its case, in which \d and \D differ, and the target of $badfilter.
func TestParseLineRegexRule(t *testing.T) {
	tests := []struct {
		line string
		want Rule
	}{
		{`/^ads[0-9]+\./`, Rule{Pattern: `^ads[0-9]+\.`}},
		{`@@/^ads\D\./`, Rule{Pattern: `^ads\D\.`, IsAllow: true}},
		{`/^ads\.x$/$important`, Rule{Pattern: `^ads\.x$`, Important: true}},
		{`/^(ads|x##)\./`, Rule{Pattern: `^(ads|x##)\.`}},
		{`/^188\.42\.84\.\d{1,3}/`, Rule{Pattern: `^188\.42\.84\.\d{1,3}`}},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			got, err := ParseLine(tt.line)
			if err != nil {
				t.Fatalf("ParseLine error: %v", err)
			}
			tt.want.Regex = true
			tt.want.identity = tt.line
			if got != tt.want {
				t.Errorf("rule = %+v, want %+v", got, tt.want)
			}
			if display := got.DisplayPattern(); display != "/"+tt.want.Pattern+"/" {
				t.Errorf("DisplayPattern() = %q", display)
			}
		})
	}
	if rule, err := ParseLine("||Example.com^"); err != nil || rule.Regex || rule.DisplayPattern() != "example.com" {
		t.Errorf("ordinary rule = %+v, %v; want no regular expression", rule, err)
	}
	_, err := ParseLine(`/^ads\D/$badfilter`)
	if target, ok := badfilterTarget(err); !ok || target != `/^ads\D/` {
		t.Errorf("$badfilter target = %q, %v", target, ok)
	}
}

// TestParseLineSchemeAnchor verifies that users get the blocking of rules that
// anchor a host name with "://", as the AdGuard DNS filter contains them.
//
// This test covers the pattern normalization of the listparser package.
//
// It asserts that such rules become ordinary host rules.
func TestParseLineSchemeAnchor(t *testing.T) {
	tests := []struct {
		line     string
		pattern  string
		anchored bool
	}{
		{"://mine.torrent.pw^", "mine.torrent.pw", true},
		{"://sportframe*.co^", "sportframe*.co", true},
		{"://*.a-akamaihd.com^", "*.a-akamaihd.com", false},
		{"@@://good.example.com^", "good.example.com", true},
	}
	for _, tt := range tests {
		rule, err := ParseLine(tt.line)
		if err != nil || rule.Pattern != tt.pattern || rule.StartAnchored != tt.anchored {
			t.Errorf("ParseLine(%q) = %q, anchored %v, %v; want %q, %v",
				tt.line, rule.Pattern, rule.StartAnchored, err, tt.pattern, tt.anchored)
		}
	}
}

// TestParseFileSummarizesSkippedRules verifies that users see one line per list
// in the log, so that important messages are not lost among hundreds of them.
//
// This test covers the logging of ParseFile in the listparser package.
//
// It asserts a single warning that counts skipped rules by reason, the most
// frequent first, one debug message per rule, and silence for a clean file.
func TestParseFileSummarizesSkippedRules(t *testing.T) {
	tests := []struct {
		name      string
		content   string
		warning   string // expected end of the only warning, empty for none
		wantDebug int
	}{
		{
			name:      "summarizes skipped rules by reason",
			content:   "||ok.example^\n/ads/banner\n/ads[0-9]/\n/(?=ads)/\n/\\bads/\n",
			warning:   "skipped 3 unsupported or invalid rules (unsupported regular expression: 2, path-based rule: 1)",
			wantDebug: 3,
		},
		{
			name:    "stays silent when nothing was skipped",
			content: "! comment\n||ok.example^\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "list.txt")
			if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			var warnings, debugs []string
			logger := &testLogger{
				warnFunc:  func(f string, a ...interface{}) { warnings = append(warnings, fmt.Sprintf(f, a...)) },
				debugFunc: func(f string, a ...interface{}) { debugs = append(debugs, fmt.Sprintf(f, a...)) },
			}
			if _, err := ParseFile(path, logger); err != nil {
				t.Fatalf("ParseFile error: %v", err)
			}
			switch {
			case tt.warning == "" && len(warnings) != 0:
				t.Errorf("unexpected warnings: %v", warnings)
			case tt.warning != "" && (len(warnings) != 1 || !strings.HasSuffix(warnings[0], tt.warning)):
				t.Errorf("warnings = %v, want one ending in %q", warnings, tt.warning)
			}
			if len(debugs) != tt.wantDebug {
				t.Errorf("got %d debug messages, want %d: %v", len(debugs), tt.wantDebug, debugs)
			}
		})
	}
}

// TestParseLineBareCosmeticRulesSkipped verifies that browser-only cosmetic rules are ignored instead of misparsed as DNS policy in the filterlist parser by asserting that cosmetic syntax is rejected.
func TestParseLineBareCosmeticRulesSkipped(t *testing.T) {
	// Bare cosmetic rules starting with # are silently skipped (irrelevant for DNS).
	skipped := []string{
		"##.ad-banner",
		"#@#.ad-banner",
		"#%#//scriptlet('abort-on-property-read', 'alert')",
		"###Ad_Win2day",
	}
	for _, line := range skipped {
		_, err := ParseLine(line)
		if !errors.Is(err, errSkip) {
			t.Errorf("ParseLine(%q) = %v, want errSkip", line, err)
		}
	}
}

// TestParseFileEasyListGermanyLogsUnsupportedNonNetworkRules verifies that users importing real EasyList Germany data can look up unsupported non-network syntax in the filterlist package by asserting that such constructs are logged at debug level.
func TestParseFileEasyListGermanyLogsUnsupportedNonNetworkRules(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "filterlists", "easylistgermany_example.txt")

	var warnings []string
	logger := &testLogger{debugFunc: func(format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}}

	rules, err := ParseFile(path, logger)
	if err != nil {
		t.Fatalf("ParseFile error: %v", err)
	}
	if len(rules) == 0 {
		t.Fatal("expected parsed rules from easylist germany example")
	}

	// Bare cosmetic rules starting with # are silently skipped for DNS (no warning).
	// Domain-prefixed cosmetic rules are logged.
	assertContainsWarning(t, warnings, "unsupported non-network rule: ping-timeout.de#@##Advertisements")
	assertContainsWarning(t, warnings, "unsupported modifier in rule: @@||windowspro.de^$~third-party,xmlhttprequest")
	assertContainsPattern(t, rules, "adnx.de")
	assertContainsPattern(t, rules, "active-tracking.de")
	assertContainsPattern(t, rules, "windows-pro.net")
	assertNotContainsPattern(t, rules, "windowspro.de")
	assertNotContainsPattern(t, rules, "ableitungsrechner.net")
}

// TestParseFileAdGuardExampleRecognizesSupportedNetworkRules verifies that users importing real AdGuard data keep the supported host-based subset in the filterlist package by asserting that representative network rules are parsed.
func TestParseFileAdGuardExampleRecognizesSupportedNetworkRules(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "filterlists", "Adguard_filter_example.txt")

	var warnings []string
	logger := &testLogger{debugFunc: func(format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}}

	rules, err := ParseFile(path, logger)
	if err != nil {
		t.Fatalf("ParseFile error: %v", err)
	}
	if len(rules) < 1000 {
		t.Fatalf("expected substantial parsed rule count from adguard example, got %d", len(rules))
	}

	assertContainsPattern(t, rules, "adsrvmedia.adk2.co")
	assertContainsAllowPattern(t, rules, "ad.10010.com")
	assertContainsAllowPattern(t, rules, "img.ads.tvb.com")
	assertNotContainsWarning(t, warnings, "unsupported modifier in rule: ||adsrvmedia.adk2.co^$important")
	assertNotContainsWarning(t, warnings, "unsupported modifier in rule: @@||ad.10010.com^")
}

func assertContainsWarning(t *testing.T, warnings []string, want string) {
	t.Helper()

	for _, warning := range warnings {
		if strings.Contains(warning, want) {
			return
		}
	}

	t.Fatalf("expected warning containing %q", want)
}

func assertContainsPattern(t *testing.T, rules []Rule, want string) {
	t.Helper()

	for _, rule := range rules {
		if rule.Pattern == want && !rule.IsAllow {
			return
		}
	}

	t.Fatalf("expected parsed blocking rule %q", want)
}

func assertContainsAllowPattern(t *testing.T, rules []Rule, want string) {
	t.Helper()

	for _, rule := range rules {
		if rule.Pattern == want && rule.IsAllow {
			return
		}
	}

	t.Fatalf("expected parsed allow rule %q", want)
}

func assertNotContainsPattern(t *testing.T, rules []Rule, want string) {
	t.Helper()

	for _, rule := range rules {
		if rule.Pattern == want {
			t.Fatalf("did not expect parsed rule %q", want)
		}
	}
}

func assertNotContainsWarning(t *testing.T, warnings []string, want string) {
	t.Helper()

	for _, warning := range warnings {
		if strings.Contains(warning, want) {
			t.Fatalf("did not expect warning containing %q", want)
		}
	}
}

// TestParseLineSingleLabel verifies that users are protected from overly broad bare host fragments in the filterlist parser by asserting that single-label rules without anchors are rejected.
func TestParseLineSingleLabel(t *testing.T) {
	_, err := ParseLine("ads")
	if err == nil {
		t.Error("ParseLine(\"ads\") expected error for single label")
	}
}

// TestParseLineModifiersAllowed verifies that users can keep selected no-op modifiers in the filterlist parser by asserting that supported modifiers do not prevent canonical domain extraction.
func TestParseLineModifiersAllowed(t *testing.T) {
	allowed := []string{
		"||example.com^$important",
		"||example.com^$document",
		"||example.com^$all",
		"||example.com^$first-party",
		"||example.com^$third-party",
		"||example.com^$important,document",
		"||example.com^$match-case",
		"||example.com^$popup",
		"||example.com^$match-case,third-party",
		"||example.com^$1p",
		"||example.com^$3p",
	}
	for _, line := range allowed {
		rule, err := ParseLine(line)
		if err != nil {
			t.Errorf("ParseLine(%q) unexpected error: %v", line, err)
			continue
		}
		if rule.Pattern != "example.com" {
			t.Errorf("ParseLine(%q) pattern = %q, want example.com", line, rule.Pattern)
		}
	}
}

// TestParseFile verifies that users can parse mixed allow, deny, and hosts-style input from one file in the filterlist package by asserting that valid rules are kept and unsupported lines only generate warnings.
func TestParseFile(t *testing.T) {
	dir := t.TempDir()
	content := `! AdGuard filter list
||ads.example.com^
||tracker.example.com^
! exception
@@||safe.example.com^
0.0.0.0 malware.example.com
invalid##rule
`
	path := filepath.Join(dir, "test.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var warnings []string
	logger := &testLogger{warnFunc: func(format string, _ ...interface{}) {
		warnings = append(warnings, format)
	}}

	rules, err := ParseFile(path, logger)
	if err != nil {
		t.Fatalf("ParseFile error: %v", err)
	}

	if len(rules) != 4 {
		t.Fatalf("got %d rules, want 4", len(rules))
	}
	if len(warnings) != 1 {
		t.Errorf("got %d warnings, want 1", len(warnings))
	}

	// Verify sources are set
	for _, r := range rules {
		if r.Source == "" {
			t.Errorf("rule %q has empty source", r.Pattern)
		}
	}

	// Verify the allow rule
	allowCount := 0
	for _, r := range rules {
		if r.IsAllow {
			allowCount++
		}
	}
	if allowCount != 1 {
		t.Errorf("got %d allow rules, want 1", allowCount)
	}
}

// TestParseFileMissing verifies that users get a direct IO error when a configured list file is absent in the filterlist package by asserting that ParseFile fails for missing paths.
func TestParseFileMissing(t *testing.T) {
	_, err := ParseFile("/nonexistent/file.txt", nil)
	if err == nil {
		t.Error("expected error for missing file")
	}
}

// TestParseLineHashCommentsWithMarkers verifies that users can keep hosts-style comments containing filter syntax fragments in the filterlist parser by asserting that leading hash comments are still skipped.
func TestParseLineHashCommentsWithMarkers(t *testing.T) {
	// Hosts-style comments that happen to contain ## or other cosmetic markers
	// must be treated as comments, not as unsupported non-network rules.
	comments := []string{
		"# comment with ## inside",
		"# tracking ## info",
		"# example.com##.ad-banner",
		"# this has #@# in it",
		"# test #%# scriptlet",
		"# $$script marker",
		"#comment no space",
	}
	for _, line := range comments {
		_, err := ParseLine(line)
		if !errors.Is(err, errSkip) {
			t.Errorf("ParseLine(%q) = %v, want errSkip (should be comment)", line, err)
		}
	}
}

// TestParseLineBadfilterRule verifies that users who keep AdGuard lists with
// $badfilter rules do not end up blocking the names those rules were meant to
// unblock, and that such a rule names exactly the rule its author meant.
//
// This covers the rule parser in the filterlist plugin, which turns each line of
// a list file into one blocking or allow rule. A $badfilter line disables another
// rule that is identical apart from the modifier; it never matches a query.
//
// The test expects no rule but the identity of the rule to disable, in every
// position the modifier can take: alone, after @@, next to a no-op or
// unsupported modifier, and with different letter case.
func TestParseLineBadfilterRule(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"blocks nothing on its own", "||example.com^$badfilter", "||example.com^"},
		{"with public suffix", "||pl.ua^$badfilter", "||pl.ua^"},
		{"without anchors", "wykop.pl$badfilter", "wykop.pl"},
		{"as exception rule", "@@||example.com^$badfilter", "@@||example.com^"},
		{"next to no-op modifier", "||example.com^$important,badfilter", "||example.com^$important"},
		{"before no-op modifier", "||example.com^$badfilter,match-case", "||example.com^$match-case"},
		{"next to unsupported modifier", "||example.com^$script,badfilter", "||example.com^$script"},
		{"upper case", "||Example.com^$BadFilter", "||example.com^"},
		{"with spaces", "||example.com^$ important , badfilter ", "||example.com^$important"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseLine(tt.input)
			got, ok := badfilterTarget(err)
			if !ok {
				t.Fatalf("ParseLine(%q) error = %v, want a badfilter rule", tt.input, err)
			}
			if got != tt.want {
				t.Fatalf("ParseLine(%q) target = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// TestParseFileAppliesBadfilter verifies that users get a rule removed when a list author
// disables it with $badfilter, and keep every rule that merely looks similar.
//
// This test covers the matching of $badfilter rules to their targets in the
// listparser package.
//
// It parses a file with one ordinary and one $badfilter rule in both orders, and
// asserts whether the ordinary rule survives without a warning.
func TestParseFileAppliesBadfilter(t *testing.T) {
	tests := []struct {
		name      string
		rule      string
		badfilter string
		disabled  bool
	}{
		{"disables identical rule", "||example.com^", "||example.com^$badfilter", true},
		{"disables rule in other case", "||EXAMPLE.com^", "||example.com^$badfilter", true},
		{"disables identical exception", "@@||example.com^", "@@||example.com^$badfilter", true},
		{"disables wildcard rule", "||ads*.example.com^", "||ads*.example.com^$badfilter", true},
		{"disables same modifiers in other order", "||example.com^$popup,important", "||example.com^$important,badfilter,popup", true},
		{"disables modifier alias", "||example.com^$3p", "||example.com^$third-party,badfilter", true},
		{"disables negated opposite", "||example.com^$~first-party", "||example.com^$third-party,badfilter", true},
		{"ignores empty modifier list", "||example.com^$", "||example.com^$badfilter", true},
		{"keeps subdomain", "||ads.example.com^", "||example.com^$badfilter", false},
		{"keeps parent domain", "||example.com^", "||ads.example.com^$badfilter", false},
		{"keeps block rule for exception", "||example.com^", "@@||example.com^$badfilter", false},
		{"keeps exception for block rule", "@@||example.com^", "||example.com^$badfilter", false},
		{"keeps rule with more modifiers", "||example.com^$important", "||example.com^$badfilter", false},
		{"keeps rule with fewer modifiers", "||example.com^", "||example.com^$important,badfilter", false},
		{"keeps rule with other party", "||example.com^$first-party", "||example.com^$third-party,badfilter", false},
		{"keeps rule written differently", "||example.com^", "example.com$badfilter", false},
		{"keeps hosts entry", "0.0.0.0 example.com", "||example.com^$badfilter", false},
		{"keeps hosts entry without target", "0.0.0.0 example.com", "$badfilter", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, lines := range []string{tt.rule + "\n" + tt.badfilter, tt.badfilter + "\n" + tt.rule} {
				path := filepath.Join(t.TempDir(), "list.txt")
				if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
					t.Fatalf("WriteFile error: %v", err)
				}
				// $badfilter rules are applied, so they must not count as skipped.
				kept, err := ParseFile(path, &testLogger{warnFunc: func(format string, args ...interface{}) {
					t.Errorf("unexpected warning: "+format, args...)
				}})
				if err != nil {
					t.Fatalf("ParseFile error: %v", err)
				}
				if got := len(kept) == 0; got != tt.disabled {
					t.Errorf("%q disables %q = %v, want %v", tt.badfilter, tt.rule, got, tt.disabled)
				}
			}
		})
	}
}

// TestParseLineBadfilterDoesNotAffectOtherRules verifies that skipping badfilter
// rules leaves ordinary rules untouched, so a list that carries both still
// blocks exactly the names its author listed.
func TestParseLineBadfilterDoesNotAffectOtherRules(t *testing.T) {
	tests := []struct {
		input   string
		pattern string
		isAllow bool
	}{
		{"||example.com^", "example.com", false},
		{"@@||example.com^", "example.com", true},
		{"||example.com^$important", "example.com", false},
		{"||badfilter.example.com^", "badfilter.example.com", false},
	}
	for _, tt := range tests {
		rule, err := ParseLine(tt.input)
		if err != nil {
			t.Fatalf("ParseLine(%q) unexpected error: %v", tt.input, err)
		}
		if rule.Pattern != tt.pattern || rule.IsAllow != tt.isAllow {
			t.Fatalf("ParseLine(%q) = %+v, want pattern %q isAllow %v", tt.input, rule, tt.pattern, tt.isAllow)
		}
	}
}

// TestParseLineTrailingDollar verifies that users do not lose otherwise valid rules because of trailing modifier separators in the filterlist parser by asserting that a trailing dollar is tolerated.
func TestParseLineTrailingDollar(t *testing.T) {
	// A trailing $ with no modifiers should still parse the domain.
	rule, err := ParseLine("||example.com^$")
	if err != nil {
		t.Fatalf("ParseLine(\"||example.com^$\") unexpected error: %v", err)
	}
	if rule.Pattern != "example.com" {
		t.Errorf("pattern = %q, want \"example.com\"", rule.Pattern)
	}
}

// TestParseLineNegatedModifiers verifies that users get correct handling of negated modifiers in the filterlist parser.
// Negated DNS-level no-op modifiers like $~third-party are explicitly accepted (the negation is meaningless at DNS level).
// Truly unsupported modifiers are still rejected even when combined with accepted negated ones.
func TestParseLineNegatedModifiers(t *testing.T) {
	// Negated no-op modifiers should be accepted — at DNS level,
	// ~third-party is as meaningless as third-party.
	accepted := []string{
		"||example.com^$~third-party",
		"||example.com^$~document",
		"||example.com^$~first-party,important",
	}
	for _, line := range accepted {
		_, err := ParseLine(line)
		if err != nil {
			t.Errorf("ParseLine(%q) unexpected error: %v", line, err)
		}
	}

	// Unsupported modifiers are still rejected.
	unsupported := []string{
		"||example.com^$~third-party,xmlhttprequest",
		"||example.com^$script,domain=other.com",
	}
	for _, line := range unsupported {
		_, err := ParseLine(line)
		if err == nil || errors.Is(err, errSkip) {
			t.Errorf("ParseLine(%q) expected non-skip error for unsupported modifier, got %v", line, err)
		}
	}
}

// TestParseLineMultiDomainHosts verifies that users importing multi-domain hosts lines still get a deterministic primary rule in the filterlist parser by asserting that the first host is selected.
func TestParseLineMultiDomainHosts(t *testing.T) {
	// ParseLine returns only the first domain; ParseFile emits all domains.
	rule, err := ParseLine("0.0.0.0 first.example.com second.example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rule.Pattern != "first.example.com" {
		t.Errorf("pattern = %q, want \"first.example.com\"", rule.Pattern)
	}
}

// TestParseFileMultiDomainHosts verifies that users importing hosts files
// with multiple domains per line get all domains as separate block rules
// in the filterlist package. This ensures full coverage of real-world hosts
// files where a single line may list several ad/tracker domains.
//
// It writes a hosts-style file with two multi-domain lines and asserts that
// ParseFile returns one Rule per domain (excluding inline comments).
func TestParseFileMultiDomainHosts(t *testing.T) {
	dir := t.TempDir()
	content := `# multi-domain hosts
0.0.0.0 a.example.com b.example.com c.example.com
127.0.0.1 d.example.com e.example.com # inline
`
	path := filepath.Join(dir, "multi.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	rules, err := ParseFile(path, nil)
	if err != nil {
		t.Fatalf("ParseFile error: %v", err)
	}

	want := []string{
		"a.example.com", "b.example.com", "c.example.com",
		"d.example.com", "e.example.com",
	}
	if len(rules) != len(want) {
		t.Fatalf("got %d rules, want %d: %v", len(rules), len(want), rules)
	}
	for i, r := range rules {
		if r.Pattern != want[i] {
			t.Errorf("rules[%d].Pattern = %q, want %q", i, r.Pattern, want[i])
		}
		if r.Source == "" {
			t.Errorf("rules[%d] has empty source", i)
		}
	}
}

// TestParseLineHostsInlineComment verifies that users can keep inline documentation after hosts entries in the filterlist parser by asserting that the leading domain is parsed correctly.
func TestParseLineHostsInlineComment(t *testing.T) {
	// Hosts files often have inline comments after the domain.
	rule, err := ParseLine("0.0.0.0 tracker.example.com # block tracker")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rule.Pattern != "tracker.example.com" {
		t.Errorf("pattern = %q, want \"tracker.example.com\"", rule.Pattern)
	}
}

// TestParseLineIDNUmlautDomains verifies that users can write Unicode AdGuard domains and still match DNS traffic in the filterlist parser by asserting that umlaut domains are converted to punycode.
func TestParseLineIDNUmlautDomains(t *testing.T) {
	// Internationalized domain names should be converted to Punycode.
	tests := []struct {
		input   string
		pattern string
		isAllow bool
	}{
		// AdGuard-style filters with Unicode domain names
		{"||münchen.de^", "xn--mnchen-3ya.de", false},
		{"||bücher.example.com^", "xn--bcher-kva.example.com", false},
		{"||süddeutsche.de^", "xn--sddeutsche-9db.de", false},
		// Exception rules with Unicode
		{"@@||münchen.de^", "xn--mnchen-3ya.de", true},
		// Already-encoded Punycode passes through unchanged
		{"||xn--mnchen-3ya.de^", "xn--mnchen-3ya.de", false},
		// Mixed subdomain with Umlaut
		{"||ads.münchen.de^", "ads.xn--mnchen-3ya.de", false},
		// Bare domain (no anchors)
		{"münchen.de", "xn--mnchen-3ya.de", false},
		// With modifiers
		{"||münchen.de^$important", "xn--mnchen-3ya.de", false},
	}
	for _, tt := range tests {
		rule, err := ParseLine(tt.input)
		if err != nil {
			t.Errorf("ParseLine(%q) unexpected error: %v", tt.input, err)
			continue
		}
		if rule.Pattern != tt.pattern {
			t.Errorf("ParseLine(%q) pattern = %q, want %q", tt.input, rule.Pattern, tt.pattern)
		}
		if rule.IsAllow != tt.isAllow {
			t.Errorf("ParseLine(%q) isAllow = %v, want %v", tt.input, rule.IsAllow, tt.isAllow)
		}
	}
}

// TestParseLineIDNHostsStyle verifies that users can write Unicode hosts entries and still produce DNS-safe rules in the filterlist parser by asserting that the hostname is converted to ASCII.
func TestParseLineIDNHostsStyle(t *testing.T) {
	// Hosts-style entries with Unicode domain names
	tests := []struct {
		input   string
		pattern string
	}{
		{"0.0.0.0 münchen.de", "xn--mnchen-3ya.de"},
		{"127.0.0.1 bücher.example.com", "xn--bcher-kva.example.com"},
	}
	for _, tt := range tests {
		rule, err := ParseLine(tt.input)
		if err != nil {
			t.Errorf("ParseLine(%q) unexpected error: %v", tt.input, err)
			continue
		}
		if rule.Pattern != tt.pattern {
			t.Errorf("ParseLine(%q) pattern = %q, want %q", tt.input, rule.Pattern, tt.pattern)
		}
	}
}

// TestParseLineIDNMatchesDNSQuery verifies that users get the same matching behavior for Unicode filter input and ASCII DNS queries in the end-to-end parser/compiler flow by asserting that a converted IDN rule matches the punycode query form.
func TestParseLineIDNMatchesDNSQuery(t *testing.T) {
	// End-to-end: a Unicode filter list entry must produce the same pattern
	// that a DNS query would contain (Punycode).
	runicode, err := ParseLine("||münchen.de^")
	if err != nil {
		t.Fatalf("ParseLine Unicode: %v", err)
	}
	rpuny, err := ParseLine("||xn--mnchen-3ya.de^")
	if err != nil {
		t.Fatalf("ParseLine Punycode: %v", err)
	}
	if runicode.Pattern != rpuny.Pattern {
		t.Errorf("Unicode pattern %q != Punycode pattern %q", runicode.Pattern, rpuny.Pattern)
	}
}

// TestParseLineRejectsInvalidRFCLabels verifies that users get explicit parser
// feedback for domain labels that violate RFC-style host label rules.
//
// This test covers AdGuard-style pattern validation in the listparser package.
//
// It asserts that leading/trailing hyphens, empty labels, and oversized labels
// are rejected with non-skip errors.
func TestParseLineRejectsInvalidRFCLabels(t *testing.T) {
	tooLongLabel := strings.Repeat("a", maxDNSLabelLength+1) + ".example"
	invalid := []string{
		"||-bad.example^",
		"||bad-.example^",
		"||bad..example^",
		"||" + tooLongLabel + "^",
	}

	for _, line := range invalid {
		_, err := ParseLine(line)
		if err == nil || errors.Is(err, errSkip) {
			t.Errorf("ParseLine(%q) expected non-skip error, got %v", line, err)
		}
	}
}

// TestParseLineHostsInvalidDomainReturnsError verifies that users get explicit
// warnings for malformed hosts-style domains instead of silent fallback.
//
// This test covers hosts-format parsing in the listparser package.
//
// It asserts that malformed hosts domains return a non-skip parse error.
func TestParseLineHostsInvalidDomainReturnsError(t *testing.T) {
	_, err := ParseLine("0.0.0.0 -bad.example")
	if err == nil || errors.Is(err, errSkip) {
		t.Fatalf("ParseLine hosts invalid domain expected error, got %v", err)
	}
}

// TestParseFileSkipsOverlongLine verifies that one very long line, such as a
// cosmetic rule for hundreds of sites, does not cost users the whole list.
//
// This test covers the line length limit of ParseFile in the listparser package.
//
// It asserts that only the lines above the limit are skipped and counted, that
// the rules around them keep their line numbers, and that this also works for the
// last line of a file.
func TestParseFileSkipsOverlongLine(t *testing.T) {
	long := strings.Repeat("a", 3*maxRuleLineBytes) + "##.ad"
	path := filepath.Join(t.TempDir(), "long.txt")
	if err := os.WriteFile(path, []byte("||a.example^\r\n"+long+"\n||b.example^\n"+long), 0o600); err != nil {
		t.Fatal(err)
	}

	var warnings []string
	logger := &testLogger{warnFunc: func(format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}}
	rules, err := ParseFile(path, logger)
	if err != nil {
		t.Fatalf("ParseFile error: %v", err)
	}
	if len(rules) != 2 || rules[0].Pattern != "a.example" || rules[1].Source != path+":3" {
		t.Errorf("got %v, want the rules in lines 1 and 3", rules)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "line too long: 2") {
		t.Errorf("warnings = %q, want one that counts 2 long lines", warnings)
	}
}

// TestParseFileReadsPlainLists verifies that users can load hosts files and domain
// lists as they are found in practice, with all their domains.
//
// This test covers the hosts and plain domain formats of ParseFile in the
// listparser package.
//
// It asserts the domains that each line yields. Comments, a byte order mark, and
// single unusable names must not hide the other names of a line.
func TestParseFileReadsPlainLists(t *testing.T) {
	tests := []struct {
		name  string
		lines string
		want  []string
	}{
		{"keeps names after localhost", "127.0.0.1 localhost ads.example", []string{"ads.example"}},
		{"keeps names around an invalid one", "0.0.0.0 a.example inv!alid b.example", []string{"a.example", "b.example"}},
		{"keeps names after an invalid one", "0.0.0.0 inv!alid b.example", []string{"b.example"}},
		{"ignores comment without space", "0.0.0.0 ads.example#note", []string{"ads.example"}},
		{"ignores comment that looks like a cosmetic rule", "0.0.0.0 ads.example ## note", []string{"ads.example"}},
		{"accepts fully qualified names", "0.0.0.0 ads.example.", []string{"ads.example"}},
		{"accepts tabs", "0.0.0.0\tads.example\t# note", []string{"ads.example"}},
		{"ignores the unspecified address itself", "0.0.0.0 0.0.0.0", nil},
		{"ignores entries with other addresses", "192.0.2.1 a.example b.example", nil},
		{"ignores line without names", "0.0.0.0 # nothing", nil},
		{"ignores byte order mark", "\ufeff||ads.example^", []string{"ads.example"}},
		{"ignores byte order mark in hosts file", "\ufeff0.0.0.0 ads.example", []string{"ads.example"}},
		{"ignores comment after domain", "ads.example # note\nx.example\t#note", []string{"ads.example", "x.example"}},
		{"skips cosmetic rule with space", "shop.example #@#.ad", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "list.txt")
			if err := os.WriteFile(path, []byte(tt.lines+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			rules, err := ParseFile(path, nil)
			if err != nil {
				t.Fatalf("ParseFile error: %v", err)
			}
			var got []string
			for _, rule := range rules {
				got = append(got, rule.Pattern)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// TestParseFileAcceptsLargePublicLists verifies that users can load today's
// large public block lists, which contain more than 200,000 lines.
//
// This test covers ParseFile line-count limits in the listparser package.
//
// It asserts that every rule of a 250,000-line file is returned without error.
func TestParseFileAcceptsLargePublicLists(t *testing.T) {
	const lines = 250_000
	path := filepath.Join(t.TempDir(), "large.txt")

	var b strings.Builder
	for i := range lines {
		b.WriteString("||")
		b.WriteString(strconv.Itoa(i))
		b.WriteString(".example^\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	rules, err := ParseFile(path, nil)
	if err != nil {
		t.Fatalf("ParseFile error: %v", err)
	}
	if len(rules) != lines {
		t.Errorf("got %d rules, want %d", len(rules), lines)
	}
}

// TestParseFileRejectsTooManyLines verifies that users get a deterministic
// safety stop for list files that exceed the configured line-count budget.
//
// This test covers ParseFile line-count limits in the listparser package.
//
// It asserts that ParseFile returns an explicit error once maxLinesPerFile is
// exceeded.
func TestParseFileRejectsTooManyLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "many.txt")

	if err := os.WriteFile(path, bytes.Repeat([]byte("\n"), maxLinesPerFile+1), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := ParseFile(path, nil)
	if err == nil {
		t.Fatal("expected ParseFile error for too many lines")
	}
	if !strings.Contains(err.Error(), "exceeds max line count") {
		t.Fatalf("error = %v, want line count message", err)
	}
}

// TestIsDNSChar verifies that only DNS-safe characters are accepted by the
// low-level alphabet helper used by parsing and pattern validation code.
//
// This test covers the filterlist package's character validation helper.
//
// It asserts that lowercase DNS characters pass and obvious invalid runes do
// not.
func TestIsDNSChar(t *testing.T) {
	for _, r := range "abcdefghijklmnopqrstuvwxyz0123456789-._" {
		if !isDNSChar(r) {
			t.Errorf("isDNSChar(%c) = false, want true", r)
		}
	}
	for _, r := range "ABCXYZ!@# " {
		if isDNSChar(r) {
			t.Errorf("isDNSChar(%c) = true, want false", r)
		}
	}
}

// TestIsValidDNSName verifies that callers can distinguish supported DNS-style
// patterns from malformed names before compilation.
//
// This test covers the filterlist package's whole-name validation helper.
//
// It asserts that wildcard-aware DNS names are accepted and malformed input is
// rejected.
func TestIsValidDNSName(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"example.com", true},
		{"*.example.com", true},
		{"a-b.com", true},
		{"", false},
		{"ex ample.com", false},
		{"exam_ple.com", true},
		{"_dmarc.example.com", true},
		{"exam!ple.com", false},
	}
	for _, tt := range tests {
		got := isValidDNSName(tt.input)
		if got != tt.want {
			t.Errorf("isValidDNSName(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

// TestToASCII verifies that internationalized domains are converted into the
// ASCII form that DNS queries and filter matching actually use.
//
// This test covers the filterlist package's IDNA conversion helper.
//
// It asserts that ASCII domains pass through unchanged and Unicode labels are
// mapped to their expected punycode representation.
func TestToASCII(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		// Pure ASCII passes through unchanged
		{"example.com", "example.com"},
		{"sub.example.com", "sub.example.com"},
		// German Umlauts
		{"münchen.de", "xn--mnchen-3ya.de"},
		{"bücher.example.com", "xn--bcher-kva.example.com"},
		{"süddeutsche.de", "xn--sddeutsche-9db.de"},
		// Mixed: subdomain with Umlaut
		{"ads.münchen.de", "ads.xn--mnchen-3ya.de"},
		// Other scripts
		{"例え.jp", "xn--r8jz45g.jp"},
	}
	for _, tt := range tests {
		got, err := toASCII(tt.input)
		if err != nil {
			t.Errorf("toASCII(%q) error: %v", tt.input, err)
			continue
		}
		if got != tt.want {
			t.Errorf("toASCII(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

type testLogger struct {
	warnFunc  func(format string, args ...interface{})
	debugFunc func(format string, args ...interface{})
}

func (l *testLogger) Debugf(format string, args ...interface{}) {
	if l.debugFunc != nil {
		l.debugFunc(format, args...)
	}
}

func (l *testLogger) Warnf(format string, args ...interface{}) {
	if l.warnFunc != nil {
		l.warnFunc(format, args...)
	}
}

func (*testLogger) Infof(string, ...interface{}) {}
