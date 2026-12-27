// Package listparser parses AdGuard, EasyList, and hosts-style filter lists
// into canonical Rule objects that represent domain-focused blocking or allow rules.
//
// Supported constructs:
//   - Domain filters: "example.com", "||example.com^", "||sub.example.com^"
//   - Exception rules: "@@||example.com^"
//   - Wildcards: "||*.ads.example.com^", "ads*.example.com"
//   - Start anchors: "|example.com^", "://example.com^", which exclude subdomains
//   - Partial names: "||countly.", "||countly-", "-ads1.", ".example.com^", "-ads.example.com^"
//   - Open ends: "||ads*", "||example.co*^", which any characters may follow
//   - Hosts entries: "0.0.0.0 example.com", "127.0.0.1 example.com"
//   - Regular expressions: "/^ads[0-9]+\./", unless they are too complex, cannot
//     match a domain name or IP address, or use lookarounds, backreferences, or word boundaries
//   - IP addresses: "||192.0.2.1^", "||2001:db8::1^", "||[2001:db8::1]^"
//   - $badfilter rules, which disable another rule of the same file and match
//     nothing themselves
//
// Unsupported constructs (skipped; counted by reason in one warning per file,
// and logged individually at debug level):
//   - Non-network rules (##, #@#, #?#, #$#, $$, #%, ...)
//   - Modifiers that limit a rule to certain requests ($third-party, $popup,
//     $script, $domain=, etc.)
//   - Path-only rules without hostnames
package listparser

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TomTonic/filterlist/pkg/regexnfa"
	"golang.org/x/net/idna"
)

const (
	// maxRuleLineBytes bounds one physical line read from list files. Longer lines
	// are skipped. Domain rules are far shorter; only cosmetic rules get this long.
	maxRuleLineBytes = 8192
	// maxLinesPerFile bounds the total number of lines parsed from one list file.
	// Large public lists (AdGuard DNS filter, oisd big) exceed 200,000 lines, so
	// the limit leaves roughly a tenfold margin above them.
	maxLinesPerFile = 2_000_000
	// maxDNSNameLength follows the practical RFC DNS name length without root dot.
	maxDNSNameLength = 253
	// maxDNSLabelLength follows RFC host label length limits.
	maxDNSLabelLength = 63
	// minUnanchoredLength is the minimum length of a pattern without anchor. AdGuard
	// rejects shorter ones, too: "a*" would match every name with a label that
	// starts with "a".
	minUnanchoredLength = 3
	// maxRegexStates bounds the DFA states that one regular expression may need on
	// its own. Rules in public lists need up to about 100; an expression such as
	// "(a|b).{20}c" needs more than a million and would make the compile of the
	// whole directory fail.
	maxRegexStates = 2000
)

// Rule represents one canonicalized filter entry ready for compilation.
type Rule struct {
	// Pattern is the canonical domain pattern.
	// It uses a restricted subset: literal chars, '*' for wildcard sequences,
	// '.' for literal dot. It matches a complete name and, unless StartAnchored
	// is set, also the subdomains of such a name.
	// If Regex is true, it is a regular expression without its delimiters.
	Pattern string
	// Regex is true if Pattern is a regular expression, which is searched anywhere
	// in the name and in which upper and lower case are the same.
	Regex bool
	// StartAnchored is true if Pattern must match from the beginning of the
	// name ("|example.com^"), so that subdomains do not match.
	StartAnchored bool
	// Source is the origin of this rule, typically "filepath:line".
	Source string
	// List is the path of the list file that contains this rule. Exceptions in a
	// denylist apply only to rules of the same List.
	List string
	// IsAllow is true for exception/whitelist rules (@@).
	IsAllow bool
	// Important is true for rules with the $important modifier, which take
	// precedence over rules without it.
	Important bool
	// identity is the rule as written, in lower case and with its modifiers in
	// canonical order. A $badfilter rule disables the rules whose identity equals
	// its target. It is empty for hosts entries, which $badfilter cannot name.
	identity string
}

// DisplayPattern returns the pattern for log messages and reports.
//
// Regular expressions are enclosed in slashes, as in a filter list; all other
// patterns are returned in their canonical form.
func (r *Rule) DisplayPattern() string {
	if r.Regex {
		return "/" + r.Pattern + "/"
	}
	return r.Pattern
}

// Logger is the minimal logging sink required by the parser.
//
// Implementations receive one warning per file that summarizes its skipped
// rules, and one debug message for each of these rules. The interface keeps the package decoupled from any
// concrete logging implementation used by callers.
type Logger interface {
	Debugf(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Infof(format string, args ...interface{})
}

// nopLogger discards log output when callers pass nil for the Logger parameter.
type nopLogger struct{}

// Debugf discards parser debug messages when callers do not provide a logger.
func (nopLogger) Debugf(string, ...interface{}) {}

// Warnf discards parser warnings when callers do not provide a logger.
func (nopLogger) Warnf(string, ...interface{}) {}

// Infof discards informational messages when callers do not provide a logger.
func (nopLogger) Infof(string, ...interface{}) {}

// ParseFile loads one filter list from path and returns the parsed Rule slice.
//
// The path parameter may point to AdGuard, EasyList, or hosts-style files.
// The logger parameter receives one warning with the number of skipped rules by
// reason, and each skipped rule with its line number at debug level. It may be
// nil when the caller wants silent best-effort parsing. ParseFile returns the
// successfully parsed rules together with any terminal read error; individual
// line failures are skipped so callers can continue with partially valid
// upstream lists.
//
// $badfilter rules disable the identical rules of the same file, before or after
// them. A list speaks only for itself, so other files are not affected.
func ParseFile(path string, logger Logger) (rules []Rule, err error) {
	if logger == nil {
		logger = nopLogger{}
	}

	cleanPath := filepath.Clean(path)
	f, err := os.Open(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("listparser: open %s: %w", cleanPath, err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("listparser: close %s: %w", cleanPath, closeErr)
		}
	}()

	reader := bufio.NewReaderSize(f, maxRuleLineBytes)
	lineNum := 0
	skipped := make(map[skipReason]int)
	badfilters := make(map[string]int)
	for {
		line, tooLong, readErr := readLine(reader)
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return rules, fmt.Errorf("listparser: read %s: %w", cleanPath, readErr)
		}
		lineNum++
		if lineNum > maxLinesPerFile {
			return rules, fmt.Errorf("listparser: %s exceeds max line count (%d)", cleanPath, maxLinesPerFile)
		}
		if lineNum == 1 {
			line = strings.TrimPrefix(line, "\ufeff") // byte order mark
		}
		parsed, parseErr := parseLine(line)
		if tooLong {
			parsed, parseErr = nil, skipf(skipTooLong, "line exceeds %d bytes: %s", maxRuleLineBytes, truncate(line))
		}
		for _, rule := range parsed {
			rule.Source = fmt.Sprintf("%s:%d", cleanPath, lineNum)
			rule.List = cleanPath
			rules = append(rules, rule)
		}
		if target, ok := badfilterTarget(parseErr); ok {
			badfilters[target] = lineNum
			continue
		}
		if parseErr != nil && !errors.Is(parseErr, errSkip) {
			skipped[reasonOf(parseErr)]++
			logger.Debugf("%s:%d: %v", cleanPath, lineNum, parseErr)
		}
	}
	logSkipped(logger, cleanPath, skipped)
	return disableRules(rules, badfilters, cleanPath, logger), nil
}

// readLine reads the next line without its line ending. If the line does not fit
// into the buffer of reader, tooLong is true and line contains only its beginning.
// The error is io.EOF after the last line.
func readLine(reader *bufio.Reader) (line string, tooLong bool, err error) {
	part, more, err := reader.ReadLine()
	if err != nil {
		return "", false, err
	}
	line = string(part)
	for more {
		tooLong = true
		if _, more, err = reader.ReadLine(); err != nil {
			// The next call reports the error; the line itself is skipped anyway.
			break
		}
	}
	return line, tooLong, nil
}

// disableRules removes the rules of one file that its $badfilter rules name, given
// as line numbers by target. It reuses the rules slice for the result.
func disableRules(rules []Rule, badfilters map[string]int, path string, logger Logger) []Rule {
	// Hosts entries have no identity, so an empty target would disable them all.
	delete(badfilters, "")
	if len(badfilters) == 0 {
		return rules
	}
	total := len(rules)
	rules = slices.DeleteFunc(rules, func(r Rule) bool {
		line, disabled := badfilters[r.identity]
		if disabled {
			logger.Debugf("%s: rule disabled by $badfilter rule in line %d: %s", r.Source, line, truncate(r.identity))
		}
		return disabled
	})
	logger.Infof("listparser: %s: $badfilter disabled %d rules", path, total-len(rules))
	return rules
}

// skipReason classifies why a rule was skipped, for the summary per file.
type skipReason string

// Reasons for skipping a rule, worded for the log.
const (
	skipNonNetwork    skipReason = "cosmetic or scriptlet rule"
	skipRegex         skipReason = "unsupported regular expression"
	skipRegexNoTarget skipReason = "regular expression for URLs or addresses with port"
	skipModifier      skipReason = "unsupported modifier"
	skipPath          skipReason = "path-based rule"
	skipHostsIP       skipReason = "hosts entry with other address"
	skipInvalidName   skipReason = "invalid domain name"
	skipTooLong       skipReason = "line too long"
	skipOther         skipReason = "other"
)

// ruleError is a parse error that carries the reason for the summary.
type ruleError struct {
	reason skipReason
	err    error
}

// Error returns the message of the underlying error.
func (e *ruleError) Error() string { return e.err.Error() }

// Unwrap gives errors.Is and errors.As access to the underlying error.
func (e *ruleError) Unwrap() error { return e.err }

// skipf creates a ruleError with a formatted message.
func skipf(reason skipReason, format string, args ...interface{}) error {
	return &ruleError{reason: reason, err: fmt.Errorf(format, args...)}
}

// reasonOf extracts the skip reason from an error returned by ParseLine.
func reasonOf(err error) skipReason {
	var re *ruleError
	if errors.As(err, &re) {
		return re.reason
	}
	return skipOther
}

// logSkipped logs one warning with the skipped rules of a file by reason, the
// most frequent reason first, so that large lists do not flood the log.
func logSkipped(logger Logger, path string, skipped map[skipReason]int) {
	if len(skipped) == 0 {
		return
	}
	reasons := slices.SortedFunc(maps.Keys(skipped), func(a, b skipReason) int {
		return cmp.Or(cmp.Compare(skipped[b], skipped[a]), cmp.Compare(a, b))
	})
	total := 0
	parts := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		total += skipped[reason]
		parts = append(parts, fmt.Sprintf("%s: %d", reason, skipped[reason]))
	}
	logger.Warnf("listparser: %s: skipped %d unsupported or invalid rules (%s)", path, total, strings.Join(parts, ", "))
}

// badfilterError tells ParseFile that a line is a $badfilter rule. It is
// an error because ParseLine has no rule to return that could match a name.
type badfilterError struct {
	target string
}

// Error describes the line for callers that use ParseLine directly.
func (e *badfilterError) Error() string {
	return "$badfilter rule matches nothing itself, it disables: " + truncate(e.target)
}

// badfilterTarget extracts the identity of the rules to disable from an error
// returned by ParseLine; ok is false if the line is not a $badfilter rule.
func badfilterTarget(err error) (target string, ok bool) {
	var be *badfilterError
	if errors.As(err, &be) {
		return be.target, true
	}
	return "", false
}

// errSkip is a sentinel for blank/comment lines that should be silently skipped.
var errSkip = errors.New("skip")

// ParseLine parses one raw filter line into a canonical Rule.
//
// The line parameter may contain AdGuard, EasyList, or hosts-style syntax. The
// returned Rule contains the normalized domain pattern and allow/deny flag when
// parsing succeeds. ParseLine returns errSkip for comments and blank lines and
// returns a descriptive error for unsupported modifiers, path-based rules,
// unsuitable regular expressions, invalid pattern characters, or $badfilter rules, which match nothing
// themselves. A hosts-style line can contain several names; ParseLine returns the
// first valid one, while ParseFile uses all of them. Callers normally use ParseFile;
// ParseLine is for tools and tests that exercise individual rule forms.
func ParseLine(line string) (Rule, error) {
	rules, err := parseLine(line)
	if len(rules) > 0 {
		return rules[0], nil
	}
	return Rule{}, err
}

// parseLine parses one line like ParseLine, but returns all rules of a hosts-style
// line. It may return rules together with an error for the invalid names among them.
func parseLine(line string) ([]Rule, error) {
	line = strings.TrimSpace(line)

	// Skip empty lines
	if line == "" {
		return nil, errSkip
	}

	// Skip comments: '!' prefix, '[Adblock' header, and '#' prefix (hosts-style comments).
	// The '#' check must come before the non-network marker check because
	// hosts-style comments like '# tracking ## info' contain '##' but are not rules.
	if line[0] == '!' || line[0] == '#' || strings.HasPrefix(line, "[Adblock") {
		return nil, errSkip
	}

	// Hosts-style lines may contain comments with any of the markers checked below.
	if rules, err := parseHosts(line); !errors.Is(err, errNotHosts) {
		return rules, err
	}

	var rule Rule
	var err error
	// Regular expressions may contain any of the markers, too.
	if expr, modifiers, isAllow, ok := cutRegexRule(line); ok {
		rule, err = parseRegexRule(expr, modifiers, isAllow)
	} else {
		rule, err = parseNetworkRule(line)
	}
	if err != nil {
		return nil, err
	}
	return []Rule{rule}, nil
}

// parseNetworkRule parses a rule in AdGuard or EasyList syntax, or a plain domain.
func parseNetworkRule(line string) (Rule, error) {
	if containsUnsupportedNonNetworkMarker(line) {
		return Rule{}, skipf(skipNonNetwork, "unsupported non-network rule: %s", truncate(line))
	}
	line = cutDomainComment(line)

	// Check for exception rule prefix
	work, isAllow := strings.CutPrefix(line, "@@")

	// Strip AdGuard/EasyList modifiers ($...) — we ignore rules with
	// non-domain modifiers but still try to extract the domain part.
	modifiers := ""
	if idx := strings.LastIndex(work, "$"); idx >= 0 {
		modifiers = work[idx+1:]
		// A $badfilter rule disables another rule that is identical apart from
		// the modifier. It never blocks or allows a name itself, so keeping the
		// domain part would invert what the list author wrote.
		if hasModifier(modifiers, "badfilter") {
			return Rule{}, &badfilterError{target: ruleIdentity(work[:idx], modifiers, isAllow)}
		}
		// Check for modifiers we explicitly don't support as they change semantics
		if containsUnsupportedModifier(modifiers) {
			return Rule{}, skipf(skipModifier, "unsupported modifier in rule: %s", truncate(line))
		}
		work = work[:idx]
	}

	// Parse AdGuard/EasyList domain pattern
	pattern, startAnchored, err := parseAdGuardPattern(work)
	if err != nil {
		return Rule{}, err
	}

	if pattern == "" {
		return Rule{}, fmt.Errorf("empty pattern after parsing: %s", truncate(line))
	}

	return Rule{
		Pattern:       pattern,
		StartAnchored: startAnchored,
		IsAllow:       isAllow,
		Important:     hasModifier(modifiers, "important"),
		identity:      ruleIdentity(work, modifiers, isAllow),
	}, nil
}

// cutDomainComment removes the comment from a line of a plain domain list, such as
// "example.com # reason". Other rules do not allow comments at the end.
func cutDomainComment(line string) string {
	i := strings.IndexAny(line, " \t")
	if i < 0 || !strings.HasPrefix(strings.TrimSpace(line[i:]), "#") || !isValidDNSName(line[:i]) {
		return line
	}
	return line[:i]
}

// ruleIdentity builds the text by which a $badfilter rule names its target.
// It compares rules as written, like AdGuard does, instead of by the canonical
// pattern: "example.com" and "||example.com^" are different rules. Case, the order
// of modifiers, and $badfilter itself make no difference.
func ruleIdentity(pattern, mods string, isAllow bool) string {
	identity := pattern
	// In regular expressions, \d and \D differ.
	if !strings.HasPrefix(pattern, "/") {
		identity = strings.ToLower(pattern)
	}
	if isAllow {
		identity = "@@" + identity
	}

	var names []string
	for _, name := range strings.Split(strings.ToLower(mods), ",") {
		name = strings.TrimSpace(name)
		if name != "" && name != "badfilter" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return identity
	}
	slices.Sort(names)
	return identity + "$" + strings.Join(slices.Compact(names), ",")
}

// cutRegexRule splits a rule of the form /regex/, optionally with an exception
// prefix or modifiers. The result ok is false if line is another kind of rule.
func cutRegexRule(line string) (expr, modifiers string, isAllow, ok bool) {
	rest, isAllow := strings.CutPrefix(line, "@@")
	rest, ok = strings.CutPrefix(rest, "/")
	if !ok {
		return "", "", false, false
	}
	if expr, ok = strings.CutSuffix(rest, "/"); ok {
		return expr, "", isAllow, true
	}
	if i := strings.LastIndex(rest, "/$"); i >= 0 {
		return rest[:i], rest[i+len("/$"):], isAllow, true
	}
	return "", "", false, false
}

// parseRegexRule creates the rule for a regular expression. Expressions that the
// matcher cannot use are rejected here, so that they do not affect other rules.
func parseRegexRule(expr, modifiers string, isAllow bool) (Rule, error) {
	identity := ruleIdentity("/"+expr+"/", modifiers, isAllow)
	if hasModifier(modifiers, "badfilter") {
		return Rule{}, &badfilterError{target: identity}
	}
	if containsUnsupportedModifier(modifiers) {
		return Rule{}, skipf(skipModifier, "unsupported modifier in rule: %s", truncate(identity))
	}
	nfa, err := regexnfa.Parse(expr)
	if err == nil {
		err = nfa.Check(maxRegexStates)
	}
	if err != nil {
		reason := skipRegex
		if errors.Is(err, regexnfa.ErrNoTarget) {
			reason = skipRegexNoTarget
		}
		return Rule{}, skipf(reason, "/%s/: %w", truncate(expr), err)
	}
	return Rule{
		Pattern:   expr,
		Regex:     true,
		IsAllow:   isAllow,
		Important: hasModifier(modifiers, "important"),
		identity:  identity,
	}, nil
}

// errNotHosts signals that a line is not in hosts-file format.
var errNotHosts = errors.New("not hosts")

// parseHosts parses a hosts-style line (e.g. "0.0.0.0 example.com www.example.com # ads").
// Returns errNotHosts if the line is not hosts-style, and errSkip if it contains only
// localhost entries. Invalid names do not affect the other names of the line; the
// first of them is returned as error together with the rules for the valid names.
func parseHosts(line string) ([]Rule, error) {
	line, isAllow := strings.CutPrefix(line, "@@")
	i := strings.IndexAny(line, " \t")
	if i < 0 {
		return nil, errNotHosts
	}
	ip := line[:i]
	if _, err := netip.ParseAddr(ip); err != nil {
		return nil, errNotHosts
	}
	names, _, _ := strings.Cut(line[i:], "#")

	var rules []Rule
	var firstErr error
	for _, name := range strings.Fields(names) {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		// Many lists contain the entry "0.0.0.0 0.0.0.0", which blocks nothing.
		if isLocalhostName(name) || name == ip {
			continue
		}
		// Hosts files assign multicast and broadcast addresses to local names.
		if !isHostsIP(ip) {
			return nil, skipf(skipHostsIP, "hosts entry does not block, address is %s: %s", ip, truncate(line))
		}
		domain, err := hostsDomain(name)
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		rules = append(rules, Rule{Pattern: domain, IsAllow: isAllow})
	}
	if len(rules) == 0 && firstErr == nil {
		return nil, errSkip
	}
	return rules, firstErr
}

// hostsDomain validates a name of a hosts-style line and converts it to Punycode if
// it is internationalized.
func hostsDomain(name string) (string, error) {
	domain := name
	if needsIDNConversion(name) {
		ascii, err := toASCII(name)
		if err != nil {
			return "", skipf(skipInvalidName, "invalid hosts domain %q: IDNA conversion failed", name)
		}
		domain = ascii
	}
	if !isValidDNSName(domain) {
		return "", skipf(skipInvalidName, "invalid hosts domain %q: does not follow DNS host label rules", name)
	}
	return domain, nil
}

// isHostsIP returns true if s looks like a common hosts-file IP address.
func isHostsIP(s string) bool {
	return s == "0.0.0.0" || s == "127.0.0.1" || s == "::1" || s == "::" || s == "::0" || s == "fe80::1%lo0"
}

// isLocalhostName returns true for well-known localhost and link-local names
// commonly found in hosts files that should not be treated as block/allow rules.
func isLocalhostName(domain string) bool {
	switch domain {
	case "localhost", "localhost.localdomain", "local", "broadcasthost",
		"ip6-localhost", "ip6-loopback", "ip6-localnet",
		"ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts":
		return true
	}
	return false
}

// parseAdGuardPattern converts an AdGuard/EasyList pattern string into a
// canonical domain pattern and reports whether a single '|' anchors it at the
// beginning of the name. Returns an error for unsupported constructs.
func parseAdGuardPattern(s string) (pattern string, startAnchored bool, err error) {
	if s == "" {
		return "", false, errors.New("empty pattern")
	}

	// Strip leading || (domain anchor)
	hasAnchor, hasStartAnchor := false, false
	if strings.HasPrefix(s, "||") {
		hasAnchor = true
		s = s[2:]
	}

	// "://" is followed by the beginning of the host, so subdomains do not match.
	if rest, ok := strings.CutPrefix(s, "://"); ok {
		hasStartAnchor = true
		s = rest
	}

	// Strip leading | (start anchor) — less common but valid
	if strings.HasPrefix(s, "|") {
		hasStartAnchor = true
		s = s[1:]
	}

	s, end := cutEnd(s)

	if s == "" {
		return "", false, errors.New("empty pattern after stripping anchors")
	}

	s = strings.ToLower(s)

	// IPv6 addresses would be taken for paths below. IPv4 addresses look like names.
	if addr, ok := parseIPv6(s); ok && end != endWildcard {
		return addr, hasStartAnchor && !hasAnchor, nil
	}

	// Convert internationalized domain names (IDN) to Punycode (ASCII).
	// This allows filter lists to use Unicode domains like "münchen.de"
	// which will be converted to "xn--mnchen-3ya.de" to match DNS queries.
	if needsIDNConversion(s) {
		ascii, err := toASCII(s)
		if err != nil {
			return "", false, skipf(skipInvalidName, "IDN conversion failed for %s: %w", truncate(s), err)
		}
		s = ascii
	}

	// Check for path components — we only handle domain filters
	if strings.ContainsAny(s, "/:?=&") {
		return "", false, skipf(skipPath, "path-based rule not supported: %s", truncate(s))
	}

	// Validate remaining characters: allow DNS chars + wildcard
	for _, r := range s {
		if !isDNSChar(r) && r != '*' {
			return "", false, skipf(skipInvalidName, "invalid character %q in pattern: %s", r, truncate(s))
		}
	}

	expanded := expandPartialName(s, hasAnchor || hasStartAnchor, end)
	if !hasAnchor && !hasStartAnchor && !strings.ContainsAny(s, "*.") && !strings.HasSuffix(expanded, "*") {
		// Single label without anchor — not useful as a domain filter
		return "", false, skipf(skipInvalidName, "single label without anchor not supported: %s", s)
	}

	if !hasAnchor && !hasStartAnchor && len(expanded) < minUnanchoredLength {
		return "", false, skipf(skipInvalidName, "pattern matches too many names: %s", expanded)
	}

	s = expanded
	if err := validatePatternRFC(s); err != nil {
		return "", false, skipf(skipInvalidName, "invalid domain pattern %q: %w", truncate(s), err)
	}

	// A leading '*' matches any beginning, which makes the anchor meaningless.
	return s, hasStartAnchor && !hasAnchor && s[0] != '*', nil
}

// patternEnd describes what may follow the text of a rule.
type patternEnd int

const (
	endMissing  patternEnd = iota // no marker: "||example.com"
	endClosed                     // the name ends: "||example.com^"
	endWildcard                   // anything: "||example.co*"
)

// cutEnd removes the markers at the end of a rule and reports their meaning. The
// first one decides: "^*" still requires that the name ends, because a separator
// cannot occur within it, and "*^" allows any characters before that.
func cutEnd(s string) (string, patternEnd) {
	body := strings.TrimRight(s, "^|*")
	switch {
	case len(body) == len(s):
		return body, endMissing
	case s[len(body)] == '*':
		return body, endWildcard
	default:
		return body, endClosed
	}
}

// parseIPv6 returns the canonical text of an IPv6 address, which may be enclosed
// in brackets as in URLs.
func parseIPv6(s string) (canonical string, ok bool) {
	if inner, found := strings.CutPrefix(s, "["); found {
		if s, found = strings.CutSuffix(inner, "]"); !found {
			return "", false
		}
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() || addr.Zone() != "" {
		return "", false
	}
	return addr.Unmap().String(), true
}

// expandPartialName adds the wildcards implied by a rule that names only part
// of a domain, because the matcher compares whole names:
//
//   - An unanchored leading dot or hyphen continues a longer name:
//     ".example.com" becomes "*.example.com".
//   - A trailing dot without end marker is followed by further labels:
//     "||countly." becomes "countly.*".
//   - A trailing hyphen without end marker is followed by the rest of the
//     label: "||countly-" becomes "countly-*".
//   - A trailing wildcard, which the caller has cut off, is restored.
//
// Without any end marker, "||example.com" is treated like "||example.com^". Read
// literally, it would also block example.com.au, which is hardly ever intended.
//
// An unanchored "example.com." or "example-" stays unchanged and is rejected
// later: the former is more likely a fully qualified name than a rule for names
// containing it, and the latter is treated alike.
// Patterns without a letter or digit also stay unchanged, because they would
// match nearly every name.
func expandPartialName(s string, anchored bool, end patternEnd) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return isDNSChar(r) && !strings.ContainsRune(".-_", r) }) {
		return s
	}

	startsInside := !anchored && (s[0] == '.' || s[0] == '-')
	endsInside := end == endMissing && (s[len(s)-1] == '.' || s[len(s)-1] == '-')
	if end == endWildcard || endsInside && (anchored || startsInside || s[0] == '*') {
		s += "*"
	}
	if startsInside {
		s = "*" + s
	}
	return s
}

// hasModifier reports whether a comma-separated modifier list contains name.
//
// Modifier names are case-insensitive and may carry surrounding spaces. A
// negated modifier such as "~badfilter" is not a match, because it must not
// disable a rule; $badfilter has no negated form in AdGuard syntax.
func hasModifier(mods, name string) bool {
	for _, p := range strings.Split(strings.ToLower(mods), ",") {
		if strings.TrimSpace(p) == name {
			return true
		}
	}
	return false
}

// containsUnsupportedModifier reports whether a modifier limits a rule in a way that
// a DNS query cannot show, such as the type of a request or the page that causes it.
//
// Such rules must not be applied to the whole name: "||sentry.io^$third-party" lets
// users visit sentry.io, although other sites cannot load its scripts. AdGuard Home
// and Pi-hole skip these rules as well.
func containsUnsupportedModifier(mods string) bool {
	page, popup := false, false
	for _, name := range strings.Split(strings.ToLower(mods), ",") {
		switch strings.TrimSpace(name) {
		case "", "important", "match-case":
		case "document", "all":
			page = true // blocks visits of the site, and therefore its name
		case "popup":
			popup = true
		default:
			return true
		}
	}
	// Request types add up, so "$document,popup" blocks visits as well.
	return popup && !page
}

// unsupportedNonNetworkMarkers lists substrings that identify cosmetic and scriptlet rules.
var unsupportedNonNetworkMarkers = []string{
	"##",
	"#@#",
	"#?#",
	"#@?#",
	"#$#",
	"#@$#",
	"#$?#",
	"#@$?#",
	"#%#",
	"#@%#",
	"$$",
	"$@$",
}

// containsUnsupportedNonNetworkMarker detects cosmetic and scriptlet rule syntax.
func containsUnsupportedNonNetworkMarker(line string) bool {
	for _, marker := range unsupportedNonNetworkMarkers {
		if strings.Contains(line, marker) {
			return true
		}
	}

	return false
}

const truncateLimit = 80

// truncate shortens long strings for safe inclusion in log and error messages.
func truncate(s string) string {
	if len(s) <= truncateLimit {
		return s
	}
	return s[:truncateLimit] + "..."
}

// needsIDNConversion returns true if s contains non-ASCII characters that
// may represent an internationalized domain name requiring Punycode conversion.
func needsIDNConversion(s string) bool {
	for _, r := range s {
		if r > 0x7F {
			return true
		}
	}
	return false
}

// isDNSChar reports whether r belongs to the supported DNS matching alphabet.
// It includes the underscore, which is not valid in host names but occurs in
// other DNS names such as _dmarc.example.com (RFC 8553).
func isDNSChar(r rune) bool {
	return (r >= 'a' && r <= 'z') ||
		(r >= '0' && r <= '9') ||
		r == '-' || r == '.' || r == '_'
}

// isValidDNSName reports whether name uses only supported DNS pattern characters.
func isValidDNSName(name string) bool {
	if name == "" {
		return false
	}
	lower := strings.ToLower(name)
	for _, r := range lower {
		if !isDNSChar(r) && r != '*' {
			return false
		}
	}
	return validatePatternRFC(lower) == nil
}

// validatePatternRFC applies RFC-like host label validation to one canonical
// domain pattern while allowing wildcard characters used by filter rules.
func validatePatternRFC(pattern string) error {
	if pattern == "" {
		return errors.New("empty domain")
	}
	if len(pattern) > maxDNSNameLength {
		return fmt.Errorf("domain length %d exceeds %d", len(pattern), maxDNSNameLength)
	}
	if strings.HasPrefix(pattern, ".") || strings.HasSuffix(pattern, ".") || strings.Contains(pattern, "..") {
		return errors.New("contains empty label")
	}

	labels := strings.Split(pattern, ".")
	for _, label := range labels {
		if err := validatePatternLabel(label); err != nil {
			return err
		}
	}

	return nil
}

func validatePatternLabel(label string) error {
	if label == "" {
		return errors.New("empty label")
	}
	if len(label) > maxDNSLabelLength {
		return fmt.Errorf("label %q exceeds %d characters", truncate(label), maxDNSLabelLength)
	}
	for _, r := range label {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' && r != '*' {
			return fmt.Errorf("label %q contains invalid character %q", truncate(label), r)
		}
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("label %q starts or ends with hyphen", truncate(label))
	}
	return nil
}

// toASCII converts name into its ASCII DNS representation via IDNA lookup.
func toASCII(name string) (string, error) {
	return idna.Lookup.ToASCII(name)
}
