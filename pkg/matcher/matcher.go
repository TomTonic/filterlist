// Package matcher composes DNS rule matchers into a single match interface.
//
// By default the package uses a hybrid representation: patterns without
// wildcards are stored in a hash-based suffix map for O(k) lookup (k = number
// of DNS labels), while patterns containing '*' are compiled into a minimized
// DFA for O(n) matching (n = input length). This keeps compilation fast for the
// vast majority of rules (typically 99%+ are literal) while retaining full
// wildcard support.
//
// Callers can also request a pure DFA representation that compiles every rule
// into the automaton. In both modes the ||domain^ anchoring semantics are
// preserved: a rule for "example.com" matches both the exact domain and any
// subdomain such as "www.example.com".
//
// The automaton is split into several DFAs, because these kinds of patterns
// would multiply each other's states in a common DFA:
//
//   - closed patterns, which start and end with a literal: "ads*.example.com"
//   - patterns open only at their end: "countly.*"
//   - patterns open at their start: "*-ads.example.com", "*-ads1.*"
//
// The last group is compiled without the leading '*' and accepted at any
// position of the name instead. The DFA then need not remember which of these
// patterns it has already seen, which would double its size per pattern.
//
// Regular expressions are compiled into DFAs of their own, one for each
// combination of open and anchored ends. They are read from left to right and
// have no label boundaries.
//
// Rules for IP addresses are kept in structures of their own for
// [Matcher.MatchAddr]: a hash table for single addresses, which also holds the
// addresses of regular expressions that match only a few, and DFAs for all other
// expressions that can match an address.
//
// The other DFA patterns are compiled in reversed form and matched against the input
// walked from right to left. The reversal naturally anchors the pattern at the
// domain suffix, and the [automaton.DFA.MatchDomain] method records a hit
// whenever an accepting state coincides with a DNS label boundary ('.' or
// start-of-name). This replaces the earlier approach of generating synthetic
// "*.<pattern>" variants, which caused exponential DFA state growth when the
// original pattern already contained wildcards.
//
// Start-anchored rules ("|example.com^") are stored like all others. Only when
// one of them matches, Match checks whether it did so from the beginning of the
// name. Exceptions (see CompileOptions.Exceptions) work alike: they are stored
// with the blocking rules and weighed against them only after a match. Names that
// no rule matches therefore cost nothing extra.
//
// Example usage:
//
//	m, err := matcher.CompileRules(rules, matcher.CompileOptions{MaxStates: 200000})
//	if err != nil { ... }
//	matched, ruleIDs := m.Match("ads.example.com")
package matcher

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/TomTonic/filterlist/pkg/automaton"
	"github.com/TomTonic/filterlist/pkg/listparser"
	"github.com/TomTonic/filterlist/pkg/regexnfa"
	"github.com/TomTonic/filterlist/pkg/suffixmap"
)

// Logger receives progress messages during compilation.
// Callers typically pass their watcher or plugin logger here.
type Logger interface {
	Infof(format string, args ...any)
}

// Mode selects how the matcher represents parsed rules at runtime.
//
// ModeHybrid stores literal rules in a suffix map and compiles only wildcard
// rules into DFAs. ModeDFA compiles every rule into DFAs. Both modes
// preserve ||domain^ suffix semantics through reversed-pattern DFA matching;
// see [automaton.DFA.MatchDomain].
type Mode string

const (
	// ModeHybrid keeps literal domains in the suffix map and uses the DFA only
	// for wildcard patterns. This is the default mode.
	ModeHybrid Mode = "hybrid"

	// ModeDFA compiles all rules into DFAs, including literal domain rules,
	// which cover both the exact host and its subdomains.
	ModeDFA Mode = "dfa"
)

// ParseMode validates a textual matcher mode and returns its canonical form.
//
// Accepted values are "hybrid", "dfa", and "pure_dfa". The latter is kept as
// a compatibility alias and normalizes to ModeDFA.
func ParseMode(value string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", string(ModeHybrid):
		return ModeHybrid, nil
	case string(ModeDFA), "pure_dfa":
		return ModeDFA, nil
	default:
		return "", fmt.Errorf("unknown matcher mode %q (must be hybrid or dfa)", value)
	}
}

// CompileOptions controls compilation behavior.
//
// MaxStates limits the total DFA state count during subset construction (0 = no
// limit). CompileTimeout aborts compilation if the deadline is exceeded.
// Minimize can be set to false to skip Hopcroft minimization (defaults to true).
// Mode selects the runtime representation for compiled rules. The zero value
// defaults to ModeHybrid.
// Exceptions makes rules with IsAllow exceptions to the other rules of the same
// List instead of rules that match themselves. Use it for denylists.
// Logger receives progress messages; nil silences output.
type CompileOptions struct {
	MaxStates      int
	CompileTimeout time.Duration
	Minimize       *bool
	Mode           Mode
	Exceptions     bool
	Logger         Logger
}

// Matcher holds the compiled runtime structures for one ruleset. Depending on
// the selected mode it may use a suffix map, DFAs, or both. It is safe for
// concurrent reads after construction.
type Matcher struct {
	literals     *suffixmap.SuffixMap // nil in pure DFA mode
	dfas         []groupDFA
	literalCount int
	addrs        map[netip.Addr][]uint32 // rules for single IP addresses
	addrDFAs     [2][]groupDFA           // for IPv4 and IPv6 addresses in text form
	anchors      map[uint32]startAnchor  // start-anchored rules by rule ID
	precedence   []precedence            // by rule ID; nil without exceptions
}

// precedence holds what decides between a blocking rule and an exception.
type precedence struct {
	list      uint32 // exceptions apply only to rules of the same list
	exception bool
	important bool
}

// overrules reports whether p is an exception that cancels the blocking rule r.
func (p precedence) overrules(r precedence) bool {
	return p.exception && p.list == r.list && (p.important || !r.important)
}

// newPrecedence collects the precedence of all rules, or returns nil if there
// are no exceptions, so that Match can skip the comparison.
func newPrecedence(rules []listparser.Rule) []precedence {
	if !slices.ContainsFunc(rules, func(r listparser.Rule) bool { return r.IsAllow }) {
		return nil
	}
	lists := make(map[string]uint32)
	var nextList uint32
	result := make([]precedence, len(rules))
	for i, r := range rules {
		list, ok := lists[r.List]
		if !ok {
			list = nextList
			lists[r.List] = list
			nextList++
		}
		result[i] = precedence{list: list, exception: r.IsAllow, important: r.Important}
	}
	return result
}

// startAnchor is the condition that a start-anchored rule adds to a match of its
// pattern, which alone would also accept subdomains.
type startAnchor struct {
	prefix string // the pattern up to its first '*'
	whole  bool   // the pattern has no '*', so prefix must be the complete name
}

// newStartAnchor derives the condition from a canonical pattern.
func newStartAnchor(pattern string) startAnchor {
	prefix, _, hasWildcard := strings.Cut(pattern, "*")
	return startAnchor{prefix: prefix, whole: !hasWildcard}
}

// holds reports whether the pattern matches input from its beginning, provided
// that it matches input or one of its parent domains.
//
// Comparing the prefix is enough: what follows the first '*' was found behind
// the prefix in the parent domain, so it also follows the prefix at the
// beginning of input, and the '*' covers whatever is in between.
func (a startAnchor) holds(input string) bool {
	if len(input) < len(a.prefix) || a.whole && len(input) != len(a.prefix) {
		return false
	}
	return strings.EqualFold(input[:len(a.prefix)], a.prefix)
}

// groupDFA is the compiled DFA of one pattern group.
type groupDFA struct {
	dfa    *automaton.DFA
	accept acceptance
}

// inputKind tells what the patterns of a group are compared with.
type inputKind uint8

const (
	forNames inputKind = iota
	forIPv4
	forIPv6
)

// acceptance selects how a DFA is queried.
type acceptance uint8

const (
	// atLabels accepts reversed patterns at label boundaries.
	atLabels acceptance = iota
	// atAnyStart accepts reversed patterns that were compiled without their leading
	// '*' at any position of the name.
	atAnyStart
	// atNameEnd accepts regular expressions that must reach the end of the name.
	atNameEnd
	// atAnyEnd accepts regular expressions that are open at their end.
	atAnyEnd
)

// match looks input up with the acceptance rule of the pattern group.
func (g groupDFA) match(input string) (matched bool, ruleIDs []uint32) {
	switch g.accept {
	case atAnyStart:
		return g.dfa.MatchSuffix(input)
	case atNameEnd:
		return g.dfa.Match(input)
	case atAnyEnd:
		return g.dfa.MatchPrefix(input)
	case atLabels:
	}
	return g.dfa.MatchDomain(input)
}

// patternGroup collects patterns that share the same open ends and can
// therefore be compiled into one DFA without multiplying each other's states.
type patternGroup struct {
	input    inputKind
	accept   acceptance
	patterns []automaton.Pattern
}

// CompileRules compiles parsed rules into the runtime representation selected
// by opts.Mode.
//
// Rules with Regex set are compiled as regular expressions in both modes. An
// invalid one makes CompileRules fail; the listparser package skips such rules.
//
// The rules parameter contains parsed filter list entries. Each rule's Pattern
// field is inspected and lowercased. In the default hybrid mode, patterns
// without '*' are treated as literal domain suffixes and stored in the suffix
// map, while patterns containing '*' are compiled through the automaton
// package, in a separate DFA for each kind of open pattern.
// In pure DFA mode, every rule is compiled through the automaton. MaxStates and
// CompileTimeout apply to all DFAs together.
// Rule indices are used as rule IDs for match attribution. Rules with
// StartAnchored set match only from the beginning of a name. With opts.Exceptions,
// a rule with IsAllow cancels the matches of the other rules of its List, unless
// only the other rule is Important.
//
// All other DFA patterns are stored in reversed form so that
// [automaton.DFA.MatchDomain] can walk the input backwards and check
// acceptance at DNS label boundaries, preserving ||domain^ semantics without
// extra synthetic patterns.
//
// Returns an error if DFA compilation fails (e.g. state limit exceeded or
// timeout). An empty rule set produces a valid Matcher that never matches.
func CompileRules(rules []listparser.Rule, opts CompileOptions) (*Matcher, error) {
	logf := nopLogf
	if opts.Logger != nil {
		logf = opts.Logger.Infof
	}

	mode := normalizeMode(opts.Mode)

	// Split rules into literals and wildcards.
	literalEntries := make(map[string][]uint32)
	var dfaPatterns, regexes []automaton.Pattern
	wildcardCount := 0
	anchors := make(map[uint32]startAnchor)
	addrs := make(map[netip.Addr][]uint32)

	for i, r := range rules {
		if r.Regex {
			regexes = append(regexes, automaton.Pattern{Expr: r.Pattern, RuleID: uint32(i), Regex: true})
			continue
		}
		pattern := strings.ToLower(r.Pattern)
		if r.StartAnchored {
			anchors[uint32(i)] = newStartAnchor(pattern)
		}
		isWildcard := strings.Contains(pattern, "*")
		if isWildcard {
			wildcardCount++
		} else {
			literalEntries[pattern] = append(literalEntries[pattern], uint32(i))
			if addr, err := netip.ParseAddr(pattern); err == nil {
				addrs[addr] = append(addrs[addr], uint32(i))
			}
		}
		if isWildcard || mode == ModeDFA {
			dfaPatterns = append(dfaPatterns, automaton.Pattern{Expr: pattern, RuleID: uint32(i)})
		}
	}

	regexGroups, err := groupRegexes(regexes, addrs)
	if err != nil {
		return nil, err
	}
	logf("matcher: %d rules → %d literal, %d wildcard, %d regular expressions, %d IP addresses, mode=%s",
		len(rules), len(literalEntries), wildcardCount, len(regexes), len(addrs), mode)

	groups := append(groupPatterns(dfaPatterns), regexGroups...)
	dfas, err := compileGroups(groups, opts)
	if err != nil {
		return nil, err
	}

	m := &Matcher{literalCount: len(literalEntries), addrs: addrs, anchors: anchors}
	for i, g := range groups {
		switch g.input {
		case forNames:
			m.dfas = append(m.dfas, dfas[i])
		case forIPv4:
			m.addrDFAs[0] = append(m.addrDFAs[0], dfas[i])
		case forIPv6:
			m.addrDFAs[1] = append(m.addrDFAs[1], dfas[i])
		}
	}
	if mode != ModeDFA {
		m.literals = suffixmap.New(literalEntries)
	}
	if opts.Exceptions {
		m.precedence = newPrecedence(rules)
	}
	return m, nil
}

// groupPatterns reverses patterns and sorts them by their open ends; see the
// package documentation for the groups. Empty groups are omitted.
func groupPatterns(patterns []automaton.Pattern) []patternGroup {
	var closed, openEnd, openStart []automaton.Pattern
	for _, p := range patterns {
		// A pattern of only '*' has nothing left to compile without it.
		rest := strings.TrimLeft(p.Expr, "*")
		hasOpenStart := rest != p.Expr && rest != ""
		if hasOpenStart {
			p.Expr = rest
		}
		hasOpenEnd := strings.HasSuffix(p.Expr, "*")
		p.Expr = reverseASCII(p.Expr)

		switch {
		case hasOpenStart:
			openStart = append(openStart, p)
		case hasOpenEnd:
			openEnd = append(openEnd, p)
		default:
			closed = append(closed, p)
		}
	}

	var groups []patternGroup
	for _, g := range []patternGroup{{patterns: closed}, {patterns: openEnd}, {accept: atAnyStart, patterns: openStart}} {
		if len(g.patterns) > 0 {
			groups = append(groups, g)
		}
	}
	return groups
}

// groupRegexes sorts regular expressions by what they apply to and by their open
// ends. In a common DFA, expressions of different kinds would multiply each other's
// states. Expressions that match only a few addresses are added to addrs instead.
func groupRegexes(regexes []automaton.Pattern, addrs map[netip.Addr][]uint32) ([]patternGroup, error) {
	type kind struct {
		input inputKind
		shape regexnfa.Shape
	}
	byKind := make(map[kind][]automaton.Pattern)
	for _, p := range regexes {
		nfa, err := regexnfa.Parse(p.Expr)
		if err != nil {
			return nil, fmt.Errorf("matcher: rule %d: %w", p.RuleID, err)
		}
		targets := nfa.Targets()
		for _, addr := range targets.Addresses {
			addrs[addr] = append(addrs[addr], p.RuleID)
		}
		for input, applies := range map[inputKind]bool{forNames: targets.Names, forIPv4: targets.IPv4, forIPv6: targets.IPv6} {
			if applies {
				k := kind{input, nfa.Shape}
				byKind[k] = append(byKind[k], p)
			}
		}
	}
	var groups []patternGroup
	for _, input := range []inputKind{forNames, forIPv4, forIPv6} {
		for _, shape := range []regexnfa.Shape{{}, {OpenStart: true}, {OpenEnd: true}, {OpenStart: true, OpenEnd: true}} {
			patterns := byKind[kind{input, shape}]
			if len(patterns) == 0 {
				continue
			}
			accept := atNameEnd
			if shape.OpenEnd {
				accept = atAnyEnd
			}
			groups = append(groups, patternGroup{input: input, accept: accept, patterns: patterns})
		}
	}
	return groups, nil
}

// compileGroups compiles each group into its own DFA. The state limit and the
// timeout of opts are budgets shared by all groups.
func compileGroups(groups []patternGroup, opts CompileOptions) ([]groupDFA, error) {
	started := time.Now()
	totalStates := 0
	dfas := make([]groupDFA, 0, len(groups))
	for _, g := range groups {
		dfaOpts := automaton.CompileOptions{Minimize: opts.Minimize, Logger: adaptLogger(opts.Logger)}
		// Zero means "no limit", so an exhausted budget must fail here.
		if opts.MaxStates > 0 {
			dfaOpts.MaxStates = opts.MaxStates - totalStates
			if dfaOpts.MaxStates <= 0 {
				return nil, fmt.Errorf("matcher: compile DFA: exceeded MaxStates limit (%d) in total", opts.MaxStates)
			}
		}
		if opts.CompileTimeout > 0 {
			dfaOpts.CompileTimeout = opts.CompileTimeout - time.Since(started)
			if dfaOpts.CompileTimeout <= 0 {
				return nil, fmt.Errorf("matcher: compile DFA: compile timeout (%v)", opts.CompileTimeout)
			}
		}
		dfa, err := automaton.Compile(g.patterns, dfaOpts)
		if err != nil {
			return nil, fmt.Errorf("matcher: compile DFA (%d states used by other DFAs): %w", totalStates, err)
		}
		totalStates += dfa.StateCount()
		dfas = append(dfas, groupDFA{dfa: dfa, accept: g.accept})
	}
	return dfas, nil
}

// Match checks input against both the literal suffix map and the DFAs.
//
// The input parameter should be a domain name without trailing dot.
// Returns true if any stored pattern matches, along with all matching rule IDs.
// The suffix map is checked first; if several structures match, all rule IDs
// are combined. Callers must not modify the returned slice. Exceptions and the
// rules that they cancel are not part of the result.
//
// In pure DFA mode (no suffix map) the [byteIndex] table inside the automaton
// handles case-insensitivity, so strings.ToLower is skipped. A match in a
// single DFA returns its result directly — zero allocation.
//
// The DFAs were compiled from reversed patterns, so Match delegates to
// [automaton.DFA.MatchDomain], which walks the input backwards and checks
// acceptance at DNS label boundaries, or to [automaton.DFA.MatchSuffix] for
// patterns with a leading '*'. Regular expressions are matched forward.
func (m *Matcher) Match(input string) (matched bool, ruleIDs []uint32) {
	matched, ruleIDs = m.lookup(input)
	if matched && m.precedence != nil {
		ruleIDs = m.applyExceptions(ruleIDs)
		matched = len(ruleIDs) > 0
	}
	return matched, ruleIDs
}

// MatchTarget checks target like Match, but also applies the exceptions for
// aliases, the names whose CNAME records lead to target.
//
// All parameters should be domain names without trailing dot. The return values
// are those of Match for target. A list that makes an exception for a name knows
// what it points to: "@@||metrics.shop.example^" would be useless if a rule of
// the same list blocked the target. As in Match, exceptions affect only rules of
// their own list. Rules that match an alias are not part of the result.
//
// Use it to check the answer to a query that Match did not block.
func (m *Matcher) MatchTarget(target string, aliases ...string) (matched bool, ruleIDs []uint32) {
	matched, ruleIDs = m.lookup(target)
	if !matched || m.precedence == nil {
		return matched, ruleIDs
	}
	for _, alias := range aliases {
		ruleIDs = m.withExceptionsFor(ruleIDs, alias)
	}
	ruleIDs = m.applyExceptions(ruleIDs)
	return len(ruleIDs) > 0, ruleIDs
}

// MatchAddr checks an IP address from the answer to a query against the rules for
// IP addresses.
//
// The addr parameter is the address; an IPv4 address mapped to IPv6 is treated as
// IPv4. The names parameters are the names that lead to it, without trailing dot,
// usually the queried name and the owner of the address record. Their exceptions
// apply as in [Matcher.MatchTarget]. MatchAddr returns whether a rule blocks the
// address, along with the IDs of these rules. Callers must not modify the slice.
//
// Rules for IP addresses are single addresses ("||192.0.2.1^") and the regular
// expressions that [regexnfa.NFA.Targets] assigns to addresses. Names and
// wildcards never match an address.
func (m *Matcher) MatchAddr(addr netip.Addr, names ...string) (matched bool, ruleIDs []uint32) {
	if m == nil {
		return false, nil
	}
	addr = addr.Unmap()
	ruleIDs = m.addrs[addr]
	dfas := m.addrDFAs[0]
	if addr.Is6() {
		dfas = m.addrDFAs[1]
	}
	if len(dfas) > 0 {
		text := addr.String()
		for _, g := range dfas {
			if hit, ids := g.match(text); hit {
				ruleIDs = slices.Concat(ruleIDs, ids)
			}
		}
	}
	if len(ruleIDs) > 0 && m.precedence != nil {
		for _, name := range names {
			ruleIDs = m.withExceptionsFor(ruleIDs, name)
		}
		ruleIDs = m.applyExceptions(ruleIDs)
	}
	return len(ruleIDs) > 0, ruleIDs
}

// withExceptionsFor returns ruleIDs together with the exceptions that match name.
// It copies ruleIDs before a change, because they may be shared.
func (m *Matcher) withExceptionsFor(ruleIDs []uint32, name string) []uint32 {
	_, nameIDs := m.lookup(name)
	ruleIDs = slices.Clip(ruleIDs)
	for _, id := range nameIDs {
		if m.precedence[id].exception {
			ruleIDs = append(ruleIDs, id)
		}
	}
	return ruleIDs
}

// lookup returns all rules that match input, including exceptions.
func (m *Matcher) lookup(input string) (matched bool, ruleIDs []uint32) {
	if m == nil {
		return false, nil
	}

	if m.literals != nil {
		// Lowercase is needed for the suffix map only.
		input = strings.ToLower(input)
		matched, ruleIDs = m.literals.Match(input)
	}

	for _, g := range m.dfas {
		hit, ids := g.match(input)
		if !hit {
			continue
		}
		if !matched {
			matched, ruleIDs = true, ids
			continue
		}
		// Several structures matched — copy, because ruleIDs may be shared.
		ruleIDs = slices.Concat(ruleIDs, ids)
	}

	if matched && len(m.anchors) > 0 {
		ruleIDs = m.dropUnanchored(input, ruleIDs)
		matched = len(ruleIDs) > 0
	}
	return matched, ruleIDs
}

// applyExceptions reduces the matching rules to the blocking rules that no
// matching exception cancels. It copies ruleIDs before a change, because they may
// be shared.
func (m *Matcher) applyExceptions(ruleIDs []uint32) []uint32 {
	isException := func(id uint32) bool { return m.precedence[id].exception }
	if !slices.ContainsFunc(ruleIDs, isException) {
		return ruleIDs
	}
	return slices.DeleteFunc(slices.Clone(ruleIDs), func(id uint32) bool {
		return isException(id) || slices.ContainsFunc(ruleIDs, func(other uint32) bool {
			return m.precedence[other].overrules(m.precedence[id])
		})
	})
}

// dropUnanchored removes the start-anchored rules that matched only a parent
// domain of input. It copies ruleIDs before a change, because they may be shared.
func (m *Matcher) dropUnanchored(input string, ruleIDs []uint32) []uint32 {
	misses := func(id uint32) bool {
		anchor, ok := m.anchors[id]
		return ok && !anchor.holds(input)
	}
	if !slices.ContainsFunc(ruleIDs, misses) {
		return ruleIDs
	}
	return slices.DeleteFunc(slices.Clone(ruleIDs), misses)
}

// StateCount returns the number of states of all DFAs held by the matcher.
// Returns 0 when no DFA was compiled.
func (m *Matcher) StateCount() int {
	if m == nil {
		return 0
	}
	total := 0
	for _, g := range slices.Concat(m.dfas, m.addrDFAs[0], m.addrDFAs[1]) {
		total += g.dfa.StateCount()
	}
	return total
}

// LiteralCount returns the number of distinct literal domain patterns in the
// compiled rule set, regardless of whether they are backed by the suffix map
// or expanded into the DFA.
func (m *Matcher) LiteralCount() int {
	if m == nil {
		return 0
	}
	return m.literalCount
}

func normalizeMode(mode Mode) Mode {
	parsed, err := ParseMode(string(mode))
	if err != nil {
		return ModeHybrid
	}
	return parsed
}

// reverseASCII returns s with its bytes in reverse order.
//
// This is correct for DNS patterns because they contain only ASCII characters
// (a-z, 0-9, '-', '.', '_', '*'), so each rune is exactly one byte.
func reverseASCII(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func nopLogf(string, ...interface{}) {}

// automatonLogAdapter adapts a matcher.Logger to automaton.Logger.
type automatonLogAdapter struct {
	inner Logger
}

// Infof delegates compile-progress messages to the matcher logger.
func (a *automatonLogAdapter) Infof(format string, args ...interface{}) {
	a.inner.Infof(format, args...)
}

func adaptLogger(l Logger) automaton.Logger {
	if l == nil {
		return nil
	}
	return &automatonLogAdapter{inner: l}
}
