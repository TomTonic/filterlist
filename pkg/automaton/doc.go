// Package automaton compiles domain filter patterns into a cache-optimized,
// array-based deterministic finite automaton (DFA) with rule attribution.
//
// # Compilation Pipeline
//
// The pipeline follows classic automaton theory in five stages:
//
//  1. Thompson NFA construction — each pattern becomes a small NFA (nfa.go,
//     regex.go)
//  2. NFA combination — individual NFAs merge via epsilon fan-out (nfa.go)
//  3. Subset (powerset) construction — NFA → deterministic DFA (subset.go)
//  4. Hopcroft minimization — merge equivalent DFA states (minimize.go)
//  5. Runtime DFA — compact transition tables plus exported state graph (dfa.go)
//
// # Pattern Language
//
// The supported pattern language is intentionally small:
//   - Literal characters: a-z, 0-9, '-', '.', '_', and ':' for IPv6 addresses
//   - Wildcard: '*' matches zero or more DNS characters
//   - Patterns are implicitly anchored (full match required)
//
// Patterns with [Pattern.Regex] set are regular expressions instead. They are
// searched anywhere in the input and read from left to right, with [DFA.Match] or
// [DFA.MatchPrefix] depending on their [regexnfa.Shape].
//
// # Reversed-Pattern Domain Matching
//
// Callers that need ||domain^ anchoring semantics (matching a domain and all
// of its subdomains) should store patterns in reversed form and query the DFA
// through [DFA.MatchDomain] instead of [DFA.Match]. MatchDomain walks the
// input name from right to left and records a hit whenever an accepting state
// coincides with a DNS label boundary ('.' or start-of-name). This replaces
// the older approach of generating synthetic "*.<pattern>" variants, which
// caused exponential DFA state growth when the pattern already contained
// wildcards.
//
// Patterns with a leading '*' are better compiled without it and queried
// through [DFA.MatchSuffix], which accepts at any position of the name.
//
// # Performance Design
//
// Every design choice in the runtime [DFA] favors O(n) match-time performance:
//   - Transition entries hold the target's row offset in the flat table
//     (target × [AlphabetSize]), so each lookup step needs only an add after
//     the load it depends on, not a multiply-add
//   - Transition entries embed the target's accept flag in bit 31, avoiding
//     a separate accept-array load at domain-boundary positions
//   - [byteIndex] maps both upper- and lowercase ASCII letters to the same
//     index, making Match/MatchDomain inherently case-insensitive
//   - Accept flags and rule IDs are split into dense side arrays for locality
//   - [DFA.Match] and [DFA.MatchDomain] use byte-indexed hot loops
//   - NFA states use bit-packed flags to improve cache utilization
//
// The runtime layout choices are measured, not assumed: TestLayoutDecisions
// compares the current layout with the ones it replaced, using rtcompare's
// multi-process protocol (run it with FILTERLIST_PERF=1); see [DFA] for the
// results.
//
// # File Organization
//
//   - alphabet.go — DNS character ↔ transition-index mapping
//   - nfa.go      — Thompson NFA types and ε-closure
//   - regex.go    — NFAs for regular expressions, see package regexnfa
//   - subset.go   — powerset (subset) construction
//   - minimize.go — Hopcroft partition-refinement minimization
//   - dfa.go      — exported [DFA] type, [DFA.Match] and [DFA.MatchDomain]
//   - compile.go  — pipeline orchestration ([Compile])
//
// # Example
//
//	dfa, err := automaton.Compile(patterns, automaton.CompileOptions{})
//	matched, ruleIDs := dfa.Match("ads.example.com")
package automaton
