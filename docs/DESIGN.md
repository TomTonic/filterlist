# Design Document

## Overview

`filterlist` is a CoreDNS plugin for DNS-layer domain filtering. It
loads supported host-based rules from allowlist and denylist directories,
compiles them into a matching structure, and evaluates DNS queries against
that structure on the request path.

By default the matcher uses a hybrid structure and splits rules at compile time:

- **Literal domain patterns** (typically 99%+ of real-world rules) are stored
  in a hash-based suffix map for O(k) lookup, where k is the number of DNS
  labels in the query name.
- **Wildcard patterns** (those containing `*`) are compiled into up to three
  minimized deterministic finite automata (DFAs) for O(n) matching, where n is
  the query name length.
- **Regular expressions** have DFAs of their own, and **IP addresses** are stored
  in a hash table.

This split keeps compilation fast and memory bounded for lists that are
dominated by literal entries, while retaining full wildcard support through the
DFA path.

When `matcher_mode dfa` is enabled, the plugin compiles every rule through the
automaton package instead. All patterns are stored in reversed byte order, and
matching walks the query name backwards. Literal rules are accepted at DNS label
boundaries (`DFA.MatchDomain`). This naturally preserves `||domain^` anchoring semantics
without generating extra patterns.

The design goal is not to implement a full browser filter engine. The plugin
focuses on the subset of AdGuard, EasyList, and hosts-style syntax that can be
reduced to a pure domain decision at DNS time.

The most important properties are:

- predictable matching on the request path (O(k) for literals, O(n) for wildcards);
- atomic hot reloads without locking the hot path;
- fail-open behavior when a reload fails or a directory is temporarily broken;
- enough source metadata to explain matches in logs and offline tooling.

## Architectural Focus

This document focuses on the runtime system behavior:

- how the plugin is inserted into the CoreDNS handler chain;
- how rules flow from files into compiled snapshots;
- how allowlist and denylist semantics are derived from directory context;
- how reload failures, empty lists, and per-query logging are handled.

The internal construction details of the suffix map and DFA still matter, but
they are implementation mechanisms rather than the primary architectural story.

## Package Architecture

The matching subsystem is organized into four packages with strict dependency
directions:

```text
pkg/matcher          (compositor)
    ├── pkg/suffixmap    (literal domain lookup, no external deps)
    └── pkg/automaton    (DFA for wildcards and regular expressions)
            └── pkg/regexnfa (regular expression → NFA, no external deps)
```

- **`pkg/automaton`** is a self-contained DFA compiler and matcher. It accepts
  `automaton.Pattern` values (expression string + rule ID), builds a Thompson
  NFA, runs subset construction, optionally applies Hopcroft minimization, and
  produces an array-based DFA. It has no dependency on filter list parsing or
  the suffix map.

- **`pkg/regexnfa`** translates a regular expression into an NFA with the parser
  of Go's `regexp/syntax`. `pkg/listparser` uses it as well, to skip expressions
  that the matcher could not use.

- **`pkg/suffixmap`** is a hash-based lookup structure for literal domain
  patterns implementing `||domain^` semantics: a stored entry `example.com`
  matches both `example.com` and any subdomain like `sub.example.com`. It has
  no dependency on the automaton or filter list parsing.

- **`pkg/matcher`** is the compositor that callers use. It receives parsed
  `listparser.Rule` values and either:
  - in `matcher_mode hybrid`, classifies them as literal or wildcard, delegates
    to `suffixmap.New` and `automaton.Compile`, and combines the results behind
    a single `Matcher.Match` method;
  - in `matcher_mode dfa`, compiles all rules, literal and wildcard, through
    `automaton.Compile`.

The watcher, plugin handler, and CLI tool all depend on `pkg/matcher` only.
They do not import `pkg/automaton` or `pkg/suffixmap` directly.

## Runtime Architecture

```text
query
       |
       v
filterlist ServeDNS
       |
       +--> opcode != QUERY (NOTIFY, UPDATE) or no question -> next plugin
       |
       +--> allowlist snapshot -> match? yes -> next plugin
       |
       +--> deny_non_allowlisted (if enabled) -> block
       |
       +--> RFC / IDNA precheck (if disable_RFC_checks=false) -> block
       |
       +--> denylist snapshot -> match? yes -> blocked response
       |
       +--> no match -> next plugin

watcher
       |
       +--> fsnotify + debounce
       |
       +--> LoadDirectory
       |
       +--> rule selection
       |      - denylist: keep deny rules only
       |      - allowlist: keep allow rules by default
       |      - allowlist + invert_allowlist: keep deny-style rules
       |
      +--> CompileRules  (hybrid: literals → suffix map, wildcards and regexes → DFA; dfa: all rules → DFA)
       |
       +--> Snapshot{Matcher, rule count, state count, sources, patterns}
       |
       +--> atomic swap of active allowlist / denylist snapshots
```

Two details are easy to miss but central to the design:

- `filterlist` only sees queries if it appears early enough in the generated CoreDNS plugin chain, and in practice it must run before terminal plugins such as `forward`.
- The runtime does not swap raw matchers alone; it swaps a snapshot that also carries rule count, source file references, and original patterns for logging and diagnostics.

## CoreDNS Integration

The plugin is configured from a Corefile stanza, but the effective execution
order comes from the generated CoreDNS plugin chain derived from `plugin.cfg`.

That distinction matters because:

- Corefile stanza order does not control which plugin runs first;
- `filterlist` must be inserted before `forward` in the generated chain;
- if `forward` runs first, `filterlist` may initialize successfully but never see live queries, so it cannot filter or emit per-query logs.

The plugin emits a startup warning when it detects that `forward` appears
before `filterlist` in the constructed handler chain.

## Compatibility

This plugin is intended to follow CoreDNS plugin development guidelines and
relevant DNS name standards to ensure interoperability. In particular, the
project follows the CoreDNS plugin guidance and documentation:

- https://coredns.io/2017/03/01/how-to-add-plugins-to-coredns/
- https://github.com/coredns/coredns/blob/master/plugin.md#documentation

The implementation also adheres to Internet standards for domain names and
internationalized domain names (IDNA), so parsed and emitted names remain
interoperable with DNS servers and clients. Relevant references include:

- DNS names and message format — RFC 1035
  (https://datatracker.ietf.org/doc/html/rfc1035)
- IDNA / Internationalized Domain Names — RFC 5890–5894 (for example:
  https://datatracker.ietf.org/doc/html/rfc5890)

Parser and normalization behavior (including Punycode/IDNA conversion) should
conform to these standards; any deliberate deviation must be documented and
justified.

When `disable_RFC_checks` is `off` (the default), the denylist phase applies
an RFC 1035 + IDNA Lookup-profile query-name precheck. The precheck uses a
single ASCII scan with nested label loops and two counters (current label
length and total name length) to enforce the 63/253 byte limits and LDH label
rules. It only performs an IDNA round-trip when the scan observes an ACE label
prefix (`xn--`). RFC 8553 underscored labels (a single leading underscore per
label, as used by DNS-SD, DKIM, DMARC, and SRV names) are accepted unless
`strict_rfc_names` is `on`, which enforces strict RFC 1035 LDH validation. The
check runs after the `deny_non_allowlisted` check and before denylist matcher
lookups.

When `deny_non_allowlisted` is `on`, the denylist phase blocks every allowlist
miss before the RFC precheck and the denylist matcher are consulted.

## Rule Ingestion and Selection

### File Loading

The watcher loads directories non-recursively through `blockloader`.

- supported files are parsed and aggregated;
- unreadable files are logged and skipped;
- unreadable directories cause the directory compile to fail;
- extension filtering happens before parsing.

`blockloader` delegates file parsing to `listparser.ParseFile`, which produces
canonical `listparser.Rule` values. It also removes the rules that a
`$badfilter` rule of the same file names. A list speaks only for itself: neither
`$badfilter` nor exceptions in a denylist affect the rules of other files.

### Canonical Rule Model

Each parsed rule carries:

- `Pattern`: canonical domain pattern used for automaton compilation, or a
  regular expression without its slashes;
- `Regex`: whether `Pattern` is a regular expression;
- `StartAnchored`: whether a single `|` anchors the pattern at the beginning of
  the name, so that subdomains do not match;
- `Source`: `path:line` for diagnostics and debug logging;
- `IsAllow`: whether the source rule was an exception rule (`@@...`);
- `Important`: whether the rule has the `$important` modifier;
- `List`: the file of the rule, to which its exceptions are limited.

`$badfilter` rules are compared with the rule as written, not with its `Pattern`,
because AdGuard treats `example.com` and `||example.com^` as different rules.

This is important because allow-versus-block semantics are not determined only
by the text of the rule. They are also shaped by the directory being compiled.

### Directory-Specific Semantics

After parsing and before matcher compilation, the watcher filters rules based on
which directory is being compiled.

Denylist directory:

- all rules are compiled together, with their exceptions (`@@`);
- if a blocking rule matches, `Matcher.Match` drops it when an exception of the
  same file matches as well, unless only the blocking rule is `$important`; the
  name is blocked if a blocking rule remains;
- the RFC check and `deny_non_allowlisted` come first, so exceptions do not
  bypass them;
- downloaded AdGuard or EasyList lists work without conversion, but rules that
  apply only to certain requests (`$third-party`, `$popup`) are skipped.

Allowlist directory, default behavior:

- only `@@` exception rules are compiled;
- this follows AdGuard-style semantics where `@@` means allow.

Allowlist directory, `invert_allowlist` enabled:

- non-`@@` rules are compiled instead;
- this allows simpler `||domain^` syntax in allowlist files.

This rule-selection step is a real architectural stage and should be thought of
as part of the compile pipeline, not as a parser detail.

## Compilation Pipeline

For each directory, the watcher executes this pipeline:

1. load and parse all supported files;
2. filter the resulting rules for allowlist or denylist semantics;
3. compile the selected rules with `matcher.CompileRules`;
4. build a snapshot containing the Matcher, rule count, state count, sources, and patterns;
5. publish the new snapshot atomically if compilation succeeded.

The matcher pipeline depends on `matcher_mode`:

- In `hybrid` mode:

  - Patterns without `*` are lowercased and stored in a hash-based suffix map.
    The suffix map implements `||domain^` semantics: a stored entry `example.com`
    matches both `example.com` itself and any subdomain such as `sub.example.com`.
    Lookup cost is O(k) where k is the number of DNS labels.

  - Patterns containing `*` are reversed and compiled through the automaton
    package: Thompson-style NFA construction, subset construction, optional
    Hopcroft minimization, and a cache-friendly array-based DFA. At query
    time, `DFA.MatchDomain` walks the query name backwards and checks
    acceptance at DNS label boundaries for O(n) matching with implicit
    subdomain coverage.

- In `dfa` mode:

  - All patterns (literal and wildcard) are reversed and compiled through the
    automaton. `DFA.MatchDomain` provides the same `||domain^` anchoring
    semantics without generating extra variant patterns.
  - This can reduce request-path lookup time, but it increases compile work
    during startup and hot reloads because every literal rule now participates
    in the automaton pipeline.

In both modes, these patterns are split into up to three DFAs:

| DFA | Example | Accepted |
|-----|---------|----------|
| closed patterns | `ads*.example.com` | at label boundaries |
| open end only | `countly.*` | at label boundaries |
| open start | `*-ads.example.com`, `*-ads1.*` | at any position |

In one common DFA, these groups multiply each other's states: with the partial
names of the AdGuard DNS filter (`||countly.`, `-ads1.`, `.example.com^`), it
exceeds three million states, while the separate DFAs have about 21,000 in
total. The leading `*` is not compiled at all; `DFA.MatchSuffix` accepts such
patterns at any position of the name instead. Otherwise the DFA would have to
remember which of them it has already seen. `max_states` and `compile_timeout`
apply to all DFAs of a directory together.

Regular expressions (`/^ads[0-9]+\./`) have up to four DFAs of their own, one for
each combination of open and anchored ends. They differ from the DFAs above:

- They read the name from left to right and ignore label boundaries.
- An expression that is open at its end is accepted as soon as it has matched
  (`DFA.MatchPrefix`). Otherwise the DFA would have to remember every expression
  that has already matched, which could double its size per expression.
- `^` and `$` may occur anywhere in an expression, as in `(^|\.)ads(\.|$)`.

The parser checks each expression on its own and skips it if it cannot match a
domain name or IP address, or needs more than 2,000 states. A single expression
therefore cannot make the compile of a whole directory fail.
Names with other characters outside the alphabet match an expression only if it
is open at its end and matches before that character.

Rules for IP addresses are looked up with `Matcher.MatchAddr` in separate
structures:

- A hash table holds single addresses. It also holds the addresses of regular
  expressions that match at most 2,048 IPv4 addresses. These expressions are not
  compiled into the DFAs for names. This applies to all 8 usable address
  expressions of the AdGuard DNS filter, which match 1,263 addresses in total.
- DFAs, separate for IPv4 and IPv6, hold the other expressions that are meant for
  addresses, such as `^10\.` or `^2001:db8:`. They compare the text of an address,
  for which the DFA alphabet includes the colon. Without such expressions, they do
  not exist.

`regexnfa.NFA.Targets` decides what an expression is meant for. An expression that
matches more IPv4 addresses than a `/8` network has is not applied to addresses:
`^[0-9]+\.` is meant for names such as `123.example`, but would block every
address. For the decision, `Targets` counts the matching addresses without trying
all of them: how many match after some octets depends only on the states of the
NFA at that point, so each situation is counted once.

Start-anchored rules (`|example.com^`) are stored like all others. If one of them
matches, `Matcher.Match` also checks that the name begins with the pattern up to
its first `*`, or equals it if there is none. This suffices because the rest of
the pattern has already been found further back in the name. Names that no rule
matches cost nothing extra.

That internal pipeline is useful to know, but the externally visible contract
is simpler: a directory compile either yields a new immutable snapshot or the
previous active snapshot remains in place.

## Hot Reload and Failure Model

The watcher listens for filesystem changes, debounces them, and recompiles only
the affected directory snapshot.

```text
fsnotify event -> debounce -> load/parse -> rule selection -> compile -> atomic swap
```

Events for files inside a watched directory only start the debounced rebuild.
The directories are watched before the first compile, so changes during startup are
not missed. The watch counts as lost when the directory itself is removed, renamed, or
replaced; it is then retried periodically and followed by a rebuild. A periodic
identity check of the directory complements the events, because the kernel delays
the delete event while another process holds the directory open.

The reload model is intentionally fail-open:

- if a reload fails, the last successful snapshot for that directory stays active;
- if a directory becomes empty or yields no supported rules, that directory's
       active matcher becomes empty for the next successful snapshot;
- startup does not fail just because a configured directory is empty or contains
       only unsupported rules;
- startup fails only when the watcher infrastructure itself cannot be started.

This makes the operational tradeoff explicit: preserve service continuity and
prefer stale-but-known-good policy over blocking DNS because of transient list
problems.

## Query Path

The request path is intentionally short:

1. pass messages without a question or with an opcode other than QUERY
   (NOTIFY, UPDATE) to the next plugin unfiltered, because their question
   names a zone, not a lookup;
2. normalize the queried name to lowercase without the trailing root dot;
3. match against the active allowlist matcher (suffix map first, then DFA);
4. if matched, allow the query to continue to the next plugin;
5. if `deny_non_allowlisted` is enabled, reject every non-allowlisted name;
6. unless `disable_RFC_checks` is set, reject names failing the RFC/IDNA checks;
7. otherwise match against the active denylist matcher;
8. if matched, synthesize the configured blocked response;
9. otherwise forward unchanged to the next plugin;
10. if `check_cname` (default) or `check_ip` is enabled, check the answer of the
    next plugin.

### Answer Check

For step 10, the next plugin gets a `dns.ResponseWriter` that inspects the answer
section and replaces the answer if it contains a denied CNAME target
(`check_cname`, on by default) or IP address (`check_ip`, off by default, because
many sites can share an address). If both are off, the writer is passed on unchanged.

- Only the denylist decides. Targets and addresses on the allowlist are exempt,
  and the RFC check does not apply to targets. Queries for allowlisted names are
  not checked.
- What is allowed for a name also applies to everything behind it in the CNAME chain,
  because a client that queries this name directly gets the same answer. This holds
  for the allowlist and, within the same list, for exceptions.
- `Matcher.MatchTarget` applies these exceptions. Without this, 39 of the 117 excluded names of the
  AdGuard DNS filter that had a CNAME record on 2026-12-27 would be blocked again.
- The original answer is not modified, because the `cache` plugin may hold it.
  If `filterlist` runs before `cache`, cached answers are checked as well, so
  list changes take effect immediately.
- `match_duration_seconds` includes the check, but not the time that the next
  plugin takes.
- Addresses come from `A` and `AAAA` records and from the hints in `HTTPS` and
  `SVCB` records, because clients may connect to a hint without another query.
  Targets of `HTTPS` and `SVCB` records are not checked.
- One denied address blocks the whole answer. Removing only this address would
  need changes to a possibly signed record set.

The plugin stores the currently active matcher snapshots in atomic state, so
the hot path performs no lock acquisition.

## Response Modes

Denylist hits can produce three behaviors:

- `nxdomain`: return NXDOMAIN;
- `refuse`: return REFUSED;
- `nullip`: return synthetic `A` and `AAAA` answers with the sinkhole addresses,
  synthetic `HTTPS` and `SVCB` records whose address hints point to them, and an
  empty NOERROR answer (NODATA) for all other query types. NXDOMAIN would claim
  that the name does not exist at all, so resolvers could drop the address
  answers as well.

NXDOMAIN and NODATA answers carry a synthetic SOA record that limits negative
caching to the configured `ttl`.

Allowlist hits never synthesize an answer. They simply permit the query to
continue to the next plugin.

## Debugging and Match Attribution

The design now treats operator visibility as part of the runtime model, not as
an afterthought.

For that reason, the active snapshots retain:

- source file and line information;
- canonical pattern strings.

When `log_queries` is enabled (the deprecated `debug` keyword is an alias):

- denylist matches log the matching list, normalized name, source, and pattern;
- allowlist matches log the same information;
- unmatched queries log `no match`.

Raw filesystem events from fsnotify and DFA compile-progress messages are emitted
at `[DEBUG]` level and only appear when CoreDNS is started with `--debug`.

This is why the snapshot contains more than just the matcher pointer.

## Resource Limits

| Parameter | Default | Purpose |
|-----------|---------|---------|
| `max_states` | 200000 | Bounds the total size of the DFAs to limit memory growth |
| parser max states per regular expression | `2000` | Skips single expressions that would dominate the DFA |
| `compile_timeout` | `30s` | Bounds per-directory compile time |
| `debounce` | `300ms` | Coalesces bursts of file changes |
| parser max line length | `8192` bytes | Bounds per-line parse memory; longer lines are skipped |
| parser max lines per file | `2000000` | Bounds per-file parse workload and rejects oversized files |

These limits are operational safeguards. They are not intended to make every
pathological filter list safe, but they keep failure modes bounded and visible.

Setting `max_states=0` disables wildcard DFA state capping. The plugin allows
this mode for advanced scenarios and logs a startup warning because memory use
can grow significantly on wildcard-heavy lists.

## Performance Characteristics

- literal matching is O(k) in the number of DNS labels (hash lookups);
- wildcard matching is O(n) in the query name length (DFA traversal);
- the hot path uses immutable snapshots and atomic reads only;
- compile cost for literals is O(m) where m is the number of literal rules;
- compile cost for wildcards depends on the pattern set and DFA minimization;
- memory is dominated by the suffix map entries for literals and the DFA state
  count for wildcards, plus the retained source metadata.

Because real-world filter lists are typically 99%+ literal domain entries,
the suffix map handles the bulk of matching with hash-based lookup. Only the
small wildcard fraction goes through the DFA path. This hybrid approach
combines fast compilation with predictable runtime performance.

### Measured Reference Scenario

The repository contains two realistic upstream-style sample lists in
`testdata/filterlists/Adguard_filter_example.txt` and
`testdata/filterlists/easylistgermany_example.txt`.

Measured together as one denylist directory on the current development
machine (`linux/amd64`, Go `1.26.1`, AMD Ryzen 9 7900), with denylist rule
selection applied and `max_states=0` to observe the uncapped compile:

- parsed denylist rules: 160798
- of those, about 99.8% are literal domain entries and about 0.2% are wildcards
- the literal entries are stored in a hash-based suffix map (fast, bounded memory)
- only the wildcard fraction is compiled through the DFA pipeline

With the hybrid matching approach, the DFA compilation operates on hundreds of
wildcard patterns rather than 160k+ rules. The suffix map handles the literal
bulk in linear time with negligible memory overhead compared to the original
pure-DFA approach.

The original pure-DFA measurement (before the hybrid split) produced:

- compiled DFA states: 2273841
- end-to-end parse plus compile wall-clock time: 4m18.67s
- peak resident memory during that run: 9964356 KiB (about 9.5 GiB)

The hybrid matcher eliminates this bottleneck for typical lists. Two practical
conclusions from the original measurement remain relevant:

- pathological wildcard-heavy lists can still produce large DFAs;
- the `max_states` limit is an important safeguard for the DFA path.

For reproducible benchmarking in the repository, see
`BenchmarkCompileRealisticDenylist` and
`BenchmarkParseAndCompileRealisticDenylist` in `realworld_bench_test.go`.

## Metrics and Logging

All metrics are exported with the `coredns_filterlist_` prefix.

### Query Metrics

| Metric | Type | Meaning |
|--------|------|---------|
| `queries_total{result=...}` | Counter | One increment per query, labeled by terminal decision |
| `match_duration_seconds{result=...}` | Histogram | End-to-end plugin matching duration, by outcome |

`queries_total` uses these `result` labels (exactly one per query, so the sum is
the total query volume):

- `allowlisted`: allowlist matched and the query was forwarded;
- `forwarded`: no rule matched and the query was forwarded unchanged;
- `blocked_denylist`: denylist matched and the query was blocked;
- `blocked_cname`: a CNAME record in the answer points to a denied name;
- `blocked_ip`: the answer contains a denied IP address;
- `blocked_rfc`: the query name failed the RFC 1035 / IDNA check;
- `blocked_unlisted`: blocked by the `deny_non_allowlisted` policy.

A single counter with a reason label replaces the earlier `*_checks_total` and
`*_hits_total` counters: the checks counters carried little signal and the hits
counters conflated three different block reasons into one series.

`match_duration_seconds` is split only into the two coarse latency outcomes
`forwarded` and `blocked`, because a blocked query short-circuits the matcher
chain while a forwarded query traverses all of it.

### Compile and State Metrics

| Metric | Type | Meaning |
|--------|------|---------|
| `compile_errors_total` | Counter | Failed directory load or compile runs |
| `compile_duration_seconds` | Histogram | Distribution of successful directory compile durations |
| `last_compile_timestamp_seconds` | Gauge | Timestamp of the most recent successful compile |
| `last_compile_duration_seconds` | Gauge | Duration of the most recent successful compile |
| `allowlist_rules` | Gauge | Current number of compiled allowlist rules |
| `denylist_rules` | Gauge | Current number of compiled denylist rules |
| `allowlist_states` | Gauge | States in the compiled allowlist matcher (memory/complexity proxy) |
| `denylist_states` | Gauge | States in the compiled denylist matcher (memory/complexity proxy) |

The rule gauges count compiled rules; the state gauges expose the DFA state
counts that are also written to the structured compile log, so operators can
trend matcher memory without scraping logs.

In addition to metrics, every compile attempt emits a structured summary log
that includes label, directory, status, rule count, state count, number of failed
files, duration, and any error. If some list files cannot be loaded, the status is
`partial` and the line is logged as a warning. Such a run still publishes a
snapshot and does not increase `compile_errors_total`.

## Non-Goals

The current design explicitly does not attempt to support:

- browser-side cosmetic rules;
- request-type or first-party/third-party semantics, so rules with such modifiers
  are skipped instead of being applied to the whole name;
- URL path filtering;
- full ABP or AdGuard modifier semantics;
- recursive directory trees or remote list fetching inside the plugin.

Those features would require a different execution model than pure DNS name
matching and would change the core architecture substantially.
