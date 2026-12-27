# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Since v0.4.0, only new minor versions get an entry; patch releases are described
on the [releases page](https://github.com/TomTonic/filterlist/releases).
Each entry aggregates everything that changed since the previous entry,
grouped per the release-notes guidelines in `AGENTS.md`.

## [v0.7.0] - 2026-12-27

This release makes `filterlist` far more compatible with AdGuard. It adds what was still missing for the AdGuard DNS filter, and it corrects rules that it understood differently than AdGuard's own DNS engine:

| | v0.6.0 | v0.7.0 |
|---|---|---|
| Regular expressions | skipped | supported |
| Rules for IP addresses | no effect | supported with `check_ip on` |
| Aliases (CNAME) of blocked names | not checked | blocked by default |
| `://example.com^` | also blocked subdomains | as in AdGuard |
| `\|\|ads*` | `*` was dropped | as in AdGuard |
| `$third-party`, `$first-party`, `$popup` | blocked the whole site | skipped, as in AdGuard |

The last row matters for browser lists. Of the one million most popular domains, v0.6.0 blocked 718 with EasyList and 1,547 with EasyPrivacy that AdGuard's engine does not block. Now it is 17 with EasyList, all because of `$document` rules, which `filterlist` deliberately applies, and none with EasyPrivacy.

**If you use EasyList or EasyPrivacy, fewer names are blocked after the update.** This is intended: the additional names were blocked by mistake, among them `sentry.io`. See "Rules for browsers" below for how to keep trackers blocked.

### New Features
- **Aliases of blocked names (#121, #126)**: Some trackers hide behind a name of the visited site, whose CNAME record points to the tracker. `filterlist` now checks the CNAME records in each answer and blocks the query if one of them points to a name on the denylist. This is on by default, as in AdGuard Home; `check_cname off` disables it.
- **Regular expressions (#124)**: Rules such as `/^ads[0-9]+\./` are now applied instead of skipped. They are compiled into DFAs, so many expressions take about as long as one. Expressions with lookarounds, backreferences, or word boundaries are still skipped.
- **IP addresses (#125)**: With `check_ip on`, a name is blocked if its answer contains a denied IP address. Rules can be single addresses (`||192.0.2.1^`, `||2001:db8::1^`) or regular expressions. This is off by default, because many sites can share one address.

### Changed Behavior
- **Rules for browsers are no longer applied to whole names (#127)**: `||sentry.io^$third-party` is meant to block the scripts of `sentry.io` on other sites, not the site itself. A DNS server cannot tell the difference, so `filterlist` made the whole site unreachable. Rules with `$third-party`, `$first-party`, or `$popup` are now skipped, as in AdGuard Home and Pi-hole. This also ends the blocking of real trackers that EasyPrivacy lists only in this form, such as `criteo.com`. To block them, use a list made for DNS, such as the AdGuard DNS filter: its authors have checked which of these rules are safe to apply to whole names.
- **`://example.com^` excludes subdomains (#126)**: It now matches only `example.com`, as in AdGuard.
- **Wildcards at the end of a rule (#126)**: `||ads*` now matches `ads1.example.com`. Previously the `*` was dropped after a letter or digit.
- **Hosts files and domain lists (#126)**: Names after `localhost` or after an invalid name on the same line are no longer lost. Comments at the end of a line, names with a trailing dot, and files with a byte order mark are read correctly.
- **One long line no longer discards a whole file (#126)**: Only lines above 8192 bytes are skipped.
- **Names below internationalized domains (#126)**: Names such as `_dmarc.xn--mnchen-3ya.de` no longer fail the RFC check.
- **One answer per query with `action refuse` (#122)**: Clients received two REFUSED answers for every blocked query.
- **List updates during startup (#126)**: Files changed while the first compile is running are now noticed. If both lists use the same directory and it was missing for a while, both are loaded again, not only the allowlist.
- **New metric values and log fields (#121, #125)**: `queries_total` has the new results `blocked_cname` and `blocked_ip`. The query log shows the alias as `cname=` and the address as `ip=`.

### Architectural Changes
- **Regular expressions have their own DFAs (#124)**: The new package `pkg/regexnfa` parses them. An expression that needs more than 2,000 states is skipped, so that it cannot make the compile of the whole directory fail.
- **Addresses are stored in a hash table (#125)**: A regular expression that matches at most 2,048 IPv4 addresses is replaced by these addresses and no longer applies to names, even with `check_ip off`.
- **Go API**: `matcher.Matcher` has the new methods `MatchTarget` and `MatchAddr`, `listparser.Rule` has the new field `Regex` and the method `DisplayPattern`, and `automaton.AlphabetSize` is now 40. With `action refuse`, `ServeDNS` returns `dns.RcodeSuccess` after sending the answer. The zero value of `Config.CheckCNAME` is `false`; only the Corefile enables it by default.

### Source Code Updates
- Dependencies are unchanged since v0.6.0, so no CVEs were fixed by updates.

### CI Updates
- No changes since v0.6.0.

## [v0.6.0] - 2026-12-27

This release changes which names existing lists block. Most changes unblock names that the list authors never meant to block.

### New Features
- **Exceptions in denylists (#119)**: `@@` rules in a denylist file now cancel blocking rules of the same file. Previously they were ignored, so the AdGuard DNS filter blocked 101 names that it explicitly excludes, such as `api.taboola.com`. Each list speaks only for itself: what another list blocks stays blocked. To allow a name regardless of all denylists, add it to the allowlist.
- **`$important` (#119)**: A blocking rule with this modifier applies despite an exception in the same denylist file, unless the exception has it as well. Previously the modifier had no effect.
- **`$badfilter` (#110, #111, #113, #119)**: A rule with this modifier disables the rules of the same file that are otherwise identical. `||example.com^$badfilter` disables `||example.com^`. `filterlist-check validate --verbose` prints the disabled rules. Thanks to @AmmarBasha2011 for the first part.

### Changed Behavior
- **`$badfilter` rules no longer block (#110)**: They blocked exactly the domain that the list author wanted to unblock. With the AdGuard DNS filter, this affected `wykop.pl` and everything below the public suffix `pl.ua`. Allowlist entries that you added as a workaround are no longer needed.
- **`linksprf.com` is no longer blocked by the AdGuard DNS filter (#113)**: The list disables its own rule with `$badfilter`. To keep the domain blocked, add it to a file of your own.
- **A single `|` excludes subdomains (#118)**: `|example.com^` now matches only `example.com`. Previously it was treated like `||example.com^`. In an allowlist, such `@@` rules therefore allow fewer names than before; use `@@||example.com^` to include subdomains.
- **Lists in both directories**: If you added a denylist file to the allowlist directory only to apply its exceptions, you can remove it there. In the allowlist, its exceptions still override all other lists and the RFC name check.
- **Rule counts include exceptions (#119)**: This applies to the metric `denylist_rules` and to `rules=` in the compile summary of the denylist. A denylist directory that contains only exceptions is reported as `status=empty`.

### Architectural Changes
- **Precedence is decided after a match (#118, #119)**: Exceptions and start-anchored rules are stored in the same suffix map and DFAs as all other rules. The matcher checks them only when a rule matches, so the lookup time stays about the same.
- **Go API**: `listparser.Rule` has the new fields `StartAnchored`, `List`, and `Important`, and `matcher.CompileOptions` has the new field `Exceptions`. `listparser.ParseFile` applies `$badfilter` rules itself.
- **Documentation**: The README is restructured for operators (#107), and outdated examples and design notes are corrected (#108).

### Source Code Updates
- Bumped indirect Go module dependencies, among them `github.com/quic-go/quic-go` to v0.67.0, `github.com/prometheus/common` to v0.75.0, and `github.com/pandatix/go-abnf` to v0.6.0. Direct dependencies are unchanged.
- No CVEs were fixed by this update batch.

### CI Updates
- Bumped `golangci/golangci-lint-action` to v10.0.0 (#112).

## [v0.5.0] - 2026-12-16

### New Features
- **Larger list files (#98)**: The limit per list file is now 2,000,000 lines instead of 200,000. AdGuard DNS filter and oisd big had grown beyond the old limit and were rejected as a whole.
- **Rules that name only part of a domain (#100, #105)**: Rules with a trailing dot or hyphen (`||countly.`, `||countly-`), a leading dot or hyphen (`.example.com^`, `-ads.example.com^`), or both (`-ads1.`, `-ad123-`) are now applied instead of skipped. The open side becomes a wildcard.
- **`://host^` rules (#101)**: They block the host and its subdomains instead of being skipped as path-based rules.
- **Underscores in rules (#104)**: Rules such as `||_dns-sd._udp.home.arpa^` now work.
- **`filterlist-check validate --verbose` (#101)**: Prints each skipped rule with its line number.

### Changed Behavior
- **More names are blocked or allowed (#100, #101, #104, #105)**: The new rule forms take effect in lists already in use, including `@@` rules in allowlists.
- **`*` matches underscores (#104)**: `||*.example.com^` now also covers `_dmarc.example.com`. Add an `@@` rule to an allowlist if such a name must stay reachable.
- **One warning per list file instead of one per skipped rule (#101)**: The warning counts skipped rules by reason, and the reasons are now correct for regular expressions and hosts entries. The single rules are logged at debug level.
- **Incomplete loads are visible (#98)**: If a list file cannot be loaded, the compile summary reports `status=partial` as a warning instead of `status=ready`. The line has a new field `failed_files=N`.
- **One rebuild when a list file is replaced or removed (#99)**: Previously this caused two rebuilds and a false "lost watch" warning. A replaced list directory is now also recognized while another process still has the old one open.
- **Slightly slower lookups (#100)**: About 165 ns instead of 125 ns, measured on a Ryzen 9 7900 with AdGuard DNS filter, oisd big and StevenBlack hosts.
- **Non-QUERY opcodes pass through unfiltered (since v0.4.7)**: Messages such as NOTIFY and UPDATE are no longer filtered.

### Architectural Changes
- **Up to three DFAs instead of one (#100)**: Closed patterns, patterns with an open end, and patterns with an open start are compiled separately, because they would multiply each other's states in a common DFA. `max_states` and `compile_timeout` apply to all of them together.
- **Go API**: The interface `listparser.Logger` has a new method `Debugf`, which other implementations need to add (breaking). `blockloader.LoadDirectoryResult` and `automaton.DFA.MatchSuffix` are new, and `automaton.AlphabetSize` is now 39.
- **DFA transitions store row offsets (since v0.4.6)**: This saves a multiplication per lookup step.

### Source Code Updates
- Bumped the Go directive to 1.26.12, `github.com/coredns/coredns` to v1.15.0, `github.com/miekg/dns` to v1.1.74, `github.com/prometheus/client_golang` to v1.25.0, `golang.org/x/net` to v0.65.0, `github.com/TomTonic/rtcompare` to v0.8.3, and other indirect Go module dependencies.

### CI Updates
- Tests run with Go 1.26 and 1.27, and release binaries are built with Go 1.27.
- Removed `step-security/harden-runner` from all workflows.
- Routine Renovate-managed action bumps, among them `actions/setup-go` to v7, `ossf/scorecard-action` to v2.6.0, and `github/codeql-action` to v4.39.7.

## [v0.4.0] - 2026-07-13

### New Features
- **Negative-caching SOA on NXDOMAIN and NODATA responses (#38)**: Blocked responses that carry no answer — the `nxdomain` action and the `nullip` NODATA replies — now include an authority-section SOA (RFC 2308) whose TTL and Minimum are set to the configured `ttl`. Without it the negative-cache lifetime was undefined, so some stub resolvers re-queried aggressively instead of backing off. `refuse` responses deliberately carry no SOA. The `ttl` option therefore now also governs the negative-caching lifetime of `nxdomain`/NODATA responses, not just `nullip` answers.
- **Synthesized HTTPS/SVCB sinkhole records for `nullip` (#38)**: `HTTPS` (type 65) and `SVCB` (type 64) queries for a blocked name now return a ServiceMode record whose `ipv4hint`/`ipv6hint` point at the configured sinkhole addresses, instead of NODATA. Browsers query HTTPS in parallel with A/AAAA, so this steers them directly to the sinkhole rather than relying on A/AAAA fallback.

### Changed Behavior
- **`action nullip` now returns NODATA instead of NXDOMAIN for non-A/AAAA queries (#38)**: Previously `nullip` synthesized `A`/`AAAA` sinkhole answers but replied with NXDOMAIN for all other query types (PTR, HTTPS/SVCB, TXT, MX, SRV, ...). NXDOMAIN asserts the whole name is nonexistent (RFC 8020), so RFC 8020-aware resolvers could negative-cache the name and poison the A/AAAA sinkhole answers, and some stub resolvers re-queried aggressively instead of backing off. `nullip` now returns an empty `NOERROR` response (NODATA) for those types, giving consistent "name exists, no record of this type" semantics. The `nxdomain` and `refuse` actions are unchanged.

## [v0.3.2] - 2026-07-12

### Source Code Updates
- Bumped the Go toolchain to 1.25.12 and `github.com/coredns/coredns` to v1.14.6, `golang.org/x/net` to v0.57.0, and other indirect Go module dependencies.

### CI Updates
- Routine Renovate-managed action bumps: `schneegans/dynamic-badges-action` to v1.9.0, `github/codeql-action` to v4.37.0, and `step-security/harden-runner` to v2.20.0.

## [v0.3.1] - 2026-06-27

### Source Code Updates
- Bumped indirect dependencies `github.com/prometheus/procfs` to v0.21.0 and `golang.org/x/tools` to v0.47.0.

## [v0.3.0] - 2026-06-23

### New Features
- **`strict_rfc_names` directive (#29)**: The RFC 1035 query-name precheck now accepts RFC 8553 underscored labels (DNS-SD per RFC 6763, e.g. `lb._dns-sd._udp.example.com`, plus DKIM, DMARC, and SRV names) by default — a single leading underscore per label is permitted, mid-label underscores are still rejected. Set `strict_rfc_names on` to restore strict RFC 1035 LDH validation that rejects any underscore. Note that enabling it applies globally to all underscored names, not just a specific domain; use denylist rules instead to block underscored names for one domain only.

### Changed Behavior
- **RFC precheck no longer blocks DNS-SD/DKIM/DMARC/SRV names by default (#29)**: Names with a single leading underscore per label, previously rejected with `reason=RFC_name_violation`, are now allowed unless `strict_rfc_names` is enabled.

### Source Code Updates
- Updated indirect Go module dependencies to their latest versions.

### CI Updates
- Bumped `actions/checkout` to v7.0.0. Renovate config now excludes `coredns/caddy` from automated updates so upgrades of the core CoreDNS dependency get manual review.

## [v0.2.0] - 2026-06-14

### New Features
- **`log_queries` directive**: New canonical name for enabling per-query outcome logging (blocked/allowlisted/forwarded with rule attribution). The old `debug` keyword is kept as a deprecated backwards-compatible alias; existing Corefiles continue to work unchanged.
- **Setup-time configuration warnings**: CoreDNS now warns at startup when `deny_non_allowlisted` is configured without an `allowlist_dir` (which silently blocks every query), in addition to the existing `max_states=0` warning.

### Changed Behavior (breaking)
- **Metrics overhaul**: Reworked the Prometheus metric set for clearer operational signal.
  - Added `coredns_filterlist_queries_total{result=...}`, a single counter incremented exactly once per query. The `result` label distinguishes `allowlisted`, `forwarded`, `blocked_denylist`, `blocked_rfc`, and `blocked_unlisted`, so block volume can now be broken down by reason.
  - Added `coredns_filterlist_allowlist_states` and `coredns_filterlist_denylist_states` gauges exposing the compiled matcher state counts (memory/complexity proxy) that were previously only written to the compile log.
  - Changed `coredns_filterlist_match_duration_seconds` from a summary to a histogram and reduced its `result` label to `forwarded`/`blocked`; retuned the buckets to the microsecond matching range.
  - Retuned `coredns_filterlist_compile_duration_seconds` buckets to span 0.05s-51s.
  - **Removed** `coredns_filterlist_allowlist_checks_total`, `coredns_filterlist_denylist_checks_total`, `coredns_filterlist_allowlist_hits_total`, and `coredns_filterlist_denylist_hits_total`. The checks counters carried little signal and the hits counters are subsumed by `queries_total`. Dashboards and alerts referencing these names must migrate to `queries_total{result=...}`.
  - All `queries_total` result series and `match_duration_seconds` latency series are now pre-initialized to zero at registry creation, so `rate()` queries are well-defined and every outcome is discoverable on a fresh instance.
- **Internal log volume reduced**: Raw fsnotify filesystem events and DFA compile-progress messages are now emitted at `[DEBUG]` level (visible only with `--debug`) instead of `[INFO]`, since the compile-summary line already covers reload outcomes. Operational log volume during list updates drops from dozens of lines to that single line.

### Architectural Changes
- **Atomic list-state snapshots**: The per-list matcher, rule sources, and rule patterns are now consolidated into a single atomically-published `listState` so the DNS hot path always reads a self-consistent snapshot; debug rule attribution can no longer mismatch metadata against a concurrently reloaded matcher.
- **Watcher shutdown correctness**: The watcher's recovery-rebuild goroutine is now tracked in its `WaitGroup` and checks the shutdown context, so `stop()` waits for it and it can no longer publish a stale snapshot after shutdown.

## [v0.1.5] - 2026-06-11

### Source Code Updates
- Updated Go module dependencies.

## [v0.1.4] - 2026-06-08

### Source Code Updates
- Bumped the Go toolchain to 1.25.11 and indirect dependencies `golang.org/x/net` to v0.55.0, `golang.org/x/crypto` to v0.52.0, and `google.golang.org/genproto/googleapis/rpc`.

### CI Updates
- CI now passes `check-latest: true` to `actions/setup-go` so the latest available Go patch release is always used during setup, not a cached older one.
- Bumped `github/codeql-action` to v4.36.0, `step-security/harden-runner` to v2.19.4, and other GitHub Actions patch versions.

## [v0.1.3] - 2026-05-16

### Changed Behavior
- **Fixed inconsistent wildcard label validation**: The pattern-label validator applied different rules to labels containing `*` than to plain labels, so some malformed wildcard labels (e.g. leading/trailing hyphens) could slip past validation while equivalent plain labels were rejected. Wildcard and plain labels are now validated by the same character-class and hyphen-boundary checks.

### Source Code Updates
- Bumped the Go toolchain to 1.25.10 and updated dependencies.

### CI Updates
- Bumped `github/codeql-action` to v4.35.5 and `step-security/harden-runner` to v2.19.3.

## [v0.1.2] - 2026-05-12

### Source Code Updates
- Updated `github.com/fsnotify/fsnotify` to v1.10.1 and `golang.org/x/net` to v0.54.0.

### CI Updates
- Bumped `actions/dependency-review-action` to v5 and other GitHub Actions patch versions.

## [v0.1.1] - 2026-04-25

### Source Code Updates
- Bumped the Go toolchain to 1.25.9 and `github.com/coredns/coredns` to v1.14.3, `golang.org/x/net` to v0.53.0, and other indirect dependencies.

### CI Updates
- Bumped `step-security/harden-runner` to v2.19.0, `softprops/action-gh-release` to v3, and other GitHub Actions patch/major versions.

## [v0.1.0] - 2026-04-04

### New Features
- **Filter list support**: Parses AdGuard, EasyList, ABP, and hosts-style filter lists
- **Selectable matcher mode**: default hybrid mode uses a suffix map for literals plus a DFA for wildcards; `matcher_mode dfa` compiles all rules into one DFA
- **Ultra fast**: about 200ns (0.0002ms) latency per query, less than 5s for full compilation/DFA construction for standard AdGuard DNS filter list (.5s compilation time for hybrid mode)
- **Hot reload**: Watches filter list directories and recompiles matchers on changes
- **Allowlist precedence**: Domains in the allowlist are always allowed, even if blacklisted
- **Multiple block actions**: NXDOMAIN, REFUSE, or null IP responses
- **RFC / IDNA name validation**: Blocks queries whose names violate RFC rules (can be disabled)
- **Deny-non-allowlisted mode**: Optionally blocks every query not present in the allowlist (default: off)
- **Observability**: Prometheus metrics and structured logging
</content>
