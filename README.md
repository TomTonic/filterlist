# filterlist

`filterlist` is a CoreDNS plugin that filters DNS queries against an ultra fast hybrid matching engine built from allowlist and denylist filter lists. It is designed for DNS-layer blocking of domain-based rules with predictable lookup latency and live reload support.

The plugin loads host-oriented rules from supported filter list formats and, by default, splits them into literal domain patterns (stored in a hash-based suffix map) and wildcard patterns (compiled into a minimized DFA). If you prefer a single fully compiled automaton, `matcher_mode dfa` compiles every rule into one DFA instead. Queries are evaluated in this order:

1. Normalize the queried name.
2. Check the allowlist matcher first.
3. Check the denylist matcher second.
4. Forward or block based on the configured action.

That makes whitelist precedence explicit and keeps per-query matching on the hot path inexpensive.

## Features

`filterlist` enforces high-performance DNS policy and security controls—blocking unwanted or malicious domains, protecting internal services, and ensuring naming compliance. Designed for predictable per-query overhead and hot-reloadable rules for safe live updates.

- **Filter list support**: Parses AdGuard, EasyList, ABP, and hosts-style filter lists
- **Selectable matcher mode**: default hybrid mode uses a suffix map for literals plus a DFA for wildcards; `matcher_mode dfa` compiles all rules into one DFA
- **Ultra fast**: about 200ns (0.0002ms) latency per query, less than 5s for full compilation/DFA construction for standard AdGuard DNS filter list (.5s compilation time for hybrid mode)
- **Hot reload**: Watches filter list directories and recompiles matchers on changes
- **Allowlist precedence**: Domains in the allowlist are always allowed, even if blacklisted
- **Multiple block actions**: NXDOMAIN, REFUSE, or null IP responses
- **RFC / IDNA name validation**: Blocks queries whose names violate RFC rules (can be disabled)
- **Deny-non-allowlisted mode**: Optionally blocks every query not present in the allowlist (default: off)
- **Observability**: Prometheus metrics and structured logging

## How It Works

- Filter files are read from dedicated allowlist and denylist directories.
- Supported rules are split into literal domains (suffix map) and wildcards (DFA).
- The active matchers are swapped atomically after a successful recompilation.
- Filesystem changes trigger debounced recompilation, so updates can be applied without restarting CoreDNS.

This project intentionally focuses on DNS-relevant host matching. Browser-only rule semantics such as cosmetic filtering, request-type modifiers, or path-based matching are out of scope.

## Quick Start

### Build

To use `filterlist` in production, build a custom CoreDNS binary that includes this plugin.

1. Clone the CoreDNS repository and enter it.
2. Add the `filterlist` module as a dependency.
3. Register `filterlist` in `plugin.cfg` **before** `cache` and `forward` so it is inserted earlier in the CoreDNS plugin chain.
4. Regenerate the generated plugin glue.
5. Build CoreDNS.

Example:

```bash
git clone https://github.com/coredns/coredns.git
cd coredns

go get github.com/TomTonic/filterlist@latest
```

Then edit `plugin.cfg` and add this line before `cache` and `forward`:

```txt
filterlist:github.com/TomTonic/filterlist
```

The important order is the CoreDNS plugin chain generated from `plugin.cfg`, not the order in which Go downloads modules and not the stanza order in the Corefile. `go get` only makes the module available to the build. `filterlist` must be listed before `forward` in `plugin.cfg` so the generated handler chain reaches `filterlist` before `forward` answers the query.

Also place it before `cache`. A cache hit never reaches plugins behind the cache, so with `cache` first (1) a domain you just added to the denylist stays resolvable until its cached answer expires, and a domain you removed stays blocked until its cached answer expires (at most the block `ttl`, further capped by the cache plugin's own limits), (2) blocked names occupy cache memory, and (3) `coredns_filterlist_queries_total` and `log_queries` only see cache misses. Placing `filterlist` first costs one cheap matcher lookup per query.

After updating `plugin.cfg`, regenerate and build:

```bash
go generate
go build
```

This produces a `coredns` binary that includes the `filterlist` plugin.

### Build the CLI Helper

```bash
go build -o build/filterlist-check ./cmd/filterlist-check
```

This produces the helper CLI at `./build/filterlist-check`. The CLI is optional and focused on validating list directories outside CoreDNS.

### Corefile Configuration

```
. {
  prometheus :9153

  filterlist {
    allowlist_dir /etc/coredns/allowlist.d
    denylist_dir /etc/coredns/denylist.d
    action nxdomain
    debounce 300ms
    max_states 200000
  }

  forward . 8.8.8.8
}
```

In that configuration:

- `prometheus` exposes the metrics described below.
- `filterlist` evaluates queries before they are forwarded upstream.
- `allowlist_dir` takes precedence over `denylist_dir` when the same domain matches both sets.

### CLI Tool

```bash
# Validate filter lists
./build/filterlist-check validate --list testdata/filterlists/allowlist --list testdata/filterlists/denylist
```

The CLI is useful for validating large lists before deploying them into CoreDNS and verifying that parsing plus matcher compilation succeed.

## Supported Filter Syntax

| Syntax | Example | Description |
|--------|---------|-------------|
| Domain filter | `\|\|example.com^` | Block domain and all subdomains |
| Exception | `@@\|\|example.com^` | Allow rule (used for allowlist entries; excluded from denylist) |
| Wildcard | `\|\|*.ads.example.com^` | Block subdomain pattern (compiled into DFA) |
| Open end | `\|\|countly.` | Block names in which the label `countly` is followed by further labels, such as `countly.com` or `x.countly.com` |
| Open label | `\|\|countly-` | Block names with a label that starts with `countly-`, such as `countly-x.example.com` |
| Open start | `.example.com^`, `-ads.example.com^` | Block names ending in that text: subdomains of `example.com` but not `example.com` itself, or `x-ads.example.com` |
| Open start and end | `-ads1.`, `-ad123-` | Block names containing that text, such as `x-ads1.com` or `x-ad123-y.com` |
| Hosts entry | `0.0.0.0 example.com` | Block via hosts format |

Names in rules may contain underscores, as in `||_dns-sd._udp.home.arpa^`. A `*` matches any number of characters, including dots and underscores: `||ads*.example.com^` also blocks `ads1.foo.example.com`.

The supported subset is intentionally conservative. If a rule cannot be reduced to a domain-level decision at DNS time, it is skipped rather than partially interpreted.

## ABP, EasyList, and AdGuard Compatibility

This project intentionally implements a strict, DNS-oriented subset of Adblock Plus, EasyList, and AdGuard syntax. The parser is designed to extract host-based network rules that can be matched at the DNS layer. It does not attempt full browser-side filter semantics.

### Supported subset

| Rule family | Accepted examples | Behavior in `filterlist` |
|-------------|-------------------|----------------------------------|
| Basic host-based blocking rules | `\|\|example.com^`, `\|\|sub.example.com^` | Parsed into blocking domain patterns |
| Exception rules | `@@\|\|example.com^`, `@@example.com` | Parsed into allow rules; allowlist wins over denylist |
| Host wildcards | `\|\|*.ads.example.com^`, `\|\|ads*.example.com^` | Preserved as wildcard domain patterns |
| Partial host names | `\|\|countly.`, `\|\|countly-`, `-ads1.`, `.example.com^`, `-ads.example.com^` | The open side becomes a wildcard: `countly.*`, `countly-*`, `*-ads1.*`, `*.example.com`, `*-ads.example.com` |
| Hosts file entries | `0.0.0.0 example.com`, `127.0.0.1 example.com` | Parsed as blocking rules |
| Selected no-op modifiers | `\|\|example.com^$important`, `\|\|example.com^$document`, `\|\|example.com^$all`, `\|\|example.com^$third-party` | Domain part is kept; modifier semantics are ignored |

### Skipped and logged

For each list file, the log contains one warning with the number of skipped rules by reason. The single rules with their line numbers are logged at debug level, or printed by `filterlist-check validate --verbose`. Comments and the standard local entries of hosts files, such as `ff02::1 ip6-allnodes`, are skipped silently.

| Rule family | Real-world examples | Why it is unsupported |
|-------------|---------------------|------------------------|
| Cosmetic rules | `##.banner`, `example.com#@#.sponsor`, `example.com#?#div:has(.ad)` | These are browser DOM rules, not DNS host rules |
| Scriptlet and JS rules | `#%#//scriptlet('abort-on-property-read', 'alert')` | Requires browser runtime behavior |
| HTML filtering rules | `$$script[tag-content="banner"]` | Operates on HTML bodies, not DNS names |
| Regular expressions | `/^ads[0-9]+\./` | Regular expressions are not implemented |
| Path and URL rules | `\|\|example.com/path^`, `/ads/banner` | Cannot be reduced to a pure domain decision |
| Semantics-changing network modifiers | `\|\|example.com^$script`, `\|\|example.com^$domain=foo.com`, `@@\|\|example.com^$xmlhttprequest` | Request context is unavailable in DNS matching |
| Genericblock and generichide exceptions | `@@\|\|example.com^$genericblock`, `@@\|\|example.com^$generichide` | Browser filter-engine concepts, not DNS policy |

### Real-world examples covered by tests

The repository includes stricter regression tests against:

- `testdata/filterlists/Adguard_filter_example.txt`
- `testdata/filterlists/easylistgermany_example.txt`

Those tests assert that:

- supported host-based network rules are parsed from large real-world lists;
- unsupported ABP and EasyList rule families are logged as unsupported instead of being treated as comments;
- real exception rules that fit the supported subset are recognized as allow rules;
- rules that depend on browser request context remain intentionally excluded.

### Unsupported (logged and skipped)

- Non-network rules (`##`, `#@#`, `#?#`, `#$#`, `#%#`, `$$`)
- Advanced modifiers with browser request semantics (`$script`, `$domain=`, `$xmlhttprequest`)
- Regular expressions (`/.../`)
- Path-only rules without hostnames

## Configuration Reference

| Directive | Default | Description |
|-----------|---------|-------------|
| `allowlist_dir` | (none) | Directory containing allowlist filter files |
| `denylist_dir` | (none) | Directory containing denylist filter files |
| `action` | `nxdomain` | Block action: `nxdomain`, `nullip`, `refuse` |
| `nullip` | `0.0.0.0` | IPv4 address for `nullip` action |
| `nullip6` | `::` | IPv6 address for `nullip` action |
| `debounce` | `300ms` | Debounce duration for file change events |
| `max_states` | `200000` | Maximum wildcard DFA states (limits memory); set `0` to disable this cap |
| `compile_timeout` | `30s` | Maximum compile duration |
| `ttl` | `3600` | TTL for `nullip` answers and the negative-caching SOA of NXDOMAIN/NODATA responses |
| `log_queries` | `false` | Log per-query outcome (list matched, name, rule source, pattern) at INFO level |
| `debug` | — | Deprecated alias for `log_queries`; prefer `log_queries` in new Corefiles |
| `invert_allowlist` | `false` | Use `\|\|domain^` instead of `@@\|\|domain^` for allowlist entries |
| `deny_non_allowlisted` | `false` | Block every query that is not matched by the allowlist (deny-by-default mode) |
| `disable_RFC_checks` | `false` | Disable the RFC 1035 / IDNA query-name validation precheck (default: checks are active) |
| `strict_rfc_names` | `false` | Make the RFC precheck reject RFC 8553 underscored labels (DNS-SD, DKIM, DMARC, SRV); default accepts them |
| `matcher_mode` | `hybrid` | Runtime matcher representation: `hybrid` (suffix map + DFA) or `dfa` (fully compiled DFA) |

### Configuration Notes

- At least one of `allowlist_dir` or `denylist_dir` must be configured.
- Allowlist and denylist files use the same filter syntax. The `@@` exception prefix controls which rules are compiled for each directory:
  - **Denylist directories** always exclude `@@`-prefixed rules. Downloaded AdGuard and EasyList files work without conversion — exception rules embedded in those lists are automatically skipped.
  - **Allowlist directories** by default compile only `@@`-prefixed rules (AdGuard semantics: `@@` = allow). Write `@@||safe.example.com^` to allowlist a domain.
  - With `invert_allowlist`, allowlist directories compile non-`@@` rules instead, so you can write `||safe.example.com^` to allowlist a domain.
- Startup stays fail-open if configured directories are unreadable, empty, or contain only unsupported rules.
- Every initial load and hot-reload writes a detailed compile summary to the CoreDNS log, including directory, outcome, rule count, state count, number of failed files, duration, and any error. The outcome is `status=partial` (logged as a warning) instead of `status=ready` when at least one list file could not be loaded; the rules of the other files are active.
- `action nxdomain` returns NXDOMAIN for blocked queries, with an authority-section SOA so resolvers can negative-cache the answer (RFC 2308).
- `action refuse` returns REFUSED for blocked queries. REFUSED is a hard rejection rather than a statement about the name, so it carries no answer and no SOA.
- `action nullip` returns synthetic answers steering clients to the sinkhole across all query types:
  - `A` / `AAAA` address lookups return the configured sinkhole IPs.
  - `HTTPS` (type 65) / `SVCB` (type 64) lookups return a synthesized ServiceMode record whose `ipv4hint`/`ipv6hint` point at the sinkhole IPs. Browsers query HTTPS in parallel with A/AAAA, so this steers them directly instead of relying on A/AAAA fallback.
  - All other query types (PTR, TXT, MX, SRV, ...) return an empty `NOERROR` response (NODATA) with a negative-caching SOA. NODATA keeps consistent "name exists, no record of this type" semantics: unlike NXDOMAIN it does not assert (per RFC 8020) that the whole name is nonexistent, so RFC 8020-aware resolvers cannot negative-cache the name and thereby poison the A/AAAA sinkhole answers.
- `nullip` configures the IPv4 sinkhole address.
- `nullip6` configures the IPv6 sinkhole address.
- `ttl` sets the TTL of `nullip` answers and, for every action, the negative-caching lifetime (SOA TTL/Minimum) of NXDOMAIN and NODATA responses. Defaults to `3600` when unset.
- `debounce`, `max_states`, and `compile_timeout` are operational safeguards for large or volatile filter sets.
- `max_states 0` disables DFA state capping for wildcard compilation. The plugin logs a warning at startup when uncapped mode is configured.
- List parser safety limits are enforced per file: maximum physical line length is `8192` bytes and maximum line count is `2000000`. Files exceeding those limits are rejected and logged.
- `log_queries` enables per-query log lines showing the outcome (allowlisted, forwarded, blocked), the matching list, the queried name, the source file and line number, and the original rule pattern. Useful for monitoring which queries are blocked and tuning custom allow/deny lists. The output appears at the `[INFO]` level in the CoreDNS log. Internal events such as raw filesystem notifications and DFA compile progress are logged at `[DEBUG]` level and only appear when CoreDNS is started with `--debug`.
- `debug` is a deprecated alias for `log_queries` and is accepted for backwards compatibility. Prefer `log_queries` in new Corefiles.
- `deny_non_allowlisted on` enables deny-by-default mode: every query that is not explicitly matched by the allowlist is blocked in the denylist phase, before the denylist matcher is consulted. Requires at least one configured allowlist to be useful. Default is `off`.
- `disable_RFC_checks` controls the RFC 1035 + IDNA Lookup-profile query-name precheck. When `off` (the default), queries whose names violate LDH syntax, label-length limits, or IDNA encoding are blocked immediately after the `deny_non_allowlisted` check and before the denylist matcher. The implementation uses a tight scan with per-label and total-length counters on the ASCII fast path and only calls IDNA conversion when it sees an ACE-prefix label (`xn--`). Set it to `on` to skip this check entirely for environments that host non-standard names.
- `strict_rfc_names` tightens the RFC precheck rather than disabling it. When `off` (the default), the precheck accepts RFC 8553 underscored labels — a single leading underscore per label, as used by DNS-SD service discovery (RFC 6763, e.g. `lb._dns-sd._udp.example.com`), DKIM (`_domainkey`), DMARC (`_dmarc`), and SRV records (`_ldap._tcp`). Set it to `on` to enforce strict RFC 1035 LDH syntax that rejects any underscore. **Caution:** `strict_rfc_names on` is a global switch — it blocks all underscored names across every zone, which prevents DNS-SD device discovery, DMARC and DKIM lookups, and SRV-based service resolution. If you only want to block underscored names for a specific domain or network, add explicit denylist rules (`||_dns-sd._udp.home.arpa^`) instead of using this switch. It has no effect when `disable_RFC_checks` is `on`, since the whole precheck is then skipped.
- `matcher_mode hybrid` is the default and keeps startup and reload compile times much lower by storing literal rules in the suffix map and compiling only wildcard rules into the DFA.
- `matcher_mode dfa` compiles every rule into one DFA (also the literal ones). In the `TestSequenceMapVsDFA` comparison with the bundled realistic denylist samples and Cloudflare top-domain input, on an Apple M1 Pro, that is allocation free and reduced lookup cost by about a fifth (two runs of 40 processes each gave 18% and 26%; the processes scatter widely, so treat it as a range rather than a precise figure), but increased compile time from about `0.5 s` to about `5 s`. Use it when request-path latency matters more than reload speed.

## Query Flow

1. Messages with an opcode other than QUERY (NOTIFY, UPDATE) are passed to the next plugin unfiltered, because their question names a zone, not a lookup
2. Normalize query name (lowercase, remove trailing dot)
3. Check allowlist matcher → if match, **allow** (forward to next plugin)
4. `deny_non_allowlisted` — if enabled, **block** every allowlist miss
5. RFC / IDNA precheck — if not disabled, **block** names that violate RFC 1035 or the IDNA Lookup profile
6. Check denylist matcher → if match, **block** according to action
7. No match → forward to next plugin

## Metrics

All metrics are exported with the `coredns_filterlist_` prefix through the CoreDNS Prometheus endpoint.

### Request-path Counters

| Metric | Type | Description |
|--------|------|-------------|
| `coredns_filterlist_queries_total` | Counter | Total queries handled, labeled by `result` (see below) |

The `coredns_filterlist_queries_total` counter records exactly one increment per
query. Summing it over all `result` values yields the total query volume, and
the individual series tell you *why* a query was forwarded or blocked:

| `result` label | Meaning |
|----------------|---------|
| `allowlisted` | The query matched the allowlist and was forwarded |
| `forwarded` | No rule matched and the query was forwarded unchanged |
| `blocked_denylist` | The query matched the denylist and was blocked |
| `blocked_rfc` | The query name failed the RFC 1035 / IDNA check and was blocked |
| `blocked_unlisted` | The query was blocked by the `deny_non_allowlisted` policy |

### Compile and Ruleset Gauges/Counters

| Metric | Type | Description |
|--------|------|-------------|
| `coredns_filterlist_compile_errors_total` | Counter | Number of failed filter load or compile runs |
| `coredns_filterlist_allowlist_rules` | Gauge | Current number of compiled allowlist rules in the active snapshot |
| `coredns_filterlist_denylist_rules` | Gauge | Current number of compiled denylist rules in the active snapshot |
| `coredns_filterlist_allowlist_states` | Gauge | Number of states in the compiled allowlist matcher (memory/complexity proxy) |
| `coredns_filterlist_denylist_states` | Gauge | Number of states in the compiled denylist matcher (memory/complexity proxy) |
| `coredns_filterlist_last_compile_timestamp_seconds` | Gauge | Unix timestamp of the most recent successful compilation |
| `coredns_filterlist_last_compile_duration_seconds` | Gauge | Duration in seconds of the most recent successful compilation |

### Histograms

| Metric | Type | Description |
|--------|------|-------------|
| `coredns_filterlist_compile_duration_seconds` | Histogram | Distribution of matcher compilation durations across reloads |
| `coredns_filterlist_match_duration_seconds` | Histogram | Per-query matching latency, labeled by `result` (`forwarded` / `blocked`) |

### Interpreting the Metrics

- Use the `result` breakdown of `queries_total` to track total volume, block rate, and the reason for each block (denylist vs. RFC violation vs. unlisted).
- Use `compile_duration_seconds` and `last_compile_duration_seconds` to spot slow reloads.
- Use `last_compile_timestamp_seconds` to alert when file changes stop being picked up (e.g. `time() - ...last_compile_timestamp_seconds > 3600`).
- Use `compile_errors_total` to alert on failing reloads while the plugin keeps serving the previous ruleset.
- Use `allowlist_states` / `denylist_states` to watch matcher memory and complexity grow as lists change.
- Use `match_duration_seconds` to watch lookup overhead on the request path.
- The `allowlist_rules` and `denylist_rules` gauges reflect the currently active parsed rule counts after reload, which is more useful operationally than just counting raw source lines.

Typical Prometheus queries look like this:

```promql
# Overall block rate
sum(rate(coredns_filterlist_queries_total{result=~"blocked_.*"}[5m]))
/
sum(rate(coredns_filterlist_queries_total[5m]))
```

```promql
# Blocked queries broken down by reason
sum by (result) (rate(coredns_filterlist_queries_total{result=~"blocked_.*"}[5m]))
```

## Development

```bash
# Run tests
go test ./... -count=1

# Run tests with race detector (includes chain_integration_test.go, which starts
# a real CoreDNS server on a loopback port)
go test ./... -race -count=1

# Run linter
golangci-lint run ./...

# Generate coverage report
go test ./... -race -coverprofile=coverage.out -covermode=atomic
go tool cover -html=coverage.out -o coverage.html

# Run benchmarks
go test -bench=. -benchmem ./pkg/automaton ./pkg/listparser

# Run the multi-process runtime comparisons (several minutes each; they use
# rtcompare's multiproc package and only run with FILTERLIST_PERF set)
FILTERLIST_PERF=1 go test -count=1 -timeout 0 -run '^TestSequenceMapVsDFA$' -v .
FILTERLIST_PERF=1 go test -count=1 -timeout 0 -run '^TestLayoutDecisions$' -v ./pkg/automaton
```

## Architecture

See [DESIGN.md](docs/DESIGN.md) for detailed architecture documentation.

## License

BSD 3-Clause License. See [LICENSE](LICENSE).
