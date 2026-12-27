# filterlist

`filterlist` is a CoreDNS plugin that blocks or allows DNS queries based on filter lists. It reads AdGuard, EasyList, Adblock Plus (ABP), and hosts-style lists from local directories and picks up changes without a restart.

- **Large lists**: AdGuard DNS filter, oisd big, and StevenBlack hosts together (515,000 rules) load in about 0.5 s. A lookup takes about 165 ns (both measured on a Ryzen 9 7900).
- **Hot reload**: Changed lists are recompiled in the background and swapped in atomically – a good match for [websyncd](https://github.com/TomTonic/websyncd), which keeps local copies of online lists up to date.
- **Hidden trackers**: Names that are only an alias (CNAME) of a blocked name are blocked as well. Optionally, the IP addresses in the answer are also checked.
- **Allowlist precedence**: A name on the allowlist is never blocked.
- **Block actions**: NXDOMAIN, REFUSED, or sinkhole addresses.
- **Name validation**: Queries with names that violate RFC 1035 or IDNA rules are blocked. This can be disabled.
- **Deny by default**: Optionally, everything that is not on the allowlist is blocked.
- **Observability**: Prometheus metrics, and optional logging of each decision with the matching rule.

## Contents

- [Quick Start](#quick-start)
- [Filter Lists](#filter-lists)
- [Rule Syntax](#rule-syntax)
- [Configuration](#configuration)
- [Query Flow](#query-flow)
- [Logs and Metrics](#logs-and-metrics)
- [Further Documentation](#further-documentation)

## Quick Start

### 1. Build CoreDNS with the plugin

```bash
git clone https://github.com/coredns/coredns.git
cd coredns
go get github.com/TomTonic/filterlist@latest
```

Add this line to `plugin.cfg`, **before** `cache` and `forward`:

```txt
filterlist:github.com/TomTonic/filterlist
```

Then build the `coredns` binary:

```bash
go generate
go build
```

The order in `plugin.cfg` decides which plugin sees a query first. The order in the Corefile has no effect.

- Behind `forward`, `filterlist` does not see any queries.
- Behind `cache`, list changes take effect only after cached answers expire, and metrics and query logs miss all cache hits.

### 2. Configure it

```txt
. {
    prometheus :9153

    filterlist {
        allowlist_dir /etc/coredns/allowlist.d
        denylist_dir /etc/coredns/denylist.d
        action nxdomain
    }

    forward . 8.8.8.8
}
```

See [Corefile examples](docs/COREFILE_EXAMPLES.md) for other setups.

### 3. Check your lists (optional)

`filterlist-check` parses and compiles list directories without CoreDNS. Binaries for Linux and macOS are attached to each [release](https://github.com/TomTonic/filterlist/releases). To build it yourself, run this in a clone of this repository:

```bash
go build -o build/filterlist-check ./cmd/filterlist-check
./build/filterlist-check validate --list /etc/coredns/denylist.d
```

With `--verbose`, it also prints each skipped or disabled rule with its line number.

## Filter Lists

- All list files directly in `allowlist_dir` and `denylist_dir` are loaded. Subdirectories are ignored.
- Files need the extension `.txt`, `.list`, `.hosts`, `.conf`, or `.block`, or no extension at all.
- `filterlist` does not download lists. To update a list, write the new version to a temporary file in the same directory and rename it over the old one. This avoids loading a half-written file. A temporary name such as `.list.tmp` is ignored because of its extension. [websyncd](https://github.com/TomTonic/websyncd) can do the download and the replacement for you.
- A file with more than 2,000,000 lines is rejected as a whole. Lines longer than 8192 bytes are skipped.

The `@@` prefix marks exception rules. Which rules of a file are used depends on the directory:

| Directory | Rules used | Example |
|---|---|---|
| `denylist_dir` | rules without `@@`, limited by the `@@` rules of the same file | `\|\|ads.example.com^` |
| `allowlist_dir` | rules with `@@` | `@@\|\|safe.example.com^` |
| `allowlist_dir` with `invert_allowlist` | rules without `@@` | `\|\|safe.example.com^` |

Each list speaks only for itself: an `@@` rule in a denylist file cancels blocking rules of the same file, but not those of other files. If two lists block a name and one of them makes an exception for it, the name stays blocked. To allow a name regardless of all denylists, add it to the allowlist.

`$important` decides between the rules of a denylist file: a blocking rule with `$important` applies despite an `@@` rule, unless the `@@` rule has `$important` as well.

## Rule Syntax

`filterlist` supports the rules that can be decided from a domain name or an IP address.

| Rule | Matches | Does not match |
|---|---|---|
| `\|\|example.com^`, `example.com` | `example.com`, `www.example.com` | `myexample.com` |
| `0.0.0.0 example.com` (hosts format) | `example.com`, `www.example.com` | `myexample.com` |
| `\|example.com^` | `example.com` | `www.example.com` |
| `\|\|ads*.example.com^` | `ads1.example.com`, `ads1.foo.example.com` | `myads.example.com` |
| `\|\|*.example.com^`, `.example.com^` | `www.example.com` | `example.com` |
| `-ads.example.com^` | `x-ads.example.com` | `ads.example.com` |
| `\|\|countly.` | `countly.com`, `x.countly.co.uk` | `mycountly.com` |
| `\|\|countly-` | `countly-x.example.com` | `countly.com` |
| `\|\|count*` | `counter.com`, `x.count.example.com` | `mycount.com` |
| `-ads1.` | `x-ads1.com` | `ads1.com` |
| `-ad123-` | `x-ad123-y.com` | `x-ad123.com` |

- `*` matches any number of characters, including dots and underscores.
- Names may contain underscores, as in `||_dns-sd._udp.home.arpa^`, and international characters, as in `||münchen.example^`.
- `://example.com^` is treated like `|example.com^`.
- `||example.com` without `^` is treated like `||example.com^`. It does not match `example.com.au`, which AdGuard would block as well.
- In hosts files and plain domain lists, `#` starts a comment, also at the end of a line.
- `$important` gives a rule precedence within its denylist file, see [Filter Lists](#filter-lists).
- `$badfilter` disables another rule, see [below](#disabling-rules-with-badfilter).
- These modifiers are accepted but have no effect: `$document`, `$all`, and `$match-case`. Rules with any other modifier are [skipped](#skipped-rules).

### Regular expressions

A rule between two slashes is a regular expression: `/^ads[0-9]+\./` matches `ads1.example.com`, but not `myads1.example.com`.

- Without `^` and `$`, an expression matches anywhere in the name: `/ads/` also matches `downloads.example.com`.
- Upper and lower case are the same.
- The syntax is that of [Go's `regexp` package](https://pkg.go.dev/regexp/syntax), without the word boundaries `\b` and `\B`. It has no lookarounds and no backreferences.
- `@@`, `$important`, and `$badfilter` work as for other rules.

Regular expressions are compiled into DFAs (state machines), so a lookup takes a similar time for one expression as for many. An expression that would need too many states, such as `/(a|b).{20}c/`, is skipped.

### IP addresses

Rules for IP addresses need [`check_ip on`](#denied-ip-addresses). They then block every name whose answer contains such an address.

| Rule | Matches |
|---|---|
| `\|\|192.0.2.1^`, `192.0.2.1` | This IPv4 address |
| `\|\|2001:db8::1^`, `\|\|[2001:db8::1]^` | This IPv6 address, however it is written |
| `/^192\.0\.2\.\d{1,3}$/` | All addresses in `192.0.2.0/24` |
| `/^2001:db8:/` | All IPv6 addresses that start with `2001:db8:` in their shortest form |

A regular expression applies to addresses only if it is clearly meant for them:

- For IPv4, it contains no letters and matches at most 16.7 million addresses (a `/8` network). `/^[0-9]+\./` therefore applies to names only.
- For IPv6, it contains a colon and no letters other than `a` to `f`.
- If it matches at most 2,048 IPv4 addresses, it no longer applies to names, even with `check_ip off`.

Wildcards such as `||192.0.2.*` do not match addresses.

### Disabling rules with `$badfilter`

A rule with `$badfilter` matches nothing itself. It disables the rules of the same file that are identical apart from this modifier: `||example.com^$badfilter` disables `||example.com^`.

- Rules are compared as written, including their other modifiers. `||example.com^$badfilter` does not disable `example.com`, `||ads.example.com^`, `||example.com^$important`, or the hosts entry `0.0.0.0 example.com`.
- `@@||example.com^$badfilter` disables only the exception rule `@@||example.com^`.
- Platform hints such as `!+ PLATFORM(...)` are comments, so a `$badfilter` rule below one applies as well.

Other files are not affected. To keep a domain blocked although a list disables its rule, add it to a file of your own.

### Skipped rules

Rules that need more than a domain name or an IP address are skipped, not partially applied:

| Kind of rule | Examples |
|---|---|
| Cosmetic, scriptlet, and HTML rules | `example.com##.banner`, `example.com#%#//scriptlet(...)`, `$$script[...]` |
| Paths and URLs | `\|\|example.com/path^`, `/ads/banner` |
| Rules for certain requests only | `\|\|example.com^$third-party`, `\|\|example.com^$popup`, `\|\|example.com^$script`, `\|\|example.com^$domain=example.org` |
| Regular expressions that cannot match a domain name or IP address | `/^https:\/\/ads\./`, `/^192\.0\.2\.1:443$/` |
| Regular expressions with unsupported syntax or too many states | `/^(?!www)ads/`, `/(a\|b).{20}c/` |

Lists for browsers, such as EasyList and EasyPrivacy, contain thousands of `$third-party` rules. These block a site's scripts on other sites, but not the site itself. A DNS server cannot tell the difference: applying `||sentry.io^$third-party` would make `sentry.io` unreachable. Lists made for DNS, such as the [AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) or [HaGeZi's lists](https://github.com/hagezi/dns-blocklists), are the better choice, because their authors decide for each of these sites whether to block it as a whole. To apply all of them anyway, convert the list with [HostlistCompiler](https://github.com/AdguardTeam/HostlistCompiler#remove-modifiers).

For each file, one warning counts the skipped rules by reason. To see the single rules, run `filterlist-check validate --verbose` or use the CoreDNS debug log.

## Configuration

At least one of `allowlist_dir` and `denylist_dir` is required. All other directives are optional.

### Lists and policy

| Directive | Default | Description |
|---|---|---|
| `allowlist_dir DIR` | – | Directory with allowlist files |
| `denylist_dir DIR` | – | Directory with denylist files |
| `invert_allowlist` | not set | Use `\|\|domain^` instead of `@@\|\|domain^` in allowlist files |
| `deny_non_allowlisted on\|off` | `off` | Block every name that is not on the allowlist |
| `check_cname on\|off` | `on` | Also block names whose answer is an alias (CNAME) of a name on the denylist |
| `check_ip on\|off` | `off` | Also block names whose answer contains an IP address on the denylist |
| `disable_RFC_checks on\|off` | `off` | Do not check query names against RFC 1035 and IDNA rules |
| `strict_rfc_names on\|off` | `off` | Also block all names with underscores |

By default, the name check accepts one underscore at the start of a label, as in `_dmarc.example.com`.

> **Caution:** `strict_rfc_names on` applies to every domain. It breaks service discovery (DNS-SD), DMARC, DKIM, and SRV lookups. To block such names for one domain only, use a denylist rule such as `||_dns-sd._udp.home.arpa^`.

#### Aliases of blocked names

Some trackers hide behind a name of the visited site: `metrics.shop.example` is not on any list, but its CNAME record points to `shop.tracker.example`, which is. `filterlist` therefore checks the CNAME records of each answer and blocks the query if one of them points to a name on the denylist. `check_cname off` disables this.

- The query is sent to the next plugin first, so the upstream server sees it even if the answer is blocked.
- Names on the allowlist are never checked. If a CNAME target is on the allowlist, everything that it leads to is allowed as well, as if a client queried it directly.
- An `@@` rule for a name also applies to everything that the name leads to, but only against rules of the same denylist file.
- The upstream server must return the CNAME records. Some routers and VPN resolvers remove them, and the check then has no effect.

#### Denied IP addresses

Some lists also contain the IP addresses of advertising or malware servers, which stay the same when their operators register new names. With `check_ip on`, `filterlist` checks the addresses in each answer and blocks the query if one of them is on the denylist. This includes the address hints in `HTTPS` and `SVCB` records.

- One denied address is enough to block the whole answer.
- Many websites can share one address, and addresses change their owner. If a site no longer works, set `log_queries` to find the rule, and add the name or the address to the allowlist.
- Names on the allowlist are never checked. An `@@` rule for a name also applies to its addresses, but only against rules of the same denylist file.
- Programs that connect to an address without a DNS query are not affected.

### Blocked queries

| Directive | Default | Description |
|---|---|---|
| `action MODE` | `nxdomain` | `nxdomain`, `refuse`, or `nullip` |
| `nullip IPV4` | `0.0.0.0` | IPv4 sinkhole address for `action nullip` |
| `nullip6 IPV6` | `::` | IPv6 sinkhole address for `action nullip` |
| `ttl SECONDS` | `3600` | How long clients may cache `nxdomain` and `nullip` responses |

- `nxdomain` answers that the name does not exist.
- `refuse` rejects the query with REFUSED.
- `nullip` answers A, AAAA, HTTPS, and SVCB queries with the sinkhole addresses, and all other types with an empty answer (NODATA).

### Reload and limits

| Directive | Default | Description |
|---|---|---|
| `debounce DURATION` | `300ms` | Wait this long after a file change before reloading |
| `compile_timeout DURATION` | `30s` | Abort a compile that takes longer |
| `max_states N` | `200000` | Maximum number of DFA states per directory, `0` for no limit |
| `matcher_mode MODE` | `hybrid` | `hybrid` or `dfa` |
| `log_queries` | not set | Log the decision for each query; `debug` is a deprecated alias |

If a compile fails, the previous rules stay active. At startup, there are no previous rules, so nothing from that directory is applied.

`matcher_mode hybrid` keeps plain domains in a hash map and compiles only wildcard rules and regular expressions into DFAs (state machines). `matcher_mode dfa` compiles all rules into DFAs. With the bundled sample lists, this made lookups about a fifth faster, but compiling took about 5 s instead of 0.5 s. It is not suitable for very large lists: the three lists mentioned above need about 4 million states and almost 5 GB of memory.

## Query Flow

1. NOTIFY, UPDATE, and other messages that are not queries are passed on unfiltered.
2. Names on the allowlist are **forwarded**.
3. With `deny_non_allowlisted on`, all other names are **blocked**.
4. Names that violate RFC 1035 or IDNA rules are **blocked**, unless `disable_RFC_checks` is `on`.
5. Names on the denylist are **blocked**.
6. All other names are **forwarded**. The answer is **blocked** if a CNAME record in it points to a name on the denylist, unless `check_cname` is `off`, and with `check_ip on` also if it contains an IP address on the denylist.

"Forwarded" means that the next plugin in the chain handles the query.

## Logs and Metrics

### Compile summary

Each load writes a summary per directory to the log:

```text
watcher: compile summary label=denylist dir=/etc/coredns/denylist.d status=ready rules=514832 states=22255 failed_files=0 duration=478.051375ms
```

| `status` | Meaning |
|---|---|
| `ready` | All list files are loaded |
| `partial` | At least one list file could not be loaded; the rules of the others are active |
| `empty` | The directory contains no usable rules |
| `disabled` | The directory is not configured |
| `load_error`, `compile_error` | The load failed; the previous rules stay active |

### Metrics

All metrics have the prefix `coredns_filterlist_` and are served by the CoreDNS `prometheus` plugin.

| Metric | Type | Description |
|---|---|---|
| `queries_total` | Counter | Queries by `result` |
| `match_duration_seconds` | Histogram | Matching time per query by `result` (`forwarded` or `blocked`) |
| `allowlist_rules`, `denylist_rules` | Gauge | Number of active rules, including the exceptions in denylists |
| `allowlist_states`, `denylist_states` | Gauge | Number of DFA states, an indicator of memory use |
| `compile_errors_total` | Counter | Failed loads and compiles; does not include `status=partial` |
| `compile_duration_seconds` | Histogram | Compile times |
| `last_compile_duration_seconds` | Gauge | Duration of the last successful compile |
| `last_compile_timestamp_seconds` | Gauge | Time of the last successful compile |

Each query increases `queries_total` once, with one of these values for `result`:

| `result` | Meaning |
|---|---|
| `allowlisted` | Forwarded, because the name is on the allowlist |
| `forwarded` | Forwarded, because no rule matched |
| `blocked_denylist` | Blocked by the denylist |
| `blocked_cname` | Blocked, because the name is an alias of a name on the denylist |
| `blocked_ip` | Blocked, because the answer contains an IP address on the denylist |
| `blocked_rfc` | Blocked, because the name is invalid |
| `blocked_unlisted` | Blocked by `deny_non_allowlisted` |

Example queries:

```promql
# Share of blocked queries
sum(rate(coredns_filterlist_queries_total{result=~"blocked_.*"}[5m]))
/
sum(rate(coredns_filterlist_queries_total[5m]))

# Blocked queries by reason
sum by (result) (rate(coredns_filterlist_queries_total{result=~"blocked_.*"}[5m]))

# Failed reloads in the last hour
increase(coredns_filterlist_compile_errors_total[1h]) > 0
```

## Further Documentation

- [Corefile examples](docs/COREFILE_EXAMPLES.md)
- [Design](docs/DESIGN.md): architecture, matching, and resource limits
- [Contributing](docs/CONTRIBUTING.md): development setup, tests, and benchmarks
- [Security](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

BSD 3-Clause License. See [LICENSE](LICENSE).
