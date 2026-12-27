# Corefile Examples

These examples cover the most common `filterlist` deployment patterns. At least one of `allowlist_dir` or `denylist_dir` must be configured. If both are present, the allowlist is evaluated first and takes precedence over the denylist.

## Basic Setup — NXDOMAIN for blocked domains

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/allowlist.d
        denylist_dir /etc/coredns/denylist.d
        action nxdomain
    }
    forward . 8.8.8.8
}
```

Use this when you want blocked domains to resolve as NXDOMAIN while allowing explicitly allowlisted names to pass through.

## Observability with Prometheus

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

This exposes the `coredns_filterlist_*` metrics on the CoreDNS Prometheus endpoint.

## Null IP Response

Returns `0.0.0.0` for A queries and `::` for AAAA queries on blocked domains.

```txt
. {
    filterlist {
        denylist_dir /etc/coredns/denylist.d
        action nullip
        nullip 0.0.0.0
        nullip6 ::
        ttl 300
    }
    forward . 8.8.8.8 8.8.4.4
}
```

Blocked `HTTPS` and `SVCB` queries get a synthetic record whose address hints
point to the same sinkhole addresses. All other query types get an empty
NOERROR answer (NODATA).

## REFUSE Response

```txt
. {
    filterlist {
        denylist_dir /etc/coredns/denylist.d
        action refuse
    }
    forward . 1.1.1.1
}
```

Use this when blocked queries should be rejected explicitly rather than answered with synthetic data.

## Allowlist Precedence

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/allowlist.d
        denylist_dir /etc/coredns/denylist.d
        action refuse
    }
    forward . 1.1.1.1
}
```

If the same domain matches both lists, the allowlist match wins and the query is forwarded.

## Custom Compile Limits

For very large filter lists, increase compile limits:

```txt
. {
    filterlist {
        denylist_dir /etc/coredns/denylist.d
        action nxdomain
        max_states 500000
        compile_timeout 60s
        debounce 1s
    }
    forward . 8.8.8.8
}
```

## Fully Compiled DFA Mode

Use `matcher_mode dfa` when you want the lowest request-path lookup cost and
can afford slower startup and reload compiles.

```txt
. {
    filterlist {
        denylist_dir /etc/coredns/denylist.d
        action nxdomain
        matcher_mode dfa
        max_states 500000
        compile_timeout 60s
    }
    forward . 8.8.8.8
}
```

With the bundled sample lists, lookups are about a fifth faster than in the
default `hybrid` mode, but compiling takes about 5 s instead of 0.5 s (Apple M1
Pro). `TestSequenceMapVsDFA` in `realworld_lookup_perf_test.go` runs this
comparison.

In this mode, every rule counts towards `max_states`, so large lists need a much
higher limit and much more memory. The AdGuard DNS filter, oisd, and StevenBlack
lists together (about 515,000 rules) compile to about 4 million states and need
about 4.7 GB of memory; `hybrid` mode needs about 23,000 states and 150 MB for
the same lists. Check your own lists with
`filterlist-check validate --matcher-mode dfa` first.

## Allowlist Only Mode

With only an allowlist, nothing is blocked by a list; all other domains are forwarded normally.

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/allowlist.d
    }
    forward . 8.8.8.8
}
```

The block action still applies to names that fail the RFC / IDNA check, which is on by default. To block everything that is not on the allowlist, see [Deny by Default](#deny-by-default--block-non-allowlisted-names).

## Query Logging

Enable per-query log output to trace which rule matched a query:

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/allowlist.d
        denylist_dir /etc/coredns/denylist.d
        action nxdomain
        log_queries
    }
    forward . 8.8.8.8
}
```

With `log_queries` enabled, every DNS query produces a log line at `[INFO]` level showing the matching list, the queried domain, the source file and line, and the original rule pattern. Example output:

```
[INFO] plugin/filterlist: denylist match name=ads.example.com rule=deny.txt:3 (ads.example.com)
[INFO] plugin/filterlist: allowlist match name=safe.example.com rule=allow.txt:1 (safe.example.com)
[INFO] plugin/filterlist: no match name=clean.example.com
```

Offline list validation is available with the CLI tool:

```bash
./build/filterlist-check validate --list /etc/coredns/denylist.d
```

## Inverted Allowlist Syntax

By default, allowlist files use the `@@` exception prefix from AdGuard syntax (`@@||safe.example.com^`). Enable `invert_allowlist` to use the simpler `||domain^` syntax instead:

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/allowlist.d
        denylist_dir /etc/coredns/denylist.d
        action nxdomain
        invert_allowlist
    }
    forward . 8.8.8.8
}
```

With `invert_allowlist`, allowlist files contain plain blocking-style rules like `||safe.example.com^` and those are compiled into the allowlist matcher. Without it, only `@@`-prefixed rules are used as allowlist entries.

Denylist directories are unaffected by this flag — their `@@` rules are exceptions to the blocking rules of the same file, so downloaded AdGuard and EasyList files work without conversion.

## RFC / IDNA Name Validation (default: on)

By default the plugin blocks queries whose names violate RFC 1035 LDH syntax or
the IDNA Lookup profile (RFCs 5890–5894). This precheck runs inside the
denylist phase, after `deny_non_allowlisted` and before the denylist matcher.

RFC 8553 underscored labels are accepted by default, so DNS-SD service
discovery names (RFC 6763, e.g. `lb._dns-sd._udp.example.com`) as well as
`_dmarc`, `_domainkey`, and SRV `_service._proto` names resolve normally
without tripping the check.

For environments that intentionally serve other non-standard names, or that
want the strictest possible validation, two switches are available:

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/allowlist.d
        denylist_dir /etc/coredns/denylist.d
        action nxdomain
        disable_RFC_checks on   # skip the precheck entirely
    }
    forward . 8.8.8.8
}
```

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/allowlist.d
        denylist_dir /etc/coredns/denylist.d
        action nxdomain
        strict_rfc_names on     # keep the precheck, but reject underscored labels
    }
    forward . 8.8.8.8
}
```

> **Caution — `strict_rfc_names on` is a global switch.** It blocks *all*
> underscored labels across every zone. Concretely, this prevents:
>
> - **DNS-SD** device and service discovery (RFC 6763) — e.g.
>   `lb._dns-sd._udp.local`, `_printer._tcp.local`
> - **DMARC** lookups — `_dmarc.example.com`
> - **DKIM** key lookups — `selector1._domainkey.example.com`
> - **SRV records** — `_ldap._tcp.example.com`, `_sip._tls.example.com`
> - Any other RFC 8553 underscored name
>
> If you only want to block underscored names for a **specific domain or
> network** (e.g. a particular bad actor's zone), add explicit denylist rules
> instead of using this switch:
>
> ```
> # denylist file — block DNS-SD enumeration for home.arpa only
> ||_dns-sd._udp.home.arpa^
> ```
>
> That way global DNS-SD and DMARC/DKIM resolution stays intact.

Leave `disable_RFC_checks` unset (or set it to `off`) to keep the check active,
and leave `strict_rfc_names` unset (or `off`) to keep accepting DNS-SD names.

## Aliases of Blocked Names (default: blocked)

By default, the plugin also blocks names that are not on the denylist themselves,
but whose CNAME record points to a name that is. This stops trackers that hide
behind a name of the visited site. To check only the queried name, use
`check_cname off`:

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/allowlist.d
        denylist_dir /etc/coredns/denylist.d
        check_cname off
    }
    cache
    forward . 8.8.8.8
}
```

If only one site does not work, keep the check, set `log_queries` to find the
alias, and add the queried name or the CNAME target to the allowlist:

```text
denylist match name=metrics.shop.example cname=shop.tracker.example rule=ads.txt:42 (tracker.example)
```

## Block Names by Their IP Address

Enable `check_ip on` to block every name that resolves to an IP address on the
denylist. The addresses can come from a downloaded list or a file of your own:

```txt
! /etc/coredns/denylist.d/addresses.txt
||192.0.2.1^
||2001:db8::1^
/^198\.51\.100\.\d{1,3}$/
```

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/allowlist.d
        denylist_dir /etc/coredns/denylist.d
        check_ip on
    }
    cache
    forward . 8.8.8.8
}
```

If a site no longer works, set `log_queries` to find the rule, and add the
queried name or the address to the allowlist:

```text
denylist match name=shop.example ip=192.0.2.1 rule=addresses.txt:2 (192.0.2.1)
```

## Deny by Default — Block Non-Allowlisted Names

Enable `deny_non_allowlisted on` to block every query that is not explicitly
matched by the allowlist. This gives a deny-by-default posture: only domains
that appear in the allowlist files will resolve; everything else is blocked
before the denylist matcher is consulted.

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/trusted.d
        action nxdomain
        deny_non_allowlisted on
    }
    forward . 8.8.8.8
}
```

Combined with RFC name validation (both on by default), the full hardened
configuration looks like this:

```txt
. {
    filterlist {
        allowlist_dir /etc/coredns/trusted.d
        action nxdomain
        deny_non_allowlisted on
        # disable_RFC_checks defaults to off, so RFC checks are active
    }
    forward . 8.8.8.8
}
```
