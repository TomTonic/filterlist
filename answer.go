package filterlist

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/TomTonic/filterlist/pkg/metrics"
	"github.com/coredns/coredns/plugin"
	"github.com/miekg/dns"
)

// answerChecker is a response writer that blocks an answer if it leads to a name
// or IP address on the denylist. Trackers use CNAME records to hide behind a name
// of the visited site, and often keep their servers when they change their names.
type answerChecker struct {
	dns.ResponseWriter
	plugin   *Plugin
	query    *dns.Msg // the query as received, for the blocked answer
	name     string   // normalized query name
	denylist listState

	result    string // set if the answer was blocked
	rcode     int    // returned for the blocked answer
	checkTime time.Duration
}

// finding is a denied name or address in an answer.
type finding struct {
	result  string // value for the metrics
	detail  string // the name or address, for the log
	ruleIDs []uint32
}

// WriteMsg passes res on to the client, or sends the configured blocked answer
// instead if a CNAME target or an address in res is denied.
//
// The res parameter is the answer of a later plugin. It is not changed, because
// that plugin may still use it, for example as a cache entry. WriteMsg returns
// the error of the underlying writer.
func (c *answerChecker) WriteMsg(res *dns.Msg) error {
	started := time.Now()
	found, denied := c.check(res)
	c.checkTime += time.Since(started)
	if !denied {
		return c.ResponseWriter.WriteMsg(res)
	}

	c.result = found.result
	if c.plugin.Config.LogQueries {
		c.plugin.logDebugMatch("denylist", c.name+" "+found.detail, found.ruleIDs, c.denylist.sources, c.denylist.patterns)
	}
	question := c.query.Question[0]
	var err error
	c.rcode, err = c.plugin.respondBlocked(c.ResponseWriter, c.query, question.Name, question.Qtype)
	return err
}

// check returns the first denied name or address in the answer section of res.
func (c *answerChecker) check(res *dns.Msg) (found finding, denied bool) {
	for _, rr := range res.Answer {
		if cname, ok := rr.(*dns.CNAME); ok {
			if !c.plugin.Config.CheckCNAME {
				continue
			}
			target := normalizeName(cname.Target)
			if ruleIDs, denied := c.deniedTarget(target, res.Answer); denied {
				return finding{metrics.ResultBlockedCNAME, "cname=" + target, ruleIDs}, true
			}
			continue
		}
		if !c.plugin.Config.CheckIP {
			continue
		}
		for _, ip := range addressesOf(rr) {
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			if ruleIDs, denied := c.deniedAddr(addr.Unmap(), rr.Header().Name, res.Answer); denied {
				return finding{metrics.ResultBlockedIP, "ip=" + addr.Unmap().String(), ruleIDs}, true
			}
		}
	}
	return finding{}, false
}

// deniedTarget reports whether the denylist blocks a CNAME target, with the
// matching rules.
func (c *answerChecker) deniedTarget(target string, answer []dns.RR) (ruleIDs []uint32, denied bool) {
	// Most targets match no rule, so look at the path only if one does.
	if denied, _ = c.denylist.matcher.Match(target); !denied {
		return nil, false
	}
	path := c.pathTo(target, answer)
	denied, ruleIDs = c.denylist.matcher.MatchTarget(target, path...)
	return ruleIDs, denied && !c.anyAllowed(path)
}

// deniedAddr reports whether the denylist blocks an address, with the matching
// rules. The owner parameter is the name of the address record, which can be at the
// end of a CNAME chain. Addresses on the allowlist are exempt.
func (c *answerChecker) deniedAddr(addr netip.Addr, owner string, answer []dns.RR) (ruleIDs []uint32, denied bool) {
	if denied, _ = c.denylist.matcher.MatchAddr(addr); !denied {
		return nil, false
	}
	path := c.pathTo(normalizeName(owner), answer)
	denied, ruleIDs = c.denylist.matcher.MatchAddr(addr, path...)
	if !denied || c.anyAllowed(path) {
		return nil, false
	}
	allowed, _ := c.plugin.loadAllowlist().matcher.MatchAddr(addr)
	return ruleIDs, !allowed
}

// pathTo returns name and all names that lead to it by the CNAME records in answer,
// including the queried name. An exception for any of them must also apply to what
// follows, as it does if a client queries that name directly.
func (c *answerChecker) pathTo(name string, answer []dns.RR) []string {
	path := []string{name}
	for i := 0; i < len(path); i++ { // path grows in the loop
		for _, rr := range answer {
			cname, ok := rr.(*dns.CNAME)
			if !ok || normalizeName(cname.Target) != path[i] {
				continue
			}
			if owner := normalizeName(cname.Hdr.Name); !slices.Contains(path, owner) {
				path = append(path, owner)
			}
		}
	}
	// Plugins such as rewrite can disconnect the records from the queried name.
	if !slices.Contains(path, c.name) {
		path = append(path, c.name)
	}
	return path
}

// anyAllowed reports whether one of the names is on the allowlist.
func (c *answerChecker) anyAllowed(names []string) bool {
	allowlist := c.plugin.loadAllowlist().matcher
	return slices.ContainsFunc(names, func(name string) bool {
		allowed, _ := allowlist.Match(name)
		return allowed
	})
}

// addressesOf returns the IP addresses that a client may connect to because of rr.
// Besides A and AAAA records, HTTPS and SVCB records can contain addresses.
func addressesOf(rr dns.RR) []net.IP {
	var params []dns.SVCBKeyValue
	switch rr := rr.(type) {
	case *dns.A:
		return []net.IP{rr.A}
	case *dns.AAAA:
		return []net.IP{rr.AAAA}
	case *dns.HTTPS:
		params = rr.Value
	case *dns.SVCB:
		params = rr.Value
	}
	var ips []net.IP
	for _, param := range params {
		switch hint := param.(type) {
		case *dns.SVCBIPv4Hint:
			ips = append(ips, hint.Hint...)
		case *dns.SVCBIPv6Hint:
			ips = append(ips, hint.Hint...)
		}
	}
	return ips
}

// forwardWithAnswerCheck passes the query on like the end of ServeDNS, but checks
// the answer. The outcome is known only afterwards; the recorded matching time
// excludes the time that later plugins take.
func (rf *Plugin) forwardWithAnswerCheck(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, name string, dl listState, start time.Time) (int, error) {
	// Later plugins may change r, so keep what the blocked answer is built from.
	query := *r
	query.Question = []dns.Question{r.Question[0]}

	checker := &answerChecker{ResponseWriter: w, plugin: rf, query: &query, name: name, denylist: dl}
	matchTime := time.Since(start)
	rcode, err := plugin.NextOrFailure(rf.Name(), rf.Next, ctx, checker, r)
	matchTime += checker.checkTime

	if checker.result != "" {
		rf.recordOutcomeTime(checker.result, matchTime)
		return checker.rcode, err
	}
	rf.recordOutcomeTime(metrics.ResultForwarded, matchTime)
	if rf.Config.LogQueries {
		log.Infof("no match name=%s", name)
	}
	return rcode, err
}
