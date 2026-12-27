package filterlist

import (
	"context"
	"net"
	"net/netip"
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
			if ruleIDs, denied := c.deniedTarget(target); denied {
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
			if ruleIDs, denied := c.deniedAddr(addr.Unmap(), rr.Header().Name); denied {
				return finding{metrics.ResultBlockedIP, "ip=" + addr.Unmap().String(), ruleIDs}, true
			}
		}
	}
	return finding{}, false
}

// deniedTarget reports whether the denylist blocks a CNAME target, with the
// matching rules. Targets on the allowlist are exempt.
func (c *answerChecker) deniedTarget(target string) (ruleIDs []uint32, denied bool) {
	denied, ruleIDs = c.denylist.matcher.MatchTarget(target, c.name)
	if denied {
		if allowed, _ := c.plugin.loadAllowlist().matcher.Match(target); allowed {
			return nil, false
		}
	}
	return ruleIDs, denied
}

// deniedAddr reports whether the denylist blocks an address, with the matching
// rules. Addresses on the allowlist are exempt, and so are those of a name on the
// allowlist, which owner can be at the end of a CNAME chain.
func (c *answerChecker) deniedAddr(addr netip.Addr, owner string) (ruleIDs []uint32, denied bool) {
	// Most addresses match no rule, so look at the names only if one does.
	if denied, _ = c.denylist.matcher.MatchAddr(addr); !denied {
		return nil, false
	}
	owner = normalizeName(owner)
	denied, ruleIDs = c.denylist.matcher.MatchAddr(addr, c.name, owner)
	if denied {
		allowlist := c.plugin.loadAllowlist().matcher
		if allowed, _ := allowlist.MatchAddr(addr); allowed {
			return nil, false
		}
		if allowed, _ := allowlist.Match(owner); allowed {
			return nil, false
		}
	}
	return ruleIDs, denied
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
