package filterlist

import (
	"context"
	"time"

	"github.com/TomTonic/filterlist/pkg/metrics"
	"github.com/coredns/coredns/plugin"
	"github.com/miekg/dns"
)

// cnameChecker is a response writer that blocks an answer if one of its CNAME
// records points to a name on the denylist. Trackers use such records to hide
// behind a name of the visited site.
type cnameChecker struct {
	dns.ResponseWriter
	plugin   *Plugin
	query    *dns.Msg // the query as received, for the blocked answer
	name     string   // normalized query name
	denylist listState

	blocked   bool
	rcode     int // of the blocked answer
	checkTime time.Duration
}

// WriteMsg passes res on to the client, or sends the configured blocked answer
// instead if a CNAME target in res is denied.
//
// The res parameter is the answer of a later plugin. It is not changed, because
// that plugin may still use it, for example as a cache entry. WriteMsg returns
// the error of the underlying writer.
func (c *cnameChecker) WriteMsg(res *dns.Msg) error {
	started := time.Now()
	target, ruleIDs := c.deniedTarget(res)
	c.checkTime += time.Since(started)
	if target == "" {
		return c.ResponseWriter.WriteMsg(res)
	}

	c.blocked = true
	if c.plugin.Config.LogQueries {
		c.plugin.logDebugMatch("denylist", c.name+" cname="+target, ruleIDs, c.denylist.sources, c.denylist.patterns)
	}
	question := c.query.Question[0]
	var err error
	c.rcode, err = c.plugin.respondBlocked(c.ResponseWriter, c.query, question.Name, question.Qtype)
	return err
}

// deniedTarget returns the first CNAME target in res that the denylist blocks,
// with the matching rules, or an empty name. Targets on the allowlist are exempt.
func (c *cnameChecker) deniedTarget(res *dns.Msg) (target string, ruleIDs []uint32) {
	for _, rr := range res.Answer {
		cname, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		target := normalizeName(cname.Target)
		denied, ids := c.denylist.matcher.MatchTarget(target, c.name)
		if !denied {
			continue
		}
		if al := c.plugin.loadAllowlist(); al.matcher != nil {
			if allowed, _ := al.matcher.Match(target); allowed {
				continue
			}
		}
		return target, ids
	}
	return "", nil
}

// forwardWithCNAMECheck passes the query on like the end of ServeDNS, but checks
// the CNAME targets of the answer. The outcome is known only afterwards; the
// recorded matching time excludes the time that later plugins take.
func (rf *Plugin) forwardWithCNAMECheck(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, name string, dl listState, start time.Time) (int, error) {
	// Later plugins may change r, so keep what the blocked answer is built from.
	query := *r
	query.Question = []dns.Question{r.Question[0]}

	checker := &cnameChecker{ResponseWriter: w, plugin: rf, query: &query, name: name, denylist: dl}
	matchTime := time.Since(start)
	rcode, err := plugin.NextOrFailure(rf.Name(), rf.Next, ctx, checker, r)
	matchTime += checker.checkTime

	if checker.blocked {
		rf.recordOutcomeTime(metrics.ResultBlockedCNAME, matchTime)
		return checker.rcode, err
	}
	rf.recordOutcomeTime(metrics.ResultForwarded, matchTime)
	if rf.Config.LogQueries {
		log.Infof("no match name=%s", name)
	}
	return rcode, err
}
