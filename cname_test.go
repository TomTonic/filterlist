package filterlist

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/TomTonic/filterlist/pkg/listparser"
	"github.com/TomTonic/filterlist/pkg/matcher"
	"github.com/TomTonic/filterlist/pkg/metrics"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
)

// aliasHandler answers every query with a CNAME chain through targets and an
// address for the last one, after an optional delay.
type aliasHandler struct {
	targets []string
	delay   time.Duration
	sent    *dns.Msg
}

func (h *aliasHandler) Name() string { return "alias" }

func (h *aliasHandler) ServeDNS(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	time.Sleep(h.delay)
	m := new(dns.Msg)
	m.SetReply(r)
	owner := r.Question[0].Name
	for _, target := range h.targets {
		m.Answer = append(m.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
			Target: target,
		})
		owner = target
	}
	m.Answer = append(m.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.IPv4(192, 0, 2, 1),
	})
	h.sent = m
	// Plugins such as rewrite change the query after filterlist has seen it.
	r.Question[0].Name = "changed.example."
	return dns.RcodeSuccess, w.WriteMsg(m)
}

// compileLists compiles the lines of several denylist files as the watcher does.
func compileLists(t *testing.T, lists ...[]string) *matcher.Matcher {
	t.Helper()
	var rules []listparser.Rule
	for i, lines := range lists {
		for _, line := range lines {
			rule, err := listparser.ParseLine(line)
			if err != nil {
				t.Fatalf("ParseLine(%q) error: %v", line, err)
			}
			rule.List = string(rune('a' + i))
			rules = append(rules, rule)
		}
	}
	m, err := matcher.CompileRules(rules, matcher.CompileOptions{Exceptions: true})
	if err != nil {
		t.Fatalf("CompileRules error: %v", err)
	}
	return m
}

// TestServeDNSChecksCNAMETargets verifies that users are protected from trackers
// that hide behind a name of the visited site, while names that they or the list
// authors allow stay reachable.
//
// This test covers the check of upstream answers in the plugin handler.
//
// It sends a query for metrics.shop.example, whose answer is an alias, and
// asserts whether the client gets the original answer or NXDOMAIN for the queried
// name, together with the recorded query result.
func TestServeDNSChecksCNAMETargets(t *testing.T) {
	tracker := []string{"shop.tracker.example."}
	tests := []struct {
		name    string
		off     bool
		targets []string
		deny    [][]string
		allow   []string
		want    string
	}{
		{name: "blocks alias of denied name", targets: tracker, deny: [][]string{{"||tracker.example^"}}, want: metrics.ResultBlockedCNAME},
		{name: "blocks denied name later in the chain", targets: []string{"a.cdn.example.", "Shop.Tracker.Example."}, deny: [][]string{{"||tracker.example^"}}, want: metrics.ResultBlockedCNAME},
		{name: "blocks alias matched by wildcard", targets: tracker, deny: [][]string{{"||shop.track*.example^"}}, want: metrics.ResultBlockedCNAME},
		{name: "forwards alias of other name", targets: []string{"a.cdn.example."}, deny: [][]string{{"||tracker.example^"}}, want: metrics.ResultForwarded},
		{name: "forwards answer without alias", deny: [][]string{{"||tracker.example^"}}, want: metrics.ResultForwarded},
		{name: "forwards alias when switched off", off: true, targets: tracker, deny: [][]string{{"||tracker.example^"}}, want: metrics.ResultForwarded},
		{name: "forwards alias of allowlisted name", targets: tracker, deny: [][]string{{"||tracker.example^"}}, allow: []string{"shop.tracker.example"}, want: metrics.ResultForwarded},
		{name: "blocks other denied name behind allowlisted one", targets: []string{"shop.tracker.example.", "x.ads.example."}, deny: [][]string{{"||tracker.example^", "||ads.example^"}}, allow: []string{"shop.tracker.example"}, want: metrics.ResultBlockedCNAME},
		{name: "forwards allowlisted query name", targets: tracker, deny: [][]string{{"||tracker.example^"}}, allow: []string{"metrics.shop.example"}, want: metrics.ResultAllowlisted},
		{name: "forwards name excepted by the same list", targets: tracker, deny: [][]string{{"||tracker.example^", "@@||metrics.shop.example^"}}, want: metrics.ResultForwarded},
		{name: "blocks name excepted by another list", targets: tracker, deny: [][]string{{"||tracker.example^"}, {"||x.example^", "@@||metrics.shop.example^"}}, want: metrics.ResultBlockedCNAME},
		{name: "forwards target excepted by the same list", targets: tracker, deny: [][]string{{"||tracker.example^", "@@||shop.tracker.example^"}}, want: metrics.ResultForwarded},
		{name: "blocks important rule despite exception", targets: tracker, deny: [][]string{{"||tracker.example^$important", "@@||metrics.shop.example^"}}, want: metrics.ResultBlockedCNAME},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := &aliasHandler{targets: tt.targets}
			reg := metrics.NewRegistryWith(prometheus.NewRegistry())
			rf := &Plugin{Next: next, metrics: reg, Config: Config{
				Action: ActionConfig{Mode: "nxdomain"}, CheckCNAME: !tt.off, LogQueries: true,
			}}
			rf.SetDenylist(compileLists(t, tt.deny...))
			if tt.allow != nil {
				rf.SetAllowlist(buildMatcher(t, tt.allow))
			}

			w := newMockWriter()
			code, err := rf.ServeDNS(context.Background(), w, makeQuery("metrics.shop.example", dns.TypeA))
			if err != nil {
				t.Fatalf("ServeDNS error: %v", err)
			}

			if tt.want == metrics.ResultBlockedCNAME {
				if code != dns.RcodeNameError || w.msg.Rcode != dns.RcodeNameError || len(w.msg.Answer) != 0 {
					t.Errorf("got rcode %d and answer %v, want NXDOMAIN without answer", code, w.msg)
				}
				if got := w.msg.Question[0].Name; got != "metrics.shop.example." {
					t.Errorf("question = %q, want the queried name", got)
				}
				if len(next.sent.Answer) != len(tt.targets)+1 {
					t.Errorf("the upstream answer was modified: %v", next.sent)
				}
			} else if code != dns.RcodeSuccess || w.msg != next.sent {
				t.Errorf("got rcode %d and %v, want the upstream answer", code, w.msg)
			}

			total := 0.0
			for _, result := range []string{
				metrics.ResultAllowlisted, metrics.ResultForwarded, metrics.ResultBlockedDenylist, metrics.ResultBlockedCNAME,
			} {
				total += getCounterValue(t, reg.Queries.WithLabelValues(result))
			}
			if got := getCounterValue(t, reg.Queries.WithLabelValues(tt.want)); got != 1 || total != 1 {
				t.Errorf("queries{result=%s} = %v of %v, want 1 of 1", tt.want, got, total)
			}
		})
	}
}

// TestServeDNSCNAMECheckUsesAction verifies that clients get the same kind of
// answer for an alias of a blocked name as for the blocked name itself.
//
// This test covers the blocked answers of the CNAME check in the plugin handler.
//
// It asserts that action nullip answers with the sinkhole address, owned by the
// queried name.
func TestServeDNSCNAMECheckUsesAction(t *testing.T) {
	rf := &Plugin{
		Next:   &aliasHandler{targets: []string{"shop.tracker.example."}},
		Config: Config{Action: ActionConfig{Mode: "nullip", NullIPv4: net.IPv4(192, 0, 2, 99)}, CheckCNAME: true},
	}
	rf.SetDenylist(compileLists(t, []string{"||tracker.example^"}))

	w := newMockWriter()
	if _, err := rf.ServeDNS(context.Background(), w, makeQuery("metrics.shop.example", dns.TypeA)); err != nil {
		t.Fatalf("ServeDNS error: %v", err)
	}
	if len(w.msg.Answer) != 1 {
		t.Fatalf("answer = %v, want one sinkhole record", w.msg.Answer)
	}
	a, ok := w.msg.Answer[0].(*dns.A)
	if !ok || !a.A.Equal(net.IPv4(192, 0, 2, 99)) || a.Hdr.Name != "metrics.shop.example." {
		t.Errorf("answer = %v, want the sinkhole address for the queried name", w.msg.Answer[0])
	}
}

// TestServeDNSCNAMECheckLeavesZoneTransfersAlone verifies that operators can
// transfer zones that contain aliases of blocked names.
//
// This test covers the exclusion of AXFR and IXFR from the CNAME check.
//
// It asserts that the answer passes unchanged for both query types.
func TestServeDNSCNAMECheckLeavesZoneTransfersAlone(t *testing.T) {
	for _, qtype := range []uint16{dns.TypeAXFR, dns.TypeIXFR} {
		t.Run(dns.TypeToString[qtype], func(t *testing.T) {
			next := &aliasHandler{targets: []string{"shop.tracker.example."}}
			rf := &Plugin{Next: next, Config: Config{CheckCNAME: true}}
			rf.SetDenylist(compileLists(t, []string{"||tracker.example^"}))
			w := newMockWriter()
			if _, err := rf.ServeDNS(context.Background(), w, makeQuery("shop.example", qtype)); err != nil {
				t.Fatalf("ServeDNS error: %v", err)
			}
			if w.msg != next.sent {
				t.Errorf("got %v, want the unchanged answer", w.msg)
			}
		})
	}
}

// TestServeDNSCNAMECheckExcludesUpstreamTime verifies that operators can still
// judge the speed of the filter from its metrics when the CNAME check is on.
//
// This test covers the latency metric of the plugin handler.
//
// It lets the upstream take 200 ms and asserts that the recorded matching time is
// much shorter.
func TestServeDNSCNAMECheckExcludesUpstreamTime(t *testing.T) {
	promReg := prometheus.NewRegistry()
	rf := &Plugin{
		Next:    &aliasHandler{targets: []string{"a.cdn.example."}, delay: 200 * time.Millisecond},
		metrics: metrics.NewRegistryWith(promReg),
		Config:  Config{CheckCNAME: true},
	}
	rf.SetDenylist(compileLists(t, []string{"||tracker.example^"}))
	if _, err := rf.ServeDNS(context.Background(), newMockWriter(), makeQuery("metrics.shop.example", dns.TypeA)); err != nil {
		t.Fatalf("ServeDNS error: %v", err)
	}

	families, err := promReg.Gather()
	if err != nil {
		t.Fatalf("Gather error: %v", err)
	}
	count, sum := uint64(0), 0.0
	for _, family := range families {
		if family.GetName() == "coredns_filterlist_match_duration_seconds" {
			for _, m := range family.GetMetric() {
				count += m.GetHistogram().GetSampleCount()
				sum += m.GetHistogram().GetSampleSum()
			}
		}
	}
	if count != 1 || sum >= 0.1 {
		t.Errorf("recorded %d samples with %v s in total, want one well below the 0.2 s of the upstream", count, sum)
	}
}
