package facteur

import (
	"sort"
	"strings"
	"time"
)

// Wait is how many days of reports Facteur asks for before it calls a domain
// ready to tighten its policy. Not a standard: a sender that writes once a
// fortnight should have had the time to show up at least once.
const Wait = 14

// Summary is what a set of reports says, per domain.
type Summary struct {
	DMARC   []DomainMail
	TLS     []DomainTLS
	Skipped int // documents read twice (same reporter, same report id)
}

// DomainMail is the DMARC side of one domain.
type DomainMail struct {
	Domain    string
	Policy    string // p as last published
	Pct       string
	Reports   int
	Reporters []string
	Begin     time.Time
	End       time.Time
	Total     int
	Passed    int
	Senders   []Sender
}

// Sender is the mail of one origin, as the reports let it be named: the domain
// that signed it, or the one SPF vouched for, or nothing but its addresses.
type Sender struct {
	Label     string
	Kind      string // "dkim", "dkim-unaligned", "spf", "none"
	Count     int
	Passed    int
	IPs       []string
	Reporters []string
	Rejected  int // disposition reject
	Quarant   int // disposition quarantine
	Forwarded int // a reason the receiver gave: forwarded, mailing_list, local_policy
}

// DomainTLS is the TLS side of one domain.
type DomainTLS struct {
	Domain    string
	Types     []string // sts, tlsa, no-policy-found
	Modes     []string // the MTA-STS modes the senders applied
	Reports   int
	Reporters []string
	Begin     time.Time
	End       time.Time
	Success   int
	Failure   int
	Failures  []Failure
}

// Failure groups failed sessions by what went wrong and where.
type Failure struct {
	Type    string
	MX      string
	Count   int
	Senders []string
}

// Days is how many days the reports cover, rounded up.
func days(begin, end time.Time) int {
	if end.Before(begin) {
		return 0
	}
	d := end.Sub(begin).Hours() / 24
	n := int(d)
	if float64(n) < d {
		n++
	}
	return n
}

// Failed says whether any message failed DMARC or any TLS session failed.
func (s Summary) Failed() bool {
	for _, m := range s.DMARC {
		if m.Passed < m.Total {
			return true
		}
	}
	for _, t := range s.TLS {
		if t.Failure > 0 {
			return true
		}
	}
	return false
}

// Days covered by the DMARC reports of the domain.
func (m DomainMail) Days() int { return days(m.Begin, m.End) }

// Days covered by the TLS reports of the domain.
func (t DomainTLS) Days() int { return days(t.Begin, t.End) }

// Summarize folds reports into one summary per domain. A report sent twice
// (same reporter, same id: a forward, a resend) is counted once.
func Summarize(dmarcs []*DMARC, tlss []*TLSRPT) Summary {
	var s Summary
	seen := map[string]bool{}

	mail := map[string]*DomainMail{}
	senders := map[string]map[string]*Sender{}
	sets := map[string]map[string]bool{}
	add := func(set, v string) {
		if sets[set] == nil {
			sets[set] = map[string]bool{}
		}
		sets[set][v] = true
	}
	for _, d := range dmarcs {
		if seen["d|"+d.Org+"|"+d.ReportID] {
			s.Skipped++
			continue
		}
		seen["d|"+d.Org+"|"+d.ReportID] = true
		dom := strings.ToLower(d.Policy.Domain)
		m := mail[dom]
		if m == nil {
			m = &DomainMail{Domain: dom}
			mail[dom] = m
			senders[dom] = map[string]*Sender{}
		}
		begin, end := time.Unix(d.Begin, 0).UTC(), time.Unix(d.End, 0).UTC()
		if m.Begin.IsZero() || begin.Before(m.Begin) {
			m.Begin = begin
		}
		if end.After(m.End) {
			m.End = end
			m.Policy, m.Pct = d.Policy.P, d.Policy.Pct
		}
		m.Reports++
		add("mr|"+dom, d.Org)
		for _, r := range d.Records {
			label, kind := name(r)
			key := kind + "|" + label
			if kind == "none" {
				key += "|" + r.SourceIP
			}
			snd := senders[dom][key]
			if snd == nil {
				snd = &Sender{Label: label, Kind: kind}
				senders[dom][key] = snd
			}
			snd.Count += r.Count
			m.Total += r.Count
			if r.Passed() {
				snd.Passed += r.Count
				m.Passed += r.Count
			}
			switch strings.ToLower(r.Disposition) {
			case "reject":
				snd.Rejected += r.Count
			case "quarantine":
				snd.Quarant += r.Count
			}
			for _, why := range r.Reasons {
				switch strings.ToLower(why.Type) {
				case "forwarded", "mailing_list", "local_policy", "trusted_forwarder":
					snd.Forwarded += r.Count
				}
			}
			add("si|"+dom+"|"+key, r.SourceIP)
			add("sr|"+dom+"|"+key, d.Org)
		}
	}
	for dom, m := range mail {
		m.Reporters = keys(sets["mr|"+dom])
		for key, snd := range senders[dom] {
			snd.IPs = keys(sets["si|"+dom+"|"+key])
			snd.Reporters = keys(sets["sr|"+dom+"|"+key])
			m.Senders = append(m.Senders, *snd)
		}
		// Failures first, then the largest.
		sort.Slice(m.Senders, func(i, j int) bool {
			a, b := m.Senders[i], m.Senders[j]
			if (a.Passed < a.Count) != (b.Passed < b.Count) {
				return a.Passed < a.Count
			}
			if a.Count != b.Count {
				return a.Count > b.Count
			}
			return a.Label < b.Label
		})
		s.DMARC = append(s.DMARC, *m)
	}
	sort.Slice(s.DMARC, func(i, j int) bool { return s.DMARC[i].Domain < s.DMARC[j].Domain })

	tls := map[string]*DomainTLS{}
	fails := map[string]map[string]*Failure{}
	for _, t := range tlss {
		if seen["t|"+t.Org+"|"+t.ReportID] {
			s.Skipped++
			continue
		}
		seen["t|"+t.Org+"|"+t.ReportID] = true
		counted := map[string]bool{}
		for i, p := range t.Policies {
			dom := strings.ToLower(p.Policy.Domain)
			d := tls[dom]
			if d == nil {
				d = &DomainTLS{Domain: dom}
				tls[dom] = d
				fails[dom] = map[string]*Failure{}
			}
			if !counted[dom] {
				counted[dom] = true
				d.Reports++
				begin, end := t.Range.Start.UTC(), t.Range.End.UTC()
				if d.Begin.IsZero() || begin.Before(d.Begin) {
					d.Begin = begin
				}
				if end.After(d.End) {
					d.End = end
				}
			}
			add("tr|"+dom, t.Org)
			add("tt|"+dom, p.Policy.Type)
			if mode := t.Mode(i); mode != "" {
				add("tm|"+dom, mode)
			}
			d.Success += p.Summary.Success
			d.Failure += p.Summary.Failure
			for _, f := range p.Failures {
				key := f.ResultType + "|" + f.MX
				ff := fails[dom][key]
				if ff == nil {
					ff = &Failure{Type: f.ResultType, MX: f.MX}
					fails[dom][key] = ff
				}
				ff.Count += f.Count
				add("tf|"+dom+"|"+key, t.Org)
			}
		}
	}
	for dom, d := range tls {
		d.Reporters = keys(sets["tr|"+dom])
		d.Types = keys(sets["tt|"+dom])
		d.Modes = keys(sets["tm|"+dom])
		for key, f := range fails[dom] {
			f.Senders = keys(sets["tf|"+dom+"|"+key])
			d.Failures = append(d.Failures, *f)
		}
		sort.Slice(d.Failures, func(i, j int) bool {
			if d.Failures[i].Count != d.Failures[j].Count {
				return d.Failures[i].Count > d.Failures[j].Count
			}
			return d.Failures[i].Type+d.Failures[i].MX < d.Failures[j].Type+d.Failures[j].MX
		})
		s.TLS = append(s.TLS, *d)
	}
	sort.Slice(s.TLS, func(i, j int) bool { return s.TLS[i].Domain < s.TLS[j].Domain })
	return s
}

// name says who sent a row's messages, from what authenticated them: an
// aligned DKIM signature names the service that signed (domain and selector),
// which is the most useful thing a report says; failing that, an unaligned
// signature or the domain SPF vouched for; failing that, nothing.
func name(r Record) (label, kind string) {
	from := strings.ToLower(r.HeaderFrom)
	var unaligned string
	for _, d := range r.DKIMResults {
		if !strings.EqualFold(d.Result, "pass") {
			continue
		}
		dom := strings.ToLower(d.Domain)
		label := dom
		if d.Selector != "" {
			label += " (" + d.Selector + ")"
		}
		if aligned(dom, from) {
			return label, "dkim"
		}
		if unaligned == "" {
			unaligned = label
		}
	}
	if unaligned != "" {
		return unaligned, "dkim-unaligned"
	}
	for _, s := range r.SPFResults {
		if strings.EqualFold(s.Result, "pass") && s.Domain != "" {
			return strings.ToLower(s.Domain), "spf"
		}
	}
	return "", "none"
}

// aligned is relaxed alignment, the default: the same domain or one a
// subdomain of the other. Not the organisational domain of the public suffix
// list, which would need that list; the difference shows only across
// registrable domains, where this says "not aligned" and is right to.
func aligned(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
