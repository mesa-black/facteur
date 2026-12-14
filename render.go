package facteur

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Text writes the summary for a person, in "en" or "fr": per domain, who sent
// what and whether it passed, then what the reports allow.
func Text(w io.Writer, s Summary, lang string) {
	t := words[lang]
	if t == nil {
		t = words["en"]
	}
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }

	if len(s.DMARC) == 0 && len(s.TLS) == 0 {
		p("%s\n", t["nothing"])
		return
	}
	for _, m := range s.DMARC {
		p("\nDMARC · %s · %s p=%s", m.Domain, t["published"], or(m.Policy, "?"))
		if m.Pct != "" && m.Pct != "100" {
			p(" pct=%s", m.Pct)
		}
		p("\n  %s\n", fmt.Sprintf(t["covers"], m.Reports, date(m.Begin, lang), date(m.End, lang), m.Days(), strings.Join(m.Reporters, ", ")))
		p("  %s\n\n", fmt.Sprintf(t["passed"], num(m.Total, lang), num(m.Passed, lang), percent(m.Passed, m.Total, lang)))
		for _, snd := range m.Senders {
			mark := "✓"
			if snd.Passed < snd.Count {
				mark = "✗"
			}
			label := snd.Label
			switch snd.Kind {
			case "dkim":
				label = "DKIM " + label
			case "dkim-unaligned":
				label = "DKIM " + label + " · " + t["unaligned"]
			case "spf":
				label = "SPF " + label + " · " + t["spfonly"]
			default:
				label = t["unauthenticated"]
			}
			p("  %s %7s  %s\n", mark, num(snd.Count, lang), label)
			detail := fmt.Sprintf(t["from"], plural(len(snd.IPs), t["address"], t["addresses"]), strings.Join(first(snd.IPs, 4), ", "))
			detail += " · " + strings.Join(snd.Reporters, ", ")
			p("             %s\n", detail)
			if snd.Passed < snd.Count {
				var what []string
				if snd.Rejected > 0 {
					what = append(what, fmt.Sprintf(t["rejected"], num(snd.Rejected, lang)))
				}
				if snd.Quarant > 0 {
					what = append(what, fmt.Sprintf(t["quarantined"], num(snd.Quarant, lang)))
				}
				if snd.Forwarded > 0 {
					what = append(what, fmt.Sprintf(t["forwarded"], num(snd.Forwarded, lang)))
				}
				if len(what) > 0 {
					p("             %s\n", strings.Join(what, " · "))
				}
			}
		}
		p("\n  → %s\n", mailVerdict(m, t, lang))
	}
	for _, d := range s.TLS {
		p("\nTLS-RPT · %s · %s", d.Domain, strings.Join(d.Types, ", "))
		if len(d.Modes) > 0 {
			p(" · %s %s", t["mode"], strings.Join(d.Modes, ", "))
		}
		p("\n  %s\n", fmt.Sprintf(t["covers"], d.Reports, date(d.Begin, lang), date(d.End, lang), d.Days(), strings.Join(d.Reporters, ", ")))
		p("  %s\n", fmt.Sprintf(t["sessions"], num(d.Success+d.Failure, lang), num(d.Failure, lang)))
		for _, f := range d.Failures {
			p("  ✗ %7s  %s · %s · %s\n", num(f.Count, lang), f.Type, or(f.MX, "?"), strings.Join(f.Senders, ", "))
		}
		p("\n  → %s\n", tlsVerdict(d, t))
	}
	if s.Skipped > 0 {
		p("\n%s\n", fmt.Sprintf(t["skipped"], s.Skipped))
	}
}

func mailVerdict(m DomainMail, t map[string]string, lang string) string {
	failed := m.Total - m.Passed
	switch {
	case strings.EqualFold(m.Policy, "reject"):
		if failed == 0 {
			return t["mail.reject.clean"]
		}
		return fmt.Sprintf(t["mail.reject.failed"], num(failed, lang))
	case m.Total == 0:
		return t["mail.empty"]
	case failed > 0:
		return fmt.Sprintf(t["mail.failed"], num(failed, lang))
	case m.Days() < Wait:
		return fmt.Sprintf(t["mail.wait"], m.Days(), Wait)
	default:
		return fmt.Sprintf(t["mail.ready"], m.Days())
	}
}

func tlsVerdict(d DomainTLS, t map[string]string) string {
	enforce := false
	for _, m := range d.Modes {
		if m == "enforce" {
			enforce = true
		}
	}
	switch {
	case enforce && d.Failure == 0:
		return t["tls.enforce.clean"]
	case enforce:
		return t["tls.enforce.failed"]
	case d.Failure > 0:
		return t["tls.failed"]
	case d.Days() < Wait:
		return fmt.Sprintf(t["tls.wait"], d.Days(), Wait)
	default:
		return fmt.Sprintf(t["tls.ready"], d.Days())
	}
}

func or(s, alt string) string {
	if s == "" {
		return alt
	}
	return s
}

func first(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return append(append([]string{}, s[:n]...), "…")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// num groups thousands the way the language does: 12 345 or 12,345.
func num(n int, lang string) string {
	s := strconv.Itoa(n)
	sep := ","
	if lang == "fr" {
		sep = " "
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + sep + s[i:]
	}
	return s
}

func percent(part, whole int, lang string) string {
	if whole == 0 {
		return "–"
	}
	v := float64(part) * 100 / float64(whole)
	s := strconv.FormatFloat(v, 'f', 1, 64)
	s = strings.TrimSuffix(s, ".0")
	if lang == "fr" {
		return strings.ReplaceAll(s, ".", ",") + " %"
	}
	return s + "%"
}

func date(d time.Time, lang string) string {
	if lang == "fr" {
		return d.Format("02/01/2006")
	}
	return d.Format("2006-01-02")
}

var words = map[string]map[string]string{
	"en": {
		"nothing":            "No report found: give it the attachments the reports came in (.xml, .json, .gz, .zip), or a folder of them.",
		"published":          "policy",
		"covers":             "%d report(s), %s to %s (%d day(s)), from %s",
		"passed":             "%s messages in the domain's name, %s passed DMARC (%s)",
		"unaligned":          "signed, but not by this domain",
		"spfonly":            "SPF only, no signature",
		"unauthenticated":    "Not authenticated: no signature, no SPF",
		"address":            "address",
		"addresses":          "addresses",
		"from":               "%s: %s",
		"rejected":           "%s refused",
		"quarantined":        "%s sent to spam",
		"forwarded":          "%s forwarded or via a list",
		"mode":               "mode",
		"sessions":           "%s sessions, %s failed",
		"skipped":            "%d report(s) seen twice, counted once.",
		"mail.empty":         "These reports count no message.",
		"mail.failed":        "%s message(s) failed. If those servers are yours, sign their mail with DKIM for this domain before going further; if they are not, it is forged mail, which p=reject refuses.",
		"mail.wait":          "Every message passed, over %d day(s). Wait for %d days of reports before p=reject: a sender that writes rarely may not have shown up yet.",
		"mail.ready":         "Every message passed, over %d days: nothing in these reports stands in the way of p=reject.",
		"mail.reject.clean":  "Already p=reject, and every message passed.",
		"mail.reject.failed": "Already p=reject: %s message(s) failed and were meant to be refused. Check they are not yours.",
		"tls.enforce.clean":  "Already enforce, and no session failed.",
		"tls.enforce.failed": "In enforce mode, the failed sessions above are mail that was not delivered.",
		"tls.failed":         "Sessions failed: in enforce mode, that mail would have been refused rather than delivered in clear. Fix them before enforce.",
		"tls.wait":           "No session failed, over %d day(s). Wait for %d days of reports before enforce.",
		"tls.ready":          "No session failed, over %d days: MTA-STS can go to enforce.",
	},
	"fr": {
		"nothing":            "Aucun rapport trouvé : donnez-lui les pièces jointes reçues (.xml, .json, .gz, .zip), ou un dossier qui les contient.",
		"published":          "politique",
		"covers":             "%d rapport(s), du %s au %s (%d jour(s)), de %s",
		"passed":             "%s messages au nom du domaine, %s passent DMARC (%s)",
		"unaligned":          "signé, mais pas par ce domaine",
		"spfonly":            "SPF seul, sans signature",
		"unauthenticated":    "Non authentifié : ni signature, ni SPF",
		"address":            "adresse",
		"addresses":          "adresses",
		"from":               "%s : %s",
		"rejected":           "%s refusés",
		"quarantined":        "%s mis en indésirables",
		"forwarded":          "%s transférés ou passés par une liste",
		"mode":               "mode",
		"sessions":           "%s sessions, %s en échec",
		"skipped":            "%d rapport(s) vu(s) deux fois, compté(s) une seule.",
		"mail.empty":         "Ces rapports ne comptent aucun message.",
		"mail.failed":        "%s message(s) en échec. Si ces serveurs sont les vôtres, faites-leur signer le courrier en DKIM pour ce domaine avant d'aller plus loin ; sinon, c'est du courrier usurpé, que p=reject refuse.",
		"mail.wait":          "Tous les messages passent, sur %d jour(s). Attendez %d jours de rapports avant p=reject : un expéditeur qui écrit rarement ne s'est peut-être pas encore montré.",
		"mail.ready":         "Tous les messages passent, sur %d jours : rien dans ces rapports n'empêche p=reject.",
		"mail.reject.clean":  "Déjà en p=reject, et tous les messages passent.",
		"mail.reject.failed": "Déjà en p=reject : %s message(s) en échec, censés être refusés. Vérifiez que ce ne sont pas les vôtres.",
		"tls.enforce.clean":  "Déjà en enforce, et aucune session en échec.",
		"tls.enforce.failed": "En mode enforce, les sessions en échec ci-dessus sont du courrier non livré.",
		"tls.failed":         "Des sessions ont échoué : en mode enforce, ce courrier aurait été refusé au lieu d'être livré en clair. Corrigez-les avant enforce.",
		"tls.wait":           "Aucune session en échec, sur %d jour(s). Attendez %d jours de rapports avant enforce.",
		"tls.ready":          "Aucune session en échec, sur %d jours : MTA-STS peut passer en enforce.",
	},
}
