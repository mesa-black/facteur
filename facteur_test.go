package facteur

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, paths ...string) Summary {
	t.Helper()
	docs, errs := Collect(paths)
	if len(errs) > 0 {
		t.Fatalf("collect: %v", errs)
	}
	var ds []*DMARC
	var ts []*TLSRPT
	for _, d := range docs {
		m, r, err := Parse(d)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if m != nil {
			ds = append(ds, m)
		}
		if r != nil {
			ts = append(ts, r)
		}
	}
	return Summarize(ds, ts)
}

// A folder holding a gzip, a plain XML and a zip: every report read, the
// report sent twice counted once.
func TestFolder(t *testing.T) {
	s := load(t, "testdata")
	if s.Skipped != 1 {
		t.Errorf("skipped %d, want the resent report counted once", s.Skipped)
	}
	if len(s.DMARC) != 1 || len(s.TLS) != 1 {
		t.Fatalf("got %d DMARC and %d TLS domains, want 1 and 1", len(s.DMARC), len(s.TLS))
	}
	m := s.DMARC[0]
	if m.Domain != "example.org" || m.Total != 43 || m.Passed != 40 || m.Policy != "quarantine" {
		t.Errorf("DMARC summary %+v", m)
	}
	// The failure comes first, then the signed mail, named by its signature.
	if m.Senders[0].Kind != "none" || m.Senders[0].Quarant != 3 {
		t.Errorf("first sender %+v, want the unauthenticated one, quarantined", m.Senders[0])
	}
	if m.Senders[1].Label != "example.org (mailer1)" || m.Senders[1].Kind != "dkim" {
		t.Errorf("second sender %+v, want the aligned DKIM signature", m.Senders[1])
	}
	d := s.TLS[0]
	if d.Success != 120 || d.Failure != 2 || len(d.Modes) != 1 || d.Modes[0] != "testing" {
		t.Errorf("TLS summary %+v", d)
	}
	if d.Failures[0].Type != "certificate-expired" || d.Failures[0].Count != 2 {
		t.Errorf("TLS failure %+v", d.Failures[0])
	}
	if !s.Failed() {
		t.Error("failures present, Failed() says none")
	}
}

func TestTextSaysWhatToDo(t *testing.T) {
	s := load(t, "testdata")
	for lang, want := range map[string][]string{
		"en": {"3 message(s) failed", "Fix them before enforce", "Not authenticated"},
		"fr": {"3 message(s) en échec", "Corrigez-les avant enforce", "Non authentifié"},
	} {
		var b bytes.Buffer
		Text(&b, s, lang)
		for _, w := range want {
			if !strings.Contains(b.String(), w) {
				t.Errorf("%s: %q missing from\n%s", lang, w, b.String())
			}
		}
	}
}

// Clean reports over enough days say the policy can tighten; over too few,
// they say to wait.
func TestVerdicts(t *testing.T) {
	m := DomainMail{Policy: "quarantine", Total: 10, Passed: 10}
	m.End = m.Begin.AddDate(0, 0, 3)
	if v := mailVerdict(m, words["en"], "en"); !strings.Contains(v, "Wait for 14 days") {
		t.Errorf("3 days: %s", v)
	}
	m.End = m.Begin.AddDate(0, 0, 15)
	if v := mailVerdict(m, words["en"], "en"); !strings.Contains(v, "p=reject") || strings.Contains(v, "Wait") {
		t.Errorf("15 days: %s", v)
	}
	d := DomainTLS{Modes: []string{"testing"}, Success: 50}
	d.End = d.Begin.AddDate(0, 0, 20)
	if v := tlsVerdict(d, words["en"]); !strings.Contains(v, "can go to enforce") {
		t.Errorf("TLS 20 clean days: %s", v)
	}
}

// A small file that claims to decompress past the cap is refused, not read.
func TestBombRefused(t *testing.T) {
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	zero := make([]byte, 1<<20)
	for i := 0; i < (MaxReportSize>>20)+1; i++ {
		g.Write(zero)
	}
	g.Close()
	p := filepath.Join(t.TempDir(), "bomb.xml.gz")
	if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errs := Collect([]string{p}); len(errs) == 0 || !strings.Contains(errs[0].Error(), "refused") {
		t.Errorf("bomb not refused: %v", errs)
	}
}

// An external entity is neither fetched nor expanded: the document parses or
// fails, and nothing of the entity reaches the summary.
func TestExternalEntityIgnored(t *testing.T) {
	doc := Document{Source: "xxe", Data: []byte(`<?xml version="1.0"?>
<!DOCTYPE feedback [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<feedback><report_metadata><org_name>&x;</org_name><report_id>1</report_id></report_metadata>
<policy_published><domain>example.org</domain></policy_published></feedback>`)}
	m, _, err := Parse(doc)
	if err == nil && strings.Contains(m.Org, "root") {
		t.Fatal("the entity was expanded")
	}
}

func TestNotAReport(t *testing.T) {
	for _, data := range []string{"hello", `{"a":1}`, `<html></html>`} {
		if _, _, err := Parse(Document{Source: "x", Data: []byte(data)}); err == nil {
			t.Errorf("%q accepted as a report", data)
		}
	}
}
