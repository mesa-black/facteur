package facteur

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func letter(t *testing.T, path string) Letter {
	t.Helper()
	brands, err := Brands("")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l, err := ReadLetter(f, brands)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// The message this exists for: signed, DMARC pass, from a real company's
// servers, under a name that is not theirs. The Authentication-Results the
// sender wrote lower down is not believed.
func TestBorrowedName(t *testing.T) {
	l := letter(t, "testdata/letters/fake-ameli.eml")
	if l.Name != "InfosAmeli" || l.Domain != "m.example.com" || l.DMARC != "pass" || l.Checker != "receiver.example" {
		t.Fatalf("read: %+v", l)
	}
	if l.Brand != "Ameli" || !slices.Equal(l.Alarms, []string{"brand"}) {
		t.Fatalf("want the Ameli alarm: %+v", l)
	}
	var b strings.Builder
	LetterText(&b, l, "fr")
	if !strings.Contains(b.String(), "Se présente comme Ameli, mais écrit depuis m.example.com") {
		t.Fatalf("text: %s", b.String())
	}
}

func TestRealSender(t *testing.T) {
	if l := letter(t, "testdata/letters/real-ameli.eml"); l.Brand != "Ameli" || l.Alarming() {
		t.Fatalf("the real one is not alarming: %+v", l)
	}
}

func TestForgedAddress(t *testing.T) {
	l := letter(t, "testdata/letters/forged.eml")
	if l.DMARC != "fail" || !slices.Contains(l.Alarms, "dmarc") || !slices.Contains(l.Alarms, "unauthenticated") {
		t.Fatalf("forged: %+v", l)
	}
}

func TestClaimed(t *testing.T) {
	brands, _ := Brands("")
	for name, want := range map[string]string{
		"InfosAmeli":               "Ameli",
		"Service ASSURANCEMALADIE": "Ameli",
		"Amélie Dupont":            "",
		"Camélia":                  "",
		"Pineapple Studio":         "",
		"La Poste — Suivi":         "La Poste",
		"Pôle Emploi":              "France Travail",
	} {
		b, disguised, _ := claimed(name, brands)
		if b.Name != want || disguised {
			t.Errorf("%q: got %q, want %q", name, b.Name, want)
		}
	}
	// What the fake Ameli of 16 December 2026 was really called: an l for
	// the I, an I for the l. Cyrillic а and о, rn for m.
	for name, want := range map[string]string{"lnfosAmeIi": "Ameli", "Аmazon": "Amazon", "Pаypаl": "PayPal", "Netfl1x": "Netflix", "Rnicrosoft": "Microsoft"} {
		b, disguised, _ := claimed(name, brands)
		if b.Name != want || disguised != (want != "") {
			t.Errorf("%q: got %q (disguised %v), want %q disguised", name, b.Name, disguised, want)
		}
	}
	if _, err := Brands("Broken line"); err == nil {
		t.Error("a line without domains should be refused")
	}
}
