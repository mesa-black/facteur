package facteur

import (
	"bufio"
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"strings"
	"unicode"
)

// Letter is what Facteur makes of one message received: the name it shows,
// the address behind it, what the receiving server found when it checked the
// address, and whether the name claims to be someone the address is not.
//
// The messages it is made for pass every check: a hacked account at a real
// company sends them, signed, from its real servers. What gives them away is
// that the name says "Ameli" and the domain says zoomcare.com, and that mail
// clients show the name in large and hide the domain.
type Letter struct {
	Name      string   `json:"name"`
	Address   string   `json:"address"`
	Domain    string   `json:"domain"`
	DMARC     string   `json:"dmarc"`     // pass, fail, none…; empty when the receiver said nothing
	Checker   string   `json:"checker"`   // the receiver that checked, from its Authentication-Results
	Brand     string   `json:"brand"`     // the brand the name claims; empty when none
	Disguised bool     `json:"disguised"` // the name spells it with look-alike letters: "lnfosAmeIi"
	Official  []string `json:"official"`  // the domains that brand writes from
	Alarms    []string `json:"alarms"`    // lookalike, brand, unauthenticated, dmarc, address
}

// Alarming says the message should be shown in red.
func (l Letter) Alarming() bool { return len(l.Alarms) > 0 }

// MaxHeaderSize caps what is read of a message: its headers, nothing more.
const MaxHeaderSize = 1 << 20

// ReadLetter reads the headers of a message (the whole source or the headers
// alone) and checks the sender against brands. The body is never read.
func ReadLetter(r io.Reader, brands []Brand) (Letter, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxHeaderSize))
	if err != nil {
		return Letter{}, err
	}
	// Mail hands headers over with the line ends it likes; the parser wants
	// CRLF or LF.
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	raw = bytes.ReplaceAll(raw, []byte("\r"), []byte("\n"))
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		raw = raw[:i+2]
	}
	msg, err := mail.ReadMessage(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return Letter{}, fmt.Errorf("not a message: %w", err)
	}
	from := msg.Header.Get("From")
	if from == "" {
		return Letter{}, errors.New("not a message: no From header")
	}

	var l Letter
	if addrs, err := mail.ParseAddressList(from); err == nil && len(addrs) > 0 {
		l.Name, l.Address = addrs[0].Name, addrs[0].Address
	} else {
		// A From header that does not parse is itself a sign; read what can be.
		dec := new(mime.WordDecoder)
		if d, err := dec.DecodeHeader(from); err == nil {
			from = d
		}
		l.Name = from
		if i, j := strings.LastIndex(from, "<"), strings.LastIndex(from, ">"); i >= 0 && j > i {
			l.Name, l.Address = strings.TrimSpace(from[:i]), from[i+1:j]
		}
	}
	if at := strings.LastIndex(l.Address, "@"); at >= 0 {
		l.Domain = strings.ToLower(strings.TrimSuffix(l.Address[at+1:], "."))
	}

	authDomain := ""
	l.DMARC, authDomain, l.Checker = dmarcResult(msg.Header["Authentication-Results"])

	// A name that holds an address other than the one it hides.
	for _, w := range strings.Fields(l.Name) {
		w = strings.Trim(w, "<>()[]\"'")
		if at := strings.LastIndex(w, "@"); at > 0 && !aligned(strings.ToLower(w[at+1:]), l.Domain) {
			l.Alarms = append(l.Alarms, "address")
			break
		}
	}
	if l.DMARC == "fail" {
		l.Alarms = append(l.Alarms, "dmarc")
	}
	if b, disguised, ok := claimed(l.Name, brands); ok {
		l.Brand, l.Official, l.Disguised = b.Name, b.Domains, disguised
		if disguised {
			// Nobody spells their own name with an l for an I.
			l.Alarms = append(l.Alarms, "lookalike")
		}
		switch {
		case !b.owns(l.Domain):
			l.Alarms = append(l.Alarms, "brand")
		case l.DMARC != "pass" || (authDomain != "" && !b.owns(authDomain)):
			// The right domain, but nobody vouched for it.
			l.Alarms = append(l.Alarms, "unauthenticated")
		}
	}
	return l, nil
}

// dmarcResult reads the DMARC verdict the receiving server wrote. Servers
// add their headers on top, so the first Authentication-Results is the
// receiver's; a sender can write some too, below. Only the headers from the
// first one's organisation are read (iCloud writes one per method, under
// dmarc.icloud.com, dkim-verifier.icloud.com…), and of those, the first
// DMARC result.
func dmarcResult(headers []string) (result, domain, checker string) {
	if len(headers) == 0 {
		return "", "", ""
	}
	first := authservID(headers[0])
	for _, h := range headers {
		if id := authservID(h); first != "" && id != "" && orgOf(id) != orgOf(first) {
			continue
		}
		for _, clause := range strings.Split(stripComments(h), ";") {
			f := strings.Fields(clause)
			if len(f) == 0 || !strings.HasPrefix(strings.ToLower(f[0]), "dmarc=") {
				continue
			}
			result = strings.ToLower(strings.TrimPrefix(strings.ToLower(f[0]), "dmarc="))
			for _, p := range f[1:] {
				if k, v, ok := strings.Cut(p, "="); ok && strings.EqualFold(k, "header.from") {
					domain = strings.ToLower(v)
				}
			}
			return result, domain, orgOf(first)
		}
	}
	return "", "", orgOf(first)
}

// authservID is the first word of an Authentication-Results header, when it
// names a server rather than a method.
func authservID(h string) string {
	id, _, _ := strings.Cut(stripComments(h), ";")
	id = strings.TrimSpace(id)
	if f := strings.Fields(id); len(f) > 0 {
		id = f[0]
	}
	if strings.Contains(id, "=") {
		return ""
	}
	return strings.ToLower(id)
}

// orgOf keeps the last two labels: icloud.com of dmarc.icloud.com. Without
// the public suffix list, which would need a download.
func orgOf(host string) string {
	labels := strings.Split(strings.Trim(host, "."), ".")
	if len(labels) > 2 {
		labels = labels[len(labels)-2:]
	}
	return strings.Join(labels, ".")
}

func stripComments(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Brand is a name senders borrow, and the domains it really writes from.
type Brand struct {
	Name     string     `json:"name"`
	Keywords [][]string `json:"-"` // each a run of words, folded
	Domains  []string   `json:"domains"`
}

func (b Brand) owns(domain string) bool {
	for _, d := range b.Domains {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	return false
}

//go:embed brands.txt
var builtinBrands string

// Brands is the list Facteur knows, followed by the lines of extra, in the
// same format: "Name: keyword, keyword | domain domain".
func Brands(extra string) ([]Brand, error) {
	var out []Brand
	for i, line := range strings.Split(builtinBrands+"\n"+extra, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, rest, ok1 := strings.Cut(line, ":")
		kw, doms, ok2 := strings.Cut(rest, "|")
		if !ok1 || !ok2 || len(strings.Fields(doms)) == 0 {
			return nil, fmt.Errorf("brands, line %d: want \"Name: keyword, keyword | domain domain\"", i+1)
		}
		b := Brand{Name: strings.TrimSpace(name), Domains: strings.Fields(strings.ToLower(doms))}
		for _, k := range strings.Split(kw, ",") {
			if words := fold(k); len(words) > 0 {
				b.Keywords = append(b.Keywords, words)
			}
		}
		out = append(out, b)
	}
	return out, nil
}

// claimed finds the brand a display name names: a keyword as whole words,
// "InfosAmeli" being two ("Infos", "Ameli"), or a keyword of several words
// glued together ("ASSURANCEMALADIE"). A single word glued inside another is
// not matched: "Pineapple" is not Apple. When the name matches only once
// look-alike letters are read alike ("lnfosAmeIi"), it is disguised.
func claimed(name string, brands []Brand) (b Brand, disguised, ok bool) {
	words := fold(name)
	look := skeletons(words)
	for _, b := range brands {
		for _, k := range b.Keywords {
			if names(words, k) {
				return b, false, true
			}
			if names(look, skeletons(k)) {
				return b, true, true
			}
		}
	}
	return Brand{}, false, false
}

func names(words, k []string) bool {
	return hasRun(words, k) || (len(k) > 1 && strings.Contains(strings.Join(words, ""), strings.Join(k, "")))
}

func hasRun(words, run []string) bool {
	for i := 0; i+len(run) <= len(words); i++ {
		match := true
		for j := range run {
			if words[i+j] != run[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// fold cuts a name into words, at spaces and punctuation and where a
// capital follows a small letter, lowered and without accents. A capital I
// starts no word: it may be an l in disguise ("AmeIi").
func fold(s string) []string {
	var words []string
	var cur []rune
	prev := rune(0)
	flush := func() {
		if len(cur) > 0 {
			words = append(words, string(cur))
			cur = nil
		}
	}
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '|':
			if unicode.IsUpper(r) && r != 'I' && unicode.IsLower(prev) {
				flush()
			}
			cur = append(cur, plain(unicode.ToLower(r)))
		default:
			flush()
		}
		prev = r
	}
	flush()
	return words
}

var accents = map[rune]rune{
	'à': 'a', 'â': 'a', 'ä': 'a', 'á': 'a', 'ç': 'c', 'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e',
	'î': 'i', 'ï': 'i', 'í': 'i', 'ô': 'o', 'ö': 'o', 'ó': 'o', 'ù': 'u', 'û': 'u', 'ü': 'u', 'ú': 'u',
	'ÿ': 'y', 'ñ': 'n',
}

func plain(r rune) rune {
	if p, ok := accents[r]; ok {
		return p
	}
	return r
}

// lookalikes are read as the letter they pass for: I, l, i, 1 and | as one,
// O and 0, and the Cyrillic and Greek letters that are drawn like Latin ones.
var lookalikes = map[rune]rune{
	'i': 'l', '1': 'l', '|': 'l', '0': 'o',
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'l', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ӏ': 'l',
	'α': 'a', 'ε': 'e', 'ι': 'l', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u',
}

// skeletons is what folded words look like: "ameii" and "ameli" both read
// "amell"; "rn" reads as m and "vv" as w.
func skeletons(words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		w = strings.NewReplacer("rn", "m", "vv", "w").Replace(w)
		out[i] = strings.Map(func(r rune) rune {
			if p, ok := lookalikes[r]; ok {
				return p
			}
			return r
		}, w)
	}
	return out
}

// LetterText writes what Facteur makes of a message, for a person.
func LetterText(w io.Writer, l Letter, lang string) {
	fr := lang == "fr"
	say := func(en, frs string) string {
		if fr {
			return frs
		}
		return en
	}
	fmt.Fprintf(w, "%s %s <%s>\n", say("From:", "De :"), l.Name, l.Address)
	switch l.DMARC {
	case "pass":
		fmt.Fprintf(w, "  %s\n", fmt.Sprintf(say("%s checked the domain %s: DMARC pass.", "%s a vérifié le domaine %s : DMARC pass."), or(l.Checker, "?"), l.Domain))
	case "":
		fmt.Fprintf(w, "  %s\n", fmt.Sprintf(say("Nobody checked the domain %s.", "Personne n'a vérifié le domaine %s."), l.Domain))
	default:
		fmt.Fprintf(w, "  %s\n", fmt.Sprintf(say("%s checked the domain %s: DMARC %s.", "%s a vérifié le domaine %s : DMARC %s."), or(l.Checker, "?"), l.Domain, l.DMARC))
	}
	for _, a := range l.Alarms {
		switch a {
		case "lookalike":
			fmt.Fprintf(w, "  ✗ %s\n", fmt.Sprintf(say("The name imitates %s with look-alike letters: %s.", "Le nom imite %s avec des lettres trompeuses : %s."), l.Brand, l.Name))
		case "brand":
			fmt.Fprintf(w, "  ✗ %s\n", fmt.Sprintf(say("Claims to be %s, but writes from %s. %s writes from %s.", "Se présente comme %s, mais écrit depuis %s. %s écrit depuis %s."), l.Brand, l.Domain, l.Brand, strings.Join(l.Official, ", ")))
		case "unauthenticated":
			fmt.Fprintf(w, "  ✗ %s\n", fmt.Sprintf(say("Claims to be %s from %s, but the domain was not authenticated.", "Se présente comme %s depuis %s, mais le domaine n'a pas été authentifié."), l.Brand, l.Domain))
		case "dmarc":
			fmt.Fprintf(w, "  ✗ %s\n", fmt.Sprintf(say("The address is forged: %s did not send this message.", "L'adresse est usurpée : %s n'a pas envoyé ce message."), l.Domain))
		case "address":
			fmt.Fprintf(w, "  ✗ %s\n", say("The name shows an address that is not the sender's.", "Le nom affiche une adresse qui n'est pas celle de l'expéditeur."))
		}
	}
	if !l.Alarming() {
		if l.Brand != "" {
			fmt.Fprintf(w, "  ✓ %s\n", fmt.Sprintf(say("%s, from one of its domains.", "%s, depuis l'un de ses domaines."), l.Brand))
		} else {
			fmt.Fprintf(w, "  ✓ %s\n", say("Claims no brand Facteur knows.", "Ne se réclame d'aucune marque connue de Facteur."))
		}
	}
}
