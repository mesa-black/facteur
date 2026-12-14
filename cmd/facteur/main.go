// Command facteur reads DMARC aggregate reports and SMTP TLS reports and says
// who sends mail in a domain's name, what failed, and whether the domain can
// tighten its policy.
//
//	facteur [--lang=fr|en] [--json] <file or folder>...
//
// Files only: nothing is fetched, nothing is sent. Exit status 0 when every
// message and every session passed, 1 when something failed, 2 on a usage
// error or when nothing could be read.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/mesa-black/facteur"
)

// Version is set at build time for a release.
var Version = "dev"

func main() {
	lang := flag.String("lang", defaultLang(), "language of the summary: en or fr")
	asJSON := flag.Bool("json", false, "write the summary as JSON, for a machine")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "facteur %s — reads DMARC and SMTP TLS reports, offline.\n\n", Version)
		fmt.Fprintf(os.Stderr, "  facteur [--lang=fr|en] [--json] <file or folder>...\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *version {
		fmt.Println(Version)
		return
	}
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	docs, errs := facteur.Collect(flag.Args())
	var dmarcs []*facteur.DMARC
	var tlss []*facteur.TLSRPT
	for _, d := range docs {
		m, t, err := facteur.Parse(d)
		switch {
		case err != nil:
			errs = append(errs, err)
		case m != nil:
			dmarcs = append(dmarcs, m)
		case t != nil:
			tlss = append(tlss, t)
		}
	}
	for _, err := range errs {
		fmt.Fprintf(os.Stderr, "facteur: %v\n", err)
	}
	if len(dmarcs) == 0 && len(tlss) == 0 {
		os.Exit(2)
	}

	s := facteur.Summarize(dmarcs, tlss)
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(s); err != nil {
			fmt.Fprintf(os.Stderr, "facteur: %v\n", err)
			os.Exit(2)
		}
	} else {
		facteur.Text(os.Stdout, s, *lang)
	}
	if s.Failed() {
		os.Exit(1)
	}
}

func defaultLang() string {
	for _, v := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if l := os.Getenv(v); l != "" {
			if strings.HasPrefix(l, "fr") {
				return "fr"
			}
			return "en"
		}
	}
	return "en"
}
