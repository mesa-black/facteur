// Command facteur reads DMARC aggregate reports and SMTP TLS reports and says
// who sends mail in a domain's name, what failed, and whether the domain can
// tighten its policy.
//
//	facteur [--lang=fr|en] [--json] <file or folder>...
//	facteur sender [--lang=fr|en] [--json] [--brands=file] <message.eml | ->
//
// Files only: nothing is fetched, nothing is sent. Exit status 0 when every
// message and every session passed, 1 when something failed, 2 on a usage
// error or when nothing could be read.
//
// The sender command reads one message received, its headers only, and says
// whether its sender claims to be a brand it is not. Exit status 1 when it
// does: a mail rule colours the message.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"

	"github.com/mesa-black/facteur"
)

// Version is set at build time for a release.
var Version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "sender" {
		os.Exit(sender(os.Args[2:]))
	}
	lang := flag.String("lang", defaultLang(), "language of the summary: en or fr")
	asJSON := flag.Bool("json", false, "write the summary as JSON, for a machine")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "facteur %s — reads DMARC and SMTP TLS reports, offline.\n\n", Version)
		fmt.Fprintf(os.Stderr, "  facteur [--lang=fr|en] [--json] <file or folder>...\n")
		fmt.Fprintf(os.Stderr, "  facteur sender [--lang=fr|en] [--json] [--brands=file] <message.eml | ->\n\n")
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
		if h := hint(err, *lang); h != "" {
			fmt.Fprintf(os.Stderr, "  → %s\n", h)
		}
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

// sender reads one message, from a file or standard input, and says who
// really wrote it.
func sender(args []string) int {
	fs := flag.NewFlagSet("sender", flag.ExitOnError)
	lang := fs.String("lang", defaultLang(), "language: en or fr")
	asJSON := fs.Bool("json", false, "write the result as JSON")
	extra := fs.String("brands", "", "a file of more brands, one per line: Name: keyword, keyword | domain domain")
	fs.Parse(args)
	if fs.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "  facteur sender [--lang=fr|en] [--json] [--brands=file] <message.eml | ->\n")
		return 2
	}
	more := ""
	if *extra != "" {
		b, err := os.ReadFile(*extra)
		if err != nil {
			fmt.Fprintf(os.Stderr, "facteur: %v\n", err)
			return 2
		}
		more = string(b)
	}
	brands, err := facteur.Brands(more)
	if err != nil {
		fmt.Fprintf(os.Stderr, "facteur: %v\n", err)
		return 2
	}
	in := os.Stdin
	if fs.Arg(0) != "-" {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "facteur: %v\n", err)
			if h := hint(err, *lang); h != "" {
				fmt.Fprintf(os.Stderr, "  → %s\n", h)
			}
			return 2
		}
		defer f.Close()
		in = f
	}
	l, err := facteur.ReadLetter(in, brands)
	if err != nil {
		fmt.Fprintf(os.Stderr, "facteur: %v\n", err)
		return 2
	}
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		e.Encode(l)
	} else {
		facteur.LetterText(os.Stdout, l, *lang)
	}
	if l.Alarming() {
		return 1
	}
	return 0
}

// hint says what a file error usually means, for the two that puzzle people:
// a ~ that the shell did not expand (quotes), and macOS refusing a terminal
// the files that Mail saved (Privacy & Security). Empty for the others.
func hint(err error, lang string) string {
	var pe *fs.PathError
	if !errors.As(err, &pe) {
		return ""
	}
	fr := lang == "fr"
	switch {
	case errors.Is(err, fs.ErrNotExist) && strings.HasPrefix(pe.Path, "~"):
		if fr {
			return "le ~ n'a pas été remplacé par votre dossier : retirez les guillemets autour du chemin, ou écrivez \"$HOME/…\"."
		}
		return "the ~ was not replaced by your home folder: remove the quotes around the path, or write \"$HOME/…\"."
	case errors.Is(err, fs.ErrPermission) && runtime.GOOS == "darwin":
		if fr {
			return "macOS refuse ce fichier à votre terminal. Réglages Système › Confidentialité et sécurité › Fichiers et dossiers : autorisez-le, puis relancez-le ; ou copiez les rapports dans un dossier hors de Téléchargements, Documents et Bureau."
		}
		return "macOS denies this file to your terminal. System Settings › Privacy & Security › Files and Folders: allow it, then restart it; or copy the reports to a folder outside Downloads, Documents and Desktop."
	}
	return ""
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
