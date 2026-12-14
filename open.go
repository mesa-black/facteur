// Package facteur reads the reports that mail servers send about a domain:
// DMARC aggregate reports (RFC 7489) and SMTP TLS reports (RFC 8460). It says
// who sends mail in the domain's name, what failed, and whether the domain can
// tighten its policy: DMARC from quarantine to reject, MTA-STS from testing to
// enforce.
//
// It reads files and nothing else: no network, no mailbox, no DNS. A report
// names the IP addresses of every server that wrote in the domain's name;
// sending them to a third party to be read is the very thing this tool exists
// not to do.
package facteur

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// MaxReportSize caps what one report may decompress to. Reports arrive as
// attachments from anyone who can send mail; a few kilobytes of gzip can
// claim gigabytes, and a report that large is not a report.
const MaxReportSize = 64 << 20

// Document is one report as found on disk, decompressed.
type Document struct {
	Source string // the file, and the entry inside it for a zip
	Data   []byte
}

// Collect walks the given files and directories and returns every report they
// hold, decompressed: .xml, .json, their .gz, and .zip archives. Files of any
// other kind in a directory are skipped; a file named explicitly is read
// whatever its name, by its content.
func Collect(paths []string) ([]Document, []error) {
	var docs []Document
	var errs []error
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !info.IsDir() {
			d, err := readFile(p)
			docs = append(docs, d...)
			if err != nil {
				errs = append(errs, err)
			}
			continue
		}
		var files []string
		err = filepath.WalkDir(p, func(path string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.Type().IsRegular() && looksLikeReport(e.Name()) {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			errs = append(errs, err)
		}
		sort.Strings(files)
		for _, f := range files {
			d, err := readFile(f)
			docs = append(docs, d...)
			if err != nil {
				errs = append(errs, err)
			}
		}
	}
	return docs, errs
}

func looksLikeReport(name string) bool {
	n := strings.ToLower(name)
	for _, ext := range []string{".xml", ".json", ".xml.gz", ".json.gz", ".gz", ".zip"} {
		if strings.HasSuffix(n, ext) {
			return true
		}
	}
	return false
}

func readFile(path string) ([]Document, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := capped(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	switch {
	case bytes.HasPrefix(raw, []byte("PK\x03\x04")):
		return readZip(path, raw)
	case bytes.HasPrefix(raw, []byte{0x1f, 0x8b}):
		data, err := gunzip(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return []Document{{Source: path, Data: data}}, nil
	default:
		return []Document{{Source: path, Data: raw}}, nil
	}
}

func readZip(path string, raw []byte) ([]Document, error) {
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var docs []Document
	for _, e := range z.File {
		if e.FileInfo().IsDir() || !looksLikeReport(e.Name) {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return docs, fmt.Errorf("%s!%s: %w", path, e.Name, err)
		}
		data, err := capped(r)
		r.Close()
		if err != nil {
			return docs, fmt.Errorf("%s!%s: %w", path, e.Name, err)
		}
		if bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
			if data, err = gunzip(data); err != nil {
				return docs, fmt.Errorf("%s!%s: %w", path, e.Name, err)
			}
		}
		docs = append(docs, Document{Source: path + "!" + e.Name, Data: data})
	}
	return docs, nil
}

func gunzip(raw []byte) ([]byte, error) {
	g, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer g.Close()
	return capped(g)
}

var errTooLarge = errors.New("larger than a report can be: refused")

func capped(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxReportSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxReportSize {
		return nil, errTooLarge
	}
	return data, nil
}
