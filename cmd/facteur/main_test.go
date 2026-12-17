package main

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"testing"
)

// The two file errors that puzzle people get a sentence; the others none.
func TestHint(t *testing.T) {
	_, err := os.Stat("~/Downloads/report.xml.gz")
	if h := hint(err, "fr"); !strings.Contains(h, "guillemets") {
		t.Errorf("a quoted ~: %q", h)
	}
	denied := &fs.PathError{Op: "open", Path: "/Users/x/Downloads/r.xml.gz", Err: fs.ErrPermission}
	if h := hint(denied, "en"); (runtime.GOOS == "darwin") != strings.Contains(h, "Privacy & Security") {
		t.Errorf("macOS refusal: %q", h)
	}
	if h := hint(errors.New("not a report"), "fr"); h != "" {
		t.Errorf("an unrelated error got a hint: %q", h)
	}
}
