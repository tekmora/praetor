package agenthook

import (
	"os"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// lineEnding is one way a checkout of a hook script ends its lines. The scripts are text=auto in
// .gitattributes, so a Windows checkout with core.autocrlf holds them with CRLF and any other with
// LF, and CPython runs both as the same program (#558): a check that reads a script must hold on
// either, on every host, not on the one the test happens to run on.
type lineEnding struct {
	name string
	crlf bool
}

// checkoutEndings are the two line endings of a checkout.
var checkoutEndings = []lineEnding{{name: "LF"}, {name: "CRLF", crlf: true}}

// spell spells LF text the way a checkout of this ending holds it.
func (e lineEnding) spell(lf string) []byte {
	return []byte(util.RestoreLineEndings(lf, e.crlf))
}

// eachEnding runs check once for each line ending of a checkout, as a subtest of its name.
func eachEnding(t *testing.T, check func(t *testing.T, ending lineEnding)) {
	t.Helper()
	for _, ending := range checkoutEndings {
		t.Run(ending.name, func(t *testing.T) { check(t, ending) })
	}
}

// pythonSource is a hook script as the one reader of every spelling check and mutant builder
// takes it: read once, its line endings brought to LF once (util.NormalizeLineEndingsStrict: a
// source of mixed endings, or with a lone carriage return, is no source to read), and everything
// built from that text. A mutant is made on the LF text and spelled in a checkout's ending
// afterwards (lineEnding.spell), never by adding a raw LF line to a text that may hold CRLF.
type pythonSource struct {
	path string
	lf   string
}

// parsePythonSource brings data (the bytes of the script at path) to LF text, once.
func parsePythonSource(t *testing.T, path string, data []byte) pythonSource {
	t.Helper()
	lf, _, err := util.NormalizeLineEndingsStrict(string(data))
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return pythonSource{path: path, lf: lf}
}

// readPythonSource reads the script at path (relative to the package, as os.ReadFile takes it)
// and holds both spellings of it, the LF and the CRLF checkout, to the same text: whichever the
// host checked out, a reader that normalises a line ending wrongly fails here.
func readPythonSource(t *testing.T, path string) pythonSource {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := parsePythonSource(t, path, data)
	for _, ending := range checkoutEndings {
		if again := parsePythonSource(t, path, ending.spell(source.lf)); again.lf != source.lf {
			t.Fatalf("%s: its %s checkout reads as another text", path, ending.name)
		}
	}
	return source
}

// mutant is the LF text with its first old replaced by replacement. A source that does not hold
// old fails the test: a mutant that changed nothing proves nothing.
func (s pythonSource) mutant(t *testing.T, old, replacement string) string {
	t.Helper()
	if !strings.Contains(s.lf, old) {
		t.Fatalf("%s: no %q to change", s.path, old)
	}
	return strings.Replace(s.lf, old, replacement, 1)
}

// appended is the LF text with one more module-level line at its end.
func (s pythonSource) appended(line string) string {
	return s.lf + "\n" + line + "\n"
}

// assignment reads the module-level `name = value` line of the script (pythonAssignment).
func (s pythonSource) assignment(name string) (string, error) {
	return pythonAssignment([]byte(s.lf), name)
}
