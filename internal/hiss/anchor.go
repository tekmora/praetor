package hiss

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
)

// A finding's line shifts whenever unrelated lines above it change, so a debt baseline keyed
// by line reported an unchanged function as a new infraction once anything was inserted above
// it (#29). The scan therefore gives every finding an anchor, the part of its identity that
// survives a shift, and the baseline keys an entry by rule, file, anchor and the finding's
// rank among the findings sharing all three (baseline.AssignFingerprints).
//
// The anchor is the smallest stable thing the scanner knows about the finding's place:
//
//   - "fn:<name>" for a finding at or inside a function its language scanner located. Go
//     qualifies a method with its receiver type and Python with its class.
//   - "text:<hash>" for a finding no located function holds: a statement at file level, a
//     systemd directive, an Ansible task key. The hash is of the finding's line with its
//     whitespace removed, so re-indenting the line or changing its line ending keeps it.
//   - "file" for a finding whose line the file does not hold.
//
// Renaming the function, or editing the anchored line of a text anchor, changes the anchor
// and so the entry: the ratchet reads the finding as new until the baseline is re-recorded.
const (
	anchorFunction = "fn:"
	anchorText     = "text:"
	anchorFile     = "file"

	// textAnchorHexLen is how much of the line's SHA-256 a text anchor keeps. Two lines of one
	// file and rule that collide only share their ordinals, which stays deterministic.
	textAnchorHexLen = 12
	// maxNotedFunctions bounds the functions one file's scan notes (HISS-02). A finding in a
	// function past the bound is anchored by its Symbol or its line text instead.
	maxNotedFunctions = 1 << 16
)

// FunctionSpan is one named function or method a language scanner located in a source file,
// with 1-based inclusive start and end line numbers.
type FunctionSpan struct {
	Name  string
	Start int
	End   int
}

// funcSpan is one named function a language scanner located in the file it is reading: the
// lines its definition spans, both included.
type funcSpan struct {
	name       string
	start, end int
}

// ErrScanDeclined is wrapped by ExtractFileFunctions for a file that its language scanner declined: in a script, minified output or
// braces the scanner cannot balance; in a shell script, another interpreter, a NUL byte or a structure it does not follow; a workflow
// that cannot be parsed. Nothing is known of the functions of such a file, which is not the same as a file that holds none.
var ErrScanDeclined = errors.New("hiss: the language scanner declined the file")

// ExtractFileFunctions returns the function and method spans recorded for rel by the HISS
// language scanners without running a second parser. It returns a parse error when rel is a
// Go source file that cannot be parsed, an error that wraps ErrScanDeclined when the scanner
// of rel declines the file, and (nil, nil) for a file that holds no function: an empty one,
// one that no scanner reads and one without a declaration the scanner finds.
func ExtractFileFunctions(rel string, data []byte) ([]FunctionSpan, error) {
	if len(data) == 0 {
		return nil, nil
	}
	ext := strings.ToLower(filepath.Ext(rel))
	if ext == ".go" {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, rel, data, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", rel, err)
		}
		return exportFunctionSpans(extractGoFunctions(fset, file)), nil
	}
	functions, read := scannedFunctions(sourceFile{rel: rel, data: data}, ext)
	if !read {
		return nil, fmt.Errorf("scan %s: %w", rel, ErrScanDeclined)
	}
	return exportFunctionSpans(functions), nil
}

// scannedFunctions runs the scanner of src, whose lower-cased extension is ext, and returns the functions it noted. It reports false
// for a file the scanner declined. A file that no scanner reads holds none.
func scannedFunctions(src sourceFile, ext string) ([]funcSpan, bool) {
	rep := newScanReport(MaxInfractionsCap)
	opts := (ScanOptions{}).withDefaults()
	idx := scannerIndex(ext)
	if idx < 0 {
		idx = claimingScanner(src, ext)
	}
	if idx >= 0 {
		read := languageScanners[idx].scan(src, rep, opts)
		return rep.functions, read
	}
	if ext == ".java" || ext == ".kt" || ext == ".kts" || ext == ".swift" {
		scanNativeLines(src.lfLines(), src.rel, rep, opts)
	}
	return rep.functions, true
}

// exportFunctionSpans converts internal funcSpan records into exported FunctionSpan values.
func exportFunctionSpans(spans []funcSpan) []FunctionSpan {
	if len(spans) == 0 {
		return nil
	}
	out := make([]FunctionSpan, len(spans))
	for i := 0; i < len(spans); i++ {
		out[i] = FunctionSpan{
			Name:  spans[i].name,
			Start: spans[i].start,
			End:   spans[i].end,
		}
	}
	return out
}

// appendFunction adds a function a scanner located to those of the file being read, within
// maxNotedFunctions. A function without a name anchors nothing.
func appendFunction(functions []funcSpan, name string, start, end int) []funcSpan {
	if name == "" || len(functions) >= maxNotedFunctions {
		return functions
	}
	return append(functions, funcSpan{name: name, start: start, end: end})
}

// noteFunction records a function the scanner located in the file it is reading, so the
// findings on its lines are anchored to it once the file is read.
func noteFunction(rep *ScanReport, name string, start, end int) {
	rep.functions = appendFunction(rep.functions, name, start, end)
}

// adoptFunctions moves the functions a scanner noted in a per-file report into r, for the
// scanners that collect a file's findings apart before recording them.
func (r *ScanReport) adoptFunctions(file *ScanReport) {
	for i := 0; i < len(file.functions); i++ {
		noteFunction(r, file.functions[i].name, file.functions[i].start, file.functions[i].end)
	}
}

// anchorViolations anchors the findings one file's scan recorded, with the functions that
// scan noted and the file's own lines. The lines are split only for a file with findings.
func anchorViolations(violations []InvariantViolation, functions []funcSpan, src sourceFile) {
	if len(violations) == 0 {
		return
	}
	lines := src.lines()
	for i := 0; i < len(violations); i++ {
		violations[i].Anchor = findingAnchor(functions, lines, violations[i].LineNumber, violations[i].Symbol)
	}
}

// anchorBySymbol anchors the findings no file scan anchored, those a package pass records
// once every file is read, to the function each one names. A finding that names none keeps
// no anchor, and the baseline keys it by its line.
func anchorBySymbol(violations []InvariantViolation) {
	for i := 0; i < len(violations); i++ {
		if violations[i].Anchor == "" && violations[i].Symbol != "" {
			violations[i].Anchor = anchorFunction + violations[i].Symbol
		}
	}
}

// findingAnchor is the anchor of a finding at the 1-based line of a file whose scan located
// functions and whose physical lines are lines: the function holding it, else its line's text.
// symbol is the function the finding itself names, if any.
func findingAnchor(functions []funcSpan, lines []string, line int, symbol string) string {
	if name := enclosingFunction(functions, line, symbol); name != "" {
		return anchorFunction + name
	}
	return lineAnchor(lines, line)
}

// enclosingFunction names the function a finding at line belongs to: the innermost noted
// function holding the line. A finding that names its function in symbol belongs to the
// innermost function of that name there, and to symbol itself when the scanner noted none, so
// a function opened on the line its enclosing function starts on never takes the finding.
func enclosingFunction(functions []funcSpan, line int, symbol string) string {
	found := -1
	for i := 0; i < len(functions); i++ {
		f := functions[i]
		if line < f.start || line > f.end || !f.named(symbol) {
			continue
		}
		if found < 0 || f.start > functions[found].start ||
			(f.start == functions[found].start && f.end < functions[found].end) {
			found = i
		}
	}
	if found < 0 {
		return symbol
	}
	return functions[found].name
}

// named reports whether a finding that names symbol can mean this function: symbol is empty,
// the function's name, or that name without its receiver type or class.
func (f funcSpan) named(symbol string) bool {
	return symbol == "" || f.name == symbol || f.name[strings.LastIndexByte(f.name, '.')+1:] == symbol
}

// qualifiedName joins an owner, a Go receiver type or a Python class, and a function name.
func qualifiedName(owner, name string) string {
	if owner == "" || name == "" {
		return name
	}
	return owner + "." + name
}

// lineAnchor is the text anchor of the 1-based line, or the file anchor when the file holds
// no such line.
func lineAnchor(lines []string, line int) string {
	if line < 1 || line > len(lines) {
		return anchorFile
	}
	sum := sha256.Sum256([]byte(strings.Join(strings.Fields(lines[line-1]), "")))
	return anchorText + hex.EncodeToString(sum[:])[:textAnchorHexLen]
}

// extractGoFunctions locates functions and methods in a parsed Go file using
// the same extraction logic that the HISS Go scanner uses.
func extractGoFunctions(fset *token.FileSet, file *ast.File) []funcSpan {
	if file == nil || fset == nil {
		return nil
	}
	var functions []funcSpan
	for i := 0; i < len(file.Decls) && i < maxNotedFunctions; i++ {
		fn, ok := file.Decls[i].(*ast.FuncDecl)
		if !ok || fn.Name == nil {
			continue
		}
		owner := ""
		if fn.Recv != nil && len(fn.Recv.List) > 0 {
			owner, _ = ReceiverTypeName(fn.Recv.List[0].Type)
		}
		functions = appendFunction(functions, qualifiedName(owner, fn.Name.Name), fset.Position(fn.Pos()).Line, fset.Position(fn.End()).Line)
	}
	return functions
}

// AnchorGoSource returns the findingAnchor result for a finding at line in Go source data.
func AnchorGoSource(data []byte, line int) string {
	if len(data) == 0 {
		return anchorFile
	}
	lines := strings.Split(string(data), "\n")
	if line < 1 || line > len(lines) {
		return anchorFile
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", data, parser.SkipObjectResolution)
	if err != nil {
		return lineAnchor(lines, line)
	}
	functions := extractGoFunctions(fset, file)
	return findingAnchor(functions, lines, line, "")
}
