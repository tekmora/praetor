// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// The guard of the class "a marker looked for in the text of a command error": that text leaves out the middle of
// a long standard error, so a reader of it misses what stands there (util.FailureText holds all of it). The walk
// reads every non-test Go file and reports each function where the text of an error reaches a match: a strings,
// bytes, slices or regexp match, a comparison with a string literal, or a string parameter of a function of the
// same package that matches it. It cannot type the error, so every such place is reported; errorTextReaders names
// the reviewed ones. It does not follow a text into another package or through fmt.Sprint.
package util_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// maxReaderScanFiles bounds the Go files the walk reads, and maxTaintPasses the passes that follow a text through
// assignments and helpers (HISS-02).
const (
	maxReaderScanFiles = 5000
	maxTaintPasses     = 6
)

// errorTextReaders are the reviewed places that match on the text of an error, by slash path and function, each
// with why the cut in the text of a command error cannot hide what it looks for.
var errorTextReaders = map[string]string{
	"internal/adopt/context_verify.go:prefixVerifyFailures":          "splits a joined error's text from its wrapper, both cut the same way; looks for nothing a command wrote",
	"internal/adopt/context_write.go:earlierPersonaModelTierRemedy":  "a refusal of the context compiler (ErrPersonaModelTier), which names its file; no command",
	"internal/agenthook/stop_reviews.go:stopReviewLeafFailure":       "looks for the retry suffix this package appends, at the end of the text, which a cut keeps",
	"internal/agenthook/stop_reviews_retry.go:classify":              "a forge read error, which quotes the start of gh's standard error through util.BodyPreview, not through TruncateOutput; this entry leaves that bound as it was",
	"internal/compiler/caveman_gate.go:sanitizeControlError":         "asks whether the text holds control characters to escape; looks for no marker",
	"internal/dogfood/public_snapshot.go:addFile":                    "the refusal of the file digest of this package (\"exceeds\"); no command",
	"internal/forge/job_timeout_audit.go:jobsReadError":              "looks for this package's own wrapper prefix, at the start of the text, which a cut keeps",
	"internal/gating/dependency_folders.go:isSymlinkPermissionError": "the error of os.Symlink on Windows; no command",
	"internal/gating/node.go:formatAuditAdvisoriesError":             "the prefix of this package's own audit parser; no command",
	"internal/gating/node.go:isNodeAuditFindingsExit":                "the capture-cap note and the exit status, which stand in the cause before the standard error and are never cut",
	"internal/gating/scope.go:waitRaceAdmission":                     "the refusal of the admission waiter; no command",
	"internal/gating/test_prepare.go:formatTestPrepareFailure":       "the exit status, which stands in the cause before the standard error; without one the text is compared with itself",
	"internal/hisscoverage/verify.go:Error":                          "escapes control characters of the text; looks for no marker",
}

// textMatchers are the functions of strings, bytes and slices that answer from the content of a text.
var textMatchers = map[string]bool{
	"Contains": true, "ContainsAny": true, "ContainsRune": true, "ContainsFunc": true, "HasPrefix": true,
	"HasSuffix": true, "Index": true, "IndexAny": true, "IndexByte": true, "IndexRune": true, "IndexFunc": true,
	"LastIndex": true, "LastIndexAny": true, "LastIndexByte": true, "Count": true, "Cut": true, "CutPrefix": true,
	"CutSuffix": true, "EqualFold": true,
}

// patternMatchers are the matching methods of a regexp, whatever its name.
var patternMatchers = map[string]bool{
	"Match": true, "MatchString": true, "FindString": true, "FindStringIndex": true, "FindStringSubmatch": true,
	"FindAllString": true, "FindStringSubmatchIndex": true, "FindAllStringSubmatch": true,
}

// textTaint follows a text through one function: the names that hold it, and whether x.Error() is a source of it.
type textTaint struct {
	names      map[string]bool
	errorCalls bool
}

// carries reports whether expr holds the followed text.
func (t textTaint) carries(expr ast.Expr) bool {
	found := false
	fields := map[*ast.Ident]bool{}
	ast.Inspect(expr, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok {
			fields[selector.Sel] = true
		}
		if holdsNoText(node) {
			return false
		}
		ident, named := node.(*ast.Ident)
		found = found || t.isErrorCall(node) || named && !fields[ident] && t.names[ident.Name]
		return !found
	})
	return found
}

// holdsNoText reports whether nothing below node is a followed text: a length, a new error, a function literal.
func holdsNoText(node ast.Node) bool {
	switch value := node.(type) {
	case *ast.FuncLit:
		return true
	case *ast.CallExpr:
		callee := calleeName(value.Fun)
		return callee == "len" || callee == "fmt.Errorf" || callee == "errors.New"
	}
	return false
}

// isErrorCall reports whether node is x.Error() and such a call is a source of the followed text.
func (t textTaint) isErrorCall(node ast.Node) bool {
	call, ok := node.(*ast.CallExpr)
	if !ok || !t.errorCalls || len(call.Args) != 0 {
		return false
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	return ok && selector.Sel.Name == "Error"
}

// calleeName renders a callee as name or qualifier.name, "" for any other shape.
func calleeName(fun ast.Expr) string {
	switch value := fun.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		if qualifier, ok := value.X.(*ast.Ident); ok {
			return qualifier.Name + "." + value.Sel.Name
		}
		return "." + value.Sel.Name
	}
	return ""
}

// spread adds to t every name that an assignment or a range in body fills from the followed text.
func (t textTaint) spread(body *ast.BlockStmt) {
	for pass := 0; pass < maxTaintPasses; pass++ {
		ast.Inspect(body, func(node ast.Node) bool {
			t.fill(node)
			return true
		})
	}
}

// fill adds to t the names node fills from the followed text.
func (t textTaint) fill(node ast.Node) {
	switch value := node.(type) {
	case *ast.AssignStmt:
		if slices.ContainsFunc(value.Rhs, t.carries) {
			t.name(value.Lhs...)
		}
	case *ast.ValueSpec:
		if slices.ContainsFunc(value.Values, t.carries) {
			for _, name := range value.Names {
				t.name(name)
			}
		}
	case *ast.RangeStmt:
		if value.Value != nil && t.carries(value.X) {
			t.name(value.Value)
		}
	}
}

// name records the plain identifiers among targets.
func (t textTaint) name(targets ...ast.Expr) {
	for _, target := range targets {
		if ident, ok := target.(*ast.Ident); ok && ident.Name != "_" {
			t.names[ident.Name] = true
		}
	}
}

// matches returns where body matches on the followed text; helpers names, by function, the parameters it matches.
func (t textTaint) matches(body *ast.BlockStmt, helpers map[string]map[int]bool) []token.Pos {
	var found []token.Pos
	ast.Inspect(body, func(node ast.Node) bool {
		if t.matchesAt(node, helpers) {
			found = append(found, node.Pos())
		}
		return true
	})
	return found
}

// matchesAt reports whether node is a match on the followed text: a matching call, comparison or switch.
func (t textTaint) matchesAt(node ast.Node, helpers map[string]map[int]bool) bool {
	switch value := node.(type) {
	case *ast.CallExpr:
		return t.callMatches(value, helpers)
	case *ast.BinaryExpr:
		equal := value.Op == token.EQL || value.Op == token.NEQ
		return equal && (t.carries(value.X) && literalText(value.Y) || t.carries(value.Y) && literalText(value.X))
	case *ast.SwitchStmt:
		return value.Tag != nil && t.carries(value.Tag)
	}
	return false
}

// callMatches reports whether call matches on the followed text, itself or through a helper of the package.
func (t textTaint) callMatches(call *ast.CallExpr, helpers map[string]map[int]bool) bool {
	qualifier, name, qualified := strings.Cut(calleeName(call.Fun), ".")
	if !qualified {
		name = qualifier
	}
	library := qualifier == "strings" || qualifier == "bytes" || qualifier == "slices"
	if library && textMatchers[name] || qualified && patternMatchers[name] {
		return slices.ContainsFunc(call.Args, t.carries)
	}
	return !library && t.handsOn(call.Args, helpers[name])
}

// handsOn reports whether args put the followed text at a position in matched.
func (t textTaint) handsOn(args []ast.Expr, matched map[int]bool) bool {
	for index, argument := range args {
		if matched[index] && t.carries(argument) {
			return true
		}
	}
	return false
}

// literalText reports whether expr is a string literal other than the empty one.
func literalText(expr ast.Expr) bool {
	literal, ok := expr.(*ast.BasicLit)
	return ok && literal.Kind == token.STRING && literal.Value != `""`
}

// stringParameters returns the name of each string parameter of decl by its position.
func stringParameters(decl *ast.FuncDecl) map[int]string {
	names, position := map[int]string{}, 0
	for _, field := range decl.Type.Params.List {
		kind, ok := field.Type.(*ast.Ident)
		for _, name := range field.Names {
			if ok && kind.Name == "string" {
				names[position] = name.Name
			}
			position++
		}
	}
	return names
}

// matchingHelpers returns, by function name, the string parameters that the functions of one package match on,
// directly or by handing them to another of these functions.
func matchingHelpers(decls []*ast.FuncDecl) map[string]map[int]bool {
	helpers := map[string]map[int]bool{}
	for pass := 0; pass < maxTaintPasses; pass++ {
		for _, decl := range decls {
			for position, name := range stringParameters(decl) {
				taint := textTaint{names: map[string]bool{name: true}}
				taint.spread(decl.Body)
				if len(taint.matches(decl.Body, helpers)) == 0 {
					continue
				}
				if helpers[decl.Name.Name] == nil {
					helpers[decl.Name.Name] = map[int]bool{}
				}
				helpers[decl.Name.Name][position] = true
			}
		}
	}
	return helpers
}

// errorTextMatches reports the functions of one package, given as path to file, that match on an error's text, as
// "path:function" to the first line that does.
func errorTextMatches(fset *token.FileSet, files map[string]*ast.File) map[string]int {
	var decls []*ast.FuncDecl
	owner := map[*ast.FuncDecl]string{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		for _, declaration := range files[name].Decls {
			if decl, ok := declaration.(*ast.FuncDecl); ok && decl.Body != nil {
				decls = append(decls, decl)
				owner[decl] = name
			}
		}
	}
	helpers, found := matchingHelpers(decls), map[string]int{}
	for _, decl := range decls {
		taint := textTaint{names: map[string]bool{}, errorCalls: true}
		taint.spread(decl.Body)
		if positions := taint.matches(decl.Body, helpers); len(positions) > 0 {
			found[owner[decl]+":"+decl.Name.Name] = fset.Position(positions[0]).Line
		}
	}
	return found
}

// outsideSources reports whether the folder name holds no source of the engine.
func outsideSources(name string) bool {
	return strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" || name == "node_modules"
}

// goSources lists every non-test Go file below root, outside hidden, testdata, vendor and node_modules folders.
func goSources(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(root, func(file string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := entry.Name()
		if entry.IsDir() && file != root && outsideSources(name) {
			return filepath.SkipDir
		}
		if !entry.IsDir() && strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			files = append(files, file)
		}
		if len(files) > maxReaderScanFiles {
			return fmt.Errorf("more than %d Go files below %s", maxReaderScanFiles, root)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// repositoryPackages parses the files of goSources, grouped by their directory below root.
func repositoryPackages(t *testing.T, fset *token.FileSet, root string) map[string]map[string]*ast.File {
	t.Helper()
	packages := map[string]map[string]*ast.File{}
	for _, file := range goSources(t, root) {
		parsed, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			t.Fatal(err)
		}
		rel = filepath.ToSlash(rel)
		if packages[path.Dir(rel)] == nil {
			packages[path.Dir(rel)] = map[string]*ast.File{}
		}
		packages[path.Dir(rel)][rel] = parsed
	}
	return packages
}

// No function of the engine matches on the text of an error outside errorTextReaders, and every entry of it still
// names one.
func TestRepositoryReadsNoMarkerInCutErrorText(t *testing.T) {
	fset := token.NewFileSet()
	found := map[string]int{}
	for _, files := range repositoryPackages(t, fset, filepath.Join("..", "..")) {
		maps.Copy(found, errorTextMatches(fset, files))
	}
	for _, key := range slices.Sorted(maps.Keys(found)) {
		if errorTextReaders[key] == "" {
			t.Errorf("%s (line %d) matches on the text of an error, which leaves out the middle of a long standard error: "+
				"match on util.FailureText(err), or add %q to errorTextReaders with why the cut cannot hide the marker",
				key, found[key], key)
		}
	}
	for key := range errorTextReaders {
		if _, ok := found[key]; !ok {
			t.Errorf("errorTextReaders entry %s names no such match any more; remove it", strconv.Quote(key))
		}
	}
}

// 3D (HISS-15, HISS-20): each shape the class takes is reported, and the readers that are none are not.
func TestErrorTextMatches_3D(t *testing.T) {
	cases := []struct {
		name, body string
		want       bool
	}{
		{"direct", `func f(err error) bool { return strings.Contains(err.Error(), "x") }`, true},
		{"through a local", `func f(err error) bool { low := strings.ToLower(err.Error()); return strings.HasPrefix(low, "x") }`, true},
		{"through lines", `func f(err error) bool { for _, l := range strings.Split(err.Error(), "\n") { if strings.Contains(l, "x") { return true } }; return false }`, true},
		{"through a helper", `func f(err error) bool { return g(err.Error()) }; func g(msg string) bool { return h(msg) }; func h(s string) bool { return strings.Contains(s, "x") }`, true},
		{"pattern", `func f(err error) bool { return pattern.MatchString(err.Error()) }`, true},
		{"equality", `func f(err error) bool { return err.Error() == "exit status 1" }`, true},
		{"switch", `func f(err error) int { switch err.Error() { case "x": return 1 }; return 0 }`, true},
		{"whole text", `func f(err error) bool { return strings.Contains(util.FailureText(err), "x") }`, false},
		{"recorded", `func f(err error, r *report) { r.Error = err.Error() }`, false},
		{"length", `func f(err error) bool { return len(err.Error()) == 1 && err.Error() != "" }`, false},
		{"wrapped", `func f(err error, s string) bool { wrapped := fmt.Errorf("%s: %w", err.Error(), err); return wrapped != nil && strings.Contains(s, "x") }`, false},
		{"other text", `func f(err error, out string) bool { log(err.Error()); return strings.Contains(out, "x") }`, false},
	}
	for _, tc := range cases {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "p.go", "package p\n"+tc.body, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		found := errorTextMatches(fset, map[string]*ast.File{"p.go": file})
		if _, got := found["p.go:f"]; got != tc.want {
			t.Errorf("%s: reported %v, want %v (%v)", tc.name, got, tc.want, found)
		}
	}
}
