// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package contextopt

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestCaptureCallsUseCheckedIO inspects all capture backends, including files
// excluded by the host build tags. Shared files contribute their capture functions.
func TestCaptureCallsUseCheckedIO(t *testing.T) {
	files := map[string]string{
		"../hisscoverage/corpus.go":         "",
		"../hisscoverage/snapshot_store.go": "save readSpill",
		"../util/absent_dir.go":             "",
		"../util/open_directory.go":         "",
		"artifacts.go":                      "OpenDirectory",
		"winfileid/query_windows.go":        "",
		"snapshot_directory.go":             "",
		"source.go":                         "openDirectory resolveDirectoryAnchor childDirectory snapshotRootCopy openSource openListedSource Read stableCopy statCopySource checkOpenedSource",
	}
	for _, pattern := range []string{"dirent_*.go", "listing_*.go", "open_*.go", "stat_*.go"} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range matches {
			if !strings.HasSuffix(path, "_test.go") {
				files[path] = ""
			}
		}
	}
	for path, functions := range files {
		t.Run(path, func(t *testing.T) {
			for _, pos := range uncheckedCaptureCalls(t, path, nil, functions) {
				t.Errorf("%s: native fixture operation outside checked callback", pos)
			}
		})
	}
}

// TestCaptureCallGuardPlantsBypasses rejects direct calls, eager arguments and
// escaped method values even when a checked operation occurs in the same function.
func TestCaptureCallGuardPlantsBypasses(t *testing.T) {
	const src = `package fixture
func capture() {
	util.CheckedIO(ctx, file.Stat)
	retryInterrupted(ctx, func() (int, error) { return unix.ReadDirent(fd, buf) })
	file.Stat()
	util.CheckedIO(ctx, wrap(unix.Fstat(fd, st)))
	late := file.Stat
	late()
	util.CheckedIO(ctx, func() { file.Stat(); file.Stat() })
	util.CheckedIO(ctx, func() { for range 2 { file.Stat() } })
}`
	if got := uncheckedCaptureCalls(t, "planted.go", src, ""); len(got) != 5 {
		t.Fatalf("wanted five unchecked native operations, found %v", got)
	}
	const batch = `package fixture
func capture() { util.CheckedIO(ctx, func() { dir.Readdir(n) }) }`
	if got := uncheckedCaptureCalls(t, "dirent_windows.go", batch, ""); len(got) != 1 {
		t.Fatalf("wanted the unchecked refills inside Readdir, found %v", got)
	}
}

// uncheckedCaptureCalls reports native references and injected calls in the selected functions.
func uncheckedCaptureCalls(t *testing.T, path string, src any, functions string) []token.Position {
	t.Helper()
	positions := token.NewFileSet()
	file, err := parser.ParseFile(positions, path, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	selected, missing := captureFunctions(file, functions)
	if len(missing) != 0 {
		t.Fatalf("%s: selected capture functions not found: %v", path, missing)
	}
	var unchecked []token.Position
	for _, fn := range selected {
		used := make(map[*ast.FuncLit]bool)
		ast.PreorderStack(fn.Body, nil, func(node ast.Node, stack []ast.Node) bool {
			if delegatesNativeCalls(path, node) || nativeCaptureOperation(node) && !checkedCaptureOperation(node, stack, used) {
				unchecked = append(unchecked, positions.Position(node.Pos()))
			}
			return true
		})
	}
	return unchecked
}

func captureFunctions(file *ast.File, functions string) ([]*ast.FuncDecl, []string) {
	names := strings.Fields(functions)
	found := make(map[string]bool)
	var selected []*ast.FuncDecl
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && (len(names) == 0 || slices.Contains(names, fn.Name.Name)) {
			found[fn.Name.Name] = true
			selected = append(selected, fn)
		}
	}
	return selected, slices.DeleteFunc(names, func(name string) bool { return found[name] })
}

func TestCaptureGuardMissingFunction(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "planted.go", "package fixture; func present() {}", 0)
	if err != nil {
		t.Fatal(err)
	}
	selected, missing := captureFunctions(file, "present removed")
	if len(selected) != 1 || !slices.Equal(missing, []string{"removed"}) {
		t.Fatalf("selected=%v missing=%v", selected, missing)
	}
}

// delegatesNativeCalls rejects wrappers around library calls that can perform
// additional native operations before returning control to the caller.
func delegatesNativeCalls(path string, node ast.Node) bool {
	sel, ok := node.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch path {
	case "snapshot_directory.go", "open_unix.go":
		return sel.Sel.Name == "OpenDirectoryFile" || sel.Sel.Name == "OpenFile" || sel.Sel.Name == "Stat"
	case "listing_unix.go":
		return sel.Sel.Name == "Stat"
	case "open_windows.go", "dirent_windows.go":
		return sel.Sel.Name == "Readdir" || sel.Sel.Name == "Readdirnames" || sel.Sel.Name == "ReadDir"
	}
	return false
}

// nativeCaptureOperation covers OS entry points and the injected native callbacks.
func nativeCaptureOperation(node ast.Node) bool {
	const selectors = "Openat Fstat Fstatat Fstatfs Syscall Syscall6 ReadDirent Readdir Readdirnames ReadDir Stat Lstat OpenRoot OpenFile Open EvalSymlinks NtCreateFile GetFileInformationByHandleEx Read ReadAt WriteAt CreateTemp Abs DirectoryAbsent"
	const callbacks = "openat fstatat fstat statfs stat lookup read call"
	switch n := node.(type) {
	case *ast.SelectorExpr:
		return slices.Contains(strings.Fields(selectors), n.Sel.Name)
	case *ast.CallExpr:
		id, ok := n.Fun.(*ast.Ident)
		return ok && slices.Contains(strings.Fields(callbacks), id.Name)
	default:
		return false
	}
}

// checkedCaptureOperation admits function values forwarded to checked adapters
// and operations executed inside their callback bodies. Eager arguments remain visible.
func checkedCaptureOperation(node ast.Node, stack []ast.Node, used map[*ast.FuncLit]bool) bool {
	if len(stack) == 0 {
		return false
	}
	if arg, ok := node.(ast.Expr); ok && captureCallbackArgument(arg, stack[len(stack)-1]) {
		return true
	}
	for i := len(stack) - 1; i > 0; i-- {
		switch parent := stack[i].(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			return false
		case *ast.FuncLit:
			if used[parent] || !captureCallbackArgument(parent, stack[i-1]) {
				return false
			}
			used[parent] = true
			return true
		}
	}
	return false
}

// captureCallbackArgument recognizes deferred callbacks. A call expression
// in a callback slot still evaluates eagerly.
func captureCallbackArgument(expr ast.Expr, parent ast.Node) bool {
	if _, eager := expr.(*ast.CallExpr); eager {
		return false
	}
	call, ok := parent.(*ast.CallExpr)
	if !ok || len(call.Args) == 0 {
		return false
	}
	name := captureAdapterName(call.Fun)
	if name == "openUnixAnchor" {
		return len(call.Args) == 4 && (call.Args[2] == expr || call.Args[3] == expr)
	}
	const adapters = "CheckedIO checkedCall retryInterrupted statUnixFD openUnixLeaf openUnixAt statUnixDescriptor statUnixListedName readDarwinDirents directoryAbsentContext"
	return call.Args[len(call.Args)-1] == expr && slices.Contains(strings.Fields(adapters), name)
}

func captureAdapterName(fn ast.Expr) string {
	switch f := fn.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func TestCaptureGuardDirectoryOpen(t *testing.T) {
	const src = `package fixture
func acquire() {
	checkedCall(check, func() { os.OpenFile(path, flags, 0) })
	checkedCall(check, file.Stat)
	os.OpenFile(path, flags, 0)
}`
	got := uncheckedCaptureCalls(t, "planted.go", src, "acquire")
	if len(got) != 1 || got[0].Line != 5 {
		t.Fatalf("expected only the direct open on line 5, got %v", got)
	}
	const anchor = `package fixture
func acquire() { util.OpenDirectoryFile(ctx, nil, path, true) }`
	if got := uncheckedCaptureCalls(t, "snapshot_directory.go", anchor, ""); len(got) != 1 {
		t.Fatalf("expected the anchor's unbounded retry path, got %v", got)
	}
}
