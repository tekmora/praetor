package dedupe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/managedasset"
	"github.com/cordanaLLM/praetor/internal/util"
)

// JscpdVersion is the pinned jscpd version required for foreign clone detection.
const JscpdVersion = "5.4.2"

// FileLocation points to a file and source span.
type FileLocation struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	// EndLine is the last line of this copy's span, 1-based inclusive; 0 when unknown.
	EndLine  int    `json:"end_line,omitempty"`
	FuncName string `json:"func_name,omitempty"`
	Root     string `json:"root,omitempty"`
	Expired  string `json:"expired,omitempty"`
}

// ExceptionEntry records one manifest exception that excuses a duplicate block.
type ExceptionEntry struct {
	Path    string `json:"path"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
}

const (
	// CloneKindFunction marks a duplicate group hashed from a whole Go function body.
	CloneKindFunction = "function"
	// CloneKindLiteral marks a duplicate group hashed from a Go composite literal.
	CloneKindLiteral = "literal"
)

// DuplicateGroup contains instances of duplicated code.
type DuplicateGroup struct {
	Kind       string           `json:"kind,omitempty"`
	Language   string           `json:"language,omitempty"`
	Hash       string           `json:"hash"`
	LOC        int              `json:"loc"`
	Locations  []FileLocation   `json:"locations"`
	Exceptions []ExceptionEntry `json:"exceptions,omitempty"`
}

// SprawlItem highlights ad-hoc utility implementations that should use centralized utils.
type SprawlItem struct {
	funcLine    int
	pos         token.Pos
	File        string `json:"file"`
	Line        int    `json:"line"`
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
}

// funcSpan records the 1-based inclusive source line span of a scanned Go function declaration.
type funcSpan struct {
	start int
	end   int
}

// DedupeReport summarizes codebase duplication and utility sprawl.
type DedupeReport struct {
	bodyHashes map[string]struct{}
	funcSpans  map[string][]funcSpan

	TotalFilesScanned     int              `json:"total_files_scanned"`
	TotalFuncsScanned     int              `json:"total_funcs_scanned"`
	SkippedGeneratedFiles int              `json:"skipped_generated_files,omitempty"`
	Duplicates            []DuplicateGroup `json:"duplicates"`
	Excepted              []DuplicateGroup `json:"excepted,omitempty"`
	SprawlItems           []SprawlItem     `json:"sprawl_items"`
	StaleExceptions       []string         `json:"stale_exceptions,omitempty"`
	NotCheckedExceptions  []string         `json:"not_checked_exceptions,omitempty"`
	// FindingFunctions is the score's numerator: the distinct scanned functions that take part
	// in a duplicate or sprawl finding (#241 asks for the raw counts beside the ratio).
	FindingFunctions int     `json:"finding_functions"`
	CleanlinessScore float64 `json:"cleanliness_score"`
	Passed           bool    `json:"passed"`
	// Applicable reports whether Go AST sources were scanned so CleanlinessScore is defined.
	// A repository without Go sources keeps Applicable false and CleanlinessScore 0 while
	// ForeignScanned and Passed still record the foreign clone verdict when jscpd ran.
	Applicable bool `json:"applicable"`
	// Unscanned counts, per language (util.SourceLanguage), non-generated source files neither
	// the Go AST detector nor jscpd scanned (for example when jscpd was skipped).
	Unscanned map[string]int `json:"unscanned,omitempty"`
	// Partial reports an applicable Go verdict while non-Go sources remain in Unscanned.
	Partial bool `json:"partial"`

	// ForeignDuplicates holds unexcused duplicate groups from the foreign scanner (jscpd).
	ForeignDuplicates []DuplicateGroup `json:"foreign_duplicates,omitempty"`
	// ForeignExcepted holds foreign groups fully excused by live HISS-19 exceptions.
	ForeignExcepted []DuplicateGroup `json:"foreign_excepted,omitempty"`
	// ForeignScanner records the name and version of the foreign scanner when executed.
	ForeignScanner string `json:"foreign_scanner,omitempty"`
	// ForeignSkipped records why the foreign scan was skipped, if applicable.
	ForeignSkipped string `json:"foreign_skipped,omitempty"`
	// ForeignScanned counts source files per language scanned by the foreign scanner.
	ForeignScanned map[string]int `json:"foreign_scanned,omitempty"`
}

// UnscannedLanguages returns the languages in Unscanned, sorted, so a report lists them in
// the same order on every run.
func (r *DedupeReport) UnscannedLanguages() []string {
	languages := make([]string, 0, len(r.Unscanned))
	for language := range r.Unscanned {
		languages = append(languages, language)
	}
	sort.Strings(languages)
	return languages
}

// recordBodyHash marks hash as the clone key of a qualifying function body, initializing bodyHashes on first use.
func (r *DedupeReport) recordBodyHash(hash string) {
	if r.bodyHashes == nil {
		r.bodyHashes = make(map[string]struct{})
	}
	r.bodyHashes[hash] = struct{}{}
}

// isBodyHash reports whether hash was recorded from a qualifying function body.
func (r *DedupeReport) isBodyHash(hash string) bool {
	_, ok := r.bodyHashes[hash]
	return ok
}

// recordFuncSpan appends the 1-based inclusive start and end lines of a scanned function in path.
func (r *DedupeReport) recordFuncSpan(path string, start, end int) {
	if r.funcSpans == nil {
		r.funcSpans = make(map[string][]funcSpan)
	}
	r.funcSpans[path] = append(r.funcSpans[path], funcSpan{start: start, end: end})
}

// enclosingFuncLine returns the start line of the first function span in path enclosing line,
// scanning at most maxDeclsPerFile spans; ok is false when no scanned function encloses line,
// as for a literal in a package-level var.
func (r *DedupeReport) enclosingFuncLine(path string, line int) (start int, ok bool) {
	spans := r.funcSpans[path]
	for i := 0; i < len(spans) && i < maxDeclsPerFile; i++ {
		if spans[i].start <= line && line <= spans[i].end {
			return spans[i].start, true
		}
	}
	return 0, false
}

// participantLine returns the start line of the function a clone location belongs to: the
// enclosing scanned function, or for a function-body clone the location's own line. A literal
// with no enclosing function (a package-level var) belongs to none, so ok is false and it is not
// counted as a scanned function; its group still fails the scan through Duplicates.
func (r *DedupeReport) participantLine(kind string, loc FileLocation) (start int, ok bool) {
	if start, ok := r.enclosingFuncLine(loc.Path, loc.Line); ok {
		return start, true
	}
	return loc.Line, kind != CloneKindLiteral
}

// ScanOptions configures a repository scan for AST clones and utility sprawl.
type ScanOptions struct {
	// RepoPath is the root of the repository to scan.
	RepoPath string
	// AcrossRoots are additional repository roots to scan for cross-root clones.
	AcrossRoots []string
	// Exceptions are HISS-19 exception entries. If nil, they are loaded from .standards.yaml in RepoPath.
	Exceptions []config.Exception
	// Today is the date against which exception expiry is judged. If zero, time.Now() is used.
	Today time.Time
}

// ScanRepo scans a repository for function-level clones and utility sprawl.
func ScanRepo(repoPath string) (*DedupeReport, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	return ScanRepoContext(ctx, repoPath)
}

// ScanRepoContext scans tracked and nonignored working tree Go sources and counts the source
// files in other languages it cannot read (DedupeReport.Unscanned). Non-Git directories
// retain a filesystem scan. Incomplete scans return an error.
func ScanRepoContext(ctx context.Context, repoPath string) (*DedupeReport, error) {
	return ScanRepoWithOptions(ctx, ScanOptions{RepoPath: repoPath})
}

func normalizeScanOptions(opts ScanOptions) (string, time.Time) {
	repoPath := opts.RepoPath
	if repoPath == "" {
		repoPath = "."
	}
	today := opts.Today
	if today.IsZero() {
		today = time.Now()
	}
	return repoPath, today
}

// ScanRepoWithOptions scans tracked and nonignored working tree Go sources with explicit scan options.
func ScanRepoWithOptions(ctx context.Context, opts ScanOptions) (*DedupeReport, error) {
	if ctx == nil {
		return nil, errors.New("dedupe scan requires a context")
	}
	repoPath, today := normalizeScanOptions(opts)
	exceptions, err := resolveScanExceptions(ctx, repoPath, opts.Exceptions, today)
	if err != nil {
		return nil, err
	}

	scope, err := sourceFiles(ctx, repoPath)
	if err != nil {
		return nil, err
	}
	engineMode, err := isEngineRepo(repoPath)
	if err != nil {
		return nil, err
	}
	report := &DedupeReport{
		Duplicates:           make([]DuplicateGroup, 0),
		Excepted:             make([]DuplicateGroup, 0),
		SprawlItems:          make([]SprawlItem, 0),
		StaleExceptions:      make([]string, 0),
		NotCheckedExceptions: make([]string, 0),
		Unscanned:            scope.unscanned,
	}

	funcHashMap := make(map[string][]FileLocation)
	funcLocMap := make(map[string]int)
	if err := scanGoFiles(ctx, repoPath, scope, funcHashMap, funcLocMap, engineMode, report); err != nil {
		return nil, err
	}

	used := make([]bool, len(exceptions))
	collectDuplicates(funcHashMap, funcLocMap, exceptions, today, used, report)
	if err := scanForeign(ctx, repoPath, opts.AcrossRoots, scope, report); err != nil {
		return nil, fmt.Errorf("scan foreign duplicates: %w", err)
	}
	classifyForeignDuplicates(repoPath, exceptions, today, used, report)
	collectStaleExceptions(exceptions, used, report)
	calculateScore(report)
	return report, nil
}

func resolveScanExceptions(ctx context.Context, repoPath string, explicit []config.Exception, today time.Time) ([]config.Exception, error) {
	exceptions := explicit
	if exceptions == nil {
		var err error
		exceptions, err = config.LoadExceptionsFor(ctx, repoPath, config.ExceptionRuleDedupe)
		if err != nil {
			return nil, fmt.Errorf("load HISS-19 exceptions: %w", err)
		}
	}
	exceptions = config.ExceptionsFor(exceptions, config.ExceptionRuleDedupe)
	if err := ValidateExceptions(ctx, repoPath, exceptions, today); err != nil {
		return nil, fmt.Errorf("validate dedupe exceptions: %w", err)
	}
	return exceptions, nil
}

// ValidateExceptions validates the HISS-19 exceptions against the repository at repoPath:
// each entry must pass config.ValidateExceptions, and its target must name an existing regular file.
func ValidateExceptions(ctx context.Context, repoPath string, exceptions []config.Exception, today time.Time) error {
	if ctx == nil {
		return errors.New("validate exceptions requires a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := config.ValidateExceptions(exceptions, today); err != nil {
		return err
	}
	for index := 0; index < len(exceptions) && index < config.MaxExceptions; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := validateExceptionTarget(repoPath, exceptions[index]); err != nil {
			return err
		}
	}
	return nil
}

func validateExceptionTarget(repoPath string, entry config.Exception) error {
	target := filepath.Join(repoPath, entry.Path)
	info, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("exceptions entry %s (%s): target file does not exist", entry.Path, config.ExceptionRuleDedupe)
		}
		return fmt.Errorf("exceptions entry %s (%s): inspect target: %w", entry.Path, config.ExceptionRuleDedupe, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("exceptions entry %s (%s): target is not a regular file", entry.Path, config.ExceptionRuleDedupe)
	}
	return nil
}

// scanGoFiles resolves per-package map and slice type names across scannable Go files, scans
// each file in order, and resolves adopter-mode git sprawl when outside the engine module.
func scanGoFiles(ctx context.Context, repoPath string, scope sourceScope, funcHashMap map[string][]FileLocation, funcLocMap map[string]int, engineMode bool, report *DedupeReport) error {
	goFiles := scannableGoFiles(scope, report)
	pkgTypes, err := collectPackageNonStructTypes(ctx, repoPath, goFiles)
	if err != nil {
		return err
	}
	fset := token.NewFileSet()
	var adopterStarts []adopterGitStart
	for i := 0; i < len(goFiles) && i < maxScopeEntries; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		relPath := goFiles[i]
		if err := scanGoFileWithTypes(ctx, fset, filepath.Join(repoPath, relPath), relPath, pkgTypes, funcHashMap, funcLocMap, engineMode, &adopterStarts, report); err != nil {
			return err
		}
	}
	if !engineMode {
		resolveAdopterGitSprawl(adopterStarts, report)
	}
	return nil
}

// scanGoFile counts scanned functions and collects clone and sprawl candidates with source ends.
func scanGoFile(ctx context.Context, fset *token.FileSet, path, relPath string, hashMap map[string][]FileLocation, locMap map[string]int, engineMode bool, adopterStarts *[]adopterGitStart, report *DedupeReport) error {
	return scanGoFileWithTypes(ctx, fset, path, relPath, nil, hashMap, locMap, engineMode, adopterStarts, report)
}

// readAndParseGoFile reads path and parses its Go AST under mode, wrapping read or parse errors with relPath.
func readAndParseGoFile(ctx context.Context, fset *token.FileSet, path, relPath string, mode parser.Mode) (*ast.File, error) {
	content, err := contextopt.ReadSnapshot(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("read dedupe source %s: %w", relPath, err)
	}
	node, err := parser.ParseFile(fset, path, content, mode)
	if err != nil {
		return nil, fmt.Errorf("parse dedupe source %s: %w", relPath, err)
	}
	return node, nil
}

// scanGoFileWithTypes parses path, enforces maxDeclsPerFile, and scans sprawl, functions, and
// composite literals using package-level non-struct type names from pkgTypes when non-nil.
func scanGoFileWithTypes(ctx context.Context, fset *token.FileSet, path, relPath string, pkgTypes map[pkgKey]map[string]ast.Expr, hashMap map[string][]FileLocation, locMap map[string]int, engineMode bool, adopterStarts *[]adopterGitStart, report *DedupeReport) error {
	node, err := readAndParseGoFile(ctx, fset, path, relPath, parser.ParseComments)
	if err != nil {
		return err
	}

	if util.IsGeneratedGoSource(node) {
		report.SkippedGeneratedFiles++
		return nil
	}
	if len(node.Decls) > maxDeclsPerFile {
		return fmt.Errorf("too many declarations in %s", relPath)
	}
	report.TotalFilesScanned++

	if err := collectSprawlForFile(fset, node, relPath, engineMode, adopterStarts, report); err != nil {
		return err
	}

	imports := fileImports(node)
	scopes := resolveFileScopesForPkg(node, relPath, pkgTypes)
	if err := scanFuncDecls(fset, node, relPath, imports, scopes, hashMap, locMap, report); err != nil {
		return err
	}
	return scanFileLiteralsWithScopes(fset, node, relPath, imports, scopes, hashMap, locMap)
}

// scanFuncDecls scans up to maxDeclsPerFile declarations in node for function bodies,
// skipping bodyless declarations and returning the first scanFuncDecl error.
func scanFuncDecls(fset *token.FileSet, node *ast.File, relPath string, imports map[string]string, scopes scopeInfo, hashMap map[string][]FileLocation, locMap map[string]int, report *DedupeReport) error {
	for i := 0; i < len(node.Decls) && i < maxDeclsPerFile; i++ {
		fn, ok := node.Decls[i].(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		if err := scanFuncDecl(fset, fn, relPath, imports, scopes, hashMap, locMap, report); err != nil {
			return err
		}
	}
	return nil
}

// scanFuncDecl counts fn, records its line span, and adds qualifying body clone keys to hashMap and locMap.
// It returns a wrapped error when printing the normalized body fails.
func scanFuncDecl(fset *token.FileSet, fn *ast.FuncDecl, relPath string, imports map[string]string, scopes scopeInfo, hashMap map[string][]FileLocation, locMap map[string]int, report *DedupeReport) error {
	report.TotalFuncsScanned++
	pos := fset.Position(fn.Pos())
	endLine := fset.Position(fn.End()).Line
	report.recordFuncSpan(relPath, pos.Line, endLine)

	hashKey, lines, err := cloneKey(fset, fn, imports, scopes)
	if err != nil {
		return fmt.Errorf("print dedupe source %s: %w", relPath, err)
	}
	if !qualifiesBodyClone(len(fn.Body.List), lines) {
		return nil
	}
	report.recordBodyHash(hashKey)
	hashMap[hashKey] = append(hashMap[hashKey], FileLocation{
		Path:     relPath,
		Line:     pos.Line,
		EndLine:  endLine,
		FuncName: fn.Name.Name,
	})
	locMap[hashKey] = lines
	return nil
}

// qualifiesBodyClone reports whether a function body meets the clone floor: at least minCloneLines
// when stmts reaches minCloneStatements, or at least minLiteralCloneLines for fewer statements.
func qualifiesBodyClone(stmts, lines int) bool {
	if stmts < minCloneStatements {
		return lines >= minLiteralCloneLines
	}
	return lines >= minCloneLines
}

type literalWalker struct {
	fset     *token.FileSet
	relPath  string
	funcName string
	imports  map[string]string
	scopes   scopeInfo
	hashMap  map[string][]FileLocation
	locMap   map[string]int
	count    int
	depth    int
	err      error
}

// scanFileLiterals resolves lexical scopes for node and hashes qualifying outermost composite
// literals across function bodies and package-level var initializers.
func scanFileLiterals(fset *token.FileSet, node *ast.File, relPath string, imports map[string]string, hashMap map[string][]FileLocation, locMap map[string]int) error {
	return scanFileLiteralsWithScopes(fset, node, relPath, imports, resolveFileScopes(node), hashMap, locMap)
}

// scanFileLiteralsWithScopes walks function bodies and package-level var initializers across up
// to maxDeclsPerFile declarations in node to hash qualifying outermost composite literals,
// returning an error if var-spec, depth, or literal limits fail or printing returns an error.
func scanFileLiteralsWithScopes(fset *token.FileSet, node *ast.File, relPath string, imports map[string]string, scopes scopeInfo, hashMap map[string][]FileLocation, locMap map[string]int) error {
	w := literalWalker{
		fset:    fset,
		relPath: relPath,
		imports: imports,
		scopes:  scopes,
		hashMap: hashMap,
		locMap:  locMap,
	}
	for i := 0; i < len(node.Decls) && i < maxDeclsPerFile; i++ {
		if err := w.scanDecl(node.Decls[i]); err != nil {
			return err
		}
	}
	return nil
}

// scanDecl inspects a function body or package-level var declaration for qualifying composite literals.
func (w *literalWalker) scanDecl(decl ast.Decl) error {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Body == nil {
			return nil
		}
		return w.inspectRoot(d.Name.Name, d.Body)
	case *ast.GenDecl:
		if d.Tok != token.VAR {
			return nil
		}
		return w.scanVarSpecs(d.Specs)
	default:
		return nil
	}
}

// scanVarSpecs inspects initializer expressions across package-level var specs, rejecting spec
// slices that exceed maxDeclsPerFile.
func (w *literalWalker) scanVarSpecs(specs []ast.Spec) error {
	if len(specs) > maxDeclsPerFile {
		return fmt.Errorf("too many declarations in %s", w.relPath)
	}
	for i := 0; i < len(specs) && i < maxDeclsPerFile; i++ {
		vs, ok := specs[i].(*ast.ValueSpec)
		if !ok {
			continue
		}
		if err := w.scanVarValues(vs.Values); err != nil {
			return err
		}
	}
	return nil
}

// scanVarValues inspects every initializer in values, rejecting slices above maxDeclsPerFile.
func (w *literalWalker) scanVarValues(values []ast.Expr) error {
	if len(values) > maxDeclsPerFile {
		return fmt.Errorf("too many declarations in %s", w.relPath)
	}
	for j := 0; j < len(values) && j < maxDeclsPerFile; j++ {
		if err := w.inspectRoot("", values[j]); err != nil {
			return err
		}
	}
	return nil
}

// inspectRoot walks root from depth zero under funcName and returns the first walk error.
func (w *literalWalker) inspectRoot(funcName string, root ast.Node) error {
	w.funcName = funcName
	w.depth = 0
	ast.Inspect(root, w.visit)
	return w.err
}

// visit is the ast.Inspect callback that tracks ancestor depth, fails the scan when depth reaches
// maxLiteralWalkDepth, and prunes traversal when recordLiteral records a qualifying composite literal.
func (w *literalWalker) visit(n ast.Node) bool {
	if n == nil {
		if w.depth > 0 {
			w.depth--
		}
		return true
	}
	if w.err != nil {
		return false
	}
	if w.depth >= maxLiteralWalkDepth {
		w.err = fmt.Errorf("literal walk depth exceeds %d in %s", maxLiteralWalkDepth, w.relPath)
		return false
	}
	if lit, ok := n.(*ast.CompositeLit); ok {
		if w.recordLiteral(lit) || w.err != nil {
			return false
		}
	}
	w.depth++
	return true
}

// recordLiteral hashes lit and records it when it spans at least minLiteralCloneLines lines,
// setting w.err if the file exceeds maxCompositeLiteralsPerFile literals or printing fails.
func (w *literalWalker) recordLiteral(lit *ast.CompositeLit) bool {
	w.count++
	if w.count > maxCompositeLiteralsPerFile {
		w.err = fmt.Errorf("too many composite literals in %s", w.relPath)
		return false
	}
	hashKey, lines, err := nodeCloneKey(w.fset, lit, w.imports, w.scopes)
	if err != nil {
		w.err = fmt.Errorf("print dedupe literal %s: %w", w.relPath, err)
		return false
	}
	if lines < minLiteralCloneLines {
		return false
	}
	w.hashMap[hashKey] = append(w.hashMap[hashKey], FileLocation{
		Path:     w.relPath,
		Line:     w.fset.Position(lit.Pos()).Line,
		EndLine:  w.fset.Position(lit.End()).Line,
		FuncName: w.funcName,
	})
	w.locMap[hashKey] = lines
	return true
}

const (
	// minCloneStatements and minCloneLines are the smallest function body the clone detector
	// hashes, so a trivial accessor never becomes a finding. A four-line helper copied into
	// several packages is still below them. Lowering them to two statements and four lines
	// was measured on this repository with local renaming in place: 13 further clone groups,
	// among them eight forge-driver stubs that differ only by receiver type. The scan gates
	// verify-all, so the floor moves in its own change with those findings resolved.
	minCloneStatements = 3
	minCloneLines      = 5

	// minLiteralCloneLines is the printed-line floor for two shapes the three-statement gate
	// previously skipped: a function body with fewer than minCloneStatements statements whose
	// printed span is non-trivial (such as a single return of a multi-field configuration
	// struct), and an outermost ast.CompositeLit embedded inside a longer function whose
	// surrounding statements differ. Starting at 12 printed lines keeps short struct
	// initializers, error wrappers and small slice or map literals below the floor while
	// catching multi-field configuration and table clones.
	minLiteralCloneLines = 12

	// maxCompositeLiteralsPerFile bounds the composite literals inspected in one Go file, and
	// maxLiteralWalkDepth bounds the AST ancestor depth of the non-recursive literal walk (HISS-01, HISS-02).
	maxCompositeLiteralsPerFile = 10000
	maxLiteralWalkDepth         = 1024
)

type savedIdent struct {
	ident *ast.Ident
	name  string
}

// restoreIdents writes each saved identifier's original Name back in reverse order.
func restoreIdents(saved []savedIdent) {
	for i := len(saved) - 1; i >= 0; i-- {
		saved[i].ident.Name = saved[i].name
	}
}

// cloneKey hashes a function body with its lexical locals renamed canonically and its imported
// package selectors normalized, returning the key and the printed body's line count.
//
// Parameters, results, the receiver, and block-scoped locals are numbered by first use of their
// lexical binding, while imported package identifiers on the left of selector expressions are
// normalized to their import path unless shadowed in the identifier's lexical scope.
func cloneKey(fset *token.FileSet, fn *ast.FuncDecl, imports map[string]string, scopes scopeInfo) (string, int, error) {
	return nodeCloneKey(fset, fn.Body, imports, scopes)
}

// nodeCloneKey normalizes import selectors and lexical local names in root, restores the AST after printing,
// and returns the 8-byte SHA-256 hex digest and printed line count, or any printer error.
func nodeCloneKey(fset *token.FileSet, root ast.Node, imports map[string]string, scopes scopeInfo) (string, int, error) {
	savedImports, normalized := normalizeImportSelectors(root, imports, scopes.locals)
	savedLocals := renameLocals(root, scopes, normalized)
	var buf strings.Builder
	err := printer.Fprint(&buf, fset, root)
	restoreIdents(savedLocals)
	restoreIdents(savedImports)
	if err != nil {
		return "", 0, err
	}
	printed := strings.TrimSpace(buf.String())
	h := sha256.Sum256([]byte(printed))
	return hex.EncodeToString(h[:8]), strings.Count(printed, "\n") + 1, nil
}

// maxScopeDepth bounds nested lexical blocks and AST ancestor frames during scope resolution (HISS-02).
const maxScopeDepth = 8192

// scopeInfo holds lexical local-binding IDs and member/field exclusions resolved for a Go file.
type scopeInfo struct {
	locals  map[*ast.Ident]int
	members map[*ast.Ident]bool
}

type pendingBinding struct {
	name string
	id   int
}

type scopeFrame struct {
	node       ast.Node
	popBlock   bool
	popFunc    bool
	bodyTarget ast.Node
	bodyBind   []pendingBinding
	exitBind   []pendingBinding
}

// maxTypeSpecsPerPackage bounds package-level type specs collected per Go package (HISS-02).
const maxTypeSpecsPerPackage = 4096

type pkgKey struct {
	dir  string
	name string
}

type pkgTypeSpecs struct {
	nonStruct map[string]ast.Expr
	aliases   []*ast.TypeSpec
	count     int
	// declared holds each type name's first printed declaration; ambiguous names the type names
	// declared more than once with different types (build-variant files of one package).
	declared  map[string]string
	ambiguous map[string]bool
	// truncated is set when a type spec or declaration went unread past a collection bound: the
	// table may then miss a build-variant struct declaration, so it is not used at all.
	truncated bool
}

type scopeResolver struct {
	locals      map[*ast.Ident]int
	members     map[*ast.Ident]bool
	nonStruct   map[string]ast.Expr
	inferredLit map[*ast.CompositeLit]ast.Expr
	blocks      []map[string]int
	funcLabels  []map[string]int
	stack       []scopeFrame
	nextID      int
}

// resolveFileScopesForPkg resolves file scopes using package-wide non-struct types when pkgTypes
// is non-nil, or single-file type declarations when pkgTypes is nil.
func resolveFileScopesForPkg(node *ast.File, relPath string, pkgTypes map[pkgKey]map[string]ast.Expr) scopeInfo {
	if pkgTypes == nil {
		return resolveFileScopes(node)
	}
	return resolveFileScopesWithTypes(node, pkgTypes[filePkgKey(relPath, node)])
}

// resolveFileScopes resolves lexical local bindings and struct/selector member identifiers across file.
func resolveFileScopes(file *ast.File) scopeInfo {
	if file == nil {
		return scopeInfo{}
	}
	return resolveFileScopesWithTypes(file, collectNonStructTypeNames(file))
}

// resolveFileScopesWithTypes resolves lexical local bindings and member identifiers across file
// using nonStruct as the package's resolved map and slice type table.
func resolveFileScopesWithTypes(file *ast.File, nonStruct map[string]ast.Expr) scopeInfo {
	if file == nil {
		return scopeInfo{}
	}
	s := scopeResolver{
		locals:      make(map[*ast.Ident]int),
		members:     make(map[*ast.Ident]bool),
		nonStruct:   nonStruct,
		inferredLit: make(map[*ast.CompositeLit]ast.Expr),
	}
	ast.Inspect(file, s.visit)
	return scopeInfo{locals: s.locals, members: s.members}
}

// filePkgKey returns the directory and package-clause key identifying node's Go package.
func filePkgKey(relPath string, node *ast.File) pkgKey {
	var name string
	if node != nil && node.Name != nil {
		name = node.Name.Name
	}
	return pkgKey{dir: filepath.ToSlash(filepath.Dir(relPath)), name: name}
}

// collectPackageNonStructTypes collects package-level map and slice type names across goFiles,
// grouped by directory and package clause and capped at maxTypeSpecsPerPackage specs per package.
func collectPackageNonStructTypes(ctx context.Context, repoPath string, goFiles []string) (map[pkgKey]map[string]ast.Expr, error) {
	pkgs := make(map[pkgKey]*pkgTypeSpecs)
	var order []pkgKey
	for i := 0; i < len(goFiles) && i < maxScopeEntries; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		relPath := goFiles[i]
		node, err := readAndParseGoFile(ctx, token.NewFileSet(), filepath.Join(repoPath, relPath), relPath, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		key := filePkgKey(relPath, node)
		pkg := pkgs[key]
		if pkg == nil {
			pkg = &pkgTypeSpecs{nonStruct: make(map[string]ast.Expr)}
			pkgs[key] = pkg
			order = append(order, key)
		}
		pkg.collectFile(node)
	}
	result := make(map[pkgKey]map[string]ast.Expr, len(order))
	for i := 0; i < len(order) && i < maxScopeEntries; i++ {
		result[order[i]] = pkgs[order[i]].resolved()
	}
	return result, nil
}

// collectFile records package-level type declarations from file up to maxTypeSpecsPerPackage and
// marks the table truncated when a declaration lies past a bound.
func (p *pkgTypeSpecs) collectFile(file *ast.File) {
	if file == nil {
		return
	}
	if len(file.Decls) > maxDeclsPerFile {
		p.truncated = true
	}
	for i := 0; i < len(file.Decls) && i < maxDeclsPerFile && !p.truncated; i++ {
		gd, ok := file.Decls[i].(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		p.collectSpecs(gd.Specs)
	}
}

// collectSpecs records map, array/slice, and identifier-alias type specs from specs up to
// maxTypeSpecsPerPackage and marks the table truncated when a type spec lies past a bound.
func (p *pkgTypeSpecs) collectSpecs(specs []ast.Spec) {
	if len(specs) > maxDeclsPerFile {
		p.truncated = true
	}
	for i := 0; i < len(specs) && i < maxDeclsPerFile && !p.truncated; i++ {
		ts, ok := specs[i].(*ast.TypeSpec)
		if !ok || ts.Name == nil {
			continue
		}
		if p.count >= maxTypeSpecsPerPackage {
			p.truncated = true
			return
		}
		p.count++
		p.noteDeclaration(ts)
		switch ts.Type.(type) {
		case *ast.MapType, *ast.ArrayType:
			p.nonStruct[ts.Name.Name] = hideTypeParams(ts)
		case *ast.Ident:
			p.aliases = append(p.aliases, ts)
		}
	}
}

// typeParamPlaceholder stands for a generic type parameter in a stored type table entry. It is no
// Go identifier, so an elided child literal of a parameter type never resolves to a package-level
// type of the same name (Batch[Row any] []Row instantiated as Batch[Item]{{...}} is no Row literal).
const typeParamPlaceholder = "<type parameter>"

// maxTypeExprNodes bounds the nodes hideTypeParams copies from one type expression (HISS-02).
const maxTypeExprNodes = 256

// typeSlot is one type expression still to copy and the setter that stores its copy.
type typeSlot struct {
	src ast.Expr
	set func(ast.Expr)
}

// hideTypeParams returns ts.Type, or for a generic spec a copy whose map, slice, array and pointer
// parts name each type parameter by typeParamPlaceholder. Map keys and values stay map parts, so
// direct generic-map key normalization is kept. The copy runs on an explicit stack (HISS-01).
func hideTypeParams(ts *ast.TypeSpec) ast.Expr {
	params := typeParamNames(ts)
	if len(params) == 0 {
		return ts.Type
	}
	var root ast.Expr
	stack := []typeSlot{{src: ts.Type, set: func(e ast.Expr) { root = e }}}
	for n := 0; len(stack) > 0; n++ {
		if n >= maxTypeExprNodes {
			return &ast.Ident{Name: typeParamPlaceholder}
		}
		slot := stack[len(stack)-1]
		stack = append(stack[:len(stack)-1], copyTypeNode(slot, params)...)
	}
	return root
}

// typeParamNames returns the names of ts's type parameters.
func typeParamNames(ts *ast.TypeSpec) map[string]bool {
	names := make(map[string]bool)
	if ts.TypeParams == nil {
		return names
	}
	for i := 0; i < len(ts.TypeParams.List) && i < maxTypeExprNodes; i++ {
		field := ts.TypeParams.List[i]
		for j := 0; j < len(field.Names) && j < maxTypeExprNodes; j++ {
			names[field.Names[j].Name] = true
		}
	}
	return names
}

// copyTypeNode stores a copy of slot.src through slot.set and returns the child slots still to copy.
func copyTypeNode(slot typeSlot, params map[string]bool) []typeSlot {
	switch e := slot.src.(type) {
	case *ast.Ident:
		if params[e.Name] {
			slot.set(&ast.Ident{NamePos: e.NamePos, Name: typeParamPlaceholder})
			return nil
		}
	case *ast.MapType:
		c := &ast.MapType{Map: e.Map}
		slot.set(c)
		return []typeSlot{{e.Key, func(x ast.Expr) { c.Key = x }}, {e.Value, func(x ast.Expr) { c.Value = x }}}
	case *ast.ArrayType:
		c := &ast.ArrayType{Lbrack: e.Lbrack, Len: e.Len}
		slot.set(c)
		return []typeSlot{{e.Elt, func(x ast.Expr) { c.Elt = x }}}
	case *ast.StarExpr:
		c := &ast.StarExpr{Star: e.Star}
		slot.set(c)
		return []typeSlot{{e.X, func(x ast.Expr) { c.X = x }}}
	}
	slot.set(slot.src)
	return nil
}

// noteDeclaration records ts's printed type under its name and marks the name ambiguous when an
// earlier declaration of it printed differently.
func (p *pkgTypeSpecs) noteDeclaration(ts *ast.TypeSpec) {
	if p.declared == nil {
		p.declared, p.ambiguous = make(map[string]string), make(map[string]bool)
	}
	printed := types.ExprString(ts.Type)
	if prior, seen := p.declared[ts.Name.Name]; seen && prior != printed {
		p.ambiguous[ts.Name.Name] = true
		return
	}
	p.declared[ts.Name.Name] = printed
}

// resolved returns the package's map and slice type table: a name declared with different types
// in different files (build variants the scanner cannot choose between) is left out, as are the
// identifier definitions that name it, so its literals keep their key spellings as struct
// literals do; then identifier definitions of the remaining map and slice types are propagated.
// A truncated package gets an empty table, so all of its literals keep their key spellings.
func (p *pkgTypeSpecs) resolved() map[string]ast.Expr {
	if p.truncated {
		return map[string]ast.Expr{}
	}
	aliases := make([]*ast.TypeSpec, 0, len(p.aliases))
	for i := 0; i < len(p.aliases) && i < maxTypeSpecsPerPackage; i++ {
		if !p.ambiguous[p.aliases[i].Name.Name] {
			aliases = append(aliases, p.aliases[i])
		}
	}
	for name := range p.ambiguous {
		delete(p.nonStruct, name)
	}
	resolveNonStructTypeAliases(p.nonStruct, aliases)
	return p.nonStruct
}

// collectNonStructTypeNames returns package-level type names declared in file as map or array/slice types.
func collectNonStructTypeNames(file *ast.File) map[string]ast.Expr {
	p := pkgTypeSpecs{nonStruct: make(map[string]ast.Expr)}
	p.collectFile(file)
	return p.resolved()
}

// resolveNonStructTypeAliases propagates map or slice type expressions across package-level identifier type definitions.
func resolveNonStructTypeAliases(nonStruct map[string]ast.Expr, specs []*ast.TypeSpec) {
	for pass := 0; pass < len(specs) && pass < maxTypeSpecsPerPackage; pass++ {
		if !propagateTypeAliasPass(nonStruct, specs) {
			return
		}
	}
}

// propagateTypeAliasPass runs one alias-propagation pass over specs and reports whether nonStruct grew.
func propagateTypeAliasPass(nonStruct map[string]ast.Expr, specs []*ast.TypeSpec) bool {
	changed := false
	for i := 0; i < len(specs) && i < maxTypeSpecsPerPackage; i++ {
		ident, ok := specs[i].Type.(*ast.Ident)
		if ok && nonStruct[ident.Name] != nil && nonStruct[specs[i].Name.Name] == nil {
			nonStruct[specs[i].Name.Name] = nonStruct[ident.Name]
			changed = true
		}
	}
	return changed
}

// visit tracks lexical blocks, declarations, and member identifiers during a pre-order/post-order ast.Inspect walk.
func (s *scopeResolver) visit(n ast.Node) bool {
	if n == nil {
		s.popFrame()
		return true
	}
	if len(s.stack) >= maxScopeDepth {
		return false
	}
	s.activateBodyBindings(n)
	frame := s.enterNode(n)
	s.stack = append(s.stack, frame)
	return true
}

// activateBodyBindings binds pending function or range variables into the current block upon entering their body node.
func (s *scopeResolver) activateBodyBindings(n ast.Node) {
	if len(s.stack) == 0 {
		return
	}
	parent := &s.stack[len(s.stack)-1]
	if parent.bodyTarget != nil && n == parent.bodyTarget {
		s.applyBindings(parent.bodyBind)
		parent.bodyTarget = nil
	}
}

// popFrame pops the top AST frame, activating any post-statement bindings and closing lexical scopes.
func (s *scopeResolver) popFrame() {
	if len(s.stack) == 0 {
		return
	}
	frame := s.stack[len(s.stack)-1]
	s.stack = s.stack[:len(s.stack)-1]
	s.applyBindings(frame.exitBind)
	if frame.popBlock && len(s.blocks) > 0 {
		s.blocks = s.blocks[:len(s.blocks)-1]
	}
	if frame.popFunc && len(s.funcLabels) > 0 {
		s.funcLabels = s.funcLabels[:len(s.funcLabels)-1]
	}
}

// enterNode processes n on entry and returns the scopeFrame to pop when n exits.
func (s *scopeResolver) enterNode(n ast.Node) scopeFrame {
	switch node := n.(type) {
	case *ast.FuncDecl:
		return s.enterFunc(node, node.Recv, node.Type, node.Body)
	case *ast.FuncLit:
		return s.enterFunc(node, nil, node.Type, node.Body)
	case ast.Stmt:
		return s.enterStmt(node)
	case *ast.ValueSpec:
		return s.enterValueSpec(node)
	case *ast.Field:
		s.markUnboundFieldNames(node)
	case ast.Expr:
		s.enterExpr(node)
	}
	return scopeFrame{node: n}
}

// enterFunc opens a function scope and schedules receiver, parameter, and result bindings for body entry.
func (s *scopeResolver) enterFunc(node ast.Node, recv *ast.FieldList, fnType *ast.FuncType, body *ast.BlockStmt) scopeFrame {
	s.blocks = append(s.blocks, make(map[string]int))
	s.funcLabels = append(s.funcLabels, make(map[string]int))
	var pending []pendingBinding
	pending = s.collectFieldListBindings(recv, pending)
	if fnType != nil {
		pending = s.collectFieldListBindings(fnType.TypeParams, pending)
		pending = s.collectFieldListBindings(fnType.Params, pending)
		pending = s.collectFieldListBindings(fnType.Results, pending)
	}
	frame := scopeFrame{node: node, popBlock: true, popFunc: true, bodyBind: pending}
	if body != nil {
		frame.bodyTarget = body
	}
	return frame
}

// collectFieldListBindings allocates binding IDs for named fields in list and appends them to dst.
func (s *scopeResolver) collectFieldListBindings(list *ast.FieldList, dst []pendingBinding) []pendingBinding {
	if list == nil {
		return dst
	}
	for i := 0; i < len(list.List) && i < maxDeclsPerFile; i++ {
		names := list.List[i].Names
		for j := 0; j < len(names) && j < maxDeclsPerFile; j++ {
			dst = s.bindNewIdent(names[j], dst)
		}
	}
	return dst
}

// markUnboundFieldNames marks struct, interface, and signature-only field names so outer locals do not rename them.
func (s *scopeResolver) markUnboundFieldNames(field *ast.Field) {
	for i := 0; i < len(field.Names) && i < maxDeclsPerFile; i++ {
		name := field.Names[i]
		if name != nil && s.locals[name] == 0 {
			s.members[name] = true
		}
	}
}

// enterStmt opens statement blocks and prepares short-declaration, range, and label bindings.
func (s *scopeResolver) enterStmt(stmt ast.Stmt) scopeFrame {
	if s.opensBlockScope(stmt) {
		s.blocks = append(s.blocks, make(map[string]int))
		return scopeFrame{node: stmt, popBlock: true}
	}
	switch node := stmt.(type) {
	case *ast.RangeStmt:
		return s.enterRange(node)
	case *ast.AssignStmt:
		return s.enterAssign(node)
	case *ast.LabeledStmt:
		s.bindLabel(node.Label)
	case *ast.BranchStmt:
		s.bindLabel(node.Label)
	}
	return scopeFrame{node: stmt}
}

// opensBlockScope reports whether stmt opens a new lexical block, keeping a function body in its parameter block.
func (s *scopeResolver) opensBlockScope(stmt ast.Stmt) bool {
	switch stmt.(type) {
	case *ast.BlockStmt:
		return !s.parentIsFunc()
	case *ast.IfStmt, *ast.ForStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt, *ast.CaseClause, *ast.CommClause:
		return true
	default:
		return false
	}
}

// parentIsFunc reports whether the top frame on s.stack is a FuncDecl or FuncLit.
func (s *scopeResolver) parentIsFunc() bool {
	if len(s.stack) == 0 {
		return false
	}
	switch s.stack[len(s.stack)-1].node.(type) {
	case *ast.FuncDecl, *ast.FuncLit:
		return true
	default:
		return false
	}
}

// enterRange opens a range block and schedules short-declared key/value variables to enter scope at stmt.Body.
func (s *scopeResolver) enterRange(stmt *ast.RangeStmt) scopeFrame {
	s.blocks = append(s.blocks, make(map[string]int))
	frame := scopeFrame{node: stmt, popBlock: true}
	if stmt.Tok == token.DEFINE && stmt.Body != nil {
		var pending []pendingBinding
		pending = s.bindExprIdent(stmt.Key, pending)
		pending = s.bindExprIdent(stmt.Value, pending)
		frame.bodyTarget = stmt.Body
		frame.bodyBind = pending
	}
	return frame
}

// enterAssign records short variable declarations on stmt.Lhs to enter scope when stmt finishes.
func (s *scopeResolver) enterAssign(stmt *ast.AssignStmt) scopeFrame {
	if stmt.Tok != token.DEFINE || len(s.blocks) == 0 {
		return scopeFrame{node: stmt}
	}
	cur := s.blocks[len(s.blocks)-1]
	var pending []pendingBinding
	for i := 0; i < len(stmt.Lhs) && i < maxDeclsPerFile; i++ {
		ident, ok := stmt.Lhs[i].(*ast.Ident)
		if !ok || ident == nil || ident.Name == "_" {
			continue
		}
		if id, exists := cur[ident.Name]; exists {
			s.locals[ident] = id
			continue
		}
		pending = s.bindNewIdent(ident, pending)
	}
	return scopeFrame{node: stmt, exitBind: pending}
}

// enterValueSpec schedules local var and const spec names to enter scope after their initializers finish.
func (s *scopeResolver) enterValueSpec(spec *ast.ValueSpec) scopeFrame {
	if len(s.blocks) == 0 {
		return scopeFrame{node: spec}
	}
	var pending []pendingBinding
	for i := 0; i < len(spec.Names) && i < maxDeclsPerFile; i++ {
		pending = s.bindNewIdent(spec.Names[i], pending)
	}
	return scopeFrame{node: spec, exitBind: pending}
}

// bindExprIdent binds expr when it is a non-blank identifier and appends the binding to dst.
func (s *scopeResolver) bindExprIdent(expr ast.Expr, dst []pendingBinding) []pendingBinding {
	ident, ok := expr.(*ast.Ident)
	if !ok {
		return dst
	}
	return s.bindNewIdent(ident, dst)
}

// bindNewIdent assigns a fresh binding ID to ident when non-blank and appends it to dst.
func (s *scopeResolver) bindNewIdent(ident *ast.Ident, dst []pendingBinding) []pendingBinding {
	if ident == nil || ident.Name == "_" {
		return dst
	}
	s.nextID++
	s.locals[ident] = s.nextID
	return append(dst, pendingBinding{name: ident.Name, id: s.nextID})
}

// bindLabel links a statement label identifier to its enclosing function's label table.
func (s *scopeResolver) bindLabel(label *ast.Ident) {
	if label == nil || label.Name == "_" || len(s.funcLabels) == 0 {
		return
	}
	labels := s.funcLabels[len(s.funcLabels)-1]
	id, ok := labels[label.Name]
	if !ok {
		s.nextID++
		id = s.nextID
		labels[label.Name] = id
	}
	s.locals[label] = id
}

// applyBindings writes pending bindings into the innermost open lexical block.
func (s *scopeResolver) applyBindings(list []pendingBinding) {
	if len(list) == 0 || len(s.blocks) == 0 {
		return
	}
	cur := s.blocks[len(s.blocks)-1]
	for i := 0; i < len(list) && i < maxDeclsPerFile; i++ {
		cur[list[i].name] = list[i].id
	}
}

// enterExpr marks selector members and composite-literal struct keys, and resolves identifier uses.
func (s *scopeResolver) enterExpr(expr ast.Expr) {
	switch node := expr.(type) {
	case *ast.SelectorExpr:
		if node.Sel != nil {
			s.members[node.Sel] = true
		}
	case *ast.CompositeLit:
		s.recordCompositeLit(node)
	case *ast.Ident:
		s.resolveIdent(node)
	}
}

// resolveIdent links ident to its innermost lexical local binding when not a member or blank identifier.
func (s *scopeResolver) resolveIdent(ident *ast.Ident) {
	if ident == nil || ident.Name == "_" || s.members[ident] || s.locals[ident] > 0 {
		return
	}
	if id := s.lookup(ident.Name); id > 0 {
		s.locals[ident] = id
	}
}

// lookup searches open lexical blocks from innermost to outermost for name, returning 0 when unbound.
func (s *scopeResolver) lookup(name string) int {
	top := len(s.blocks) - 1
	for i := 0; i <= top && i < maxScopeDepth; i++ {
		if id, ok := s.blocks[top-i][name]; ok {
			return id
		}
	}
	return 0
}

// recordCompositeLit marks struct field keys in lit.Elts as members while leaving map and slice keys renamable.
func (s *scopeResolver) recordCompositeLit(lit *ast.CompositeLit) {
	litType := resolveCompositeLitType(lit.Type, s.inferredLit[lit], s.nonStruct)
	s.inferChildLitTypes(litType, lit.Elts)
	if isNonStructCompositeType(litType) {
		return
	}
	for i := 0; i < len(lit.Elts) && i < maxCompositeLiteralsPerFile; i++ {
		kv, ok := lit.Elts[i].(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := kv.Key.(*ast.Ident); ok {
			s.members[key] = true
		}
	}
}

// resolveCompositeLitType returns litType (or inferred when nil), resolving named package-level
// map and slice types recorded in nonStruct to their underlying type expression.
func resolveCompositeLitType(litType, inferred ast.Expr, nonStruct map[string]ast.Expr) ast.Expr {
	if litType == nil {
		litType = inferred
	}
	if ident, ok := instantiatedBase(litType).(*ast.Ident); ok && nonStruct[ident.Name] != nil {
		return nonStruct[ident.Name]
	}
	return litType
}

// instantiatedBase returns the generic type an instantiation names (Table for Table[string],
// Pair for Pair[K, V]), or expr itself when it is not an instantiation.
func instantiatedBase(expr ast.Expr) ast.Expr {
	switch e := expr.(type) {
	case *ast.IndexExpr:
		return e.X
	case *ast.IndexListExpr:
		return e.X
	default:
		return expr
	}
}

// isNonStructCompositeType reports whether expr denotes a map or array/slice composite literal type.
func isNonStructCompositeType(expr ast.Expr) bool {
	switch expr.(type) {
	case *ast.MapType, *ast.ArrayType:
		return true
	default:
		return false
	}
}

// derefStar strips at most one pointer indirection from expr for composite literal element type inference.
func derefStar(expr ast.Expr) ast.Expr {
	if star, ok := expr.(*ast.StarExpr); ok {
		return star.X
	}
	return expr
}

// recordUntypedChildLit maps expr to eltType when expr is an elided-type composite literal.
func recordUntypedChildLit(inferred map[*ast.CompositeLit]ast.Expr, expr, eltType ast.Expr) {
	if child, ok := expr.(*ast.CompositeLit); ok && child.Type == nil {
		inferred[child] = eltType
	}
}

// inferChildLitTypes records inferred composite types for untyped child literals inside map or slice literals.
func (s *scopeResolver) inferChildLitTypes(litType ast.Expr, elts []ast.Expr) {
	switch t := litType.(type) {
	case *ast.ArrayType:
		eltType := derefStar(t.Elt)
		for i := 0; i < len(elts) && i < maxCompositeLiteralsPerFile; i++ {
			val := elts[i]
			if kv, ok := val.(*ast.KeyValueExpr); ok {
				val = kv.Value
			}
			recordUntypedChildLit(s.inferredLit, val, eltType)
		}
	case *ast.MapType:
		keyType := derefStar(t.Key)
		valType := derefStar(t.Value)
		for i := 0; i < len(elts) && i < maxCompositeLiteralsPerFile; i++ {
			if kv, ok := elts[i].(*ast.KeyValueExpr); ok {
				recordUntypedChildLit(s.inferredLit, kv.Key, keyType)
				recordUntypedChildLit(s.inferredLit, kv.Value, valType)
			}
		}
	}
}

// renameLocals rewrites every resolved local in root (excluding member names and normalized package
// selectors) to a placeholder numbered by first use of its lexical binding, returning saved edits.
func renameLocals(root ast.Node, scopes scopeInfo, normalized map[*ast.Ident]bool) []savedIdent {
	if root == nil || len(scopes.locals) == 0 {
		return nil
	}
	placeholders := make(map[int]string)
	var saved []savedIdent
	ast.Inspect(root, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		id := scopes.locals[ident]
		if id > 0 && !scopes.members[ident] && !normalized[ident] {
			saved = append(saved, savedIdent{ident: ident, name: ident.Name})
			ident.Name = bindingPlaceholder(placeholders, id)
		}
		return true
	})
	return saved
}

// bindingPlaceholder returns the placeholder already given to binding id, or assigns the next free one.
func bindingPlaceholder(assigned map[int]string, id int) string {
	if canonical, ok := assigned[id]; ok {
		return canonical
	}
	canonical := "$" + strconv.Itoa(len(assigned))
	assigned[id] = canonical
	return canonical
}

// normalizeImportSelectors replaces package identifiers on the left of selector expressions with
// their import path unless shadowed in lexical scope, returning saved edits and rewritten idents.
func normalizeImportSelectors(root ast.Node, imports map[string]string, locals map[*ast.Ident]int) ([]savedIdent, map[*ast.Ident]bool) {
	if root == nil || len(imports) == 0 {
		return nil, nil
	}
	var saved []savedIdent
	normalized := make(map[*ast.Ident]bool)
	ast.Inspect(root, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		xIdent, ok := sel.X.(*ast.Ident)
		if !ok || locals[xIdent] > 0 {
			return true
		}
		if importPath, ok := imports[xIdent.Name]; ok {
			saved = append(saved, savedIdent{ident: xIdent, name: xIdent.Name})
			xIdent.Name = importPath
			normalized[xIdent] = true
		}
		return true
	})
	return saved, normalized
}

const maxFileImports = 4096

// fileImports maps the package identifiers a file's selector expressions use to their import paths.
// Unaliased imports map by their default package name, aliased imports map by their alias.
// Blank and dot imports are omitted because they bind no selector prefix.
func fileImports(file *ast.File) map[string]string {
	if file == nil {
		return nil
	}
	specs := util.GoImportSpecs(file)
	if len(specs) == 0 {
		return nil
	}
	imports := make(map[string]string, len(specs))
	for i := 0; i < len(specs) && i < maxFileImports; i++ {
		spec := specs[i]
		name := spec.Name
		if name == "" {
			name = hiss.DefaultImportName(spec.Path)
		}
		if name != "" && name != "_" && name != "." {
			imports[name] = spec.Path
		}
	}
	return imports
}

func checkUtilitySprawl(fset *token.FileSet, node *ast.File, relPath string, report *DedupeReport) {
	if strings.HasPrefix(relPath, "internal/util") || managedAsset(relPath) {
		return
	}

	ast.Inspect(node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}

		pos := fset.Position(call.Pos())
		checkAdHocGit(call, relPath, pos.Line, report)
		return true
	})
}

// collectSprawlForFile collects the findings applicable to the repository mode.
func collectSprawlForFile(fset *token.FileSet, node *ast.File, relPath string, engineMode bool, starts *[]adopterGitStart, report *DedupeReport) error {
	if !engineMode {
		collectAdopterGitStarts(fset, node, relPath, starts)
		return nil
	}
	if len(node.Decls) > maxDeclsPerFile {
		return fmt.Errorf("too many declarations in %s", relPath)
	}
	first := len(report.SprawlItems)
	checkUtilitySprawl(fset, node, relPath, report)
	items := report.SprawlItems[first:]
	if len(items) > maxScoreFindings {
		return fmt.Errorf("too many declarations or sprawl findings in %s", relPath)
	}
	assignSprawlFunctions(fset, node, relPath, items)
	return nil
}

// assignSprawlFunctions maps findings in this file to their enclosing function declaration.
func assignSprawlFunctions(fset *token.FileSet, node *ast.File, relPath string, items []SprawlItem) {
	for i := 0; i < len(node.Decls) && i < maxDeclsPerFile; i++ {
		fn, ok := node.Decls[i].(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		start := fset.Position(fn.Pos())
		for j := 0; j < len(items) && j < maxScoreFindings; j++ {
			item := &items[j]
			if item.File == relPath && item.pos >= fn.Pos() && item.pos < fn.End() {
				item.funcLine = start.Line
			}
		}
	}
}

// managedAsset reports whether relPath is an asset of a managed asset family
// (internal/managedasset): a file adoption writes into another repository, which has no
// internal/util, so the audited helpers cannot be called from it. The Go API compatibility
// gate, tools/apicompat/gate/main.go, is such a standalone program; .golangci.yml exempts the
// same file from the forbidigo rule this check mirrors.
func managedAsset(relPath string) bool {
	families := managedasset.Families()
	for index := 0; index < len(families) && index < managedasset.MaxFamilies; index++ {
		if slices.Contains(families[index].AssetPaths(), relPath) {
			return true
		}
	}
	return false
}

// gitSprawlReplacement names the audited git entry points because no single one answers for
// every call. util.RunGit and util.RunGitBytes (its bounded-output form) run under the
// caller's environment and the repository's own configuration, so recommending them alone
// reproduced the defect this rule exists to prevent -- a scanned tree's core.fsmonitor
// command executing during the scan. util.RunGitProbe scrubs that environment but is
// read-only by construction (internal/util/git_probe.go forces a five-second deadline and
// core.hooksPath=devnull), so recommending it alone tells a clone, fetch or commit to
// silently drop its hooks and die at five seconds. The .golangci.yml forbidigo rule for the
// same call names the same helpers (plus util.RunCommand, which answers for a non-git
// binary), and TestScanRepo_Boundary_SprawlAdviceMatchesTheLinterRule reads this constant's
// helper names and requires that message to carry each of them, so the two cannot drift
// apart unnoticed.
const gitSprawlReplacement = "util.RunGit(ctx, repoPath, ...) or util.RunGitBytes(ctx, repoPath, maxBytes, ...), " +
	"or util.RunGitProbe(ctx, repoPath, maxBytes, ...) for a read-only inspection of a repository Praetor does not own"

// gitCallForm records where a command constructor keeps the executable name and how to
// print the call.
type gitCallForm struct {
	nameIndex int
	pattern   string
}

// gitCallForms lists every constructor that can run git outside the audited git helpers,
// keyed by the package-qualified name the call is written with. exec.Command takes the name
// first and exec.CommandContext takes the context first. util.RunCommand and
// util.RunCommandBytes are audited exec entry points, but naming "git" to them bypasses the
// git helpers, which is how four call sites stayed out of this report (BUG-818): the rule
// matched the exec package only. Inside internal/util they are the implementation, so
// checkUtilitySprawl never inspects that package.
var gitCallForms = map[string]gitCallForm{
	"exec.Command":         {nameIndex: 0, pattern: `exec.Command("git", ...)`},
	"exec.CommandContext":  {nameIndex: 1, pattern: `exec.CommandContext(ctx, "git", ...)`},
	"util.RunCommand":      {nameIndex: 2, pattern: `util.RunCommand(ctx, dir, "git", ...)`},
	"util.RunCommandBytes": {nameIndex: 2, pattern: `util.RunCommandBytes(ctx, dir, "git", maxBytes, ...)`},
}

// matchGitCall checks whether call matches one of gitCallForms and runs git.
func matchGitCall(call *ast.CallExpr) (gitCallForm, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return gitCallForm{}, false
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		return gitCallForm{}, false
	}
	form, ok := gitCallForms[ident.Name+"."+sel.Sel.Name]
	if !ok || len(call.Args) <= form.nameIndex {
		return gitCallForm{}, false
	}
	lit, ok := call.Args[form.nameIndex].(*ast.BasicLit)
	if !ok || lit.Value != `"git"` {
		return gitCallForm{}, false
	}
	return form, true
}

// checkAdHocGit reports a git execution that bypasses the audited git helpers and names the
// helper to use instead.
//
// The name index comes from gitCallForms. Asserting a literal "git" at Args[0] for every
// constructor left the CommandContext arm dead by construction -- Args[0] is then the
// context expression, never a BasicLit -- so exec.CommandContext(ctx, "git", ...) passed the
// name check and was dropped one line later (BUG-755, and one clause of BUG-818).
func checkAdHocGit(call *ast.CallExpr, relPath string, line int, report *DedupeReport) {
	form, ok := matchGitCall(call)
	if !ok {
		return
	}
	report.SprawlItems = append(report.SprawlItems, SprawlItem{
		File:        relPath,
		Line:        line,
		pos:         call.Pos(),
		Pattern:     form.pattern,
		Replacement: gitSprawlReplacement,
	})
}

// isEngineRepo reports whether the repository at repoPath declares the engine module path.
// When go.mod is missing or declares no module path, it reports false. Any other error
// reading go.mod is wrapped and returned.
func isEngineRepo(repoPath string) (bool, error) {
	modPath, err := gomanifest.ReadModulePath(repoPath)
	if err == nil {
		return modPath == gomanifest.EngineModulePath, nil
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, gomanifest.ErrNoModulePath) {
		return false, nil
	}
	return false, fmt.Errorf("read module path: %w", err)
}

// maxAdopterGitStarts bounds recorded direct git invocations in an adopted repository (HISS-02).
const maxAdopterGitStarts = 10000

// maxDeclsPerFile bounds declarations inspected per file (HISS-02).
const maxDeclsPerFile = 4096

// adopterGitStart records one direct git invocation outside audited engine helpers.
type adopterGitStart struct {
	file     string
	line     int
	pattern  string
	funcName string
	funcLine int
}

// adopterGitFunction tracks a function or package site that invokes git directly.
type adopterGitFunction struct {
	file      string
	funcName  string
	firstLine int
	count     int
}

func collectAdopterGitStarts(fset *token.FileSet, node *ast.File, relPath string, starts *[]adopterGitStart) {
	if managedAsset(relPath) {
		return
	}
	for i := 0; i < len(node.Decls) && i < maxDeclsPerFile && len(*starts) < maxAdopterGitStarts; i++ {
		collectDeclGitStarts(fset, node.Decls[i], relPath, starts)
	}
}

// collectDeclGitStarts records git calls and their enclosing function, if any.
func collectDeclGitStarts(fset *token.FileSet, decl ast.Decl, relPath string, starts *[]adopterGitStart) {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		name := enclosingFuncDeclName(d)
		fLine := fset.Position(d.Pos()).Line
		ast.Inspect(d, func(n ast.Node) bool {
			recordCallGitStart(fset, n, relPath, name, fLine, starts)
			return true
		})
	case *ast.GenDecl:
		name := filepath.Base(relPath)
		ast.Inspect(d, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				recordCallGitStart(fset, call, relPath, name, 0, starts)
			}
			return true
		})
	}
}

func recordCallGitStart(fset *token.FileSet, n ast.Node, relPath, funcName string, funcLine int, starts *[]adopterGitStart) {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return
	}
	form, ok := matchGitCall(call)
	if !ok || len(*starts) >= maxAdopterGitStarts {
		return
	}
	pos := fset.Position(call.Pos())
	*starts = append(*starts, adopterGitStart{
		file:     relPath,
		line:     pos.Line,
		pattern:  form.pattern,
		funcName: funcName,
		funcLine: funcLine,
	})
}

func enclosingFuncDeclName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Name == nil {
		return ""
	}
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		if recvType, ok := hiss.ReceiverTypeName(fn.Recv.List[0].Type); ok && recvType != "" {
			return recvType + "." + fn.Name.Name
		}
	}
	return fn.Name.Name
}

func resolveAdopterGitSprawl(starts []adopterGitStart, report *DedupeReport) {
	if len(starts) == 0 {
		return
	}
	candidates := groupGitCandidates(starts)
	if len(candidates) <= 1 {
		return
	}
	sortGitCandidates(candidates)
	helper := candidates[0]
	reportAdopterSprawl(starts, helper, report)
}

func groupGitCandidates(starts []adopterGitStart) []adopterGitFunction {
	type candidateKey struct {
		file     string
		funcName string
	}
	groups := make(map[candidateKey]*adopterGitFunction)
	var ordered []*adopterGitFunction

	for i := 0; i < len(starts) && i < maxAdopterGitStarts; i++ {
		s := starts[i]
		key := candidateKey{file: s.file, funcName: s.funcName}
		existing, found := groups[key]
		if !found {
			entry := &adopterGitFunction{
				file:      s.file,
				funcName:  s.funcName,
				firstLine: s.funcLine,
				count:     1,
			}
			groups[key] = entry
			ordered = append(ordered, entry)
		} else {
			existing.count++
		}
	}

	result := make([]adopterGitFunction, len(ordered))
	for i := 0; i < len(ordered) && i < maxAdopterGitStarts; i++ {
		result[i] = *ordered[i]
	}
	return result
}

func sortGitCandidates(candidates []adopterGitFunction) {
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].count != candidates[j].count {
			return candidates[i].count > candidates[j].count
		}
		if candidates[i].file != candidates[j].file {
			return candidates[i].file < candidates[j].file
		}
		return candidates[i].firstLine < candidates[j].firstLine
	})
}

func reportAdopterSprawl(starts []adopterGitStart, helper adopterGitFunction, report *DedupeReport) {
	replacement := fmt.Sprintf("route through the repository's one git helper, %s:%s (HISS-19: one behaviour, one implementation)", helper.file, helper.funcName)
	for i := 0; i < len(starts) && i < maxAdopterGitStarts; i++ {
		s := starts[i]
		if s.file == helper.file && s.funcName == helper.funcName {
			continue
		}
		report.SprawlItems = append(report.SprawlItems, SprawlItem{
			File:        s.file,
			Line:        s.line,
			funcLine:    s.funcLine,
			Pattern:     s.pattern,
			Replacement: replacement,
		})
	}
	sort.Slice(report.SprawlItems, func(i, j int) bool {
		if report.SprawlItems[i].File != report.SprawlItems[j].File {
			return report.SprawlItems[i].File < report.SprawlItems[j].File
		}
		return report.SprawlItems[i].Line < report.SprawlItems[j].Line
	})
}

// collectDuplicates partitions duplicate groups into report Duplicates or Excepted based on exception rules and sorts each slice by hash.
func collectDuplicates(hashMap map[string][]FileLocation, locMap map[string]int, exceptions []config.Exception, today time.Time, used []bool, report *DedupeReport) {
	bodyGroups := collectBodyGroups(hashMap, report)
	for hash, locs := range hashMap {
		isBody := report.isBodyHash(hash)
		if len(locs) <= 1 || (!isBody && subsumedByBodyGroup(locs, bodyGroups)) {
			continue
		}
		kind := CloneKindLiteral
		if isBody {
			kind = CloneKindFunction
		}
		group, allExcepted := classifyDuplicateGroup(DuplicateGroup{Kind: kind, Hash: hash, LOC: locMap[hash], Locations: locs}, "", exceptions, today, used, false)
		if allExcepted {
			report.Excepted = append(report.Excepted, group)
		} else {
			report.Duplicates = append(report.Duplicates, group)
		}
	}
	sort.Slice(report.Duplicates, func(i, j int) bool {
		return report.Duplicates[i].Hash < report.Duplicates[j].Hash
	})
	sort.Slice(report.Excepted, func(i, j int) bool {
		return report.Excepted[i].Hash < report.Excepted[j].Hash
	})
}

// collectBodyGroups returns the location slices of duplicate groups in hashMap whose hash came
// from a whole function body.
func collectBodyGroups(hashMap map[string][]FileLocation, report *DedupeReport) [][]FileLocation {
	var groups [][]FileLocation
	for hash, locs := range hashMap {
		if len(locs) > 1 && report.isBodyHash(hash) {
			groups = append(groups, locs)
		}
	}
	return groups
}

// subsumedByBodyGroup reports whether any of the first maxScoreFindings groups in bodyGroups
// encloses every location in litLocs.
func subsumedByBodyGroup(litLocs []FileLocation, bodyGroups [][]FileLocation) bool {
	for i := 0; i < len(bodyGroups) && i < maxScoreFindings; i++ {
		if groupEnclosesAll(bodyGroups[i], litLocs) {
			return true
		}
	}
	return false
}

// advanceToEnclosingSpan advances bi until bodyLocs[bi] encloses target or bodyLocs is exhausted.
func advanceToEnclosingSpan(bodyLocs []FileLocation, start int, target FileLocation) int {
	bi := start
	for bi < len(bodyLocs) && bi < maxScoreFindings && !spanEncloses(bodyLocs[bi], target) {
		bi++
	}
	return bi
}

// groupEnclosesAll reports whether every location in litLocs is enclosed by a matching body span
// in bodyLocs in scan order, allowing multiple literals inside the same cloned body span.
func groupEnclosesAll(bodyLocs, litLocs []FileLocation) bool {
	if len(bodyLocs) == 0 || len(litLocs) == 0 || len(litLocs) > maxScoreFindings {
		return false
	}
	bi := 0
	for li := 0; li < len(litLocs) && li < maxScoreFindings; li++ {
		bi = advanceToEnclosingSpan(bodyLocs, bi, litLocs[li])
		if bi >= len(bodyLocs) {
			return false
		}
	}
	return true
}

// spanEncloses reports whether outer and inner share a path and outer's Line..EndLine span covers inner's.
func spanEncloses(outer, inner FileLocation) bool {
	return outer.Path == inner.Path && outer.Line <= inner.Line && inner.EndLine <= outer.EndLine
}

const globCharacters = "*?[]\\"

func exceptionLanguage(entry config.Exception) string {
	if entry.Path != "" {
		if lang := sourceLanguageOf(entry.Path); lang != "" {
			return lang
		}
		return "unknown"
	}
	if entry.Glob != "" {
		return globLanguage(entry.Glob)
	}
	return "unknown"
}

func globLanguage(glob string) string {
	ext := filepath.Ext(glob)
	if ext == "" || strings.ContainsAny(ext, globCharacters) {
		return "unknown"
	}
	if isWorkflowYAML(glob) {
		return "yaml"
	}
	if lang := util.SourceLanguage("file" + ext); lang != "" {
		return lang
	}
	return "unknown"
}

func isScannedLanguage(lang string, report *DedupeReport) bool {
	if lang == "" || lang == "unknown" {
		return false
	}
	if lang == goLanguage && report.TotalFilesScanned > 0 {
		return true
	}
	if report.ForeignScanned != nil {
		_, ok := report.ForeignScanned[lang]
		return ok
	}
	return false
}

func collectStaleExceptions(exceptions []config.Exception, used []bool, report *DedupeReport) {
	for i := 0; i < len(exceptions) && i < config.MaxExceptions; i++ {
		if used[i] {
			continue
		}
		classifyUnusedException(exceptions[i], report)
	}
}

func classifyUnusedException(entry config.Exception, report *DedupeReport) {
	lang := exceptionLanguage(entry)
	if isScannedLanguage(lang, report) {
		report.StaleExceptions = append(report.StaleExceptions, fmt.Sprintf(
			"exceptions entry %s (%s): excuses no duplicate function block; remove the entry",
			entry.Target(), config.ExceptionRuleDedupe))
		return
	}
	report.NotCheckedExceptions = append(report.NotCheckedExceptions, fmt.Sprintf(
		"exceptions entry %s (%s): %s not scanned by this run; not checked",
		entry.Target(), config.ExceptionRuleDedupe, lang))
}

// classifyDuplicateGroup checks exception coverage for each location in a duplicate group and returns whether all locations are excused.
func classifyDuplicateGroup(group DuplicateGroup, mainRoot string, exceptions []config.Exception, today time.Time, used []bool, foreign bool) (DuplicateGroup, bool) {
	group.Locations = append([]FileLocation(nil), group.Locations...)
	allExcepted := true
	var groupExceptions []ExceptionEntry
	seen := make(map[*config.Exception]bool)

	for i := range group.Locations {
		live := judgeLocation(&group.Locations[i], mainRoot, group.Hash, exceptions, today, used, foreign)
		if live != nil {
			if !seen[live] {
				seen[live] = true
				groupExceptions = append(groupExceptions, ExceptionEntry{
					Path:    live.Path,
					Reason:  live.Reason,
					Expires: live.Expires,
				})
			}
		} else {
			allExcepted = false
		}
	}
	if allExcepted {
		group.Exceptions = groupExceptions
	}
	return group, allExcepted
}

// judgeLocation checks a file location against dedupe exceptions, marking expired dates and returning active exceptions for the main root.
func judgeLocation(loc *FileLocation, mainRoot, hash string, exceptions []config.Exception, today time.Time, used []bool, foreign bool) *config.Exception {
	// Entries belong to the main manifest, so the same path in another root cannot use them.
	if loc.Root != "" && loc.Root != mainRoot {
		return nil
	}
	var live, expired *config.Exception
	if foreign {
		live, expired = config.DedupeExceptionForForeign(exceptions, loc.Path, hash, loc.Line, today, used)
	} else {
		live, expired = config.DedupeExceptionFor(exceptions, loc.Path, hash, loc.Line, today, used)
	}
	if live == nil && expired != nil {
		loc.Expired = expired.Expires
	}
	return live
}

// maxScoreFindings bounds the finding records inspected when scoring.
const maxScoreFindings = 1000000

// findingFunction is one participating function: its file and declaration line.
type findingFunction struct {
	file string
	line int
}

// countFindingFunctions counts each file and declaration line once across all findings.
func countFindingFunctions(report *DedupeReport) int {
	seen := make(map[findingFunction]struct{})
	if len(report.Duplicates) > maxScoreFindings || len(report.SprawlItems) > maxScoreFindings {
		return report.TotalFuncsScanned
	}
	for i := 0; i < len(report.Duplicates) && i < maxScoreFindings; i++ {
		if !report.addDuplicateParticipants(report.Duplicates[i], seen) {
			return report.TotalFuncsScanned
		}
	}
	for i := 0; i < len(report.SprawlItems) && i < maxScoreFindings; i++ {
		item := report.SprawlItems[i]
		if item.funcLine > 0 {
			seen[findingFunction{item.File, item.funcLine}] = struct{}{}
		}
	}
	return len(seen)
}

// addDuplicateParticipants adds the function each location of group belongs to (participantLine)
// to seen; false when the group has more locations than maxScoreFindings, which the caller
// scores as every scanned function.
func (r *DedupeReport) addDuplicateParticipants(group DuplicateGroup, seen map[findingFunction]struct{}) bool {
	if len(group.Locations) > maxScoreFindings {
		return false
	}
	for j := 0; j < len(group.Locations) && j < maxScoreFindings; j++ {
		loc := group.Locations[j]
		if start, ok := r.participantLine(group.Kind, loc); ok {
			seen[findingFunction{loc.Path, start}] = struct{}{}
		}
	}
	return true
}

// calculateScore deducts 100 times the number of participating functions divided by scanned functions;
// the denominator is at least one and the score is bounded to 0..100.
func calculateScore(report *DedupeReport) {
	// A score over an empty set is not a result. This detector reads Go sources only, so on a
	// TypeScript, Rust or Python repository it scanned nothing -- and reporting 100% and
	// Passed for a tree it never opened is a clean bill of health nobody earned. Measured on a
	// repository with 510 TypeScript and Svelte files: zero scanned, 100.0%, passed.
	//
	// Applicable is false instead, the score stays zero, and the caller reports that the check
	// did not apply rather than that the repository is clean.
	report.Applicable = report.TotalFilesScanned > 0
	report.Partial = report.Applicable && len(report.Unscanned) > 0
	if !report.Applicable {
		report.CleanlinessScore = 0
		report.Passed = len(report.ForeignScanned) > 0 && len(report.ForeignDuplicates) == 0 &&
			len(report.StaleExceptions) == 0 && report.ForeignSkipped == ""
		return
	}
	report.FindingFunctions = countFindingFunctions(report)
	deduction := 100 * float64(report.FindingFunctions) / float64(max(1, report.TotalFuncsScanned))
	score := 100.0 - deduction
	if score < 0.0 {
		score = 0.0
	}
	report.CleanlinessScore = score
	// A finding the verdict never mentions is a finding nobody acts on. Five points per
	// sprawl item against an 80 threshold meant four ad-hoc utility call sites scored 80
	// and passed, so the gate reported success while listing the infractions underneath
	// it. Every sprawl item now has to be resolved or waived, exactly like a clone.
	//
	// The finding lists are the verdict, and the score only describes how far a failing
	// repository is from clean: with all three lists (Duplicates, SprawlItems, StaleExceptions)
	// empty every deduction is zero and the score is always exactly 100, so keeping "score >= 80"
	// in the condition was dead logic that another finding category would have slipped past
	// unnoticed.
	//
	// order engine-dedupe-jscpd-skip-fails-closed-20261027: any foreign clone scan skip (missing
	// jscpd, version mismatch) fails closed so missing tooling never silently bypasses non-Go clone
	// detection. Applicable and not-applicable reports both get Passed=false.
	report.Passed = len(report.Duplicates) == 0 && len(report.ForeignDuplicates) == 0 &&
		len(report.SprawlItems) == 0 && len(report.StaleExceptions) == 0 && report.ForeignSkipped == ""
}
