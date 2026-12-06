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

// DuplicateGroup contains instances of duplicated code.
type DuplicateGroup struct {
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
// scanning at most maxDeclsPerFile spans and returning line when none matches.
func (r *DedupeReport) enclosingFuncLine(path string, line int) int {
	spans := r.funcSpans[path]
	for i := 0; i < len(spans) && i < maxDeclsPerFile; i++ {
		if spans[i].start <= line && line <= spans[i].end {
			return spans[i].start
		}
	}
	return line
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

	fset := token.NewFileSet()
	funcHashMap := make(map[string][]FileLocation)
	funcLocMap := make(map[string]int)
	var adopterStarts []adopterGitStart

	for _, relPath := range scannableGoFiles(scope, report) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := scanGoFile(ctx, fset, filepath.Join(repoPath, relPath), relPath, funcHashMap, funcLocMap, engineMode, &adopterStarts, report); err != nil {
			return nil, err
		}
	}

	if !engineMode {
		resolveAdopterGitSprawl(adopterStarts, report)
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

// scanGoFile counts scanned functions and collects clone and sprawl candidates with source ends.
func scanGoFile(ctx context.Context, fset *token.FileSet, path, relPath string, hashMap map[string][]FileLocation, locMap map[string]int, engineMode bool, adopterStarts *[]adopterGitStart, report *DedupeReport) error {
	content, err := contextopt.ReadSnapshot(ctx, path)
	if err != nil {
		return fmt.Errorf("read dedupe source %s: %w", relPath, err)
	}
	node, err := parser.ParseFile(fset, path, content, parser.ParseComments)
	if err != nil {
		return fmt.Errorf("parse dedupe source %s: %w", relPath, err)
	}

	if util.IsGeneratedGoSource(node) {
		report.SkippedGeneratedFiles++
		return nil
	}
	report.TotalFilesScanned++

	if err := collectSprawlForFile(fset, node, relPath, engineMode, adopterStarts, report); err != nil {
		return err
	}

	imports := fileImports(node)
	if err := scanFuncDecls(fset, node, relPath, imports, hashMap, locMap, report); err != nil {
		return err
	}
	return scanFileLiterals(fset, node, relPath, imports, hashMap, locMap)
}

// scanFuncDecls scans up to maxDeclsPerFile declarations in node for function bodies,
// skipping bodyless declarations and returning the first scanFuncDecl error.
func scanFuncDecls(fset *token.FileSet, node *ast.File, relPath string, imports map[string]string, hashMap map[string][]FileLocation, locMap map[string]int, report *DedupeReport) error {
	for i := 0; i < len(node.Decls) && i < maxDeclsPerFile; i++ {
		fn, ok := node.Decls[i].(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		if err := scanFuncDecl(fset, fn, relPath, imports, hashMap, locMap, report); err != nil {
			return err
		}
	}
	return nil
}

// scanFuncDecl counts fn, records its line span, and adds qualifying body clone keys to hashMap and locMap.
// It returns a wrapped error when printing the normalized body fails.
func scanFuncDecl(fset *token.FileSet, fn *ast.FuncDecl, relPath string, imports map[string]string, hashMap map[string][]FileLocation, locMap map[string]int, report *DedupeReport) error {
	report.TotalFuncsScanned++
	pos := fset.Position(fn.Pos())
	endLine := fset.Position(fn.End()).Line
	report.recordFuncSpan(relPath, pos.Line, endLine)

	hashKey, lines, err := cloneKey(fset, fn, imports)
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
	locals   map[string]bool
	hashMap  map[string][]FileLocation
	locMap   map[string]int
	count    int
	depth    int
	err      error
}

// scanFileLiterals walks function bodies across up to maxDeclsPerFile declarations in node to hash
// qualifying outermost composite literals, returning an error if literal limits or printing fail.
func scanFileLiterals(fset *token.FileSet, node *ast.File, relPath string, imports map[string]string, hashMap map[string][]FileLocation, locMap map[string]int) error {
	w := literalWalker{
		fset:    fset,
		relPath: relPath,
		imports: imports,
		hashMap: hashMap,
		locMap:  locMap,
	}
	for i := 0; i < len(node.Decls) && i < maxDeclsPerFile; i++ {
		fn, ok := node.Decls[i].(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		w.funcName = fn.Name.Name
		w.locals = localNames(fn)
		w.depth = 0
		ast.Inspect(fn.Body, w.visit)
		if w.err != nil {
			return w.err
		}
	}
	return nil
}

// visit is the ast.Inspect callback that tracks ancestor depth and prunes traversal when an error
// is set, depth reaches maxLiteralWalkDepth, or recordLiteral records a qualifying composite literal.
func (w *literalWalker) visit(n ast.Node) bool {
	if n == nil {
		if w.depth > 0 {
			w.depth--
		}
		return true
	}
	if w.err != nil || w.depth >= maxLiteralWalkDepth {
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
	hashKey, lines, err := nodeCloneKey(w.fset, lit, w.imports, w.locals)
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

// cloneKey hashes a function body with its locals renamed canonically and its imported
// package selectors normalized, returning the key and the printed body's line count.
//
// The key used to be the printed body text, so renaming one local variable in a copied
// function produced a different hash and the pair stopped being a clone group: the cheapest
// possible evasion of the rule. Parameters, results, the receiver and every local are now
// renamed before printing, numbered in the order the body first uses them, so two bodies that
// differ only in what their locals are called print identically, while a body that uses a
// different local in the same place still differs. Numbering by use rather than declaration
// keeps an unused receiver or parameter from shifting every later name. Imported package
// identifiers on the left of selector expressions are normalised to the import path so that
// an import alias does not hide a copy. The renamed body is only hashed, never shown.
func cloneKey(fset *token.FileSet, fn *ast.FuncDecl, imports map[string]string) (string, int, error) {
	return nodeCloneKey(fset, fn.Body, imports, localNames(fn))
}

// nodeCloneKey normalizes import selectors and local names in root, restores the AST after printing,
// and returns the 8-byte SHA-256 hex digest and printed line count, or any printer error.
func nodeCloneKey(fset *token.FileSet, root ast.Node, imports map[string]string, locals map[string]bool) (string, int, error) {
	savedImports := normalizeImportSelectors(root, imports, locals)
	savedLocals := renameLocals(root, locals)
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

// localNames returns the names the function declares for itself.
func localNames(fn *ast.FuncDecl) map[string]bool {
	c := localCollector{names: make(map[string]bool)}
	c.fields(fn.Recv)
	c.fields(fn.Type.Params)
	c.fields(fn.Type.Results)
	ast.Inspect(fn.Body, c.visit)
	return c.names
}

type localCollector struct {
	names map[string]bool
}

func (c *localCollector) add(expr ast.Expr) {
	if ident, ok := expr.(*ast.Ident); ok && ident != nil && ident.Name != "_" {
		c.names[ident.Name] = true
	}
}

func (c *localCollector) fields(list *ast.FieldList) {
	if list == nil {
		return
	}
	for _, field := range list.List {
		for _, name := range field.Names {
			c.add(name)
		}
	}
}

// visit records the declarations a body can make: short variable declarations, var and const
// specs, range variables, closure parameters and labels.
func (c *localCollector) visit(n ast.Node) bool {
	switch node := n.(type) {
	case *ast.AssignStmt:
		if node.Tok == token.DEFINE {
			for _, lhs := range node.Lhs {
				c.add(lhs)
			}
		}
	case *ast.ValueSpec:
		for _, name := range node.Names {
			c.add(name)
		}
	case *ast.RangeStmt:
		if node.Tok == token.DEFINE {
			c.add(node.Key)
			c.add(node.Value)
		}
	case *ast.FuncLit:
		c.fields(node.Type.Params)
		c.fields(node.Type.Results)
	case *ast.LabeledStmt:
		c.add(node.Label)
	}
	return true
}

// renameLocals rewrites every use of a local in root to a placeholder numbered by first use
// and returns the touched identifiers so the caller can restore the AST after printing.
// The placeholder is not a valid Go identifier, so it cannot collide with a package-level name
// the node also uses. A selector's member and a composite literal's key name a field rather
// than a local, so they keep their names: renaming them would merge two nodes that read
// different fields.
func renameLocals(root ast.Node, locals map[string]bool) []savedIdent {
	if root == nil || len(locals) == 0 {
		return nil
	}
	members := make(map[*ast.Ident]bool)
	placeholders := make(map[string]string, len(locals))
	var saved []savedIdent
	ast.Inspect(root, func(n ast.Node) bool {
		if recordMemberIdent(n, members) {
			return true
		}
		ident, ok := n.(*ast.Ident)
		if ok && locals[ident.Name] && !members[ident] {
			saved = append(saved, savedIdent{ident: ident, name: ident.Name})
			ident.Name = placeholder(placeholders, ident.Name)
		}
		return true
	})
	return saved
}

// recordMemberIdent marks selector fields and identifier keys of key-value expressions in members
// so renameLocals leaves them unchanged, returning true when n is either expression kind.
func recordMemberIdent(n ast.Node, members map[*ast.Ident]bool) bool {
	switch node := n.(type) {
	case *ast.SelectorExpr:
		members[node.Sel] = true
		return true
	case *ast.KeyValueExpr:
		if key, ok := node.Key.(*ast.Ident); ok {
			members[key] = true
		}
		return true
	default:
		return false
	}
}

// placeholder returns the placeholder already given to name, or the next free one.
func placeholder(assigned map[string]string, name string) string {
	if canonical, ok := assigned[name]; ok {
		return canonical
	}
	canonical := "$" + strconv.Itoa(len(assigned))
	assigned[name] = canonical
	return canonical
}

// normalizeImportSelectors replaces package identifiers on the left of selector expressions
// with their import path, unless the identifier is shadowed by a local variable or parameter,
// and returns the touched identifiers for restoration after printing.
func normalizeImportSelectors(root ast.Node, imports map[string]string, locals map[string]bool) []savedIdent {
	if root == nil || len(imports) == 0 {
		return nil
	}
	var saved []savedIdent
	ast.Inspect(root, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		xIdent, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if importPath, ok := imports[xIdent.Name]; ok && !locals[xIdent.Name] {
			saved = append(saved, savedIdent{ident: xIdent, name: xIdent.Name})
			xIdent.Name = importPath
		}
		return true
	})
	return saved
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
		if len(locs) <= 1 || (!report.isBodyHash(hash) && subsumedByBodyGroup(locs, bodyGroups)) {
			continue
		}
		group, allExcepted := classifyDuplicateGroup(DuplicateGroup{Hash: hash, LOC: locMap[hash], Locations: locs}, "", exceptions, today, used, false)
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

// groupEnclosesAll reports whether each location in litLocs matches a distinct enclosing span in
// bodyLocs in scan order, inspecting at most maxScoreFindings entries per slice.
func groupEnclosesAll(bodyLocs, litLocs []FileLocation) bool {
	if len(litLocs) > len(bodyLocs) {
		return false
	}
	bi := 0
	for li := 0; li < len(litLocs) && li < maxScoreFindings; li++ {
		for bi < len(bodyLocs) && bi < maxScoreFindings && !spanEncloses(bodyLocs[bi], litLocs[li]) {
			bi++
		}
		if bi >= len(bodyLocs) {
			return false
		}
		bi++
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

// countFindingFunctions counts each file and declaration line once across all findings.
func countFindingFunctions(report *DedupeReport) int {
	type key struct {
		file string
		line int
	}
	seen := make(map[key]struct{})
	if len(report.Duplicates) > maxScoreFindings || len(report.SprawlItems) > maxScoreFindings {
		return report.TotalFuncsScanned
	}
	for i := 0; i < len(report.Duplicates) && i < maxScoreFindings; i++ {
		locations := report.Duplicates[i].Locations
		if len(locations) > maxScoreFindings {
			return report.TotalFuncsScanned
		}
		for j := 0; j < len(locations) && j < maxScoreFindings; j++ {
			loc := locations[j]
			seen[key{loc.Path, report.enclosingFuncLine(loc.Path, loc.Line)}] = struct{}{}
		}
	}
	for i := 0; i < len(report.SprawlItems) && i < maxScoreFindings; i++ {
		item := report.SprawlItems[i]
		if item.funcLine > 0 {
			seen[key{item.File, item.funcLine}] = struct{}{}
		}
	}
	return len(seen)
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
