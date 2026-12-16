package editor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/needs"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// maxLanguageObservations bounds the language list normalizeLanguages accepts: caller
	// languages, the needs analyzers' markers and the scan's distinct file languages.
	maxLanguageObservations = util.DefaultDiscoveryEntries + maxLoopBound + 32
	// lspBinaryName is the file the Praetor language server is built as.
	lspBinaryName = "standards-lsp"
)

// defaultPrivateDirs are the agent state trees a repository keeps out of Git; ignoredWorkspaceDir
// skips the same names while scanning.
var defaultPrivateDirs = []string{".workingdir", ".workingdir2"}

// ErrWorkspaceScanBound reports a language scan that met more files than Options.MaxWorkspaceFiles
// admits. A caller that lets the operator raise the bound matches it to name the flag that does.
var ErrWorkspaceScanBound = errors.New("editor language scan exceeds its file bound")

// workspaceFileBound resolves Options.MaxWorkspaceFiles: zero applies the discovery default adoption
// shares, and a value outside 1..util.DiscoveryEntriesCeiling is refused rather than clamped, so no
// caller can lift the scan past the ceiling the operator's flag is held to (issue #535).
func workspaceFileBound(requested int) (int, error) {
	if requested == 0 {
		return util.DefaultDiscoveryEntries, nil
	}
	if requested < 0 || requested > util.DiscoveryEntriesCeiling {
		return 0, fmt.Errorf("editor workspace file bound %d must be 1..%d", requested, util.DiscoveryEntriesCeiling)
	}
	return requested, nil
}

// Command is a repository command already selected by a caller or observed at a
// supported repository boundary. Renderers must not invent commands.
type Command struct {
	Label   string   `json:"label"`
	Program string   `json:"program"`
	Args    []string `json:"args,omitempty"`
	Group   string   `json:"group,omitempty"`
}

// ExtensionRecommendation carries a caller-supplied registry observation. The
// renderer filters this input but does not independently prove publication.
type ExtensionRecommendation struct {
	ID       string `json:"id"`
	Registry string `json:"registry"`
	// Verified records that the caller checked ID in Registry.
	Verified bool `json:"verified"`
}

// Plan is the immutable capability input shared by every editor renderer. Every renderer
// reads the plan and nothing else: a capability the resolver rejected is omitted from the
// generated file rather than asserted anyway (issue #365).
type Plan struct {
	Editors   []string
	Languages []string
	Commands  []Command
	// Complexity carries the ceilings the repository's own policy resolves to, so an IDE
	// inspection profile cannot contradict what `praetorctl audit` enforces (issue #360).
	Complexity  config.ComplexityPolicy
	Extensions  []string
	LSPPath     string
	PrivateDirs []string
}

// resolvePlan builds the capability plan for an already-normalized, non-empty editors list.
// Normalizing and validating editor ids is SynthesizeContext's job (one behaviour, one
// implementation, HISS-19): resolvePlan trusts editors rather than re-deriving and
// re-validating it from opts.Editors a second time.
func resolvePlan(ctx context.Context, opts Options, editors []string) (Plan, error) {
	root := opts.WorkspaceRoot
	if root == "" {
		root = "."
	}
	languages, err := normalizeLanguages(opts.Languages)
	if err != nil {
		return Plan{}, err
	}
	fileBound, err := workspaceFileBound(opts.MaxWorkspaceFiles)
	if err != nil {
		return Plan{}, err
	}
	observed, err := detectWorkspaceLanguages(ctx, root, fileBound)
	if err != nil {
		return Plan{}, err
	}
	languages, err = normalizeLanguages(append(append(languages, observed...), profileLanguages(opts.Archetype)...))
	if err != nil {
		return Plan{}, err
	}
	commands := opts.Commands
	if commands == nil {
		commands, err = detectWorkspaceCommands(ctx, root)
		if err != nil {
			return Plan{}, err
		}
	}
	commands, err = validateCommands(commands)
	if err != nil {
		return Plan{}, err
	}
	extensions := verifiedExtensions(opts.Extensions, opts.ExtensionRegistry)
	lspPath := resolveLSPPath(opts, root, languages)
	privateDirs := normalizePrivateDirs(opts.PrivateDirs)
	return Plan{Editors: editors, Languages: languages, Commands: commands,
		Complexity: opts.Complexity.WithHISSDefaults(), Extensions: extensions,
		LSPPath: lspPath, PrivateDirs: privateDirs}, nil
}

// DetectWorkspaceLanguages returns bounded observed language capabilities. It
// reuses the needs analyzer registry for project markers and supplements it with
// source/config formats that do not have dependency analyzers. The scan walks at most
// util.DefaultDiscoveryEntries files.
func DetectWorkspaceLanguages(root string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultIOTimeout)
	defer cancel()
	return DetectWorkspaceLanguagesBounded(ctx, root, util.DefaultDiscoveryEntries)
}

// DetectWorkspaceLanguagesBounded returns bounded observed language capabilities under ctx,
// scanning at most fileBound files (zero selects util.DefaultDiscoveryEntries).
func DetectWorkspaceLanguagesBounded(ctx context.Context, root string, fileBound int) ([]string, error) {
	if ctx == nil {
		return nil, errors.New("workspace language scan requires a context")
	}
	runCtx, cancel := context.WithTimeout(ctx, defaultIOTimeout)
	defer cancel()
	bound, err := workspaceFileBound(fileBound)
	if err != nil {
		return nil, err
	}
	return detectWorkspaceLanguages(runCtx, root, bound)
}

// DetectWorkspaceSourceLanguagesBounded returns the programming languages of source
// files observed in a bounded walk of root (up to fileBound files; zero selects
// util.DefaultDiscoveryEntries). Documentation and configuration formats and project
// manifest markers are omitted.
func DetectWorkspaceSourceLanguagesBounded(ctx context.Context, root string, fileBound int) ([]string, error) {
	if ctx == nil {
		return nil, errors.New("workspace source language scan requires a context")
	}
	runCtx, cancel := context.WithTimeout(ctx, defaultIOTimeout)
	defer cancel()
	bound, err := workspaceFileBound(fileBound)
	if err != nil {
		return nil, err
	}
	scan := workspaceLanguageScan{ctx: runCtx, root: root, fileBound: bound, languages: make([]string, 0, 12)}
	if err := filepath.WalkDir(root, scan.visit); err != nil {
		return nil, err
	}
	return normalizeLanguages(FilterProgrammingLanguages(scan.languages))
}

func detectWorkspaceLanguages(ctx context.Context, root string, fileBound int) ([]string, error) {
	scan := workspaceLanguageScan{ctx: ctx, root: root, fileBound: fileBound, languages: make([]string, 0, 12)}
	for _, analyzer := range needs.DefaultRegistry().DetectAll(root) {
		scan.languages = append(scan.languages, analyzerLanguages(root, analyzer.Language())...)
		if analyzer.Language() == "typescript" && isRegularFile(filepath.Join(root, "svelte.config.js")) {
			scan.languages = append(scan.languages, "svelte")
		}
	}
	if err := filepath.WalkDir(root, scan.visit); err != nil {
		return nil, err
	}
	return normalizeLanguages(scan.languages)
}

type workspaceLanguageScan struct {
	ctx       context.Context
	root      string
	fileBound int
	seen      int
	languages []string
}

func (scan *workspaceLanguageScan) recordFile(name string) error {
	scan.seen++
	if scan.seen > scan.fileBound {
		return fmt.Errorf("%w (%d files)", ErrWorkspaceScanBound, scan.fileBound)
	}
	// Each language is kept once: a raised bound admits far more files than normalizeLanguages
	// admits observations, and a file adds nothing its language has not already added.
	if language := languageForFile(name); language != "" && !slices.Contains(scan.languages, language) {
		scan.languages = append(scan.languages, language)
	}
	return nil
}

func (scan *workspaceLanguageScan) visit(path string, entry fs.DirEntry, walkErr error) error {
	if err := scan.ctx.Err(); err != nil {
		return err
	}
	if walkErr != nil {
		return walkErr
	}
	rel, err := filepath.Rel(scan.root, path)
	if err != nil {
		return err
	}
	rel = filepath.ToSlash(rel)
	if entry.IsDir() {
		if path != scan.root && (ignoredWorkspaceDir(entry.Name()) || isIgnoredManagedDir(rel)) {
			return fs.SkipDir
		}
		return nil
	}
	if strings.HasPrefix(entry.Name(), ".") || isIgnoredManagedFile(rel) {
		return nil
	}
	return scan.recordFile(entry.Name())
}

func isIgnoredManagedDir(rel string) bool {
	switch rel {
	case "tools/figures", "tools/markdownlint", "tools/apicompat":
		return true
	default:
		return false
	}
}

func isIgnoredManagedFile(rel string) bool {
	return rel == "lua/standards.lua"
}

// analyzerLanguages returns the languages a needs analyzer detected at root adds to the plan: its
// id, except for the native analyzer, whose id covers meson, CMake and Zig builds alike. There the
// builds root holds decide (needs.NativeLanguages): c and cpp for meson or CMake, zig for a Zig
// build, so a pure-Zig repository is given no C/C++ tooling. needs names cuda for every meson or
// CMake build, since either can compile it; the plan adds cuda only from the .cu sources the scan
// meets, as it did when it read the id itself.
func analyzerLanguages(root, id string) []string {
	if id != "native" {
		return []string{id}
	}
	return slices.DeleteFunc(needs.NativeLanguages(root), func(language string) bool { return language == "cuda" })
}

// ignoredWorkspaceDir skips version-control, dependency and build-output trees, and the scratch
// directories every repository walker shares through util.IsScratchDir: agent state and linked
// worktrees under .claude, Praetor's cache and gate worktrees under .standards, and the private
// ledgers. A worktree is a whole copy of the checkout, so entering one exhausts the file bound
// on an ordinary working checkout; skipping only .claude/worktrees left .standards/worktrees in.
// The toolchain trees (util.IsToolchainTreeDir) hold the C sources and headers of the packages
// Zig fetched and installed, which are no language of the workspace's own.
func ignoredWorkspaceDir(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch name {
	case "node_modules", "vendor", "dist", "build", "target", "bin", "obj":
		return true
	default:
		return util.IsScratchDir(name) || util.IsToolchainTreeDir(name)
	}
}

// extensionLanguages adds the configuration and documentation formats an editor plan
// configures to the programming languages util.SourceLanguage recognises.
var extensionLanguages = map[string]string{
	".yaml": "yaml", ".yml": "yaml", ".md": "markdown", ".mdx": "markdown",
}

func languageForFile(name string) string {
	language := util.SourceLanguage(name)
	if language == "javascript" {
		// The TypeScript language server and toolchain serve JavaScript too.
		return "typescript"
	}
	if language != "" {
		return language
	}
	if format := extensionLanguages[strings.ToLower(filepath.Ext(name))]; format != "" {
		return format
	}
	if name == "Makefile" || strings.HasSuffix(name, ".mk") {
		return "make"
	}
	return ""
}

// IsProgrammingLanguage reports whether language is a programming language rather than a
// documentation or configuration format (such as markdown, yaml, json, toml, or make).
func IsProgrammingLanguage(language string) bool {
	switch language {
	case "markdown", "yaml", "json", "toml", "make":
		return false
	default:
		return true
	}
}

// FilterProgrammingLanguages returns the languages from input that are programming languages,
// dropping documentation and configuration formats.
func FilterProgrammingLanguages(languages []string) []string {
	var result []string
	for _, lang := range languages {
		if IsProgrammingLanguage(lang) {
			result = append(result, lang)
		}
	}
	return result
}

// appendLanguage adds language (or native expansion) to result if unseen.
func appendLanguage(language string, seen map[string]bool, result []string) []string {
	if language == "native" {
		for _, item := range []string{"c", "cpp"} {
			if !seen[item] {
				seen[item] = true
				result = append(result, item)
			}
		}
		return result
	}
	if language != "" && !seen[language] {
		seen[language] = true
		result = append(result, language)
	}
	return result
}

func normalizeLanguages(input []string) ([]string, error) {
	if len(input) > maxLanguageObservations {
		return nil, errors.New("editor language observations exceed bound")
	}
	seen := make(map[string]bool)
	result := make([]string, 0, len(input))
	for i := 0; i < len(input); i++ {
		language := strings.ToLower(strings.TrimSpace(input[i]))
		result = appendLanguage(language, seen, result)
		if len(result) > maxLoopBound {
			return nil, errors.New("editor language capability count exceeds bound")
		}
	}
	slices.Sort(result)
	return result, nil
}

func profileLanguages(profile string) []string {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "framework", "app-service", "library-client":
		return []string{"go"}
	case "native-gpu-systems":
		return []string{"c", "cpp", "rust"}
	case "pages-site":
		return []string{"typescript"}
	default:
		return nil
	}
}

func detectWorkspaceCommands(ctx context.Context, root string) ([]Command, error) {
	commands := make([]Command, 0, 3)
	hasVerify, err := hasLiteralMakeTarget(ctx, filepath.Join(root, "Makefile"), "verify-all")
	if err != nil {
		return nil, err
	}
	if hasVerify {
		// The label is the one every renderer already wrote for this command, so a repository
		// that regenerates keeps the entry it had instead of gaining a second spelling of it.
		commands = append(commands, Command{Label: "Standards: Verify All", Program: "make", Args: []string{"verify-all"}, Group: "test"})
	}
	return commands, nil
}

func validateCommands(input []Command) ([]Command, error) {
	if len(input) > maxLoopBound {
		return nil, errors.New("editor command count exceeds bound")
	}
	result := make([]Command, 0, len(input))
	for _, command := range input {
		command.Label = strings.TrimSpace(command.Label)
		command.Program = strings.TrimSpace(command.Program)
		if command.Label == "" || command.Program == "" || len(strings.Fields(command.Program)) != 1 || filepath.IsAbs(command.Program) {
			return nil, errors.New("editor command requires a label and a portable executable token")
		}
		result = append(result, command)
	}
	return result, nil
}

// hasLiteralMakeTarget reports whether the Makefile at path declares a rule for target on a line
// the reader resolves without Make. The answer is util.MakefileHasTarget's, the reader adoption
// decides verify-all ownership with: a line test of this package's own once read eight
// assignment forms, "verify-all ?= a:b" among them, as rules and bound a task to a target Make
// does not have (issue #304). A Makefile only Make can resolve (an include, an eval call, a
// pattern target) declares no literal rule, so it yields no command: a renderer asserts only what
// was observed. A missing Makefile is no rule; one that cannot be read is an error.
func hasLiteralMakeTarget(ctx context.Context, path, target string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	data, err := contextopt.ReadSnapshot(ctx, path)
	if err != nil {
		if util.SoleNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("read Makefile command capabilities: %w", err)
	}
	return util.MakefileHasTarget(string(data), target), nil
}

func verifiedExtensions(input []ExtensionRecommendation, registry string) []string {
	if registry == "" {
		return []string{}
	}
	result := make([]string, 0, len(input))
	for i := 0; i < len(input) && i < maxLoopBound; i++ {
		item := input[i]
		id := strings.TrimSpace(item.ID)
		if item.Verified && id != "" && !strings.ContainsAny(id, " \t\r\n") && item.Registry == registry {
			result = append(result, id)
		}
	}
	return normalizeStrings(result)
}

// resolveLSPPath returns the workspace-relative command that starts the Praetor language server,
// and only when this host can launch it. An unset LSPPath falls back to the conventional location
// under BinaryDir; without that fallback the field was unreachable from every CLI caller, so the
// resolver always answered "absent" and the renderers asserted the binary anyway (issue #365).
func resolveLSPPath(opts Options, root string, languages []string) string {
	return resolveLSPPathFor(opts, root, languages, runtime.GOOS)
}

// resolveLSPPathFor is resolveLSPPath for the host goos names, so the Windows rule is tested on
// every host. It returns the command as written, never the file the host resolves it to: a built
// Windows checkout used to emit bin/standards-lsp.exe where every other host emitted
// bin/standards-lsp, so one tracked .vscode/settings.json could not verify on both (HISS-21).
func resolveLSPPathFor(opts Options, root string, languages []string, goos string) string {
	if !opts.IncludeLSP || !slices.Contains(languages, "go") {
		return ""
	}
	command := filepath.Clean(lspCommand(opts))
	if command == "." || !filepath.IsLocal(command) {
		return ""
	}
	for _, file := range launchedFiles(command, goos) {
		if isExecutableRegularFile(filepath.Join(root, file), goos) {
			return filepath.ToSlash(command)
		}
	}
	return ""
}

// lspCommand is the workspace-relative command for the language server: the explicit LSPPath,
// otherwise the conventional name under BinaryDir.
func lspCommand(opts Options) string {
	if explicit := strings.TrimSpace(opts.LSPPath); explicit != "" {
		return explicit
	}
	return filepath.Join(defaultedBinaryDir(opts.BinaryDir), lspBinaryName)
}

// launchedFiles lists the files goos starts for command, in the order it tries them. POSIX
// execve runs the named file only. On Windows the VS Code language client spawns the command
// through Node's child_process, that is libuv, whose search_path (src/win/process.c) tries the
// literal name only when it carries an extension and then the name with .com and .exe appended.
// So bin/standards-lsp starts bin/standards-lsp.exe, the file `make build` writes on Windows.
func launchedFiles(command, goos string) []string {
	if goos != "windows" {
		return []string{command}
	}
	files := make([]string, 0, 3)
	if hasLaunchExtension(filepath.Base(command)) {
		files = append(files, command)
	}
	return append(files, command+".com", command+".exe")
}

// hasLaunchExtension applies libuv's test for an extension: a dot in the file name that is not
// its last character.
func hasLaunchExtension(name string) bool {
	dot := strings.IndexByte(name, '.')
	return dot >= 0 && dot < len(name)-1
}

// defaultedBinaryDir is the single answer to "where does this repository put its binaries".
func defaultedBinaryDir(binDir string) string {
	if strings.TrimSpace(binDir) == "" {
		return "bin"
	}
	return binDir
}

// isExecutableRegularFile reports whether path, not followed through a link, is a regular file
// goos can execute (util.ExecutableFile); a Unix bit test alone would silently drop the
// capability on every Windows workspace (HISS-21).
func isExecutableRegularFile(path, goos string) bool {
	info, err := os.Lstat(path)
	return err == nil && util.ExecutableFile(path, info, goos)
}

func isRegularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func normalizePrivateDirs(input []string) []string {
	if input == nil {
		// The default names exactly the private trees the workspace scan already skips, so a
		// watcher exclusion and a language scan cannot disagree about what is private.
		input = defaultPrivateDirs
	}
	result := make([]string, 0, len(input))
	for i := 0; i < len(input) && i < maxLoopBound; i++ {
		dir := filepath.Clean(strings.TrimSpace(input[i]))
		if filepath.IsLocal(dir) && dir != "." {
			result = append(result, filepath.ToSlash(dir))
		}
	}
	return normalizeStrings(result)
}

func normalizeStrings(input []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(input))
	for i := 0; i < len(input) && i < maxLoopBound; i++ {
		value := strings.TrimSpace(input[i])
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	slices.Sort(result)
	return result
}

func hasLanguage(plan Plan, language string) bool {
	return slices.Contains(plan.Languages, language)
}
