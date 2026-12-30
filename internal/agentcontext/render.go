package agentcontext

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/clientid"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	MaxLineBudget = 300
	// CanonicalFile names the single canonical context file (HISS-16) every vendor target is compiled from.
	CanonicalFile = "AGENTS.md"
)

// maxCanonicalLines bounds the ownership scan (HISS-02). A canonical file larger than the
// shared body plus one full-budget section per target cannot compile within the budget.
const maxCanonicalLines = MaxLineBudget * (len(vendorTargets) + 1)

// TargetFile describes a generated vendor-specific agent instructions file.
type TargetFile struct {
	RelativePath string
	Content      string
	LineCount    int // Physical projection lines; loaded context budgets also include canonical text.
	// Remove marks a file the write deletes instead of writing: Content is empty.
	Remove bool
}

// CompileResult contains the output of context transpilation.
type CompileResult struct {
	SourcePath string
	Files      []TargetFile
	// NotApplicable lists the projections the client selection leaves out, by relative path.
	// They are neither written nor verified, so a projection the repository deleted stays
	// deleted.
	NotApplicable []string
	// Layered reports that AGENTS.md carries band markers. Client-only sections join the
	// config band; shared bands remain in the canonical file.
	Layered bool
	// LegacyTargets lists the projections VerifyCompiled accepted under the legacy full-content
	// rollout window (LegacyProjectionExpires), in registry order.
	LegacyTargets []string
	// PriorHeaderTargets lists the projections VerifyCompiled accepted because they equal the
	// current rendering with the byte-exact pre-MD041 header, in registry order; the next
	// compile-context rewrites them.
	PriorHeaderTargets []string
}

// Transpiler compiles canonical AGENTS.md into vendor-native agent configurations.
type Transpiler struct {
	// MaxLines bounds the complete context each selected client loads.
	MaxLines int
	// ReadImport resolves a repository-root-relative import through a bounded reader.
	ReadImport func(string) (string, error)
	// ProjectDocBytes counts the bytes of the largest tracked nested AGENTS.md chain known to the compiler.
	ProjectDocBytes int
	// ProjectDocLines counts the largest nested chain by physical lines, independently of bytes.
	ProjectDocLines int
	// ProjectDocLineChain names the deepest file of the largest chain by lines.
	ProjectDocLineChain string
	// ProjectDocChain names the deepest file of that chain, for the refusal.
	ProjectDocChain string
	// Clients selects the projections CompileContent emits, by agent client id. nil emits
	// every projection, the behaviour before selection existed; a non-nil list, empty
	// included, emits exactly the projections of the clients it names (#202).
	Clients []string
	// Env varies time and visit order for the stability check; nil is the production render.
	Env *RenderEnv
}

// NewTranspiler creates a Transpiler with standard budget constraints.
func NewTranspiler() *Transpiler {
	return &Transpiler{
		MaxLines: MaxLineBudget,
	}
}

// vendorTarget pairs a compiled file with the agent client that reads it and the AGENTS.md
// `## <Vendor>` heading that belongs to that file alone. Every line outside such a section is
// shared by all clients, with fullContent targets receiving it in their projection.
// Client ids reuse internal/clientid where the client is known there;
// Cursor, Copilot and Windsurf have a projection but no client setup adapter. personaDir is
// the directory the client reads agent personas from (compiler.CompileAgentSurfaces copies
// .agents/agents there); Cursor and Windsurf read none. skillDir is the directory the client
// reads repository skills from when it does not read the canonical .agents/skills: Claude Code
// reads .claude/skills alone (code.claude.com/docs/en/skills), while Codex, Gemini CLI, Cursor,
// Copilot and Windsurf each read .agents/skills (their skills documentation, checked
// 2026-10-06), so their skillDir is empty.
type vendorTarget struct {
	client       string
	path         string
	section      string
	prefix       string
	personaDir   string
	skillDir     string
	importDepth  int
	nativeAgents bool
	fullContent  bool
}

// Canonical loading mechanisms fetched 2026-11-15 from official client documentation:
// Claude Code: https://code.claude.com/docs/en/memory (@file, relative to containing file,
// four hops). Keep the import even where optional native AGENTS.md loading is available.
// Cursor: https://cursor.com/docs/rules (native AGENTS.md; @mentions are not imports).
// Copilot: https://docs.github.com/en/copilot/reference/custom-instructions-support
// (checked 2026-11-18: IDE chat and code review include surfaces without AGENTS.md support;
// copilot-instructions.md must carry shared and Copilot-owned instructions in full).
// Windsurf: https://docs.windsurf.com/llms-full.txt, AGENTS.md section (native, root always-on;
// the standalone /windsurf/cascade/agents-md page redirected to an inaccessible page).
// Gemini CLI: https://geminicli.com/docs/cli/gemini-md/ (@file, file-relative) and
// https://geminicli.com/docs/reference/memport/ (default five-level import limit).
// Codex: https://developers.openai.com/codex/guides/agents-md/ (native AGENTS.md discovery).
// No target needs the sentence fallback today; undocumented clients must use it.
var vendorTargets = [6]vendorTarget{
	{client: string(clientid.Claude), path: "CLAUDE.md", section: "Claude Code", personaDir: ".claude/agents", skillDir: ".claude/skills", importDepth: 4},
	{client: "cursor", path: ".cursor/rules/hiss-invariants.mdc", section: "Cursor", prefix: cursorFrontmatter, nativeAgents: true},
	{client: "copilot", path: ".github/copilot-instructions.md", section: "GitHub Copilot", personaDir: ".github/agents", fullContent: true},
	{client: "windsurf", path: ".windsurfrules", section: "Windsurf", nativeAgents: true},
	{client: string(clientid.Gemini), path: ".gemini/GEMINI.md", section: "Gemini", personaDir: ".gemini/agents", importDepth: 5},
	{client: string(clientid.Codex), path: ".codex/rules.md", section: "Codex", personaDir: ".codex/agents", nativeAgents: true},
}

type clientSizeCap struct {
	value int
	unit  string
}

// Client limits checked 2026-10-28 (issue #1674). Codex rust-v0.165.0:
// codex-rs/core/src/agents_md.rs and config/mod.rs, project_doc_max_bytes.
// Windsurf: https://docs.windsurf.com/llms-full.txt (workspace rule characters).
// Antigravity: https://antigravity.google/docs/rules (bytes after includes).
// Antigravity reads GEMINI.md too, so that projection uses its stricter limit.
// No documented hard limit: Claude Code, Cursor, Copilot, .codex/rules.md.
var clientSizeCaps = map[string]clientSizeCap{
	CanonicalFile:       {value: 32768, unit: "bytes"},
	".windsurfrules":    {value: 12000, unit: "characters"},
	".gemini/GEMINI.md": {value: 24000, unit: "bytes"},
}

// PersonaDirs resolves a client selection to the persona directories it keeps and the ones it
// leaves out, both in registry order, under the same rules as the context files: nil keeps
// every directory, an empty list keeps none, and an unknown id fails. A client that reads no
// personas appears in neither list.
func PersonaDirs(clients []string) (selected, excluded []string, err error) {
	return partitionTargets(clients, func(target vendorTarget) string { return target.personaDir })
}

// SkillDirs resolves a client selection to the skill directories its clients read besides the
// canonical .agents/skills, and the ones it leaves out, both in registry order, under the same
// rules as the context files: nil keeps every directory, an empty list keeps none, and an
// unknown id fails. A client that reads .agents/skills appears in neither list.
func SkillDirs(clients []string) (selected, excluded []string, err error) {
	return partitionTargets(clients, func(target vendorTarget) string { return target.skillDir })
}

// ClientCopyDirs returns every persona and skill directory a client reads a copy from, in
// registry order, whatever a repository's agent_clients selects.
func ClientCopyDirs() (personas, skills []string) {
	for _, target := range vendorTargets {
		if target.personaDir != "" {
			personas = append(personas, target.personaDir)
		}
		if target.skillDir != "" {
			skills = append(skills, target.skillDir)
		}
	}
	return personas, skills
}

// SelectedClients resolves a client selection to the agent client ids it keeps and the ones it
// leaves out, both in registry order, under the same rules as the context files: nil keeps
// every client, an empty list none, and an unknown id fails. A step that acts per client
// (adoption's hook registration) reads the selection here instead of re-parsing it.
func SelectedClients(clients []string) (selected, excluded []string, err error) {
	return partitionTargets(clients, func(target vendorTarget) string { return target.client })
}

// partitionTargets resolves a selection through selectTargets and returns field of every
// chosen and every left-out projection, in registry order. A projection whose field is empty
// appears in neither list.
func partitionTargets(clients []string, field func(vendorTarget) string) (selected, excluded []string, err error) {
	targets, _, err := selectTargets(clients)
	if err != nil {
		return nil, nil, err
	}
	chosen := make(map[string]bool, len(targets))
	for _, target := range targets {
		chosen[target.client] = true
	}
	for _, target := range vendorTargets {
		value := field(target)
		switch {
		case value == "":
		case chosen[target.client]:
			selected = append(selected, value)
		default:
			excluded = append(excluded, value)
		}
	}
	return selected, excluded, nil
}

// maxSelectedClients bounds a declared client list (HISS-02). A list longer than this cannot
// name distinct projections and is rejected rather than scanned.
const maxSelectedClients = 64

// Clients returns the agent client id of every projection, in registry order.
func Clients() []string {
	ids := make([]string, 0, len(vendorTargets))
	for _, target := range vendorTargets {
		ids = append(ids, target.client)
	}
	return ids
}

// selectTargets resolves a client selection to the projections it emits, in registry order,
// and the relative paths it leaves out. nil selects every projection. An id that names no
// projection fails the whole selection: a silently ignored typo reads as a working
// declaration until the projection it meant to keep goes missing.
func selectTargets(clients []string) ([]vendorTarget, []string, error) {
	if clients == nil {
		return vendorTargets[:], nil, nil
	}
	if len(clients) > maxSelectedClients {
		return nil, nil, fmt.Errorf("agent_clients names at most %d clients, got %d", maxSelectedClients, len(clients))
	}
	chosen := make(map[string]bool, len(clients))
	var unknown []string
	for _, id := range clients {
		name := strings.ToLower(strings.TrimSpace(id))
		if !knownClient(name) {
			unknown = append(unknown, id)
			continue
		}
		chosen[name] = true
	}
	if len(unknown) > 0 {
		return nil, nil, fmt.Errorf("unknown agent client id(s): %s; supported: %s",
			strings.Join(unknown, ", "), strings.Join(Clients(), ", "))
	}
	targets := make([]vendorTarget, 0, len(vendorTargets))
	var excluded []string
	for _, target := range vendorTargets {
		if chosen[target.client] {
			targets = append(targets, target)
			continue
		}
		excluded = append(excluded, target.path)
	}
	return targets, excluded, nil
}

func knownClient(name string) bool {
	for _, target := range vendorTargets {
		if target.client == name {
			return true
		}
	}
	return false
}

// VendorTargetPaths returns the slash-separated repository paths compile-context writes, in
// compile order. Callers that must recognise a compiled file (the CI filter's agent
// classification) read this list instead of keeping their own copy of it.
func VendorTargetPaths() []string {
	return targetPaths(vendorTargets[:])
}

// ContextFiles returns the canonical context file, the canonical read-only context file,
// followed by every vendor file compile-context can write, in compile order, whatever a
// repository's agent_clients selects. It is the one list of agent instruction files:
// workstation discovery (harvester) and the kind inference of `caveman check` both read
// it (HISS-19; the hand-kept list it replaced missed files, BUG-840).
func ContextFiles() []string {
	paths := make([]string, 0, len(vendorTargets)+2)
	paths = append(paths, CanonicalFile, CanonicalReadOnlyFile)
	paths = append(paths, VendorTargetPaths()...)
	return paths
}

// IsContextPath reports whether rel is one of ContextFiles at its place in the repository. rel
// must be clean, slash-separated and relative to the repository root, as filepath.Rel followed
// by filepath.ToSlash returns it on every platform (HISS-21). The comparison is exact and
// case-sensitive on every file system: nested/AGENTS.md or docs/claude.md is not the canonical
// file, and on a case-insensitive file system agents.md opens AGENTS.md but does not match it.
func IsContextPath(rel string) bool {
	return slices.Contains(ContextFiles(), rel)
}

// TargetPaths resolves a client selection to the vendor file paths it writes and the ones it
// leaves out, both in registry order, under the rules CompileContent applies: nil selects every
// file, an empty list none, and an unknown id fails. A caller that checks the targets before
// anything is compiled (adoption's preflight) reads them here.
func TargetPaths(clients []string) (selected, excluded []string, err error) {
	targets, excluded, err := selectTargets(clients)
	if err != nil {
		return nil, nil, err
	}
	return targetPaths(targets), excluded, nil
}

func targetPaths(targets []vendorTarget) []string {
	paths := make([]string, 0, len(targets))
	for _, target := range targets {
		paths = append(paths, target.path)
	}
	return paths
}

// VendorTarget is one compiled vendor context file: its slash-separated path relative to the
// repository root and the name of the AGENTS.md `## <Vendor>` section that belongs to it alone.
type VendorTarget struct {
	Path        string `json:"path"`
	Section     string `json:"section"`
	Client      string `json:"client"`
	FullContent bool   `json:"full_content"`
	PointerText string `json:"pointer_text"`
}

// VendorTargets returns the files CompileContent writes for a client selection, in compile
// order, under the rules Transpiler.Clients follows: nil selects every file, an empty list
// none, and an unknown id fails. Prose that names the protected files and scans that discover
// them read this list instead of restating it; the restated copies had drifted to four of the
// six targets (BUG-840), and a copy that ignored agent_clients named files compile-context
// never writes.
func VendorTargets(clients []string) ([]VendorTarget, error) {
	selected, _, err := selectTargets(clients)
	if err != nil {
		return nil, err
	}
	return exportTargets(selected), nil
}

// AllVendorTargets returns every file CompileContent can write, in compile order: the list a
// scan of other repositories recognizes, whatever each of them selects.
func AllVendorTargets() []VendorTarget {
	return exportTargets(vendorTargets[:])
}

func exportTargets(selected []vendorTarget) []VendorTarget {
	targets := make([]VendorTarget, 0, len(selected))
	for _, target := range selected {
		targets = append(targets, VendorTarget{Path: target.path, Section: target.section,
			Client: target.client, FullContent: target.fullContent, PointerText: ProjectionFrame(target.path)})
	}
	return targets
}

// CompileContent synthesizes vendor-specific files directly from in-memory markdown content.
// Pointer targets keep their own `## <Vendor>` section; fullContent targets also copy shared text.
// Native AGENTS.md readers need no pointer beyond the generated notice.
// A source in one consistent line-ending style compiles as its LF form, so a CRLF checkout of
// AGENTS.md yields the projections of its LF blob rather than LF headers above CRLF lines; a
// source with mixed endings compiles as it is.
func (t *Transpiler) CompileContent(content string) (*CompileResult, error) {
	targets, excluded, err := selectTargets(t.Clients)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(content) == "" {
		return nil, fmt.Errorf("canonical AGENTS.md content is empty")
	}
	selected := t.withCanonical(content)
	if lf, _, err := util.NormalizeLineEndingsStrict(content); err == nil {
		content = lf
	}
	lines, owners, err := ownVendorLines(content)
	if err != nil {
		return nil, err
	}
	bands, layered := scanBands(lines)
	files, err := selected.renderTargets(targets, func(target vendorTarget) string {
		return renderVendorBody(lines, owners, bands, layered, target.section, target.fullContent)
	})
	if err != nil {
		return nil, err
	}
	return &CompileResult{
		SourcePath:    CanonicalFile,
		Files:         files,
		NotApplicable: excluded,
		Layered:       layered,
	}, nil
}

// renderVendorBody selects owned lines and optional shared lines in band or source order.
func renderVendorBody(lines, owners []string, bands []band, layered bool, section string, shared bool) string {
	if layered {
		return layoutBands(lines, owners, bands, section, shared)
	}
	return selectVendorLines(lines, owners, section, shared)
}

// withCanonical binds imports of AGENTS.md to the source snapshot being compiled.
// Pure callers need no filesystem reader for this first hop; nested imports still do.
// Bind before projection normalization so caps count the canonical bytes clients actually read.
func (t *Transpiler) withCanonical(content string) *Transpiler {
	selected := *t
	selected.ReadImport = func(name string) (string, error) {
		if name == CanonicalFile {
			return content, nil
		}
		if t.ReadImport == nil {
			return "", fmt.Errorf("no repository reader")
		}
		return t.ReadImport(name)
	}
	return &selected
}

// checkCanonicalSize applies Codex's cap to its projection, canonical source and largest nested chain.
func (t *Transpiler) checkCanonicalSize(target vendorTarget, contentBytes int) error {
	if target.client != string(clientid.Codex) {
		return nil
	}
	err := checkClientSize(CanonicalFile, contentBytes+t.ProjectDocBytes)
	if err != nil && t.ProjectDocChain != "" {
		return fmt.Errorf("%w; largest nested chain ends at %s", err, t.ProjectDocChain)
	}
	return err
}

// renderTargets renders every target through body, visiting them in the order the render env
// chooses and returning the files in registry order whatever that order was.
func (t *Transpiler) renderTargets(targets []vendorTarget, body func(vendorTarget) string) ([]TargetFile, error) {
	files := make([]TargetFile, len(targets))
	for _, i := range t.Env.order(len(targets)) {
		target := targets[i]
		text := target.prefix + generatedHeader + target.canonicalReference()
		if own := strings.Trim(body(target), "\n"); own != "" {
			if target.canonicalReference() != "" {
				text += "\n"
			}
			text += own + "\n"
		}
		depth := strings.Count(target.path, "/")
		if depth > 0 {
			text = rewriteRelativeLinks(text, depth)
		}
		text, err := t.prepareImports(target, text)
		if err != nil {
			return nil, err
		}
		files[i] = TargetFile{RelativePath: target.path, Content: text, LineCount: countLines(text)}
	}
	return files, nil
}

// canonicalReference omits full-content references, then selects imports, native loading or a sentence.
// Imports remain root-relative until prepareImports validates and relocates them.
func (target vendorTarget) canonicalReference() string {
	if target.fullContent {
		return ""
	}
	if target.importDepth > 0 {
		return "@" + CanonicalFile + "\n"
	}
	if target.nativeAgents {
		return ""
	}
	return "Read AGENTS.md for canonical agent instructions.\n"
}

// ownVendorLines splits content into lines and labels each one with the vendor section that
// owns it, or "" when it is shared by every target. A section opens at its `## <Vendor>`
// heading and closes at the next H1, H2 or band marker; a heading inside a fenced block opens nothing.
func ownVendorLines(content string) ([]string, []string, error) {
	lines := strings.Split(content, "\n")
	if len(lines) > maxCanonicalLines {
		return nil, nil, fmt.Errorf("canonical AGENTS.md has %d lines; the vendor line budget admits at most %d", len(lines), maxCanonicalLines)
	}
	owners := make([]string, len(lines))
	owner := ""
	// util.MarkdownFence is the repository's one fence tracker (HISS-19). A toggle here
	// could not tell a ``` line inside a ```` block from a real close, and reopened the
	// scan in the middle of an example.
	var fence util.MarkdownFence
	for i := range lines {
		trimmed := strings.TrimSpace(lines[i])
		inside := fence.Inside(trimmed)
		if _, isMarker := markerBand(trimmed); isMarker && !inside {
			owner = ""
		} else if !inside && isTopHeading(trimmed) {
			owner = vendorFor(trimmed)
		}
		owners[i] = owner
	}
	return lines, owners, nil
}

// selectVendorLines selects owned lines and, for full-content projections, shared lines.
func selectVendorLines(lines, owners []string, section string, shared bool) string {
	kept := make([]string, 0, len(lines))
	for i := range lines {
		if ownsContextLine(owners[i], section, shared) {
			kept = append(kept, lines[i])
		}
	}
	return strings.Join(kept, "\n")
}

// isTopHeading reports whether a trimmed line is an ATX H1 or H2, the only headings that
// close a vendor section.
func isTopHeading(trimmed string) bool {
	return strings.HasPrefix(trimmed, "# ") || strings.HasPrefix(trimmed, "## ")
}

// vendorFor returns the section a trimmed H2 heading opens, or "" for an H1 and for any
// heading whose title is not exactly a vendor name.
func vendorFor(trimmed string) string {
	title := strings.TrimPrefix(trimmed, "## ")
	if title == trimmed {
		return ""
	}
	title = strings.TrimSpace(title)
	for _, target := range vendorTargets {
		if strings.EqualFold(title, target.section) {
			return target.section
		}
	}
	return ""
}

func countLines(s string) int {
	return strings.Count(s, "\n") + 1
}

// generatedDisable disables MD013 and MD041 in compiled vendor projections, whose pointer
// form holds the header and canonical import without a top-level heading.
const generatedDisable = "<!-- markdownlint-disable MD013 MD041 -->"

// priorGeneratedDisable is the pre-MD041 disable line earlier compile-context runs wrote.
const priorGeneratedDisable = "<!-- markdownlint-disable MD013 -->"

// generatedNotice is the line every vendor wrapper compile-context writes carries.
const generatedNotice = "<!-- Compiled automatically by praetorctl compile-context from AGENTS.md. DO NOT EDIT DIRECTLY. -->"

// Vendor wrappers carry metadata only. Policy must come entirely from AGENTS.md.
const generatedHeader = generatedDisable + "\n" + generatedNotice + "\n\n"

// priorGeneratedHeader is the generatedHeader compile-context wrote before adding MD041.
const priorGeneratedHeader = priorGeneratedDisable + "\n" + generatedNotice + "\n\n"

// IsCompiledProjection reports whether text, a vendor context file, carries the notice
// compile-context writes into every projection of AGENTS.md (under either the current
// MD013+MD041 header or the prior MD013-only header), as opposed to one a person wrote.
func IsCompiledProjection(text string) bool {
	return strings.Contains(text, generatedNotice)
}

// ProjectionFrame returns the generated metadata around a client's own instructions:
// frontmatter, notice and canonical reference. Adoption excludes these lines when folding
// user edits back into AGENTS.md, so an import cannot become a canonical self-import.
// A path no target names gets the header alone.
func ProjectionFrame(path string) string {
	return projectionFrameWith(path, generatedHeader)
}

// PriorProjectionFrame returns the generated metadata compile-context wrote before
// generatedHeader disabled MD041 alongside MD013, so frame readers accept both forms.
func PriorProjectionFrame(path string) string {
	return projectionFrameWith(path, priorGeneratedHeader)
}

// projectionFrameWith renders path's generated metadata around header.
func projectionFrameWith(path, header string) string {
	for i := 0; i < len(vendorTargets); i++ {
		target := vendorTargets[i]
		if target.path == path {
			ref := target.canonicalReference()
			if target.importDepth > 0 {
				ref = target.importLine(CanonicalFile) + "\n"
			}
			if ref != "" {
				ref += "\n"
			}
			return target.prefix + header + ref
		}
	}
	return header
}

// WithPriorProjectionHeader returns content, a projection CompileContent rendered for path,
// rewritten with the pre-MD041 disable line earlier compile-context releases wrote, and
// whether content opened with path's exact current header followed by a newline or EOF.
func WithPriorProjectionHeader(path, content string) (string, bool) {
	prefix := ""
	for i := 0; i < len(vendorTargets); i++ {
		if vendorTargets[i].path == path {
			prefix = vendorTargets[i].prefix
			break
		}
	}
	current := prefix + generatedDisable + "\n" + generatedNotice
	rest, ok := strings.CutPrefix(content, current)
	if !ok || (rest != "" && !strings.HasPrefix(rest, "\n")) {
		return "", false
	}
	return prefix + priorGeneratedDisable + "\n" + generatedNotice + rest, true
}

const cursorFrontmatter = "---\ndescription: Canonical agent instructions\nglobs: \"*\"\nalwaysApply: true\n---\n\n"

const (
	maxSpansPerLine = 256
	maxLinksPerLine = 256
)

var (
	urlSchemeRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)
	// refDefRe matches a link reference definition; a footnote definition ([^1]: text) names no link.
	refDefRe = regexp.MustCompile(`^([ \t]*\[[^\]^][^\]]*\]:[ \t]+)(\S+)(.*)$`)
)

// rewriteRelativeLinks prefixes repository-relative Markdown links and reference definitions
// by the target directory depth so they resolve correctly in subdirectory targets (#129).
func rewriteRelativeLinks(text string, depth int) string {
	if depth <= 0 {
		return text
	}
	prefix := strings.Repeat("../", depth)
	return mapRelativeLinks(text, func(dest string) string { return prefix + dest })
}

// CanonicalLinks returns text, a projection at the slash-separated path, with its relative links as AGENTS.md writes them:
// the inverse of rewriteRelativeLinks. A relative link that does not carry the prefix of the directory depth stays as it is, and one to the
// root itself, or to a heading of its page, becomes ./ and ./#heading.
func CanonicalLinks(path, text string) string {
	depth := strings.Count(path, "/")
	if depth <= 0 {
		return text
	}
	prefix := strings.Repeat("../", depth)
	return mapRelativeLinks(text, func(dest string) string {
		rest, found := strings.CutPrefix(dest, prefix)
		if found && (rest == "" || strings.HasPrefix(rest, "#")) {
			return "./" + rest
		}
		return rest
	})
}

// mapRelativeLinks replaces the destination of every relative link and reference definition outside code by move of it.
func mapRelativeLinks(text string, move func(dest string) string) string {
	lines := strings.Split(text, "\n")
	var fence util.MarkdownFence
	for i := 0; i < len(lines) && i < maxCanonicalLines; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if fence.Inside(trimmed) {
			continue
		}
		if sub := refDefRe.FindStringSubmatch(lines[i]); len(sub) == 4 {
			newDest := rewriteDestination(sub[2], move)
			lines[i] = sub[1] + newDest + sub[3]
			continue
		}
		lines[i] = rewriteInlineLinks(lines[i], move)
	}
	return strings.Join(lines, "\n")
}

// rewriteInlineLinks finds inline links and images on line outside code spans and rewrites their destinations.
func rewriteInlineLinks(line string, move func(string) string) string {
	spans := util.MarkdownCodeSpans(line, maxSpansPerLine)
	matches := util.MarkdownLinkRe.FindAllStringSubmatchIndex(line, -1)
	if len(matches) == 0 {
		return line
	}
	limit := len(matches)
	if limit > maxLinksPerLine {
		limit = maxLinksPerLine
	}
	for i := limit - 1; i >= 0; i-- {
		m := matches[i]
		if isInsideCodeSpan(m[0], m[1], spans) {
			continue
		}
		rawDest := line[m[4]:m[5]]
		rewritten := rewriteInlineDest(rawDest, move)
		if rewritten != rawDest {
			line = line[:m[4]] + rewritten + line[m[5]:]
		}
	}
	return line
}

// rewriteInlineDest parses the destination component from raw destination text (which may
// include an optional title in quotes) and applies move if relative.
func rewriteInlineDest(raw string, move func(string) string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw
	}
	leading := raw[:len(raw)-len(strings.TrimLeft(raw, " \t\r\n"))]
	trailing := raw[len(strings.TrimRight(raw, " \t\r\n")):]
	var dest, rest string
	if strings.HasPrefix(trimmed, "<") {
		closing := strings.IndexByte(trimmed, '>')
		if closing != -1 {
			dest = trimmed[:closing+1]
			rest = trimmed[closing+1:]
		} else {
			dest = trimmed
		}
	} else if idx := strings.IndexAny(trimmed, " \t"); idx != -1 {
		dest = trimmed[:idx]
		rest = trimmed[idx:]
	} else {
		dest = trimmed
	}
	return leading + rewriteDestination(dest, move) + rest + trailing
}

// rewriteDestination applies move to a single destination if it is relative.
// Destinations starting with #, /, or a URL scheme remain unchanged.
func rewriteDestination(dest string, move func(string) string) string {
	if dest == "" {
		return ""
	}
	raw := dest
	hasAngle := strings.HasPrefix(raw, "<") && strings.HasSuffix(raw, ">") && len(raw) >= 2
	if hasAngle {
		raw = raw[1 : len(raw)-1]
	}
	if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "/") || urlSchemeRe.MatchString(raw) {
		return dest
	}
	rewritten := move(raw)
	if hasAngle {
		return "<" + rewritten + ">"
	}
	return rewritten
}

// isInsideCodeSpan reports whether start..end falls entirely within any inline code span.
func isInsideCodeSpan(start, end int, spans []util.MarkdownCodeSpan) bool {
	for i := 0; i < len(spans) && i < maxSpansPerLine; i++ {
		if spans[i].Start <= start && end <= spans[i].End {
			return true
		}
	}
	return false
}
