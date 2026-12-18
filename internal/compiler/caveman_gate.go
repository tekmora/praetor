package compiler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/caveman"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// contextFileName is the file name of a canonical context file: the root AGENTS.md and every
// nested one below it.
const contextFileName = "AGENTS.md"

// MaxNestedContextFiles bounds the tracked nested AGENTS.md files one caveman gate run reads
// (HISS-02). The adopter repository in #311 tracks 219. A listing above the cap is refused with
// ErrNestedContextCap, naming both numbers; it is never truncated.
const MaxNestedContextFiles = 1024

// nestedContextPathBytes is the path length the listing's byte bound budgets for each file, so
// the count cap, not the byte bound, refuses a repository with too many nested files.
const nestedContextPathBytes = 1024

// nestedContextPathspec selects every tracked AGENTS.md at any depth, the root one included;
// nestedContextPaths drops that one.
const nestedContextPathspec = ":(glob)**/" + contextFileName

// canonicalAgentsPathspec selects every tracked persona file directly under CanonicalAgentsRel.
const canonicalAgentsPathspec = ":(glob)" + CanonicalAgentsRel + "/*.md"

// canonicalSkillsPathspec selects every tracked canonical skill declaration directly under
// CanonicalSkillsRel.
const canonicalSkillsPathspec = ":(glob)" + CanonicalSkillsRel + "/*/" + SkillEntryName

// lintNameLister enumerates canonical persona or skill names to lint below rootDir, reporting
// whether the listing came from the Git index (tracked) rather than a directory walk.
type lintNameLister func(ctx context.Context, rootDir string) (names []string, tracked bool, err error)

// ErrNestedContextProse is returned when a tracked nested AGENTS.md breaks the caveman lint. A
// nested AGENTS.md is canonical agent context as the root one is, so it is judged the same way
// (CheckContextText) under the same fixed, no-opt-out rule (ADR-0010 decision 11, #311).
var ErrNestedContextProse = errors.New("nested AGENTS.md fails the caveman lint")

// ErrNestedContextCap is returned when a repository tracks more than MaxNestedContextFiles
// nested AGENTS.md files.
var ErrNestedContextCap = errors.New("too many tracked nested AGENTS.md files")

// LintCanonicalPersonas runs the caveman lint plus AgentTextCeiling over every tracked
// canonical persona under .agents/agents in a Git work tree (or every canonical persona in the
// directory when rootDir sits outside Git). Personas sit under config.SurfaceContext by its own
// doc comment ("AGENTS.md, the compiled vendor files, personas and skills";
// internal/config/register.go), so they carry the same fixed, no-opt-out rule as AGENTS.md
// itself (ADR-0010 decision 11) rather than an emission surface a manifest can opt out of.
// It returns the number of personas linted.
func LintCanonicalPersonas(ctx context.Context, rootDir string) (int, error) {
	return lintCanonicalPersonas(ctx, rootDir, listLintPersonas)
}

// lintCanonicalPersonas runs LintCanonicalPersonas over the persona names list returns. A
// tracked persona absent from the working tree holds no text and is not counted.
func lintCanonicalPersonas(ctx context.Context, rootDir string, list lintNameLister) (int, error) {
	names, tracked, err := list(ctx, rootDir)
	if err != nil {
		return 0, err
	}
	linted := 0
	for i := 0; i < len(names) && i < maxAgentProjections; i++ {
		data, err := readCanonicalAgent(ctx, rootDir, names[i])
		if tracked && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		label := filepath.Join(CanonicalAgentsRel, names[i])
		if _, err := LintAgentText(label, string(data)); err != nil {
			return 0, err
		}
		linted++
	}
	return linted, nil
}

// isPinnedSkillExempt checks whether skillName has a valid pin record that matches an upstream
// source entry declared in .standards.yaml skills.upstream and whose file hashes match.
// If .pin.json does not exist or has no matching manifest entry, it returns (false, nil) so
// the skill is linted as an own skill. If a manifest entry exists with differing commit, tag,
// or repo, or if file hashes do not match, it returns (false, error).
func isPinnedSkillExempt(skillName, skillDir string, policy *config.SkillsPolicy) (bool, error) {
	record, exists, err := caveman.ReadSkillPinRecord(skillDir)
	if err != nil {
		return false, fmt.Errorf("canonical skill %s: %w", skillName, err)
	}
	if !exists {
		return false, nil
	}
	src, found := policy.UpstreamSkillSourceFor(skillName)
	if !found {
		return false, nil
	}
	if !record.MatchesUpstream(src.Repo, src.Tag, src.Commit) {
		return false, fmt.Errorf("canonical skill %s: manifest entry (%s@%s %s) does not match pin record (%s@%s %s)",
			skillName, src.Repo, src.Tag, src.Commit, record.Repo, record.Tag, record.Commit)
	}
	if _, err := caveman.VerifySkillPin(skillDir); err != nil {
		return false, fmt.Errorf("canonical skill %s: %w", skillName, err)
	}
	return true, nil
}

// LintCanonicalSkillFiles runs the caveman lint plus AgentTextCeiling over every tracked
// canonical skill's SKILL.md under .agents/skills in a Git work tree (or every canonical skill
// in the directory when rootDir sits outside Git), on the same SurfaceContext basis as
// LintCanonicalPersonas. A skill carrying a valid pin record whose files all match their
// recorded hashes skips the caveman lint when it is declared in .standards.yaml skills.upstream
// with matching repo, tag and commit. It returns the number of skills linted.
func LintCanonicalSkillFiles(ctx context.Context, rootDir string) (int, error) {
	return lintCanonicalSkillFiles(ctx, rootDir, listLintSkills)
}

// lintCanonicalSkillFiles runs LintCanonicalSkillFiles over the skill names list returns.
func lintCanonicalSkillFiles(ctx context.Context, rootDir string, list lintNameLister) (int, error) {
	names, tracked, err := list(ctx, rootDir)
	if err != nil {
		return 0, err
	}
	policy, err := config.LoadSkillsPolicy(rootDir)
	if err != nil {
		return 0, err
	}
	linted := 0
	for i := 0; i < len(names) && i < maxSkillProjections; i++ {
		present, err := lintOneCanonicalSkill(ctx, rootDir, names[i], tracked, policy)
		if err != nil {
			return 0, err
		}
		if present {
			linted++
		}
	}
	return linted, nil
}

// lintOneCanonicalSkill checks one canonical skill under rootDir and reports whether it exists
// in the working tree. A tracked skill absent on disk holds no text and is skipped; an
// untracked directory listing without SKILL.md fails closed.
func lintOneCanonicalSkill(ctx context.Context, rootDir, name string, tracked bool, policy *config.SkillsPolicy) (bool, error) {
	skillDir := filepath.Join(rootDir, filepath.FromSlash(CanonicalSkillsRel), name)
	exempt, err := isPinnedSkillExempt(name, skillDir, policy)
	if err != nil {
		return false, err
	}
	data, exists, err := ReadCanonicalSkill(ctx, rootDir, name)
	if err != nil {
		return false, err
	}
	if !exists {
		if tracked {
			return false, nil
		}
		return false, fmt.Errorf("read canonical skill %s: %s: %w", name, CanonicalSkillRel(name), fs.ErrNotExist)
	}
	if exempt {
		return true, nil
	}
	label := filepath.Join(CanonicalSkillsRel, name, SkillEntryName)
	if _, err := LintAgentText(label, string(data)); err != nil {
		return false, err
	}
	return true, nil
}

// listTrackedAgentNames asks the Git index in rootDir for tracked paths matching pathspec when
// rootDir sits inside a Git work tree, parses them with parse, and otherwise falls back to walk
// (a standalone directory without Git has no index to ask).
func listTrackedAgentNames(
	ctx context.Context,
	rootDir, what, pathspec string,
	limit int,
	parse func([]byte, int) ([]string, error),
	walk func(context.Context, string) ([]string, error),
) ([]string, bool, error) {
	inRepository, err := util.GitWorktreePresent(ctx, rootDir)
	if err != nil {
		return nil, false, fmt.Errorf("list %s: detect Git work tree: %w", what, err)
	}
	if !inRepository {
		names, walkErr := walk(ctx, rootDir)
		return names, false, walkErr
	}
	out, err := runTrackedFilesProbe(ctx, rootDir, what, pathspec, limit)
	if err != nil {
		return nil, true, err
	}
	names, err := parse(out, limit)
	return names, true, err
}

// listLintPersonas lists the canonical persona file names LintCanonicalPersonas checks: tracked
// personas from the Git index inside a work tree, or listCanonicalAgents outside Git.
func listLintPersonas(ctx context.Context, rootDir string) ([]string, bool, error) {
	return listTrackedAgentNames(ctx, rootDir, "canonical personas", canonicalAgentsPathspec,
		maxAgentProjections, trackedPersonaNames, listCanonicalAgents)
}

// listLintSkills lists the canonical skill names LintCanonicalSkillFiles checks: tracked skills
// from the Git index inside a work tree, or listCanonicalSkills outside Git.
func listLintSkills(ctx context.Context, rootDir string) ([]string, bool, error) {
	return listTrackedAgentNames(ctx, rootDir, "canonical skills", canonicalSkillsPathspec,
		maxSkillProjections, trackedSkillNames, listCanonicalSkills)
}

// runTrackedFilesProbe runs git ls-files -z --cached --deduplicate over pathspec in rootDir
// through util.RunGitProbe, bounded so a count cap fires before the probe's byte bound.
func runTrackedFilesProbe(ctx context.Context, rootDir, what, pathspec string, limit int) ([]byte, error) {
	result, err := util.RunGitProbe(ctx, rootDir, (limit+2)*nestedContextPathBytes,
		"ls-files", "-z", "--cached", "--deduplicate", "--", pathspec)
	if err != nil {
		return nil, fmt.Errorf("list %s: git ls-files in %s: %w: %.512s", what, rootDir, err,
			bytes.TrimSpace(result.Stderr))
	}
	return result.Stdout, nil
}

// collectTrackedEntries parses a NUL-terminated git ls-files output using selectEntry, sorts and
// deduplicates the matched names, and reports whether their count stays within limit.
func collectTrackedEntries(out []byte, limit int, selectEntry func(string) (string, bool)) ([]string, bool) {
	trimmed := strings.TrimSuffix(string(out), "\x00")
	if trimmed == "" {
		return nil, true
	}
	records := strings.Split(trimmed, "\x00")
	maxRecords := (limit + 2) * nestedContextPathBytes
	var matched []string
	for i := 0; i < len(records) && i < maxRecords; i++ {
		if entry, ok := selectEntry(records[i]); ok {
			matched = append(matched, entry)
		}
	}
	slices.Sort(matched)
	matched = slices.Compact(matched)
	return matched, len(matched) <= limit
}

// trackedPersonaNames parses a NUL-terminated ls-files listing into the sorted canonical persona
// file names directly under CanonicalAgentsRel, comparing prefix and suffix explicitly so
// platform case folding cannot admit other paths.
func trackedPersonaNames(out []byte, limit int) ([]string, error) {
	names, withinCap := collectTrackedEntries(out, limit, func(rel string) (string, bool) {
		name, ok := strings.CutPrefix(rel, CanonicalAgentsRel+"/")
		return name, ok && name != "" && !strings.Contains(name, "/") && strings.HasSuffix(name, ".md")
	})
	if !withinCap {
		return nil, fmt.Errorf("%s holds more than %d files", CanonicalAgentsRel, limit)
	}
	return names, nil
}

// trackedSkillNames parses a NUL-terminated ls-files listing into the sorted canonical skill
// directory names whose SKILL.md is tracked directly under CanonicalSkillsRel, comparing prefix
// and entry name explicitly so platform case folding cannot admit other paths.
func trackedSkillNames(out []byte, limit int) ([]string, error) {
	names, withinCap := collectTrackedEntries(out, limit, func(rel string) (string, bool) {
		rest, ok := strings.CutPrefix(rel, CanonicalSkillsRel+"/")
		if !ok {
			return "", false
		}
		name, ok := strings.CutSuffix(rest, "/"+SkillEntryName)
		return name, ok && name != "" && !strings.Contains(name, "/")
	})
	if !withinCap {
		return nil, fmt.Errorf("%s holds more than %d skills", CanonicalSkillsRel, limit)
	}
	return names, nil
}

// ListNestedContextFiles returns every nested AGENTS.md git tracks below rootDir: slash paths
// relative to rootDir, sorted, rootDir's own AGENTS.md left out. It is the one enumerator of
// nested context files. It asks the index (git ls-files through util.RunGitProbe, under the
// probe's deadline and ctx's), so an untracked or ignored file is never listed, and git enters
// neither a nested repository nor a submodule. A rootDir outside every Git work tree tracks
// nothing and lists none. More than MaxNestedContextFiles files is ErrNestedContextCap.
func ListNestedContextFiles(ctx context.Context, rootDir string) ([]string, error) {
	return listNestedContextFiles(ctx, rootDir, MaxNestedContextFiles)
}

// listNestedContextFiles is ListNestedContextFiles under the cap limit.
func listNestedContextFiles(ctx context.Context, rootDir string, limit int) ([]string, error) {
	inRepository, err := util.GitWorktreePresent(ctx, rootDir)
	if err != nil {
		return nil, fmt.Errorf("list nested %s: detect Git work tree: %w", contextFileName, err)
	}
	if !inRepository {
		return nil, nil
	}
	out, err := runTrackedFilesProbe(ctx, rootDir, "nested "+contextFileName, nestedContextPathspec, limit)
	if err != nil {
		return nil, err
	}
	return nestedContextPaths(out, limit)
}

// nestedContextPaths parses a NUL-terminated ls-files listing into the sorted nested AGENTS.md
// paths it holds. The pathspec matches by pattern; the base name is compared here as well, so
// the answer does not depend on a platform's case folding.
func nestedContextPaths(out []byte, limit int) ([]string, error) {
	paths, withinCap := collectTrackedEntries(out, limit, func(rel string) (string, bool) {
		return rel, rel != contextFileName && path.Base(rel) == contextFileName
	})
	if !withinCap {
		return nil, fmt.Errorf("%w: %d tracked, more than the cap of %d one caveman gate run reads",
			ErrNestedContextCap, len(paths), limit)
	}
	return paths, nil
}

// nestedContextVerdict collects the caveman verdicts over the nested AGENTS.md files.
type nestedContextVerdict struct {
	linted int
	failed int
	quoted []string
}

// record adds the verdict on one file: finding is empty for a pass.
func (v *nestedContextVerdict) record(finding string) {
	v.linted++
	if finding == "" {
		return
	}
	v.failed++
	if len(v.quoted) < maxQuotedLintFindings {
		v.quoted = append(v.quoted, finding)
	}
}

// err returns ErrNestedContextProse with the failed count and the first findings, or nil.
func (v nestedContextVerdict) err() error {
	if v.failed == 0 {
		return nil
	}
	more := ""
	if extra := v.failed - len(v.quoted); extra > 0 {
		more = fmt.Sprintf(" (+%d more files)", extra)
	}
	return fmt.Errorf("%w: %d of %d files: %s%s", ErrNestedContextProse, v.failed, v.linted,
		strings.Join(v.quoted, " | "), more)
}

// lintNestedContexts runs the context caveman gate over every nested AGENTS.md below rootDir
// (ListNestedContextFiles) except source, the AGENTS.md LintContext judges. Each file is judged
// as the root one is (CheckContextText, kind context), so 'praetorctl caveman check
// --kind=context <file>' reproduces the verdict. Every file is read before the verdict, so one
// run names each failing file. A listed file absent from the working tree, as a sparse checkout
// or an unstaged deletion leaves it, holds no text and is not counted. It returns the number of
// files linted.
func lintNestedContexts(ctx context.Context, rootDir, source string) (int, error) {
	paths, err := ListNestedContextFiles(ctx, rootDir)
	if err != nil {
		return 0, err
	}
	skip := absolutePath(source)
	var verdict nestedContextVerdict
	for i := 0; i < len(paths) && i < MaxNestedContextFiles; i++ {
		if skip != "" && absolutePath(filepath.Join(rootDir, filepath.FromSlash(paths[i]))) == skip {
			continue
		}
		present, finding, err := lintNestedContext(ctx, rootDir, paths[i])
		if err != nil {
			return 0, err
		}
		if present {
			verdict.record(finding)
		}
	}
	return verdict.linted, verdict.err()
}

// lintNestedContext reads the nested AGENTS.md rel below rootDir through the confined reader,
// which refuses a symlink at any component, and returns whether it exists and the quoted
// findings of a failed lint, empty for a pass.
func lintNestedContext(ctx context.Context, rootDir, rel string) (present bool, finding string, err error) {
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	data, err := readConfinedText(ctx, rootDir, rel)
	if errors.Is(err, fs.ErrNotExist) {
		return false, "", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("read nested %s: %w", rel, err)
	}
	report, _ := CheckContextText(string(data), caveman.Options{Kind: caveman.KindContext})
	if report.Passed() {
		return true, "", nil
	}
	return true, describeLintFindings(filepath.FromSlash(rel), report.Findings), nil
}

// absolutePath returns p made absolute, or "" when p is empty or does not resolve.
func absolutePath(p string) string {
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return ""
	}
	return abs
}

// agentSourceLint counts the canonical agent sources one caveman gate run judged beside the
// root AGENTS.md.
type agentSourceLint struct {
	nested, personas, skills int
}

// summary states the counts behind a pass, so a clean run can be told apart from one that read
// nothing.
func (l agentSourceLint) summary() string {
	return fmt.Sprintf("%d nested %s, %d personas and %d skills passed the caveman lint (personas and skills <= %d prose words each)",
		l.nested, contextFileName, l.personas, l.skills, AgentTextCeiling)
}

// lintAgentSources runs the caveman gate over every canonical agent source below rootDir other
// than source, the root AGENTS.md LintContext judges: every tracked nested AGENTS.md
// (lintNestedContexts), every tracked persona (LintCanonicalPersonas) and every tracked skill
// (LintCanonicalSkillFiles), falling back to the directory walk for personas and skills when
// rootDir sits outside Git. Every surface runs, and one error returns per failed surface, so
// one run names each fix. compile-context, compile-context --verify (lintAgentText), the CLI
// audit and the MCP standards_audit (AuditAgentSources) all run it.
func lintAgentSources(ctx context.Context, rootDir, source string) (agentSourceLint, []error) {
	var lint agentSourceLint
	var nestedErr, personaErr, skillErr error
	lint.nested, nestedErr = lintNestedContexts(ctx, rootDir, source)
	lint.personas, personaErr = LintCanonicalPersonas(ctx, rootDir)
	lint.skills, skillErr = LintCanonicalSkillFiles(ctx, rootDir)
	failures := slices.DeleteFunc([]error{nestedErr, personaErr, skillErr}, func(err error) bool { return err == nil })
	return lint, failures
}

// AuditAgentSources is the audit gate over the canonical agent sources beside the root
// AGENTS.md at source: every tracked nested AGENTS.md, persona and skill below rootDir
// (lintAgentSources). `praetorctl audit` and the MCP standards_audit both run it, so both return
// the same verdict: the [PASS] line with the counts, or a [FAIL] error joining every failed
// surface. Like LintContext it reads no manifest and has no opt-out.
func AuditAgentSources(ctx context.Context, rootDir, source string) (string, error) {
	lint, failures := lintAgentSources(ctx, rootDir, source)
	if len(failures) > 0 {
		return "", fmt.Errorf("[FAIL] Agent source caveman lint: %w", errors.Join(failures...))
	}
	return "[PASS] " + lint.summary() + ".", nil
}
