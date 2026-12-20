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
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/caveman"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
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

// canonicalRootRel is the canonical agent directory holding personas and skills.
const canonicalRootRel = ".agents"

// maxAgentListingBytes bounds one git ls-files listing of canonicalRootRel (HISS-02).
const maxAgentListingBytes = 4 << 20

// maxAgentListingRecords bounds the records parsed from one canonicalRootRel listing (HISS-02).
const maxAgentListingRecords = 16384

// lintNameLister enumerates canonical persona or skill names to lint below rootDir, reporting
// whether the listing came from Git rather than a plain directory walk.
type lintNameLister func(ctx context.Context, rootDir string) (names []string, tracked bool, err error)

// agentListingEntry is one parsed record of git ls-files -z -t --stage --others --exclude-standard.
type agentListingEntry struct {
	mode      string
	path      string
	untracked bool
}

// errPathComponentNotDir matches contextopt's refusal of a symlink or non-directory component.
var errPathComponentNotDir = errors.New("path component must be a directory, never a symlink")

// errAgentGitlink refuses a Git submodule or nested repository under canonicalRootRel.
var errAgentGitlink = errors.New("canonical agent source must not be a gitlink")

// ErrNestedContextProse is returned when a tracked nested AGENTS.md breaks the caveman lint. A
// nested AGENTS.md is canonical agent context as the root one is, so it is judged the same way
// (CheckContextText) under the same fixed, no-opt-out rule (ADR-0010 decision 11, #311).
var ErrNestedContextProse = errors.New("nested AGENTS.md fails the caveman lint")

// ErrNestedContextCap is returned when a repository tracks more than MaxNestedContextFiles
// nested AGENTS.md files.
var ErrNestedContextCap = errors.New("too many tracked nested AGENTS.md files")

// LintCanonicalPersonas runs the caveman lint plus AgentTextCeiling over every tracked or
// unignored canonical persona under .agents/agents in a Git work tree (or every canonical
// persona in the directory when rootDir sits outside Git). Personas sit under
// config.SurfaceContext by its own doc comment ("AGENTS.md, the compiled vendor files,
// personas and skills"; internal/config/register.go), so they carry the same fixed,
// no-opt-out rule as AGENTS.md itself (ADR-0010 decision 11) rather than an emission surface
// a manifest can opt out of. It returns the number of personas linted.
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

// LintCanonicalSkillFiles runs the caveman lint plus AgentTextCeiling over every tracked or
// unignored canonical skill's SKILL.md under .agents/skills in a Git work tree (or every
// canonical skill in the directory when rootDir sits outside Git), on the same SurfaceContext
// basis as LintCanonicalPersonas. A skill carrying a valid pin record whose files all match their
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

// listTrackedAgentNames asks Git in rootDir for staged and unignored entries below
// canonicalRootRel when rootDir sits inside a Git work tree, parses and validates them with
// parse, and otherwise falls back to walk (a standalone directory without Git has no index).
func listTrackedAgentNames(
	ctx context.Context,
	rootDir, what string,
	limit int,
	parse func(context.Context, string, []byte, int) ([]string, error),
	walk func(context.Context, string) ([]string, error),
) ([]string, bool, error) {
	probeCtx, cancel := context.WithTimeout(ctx, util.GitProbeTimeout)
	defer cancel()
	inRepository, err := util.GitWorktreePresent(probeCtx, rootDir)
	if err != nil {
		return nil, false, fmt.Errorf("list %s: detect Git work tree: %w", what, err)
	}
	if !inRepository {
		names, walkErr := walk(ctx, rootDir)
		return names, false, walkErr
	}
	out, err := runTrackedFilesProbe(probeCtx, rootDir, what, maxAgentListingBytes,
		"--literal-pathspecs", "ls-files", "-z", "-t", "--stage", "--others", "--exclude-standard",
		"--", canonicalRootRel)
	if err != nil {
		return nil, true, err
	}
	names, err := parse(ctx, rootDir, out, limit)
	return names, true, err
}

// listLintPersonas lists the canonical persona file names LintCanonicalPersonas checks: tracked
// and unignored personas inside a Git work tree, or listCanonicalAgents outside Git.
func listLintPersonas(ctx context.Context, rootDir string) ([]string, bool, error) {
	return listTrackedAgentNames(ctx, rootDir, "canonical personas",
		maxAgentProjections, trackedPersonaNames, listCanonicalAgents)
}

// listLintSkills lists the canonical skill names LintCanonicalSkillFiles checks: tracked and
// unignored skills inside a Git work tree, or listCanonicalSkills outside Git.
func listLintSkills(ctx context.Context, rootDir string) ([]string, bool, error) {
	return listTrackedAgentNames(ctx, rootDir, "canonical skills",
		maxSkillProjections, trackedSkillNames, listCanonicalSkills)
}

// runTrackedFilesProbe runs a bounded git ls-files inspection in rootDir through util.RunGitProbe.
func runTrackedFilesProbe(ctx context.Context, rootDir, what string, maxBytes int, args ...string) ([]byte, error) {
	result, err := util.RunGitProbe(ctx, rootDir, maxBytes, args...)
	if err != nil {
		return nil, fmt.Errorf("list %s: git ls-files in %s: %w: %.512s", what, rootDir, err,
			bytes.TrimSpace(result.Stderr))
	}
	return result.Stdout, nil
}

// parseAgentListing splits and validates every NUL-terminated record of a git ls-files -z -t
// --stage --others --exclude-standard listing, failing closed on any unparsed record.
func parseAgentListing(out []byte) ([]agentListingEntry, error) {
	if len(out) == 0 {
		return nil, nil
	}
	if out[len(out)-1] != 0 {
		return nil, errors.New("agent source listing has truncated NUL framing")
	}
	records := strings.Split(string(out[:len(out)-1]), "\x00")
	if len(records) > maxAgentListingRecords {
		return nil, fmt.Errorf("agent source listing holds %d entries, more than the bound of %d",
			len(records), maxAgentListingRecords)
	}
	entries := make([]agentListingEntry, 0, len(records))
	for i := 0; i < len(records) && i < maxAgentListingRecords; i++ {
		entry, err := parseAgentListingRecord(records[i])
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// parseAgentListingRecord parses one tagged ls-files record ("? <path>" or "<H|S|M> <stage>").
func parseAgentListingRecord(raw string) (agentListingEntry, error) {
	if raw == "" {
		return agentListingEntry{}, errors.New("agent source listing contains empty entry")
	}
	if rel, ok := strings.CutPrefix(raw, "? "); ok {
		if rel == "" {
			return agentListingEntry{}, errors.New("agent source listing contains empty untracked path")
		}
		return agentListingEntry{path: rel, untracked: true}, nil
	}
	if len(raw) < 3 || raw[1] != ' ' || (raw[0] != 'H' && raw[0] != 'S' && raw[0] != 'M') {
		return agentListingEntry{}, fmt.Errorf("malformed git ls-files entry %q", raw)
	}
	return parseStagedAgentRecord(raw[0], raw[2:])
}

// parseStagedAgentRecord parses "<mode> <oid> <stage>\t<path>" after a status tag.
func parseStagedAgentRecord(tag byte, staged string) (agentListingEntry, error) {
	meta, rel, ok := strings.Cut(staged, "\t")
	fields := strings.Fields(meta)
	if !ok || len(fields) != 3 || !util.ValidGitObjectID(fields[1]) || rel == "" {
		return agentListingEntry{}, fmt.Errorf("malformed git index entry %q", staged)
	}
	if tag == 'M' || fields[2] != "0" {
		return agentListingEntry{}, fmt.Errorf("unmerged git index entry for %q (stage %s)", rel, fields[2])
	}
	if !isSupportedAgentIndexMode(fields[0]) {
		return agentListingEntry{}, fmt.Errorf("unsupported git index mode %q for %q", fields[0], rel)
	}
	return agentListingEntry{mode: fields[0], path: rel}, nil
}

// isSupportedAgentIndexMode reports whether mode is a valid Git index entry mode.
func isSupportedAgentIndexMode(mode string) bool {
	return mode == "100644" || mode == "100755" || mode == "120000" || mode == "160000"
}

// safeAgentPath quotes rel when it holds invalid UTF-8 or terminal control characters.
func safeAgentPath(rel string) string {
	if !utf8.ValidString(rel) || strings.ContainsFunc(rel, unicode.IsControl) {
		return strconv.Quote(rel)
	}
	return rel
}

// isGitlinkOrNestedRepo reports whether entry is a stage-0 gitlink (160000) or an untracked
// nested Git repository entry (which git ls-files --others prints with a trailing slash).
func isGitlinkOrNestedRepo(entry agentListingEntry) bool {
	return entry.mode == "160000" || (entry.untracked && strings.HasSuffix(entry.path, "/"))
}

// checkSurfaceContainerEntry fails closed when canonicalRootRel (.agents) or surfaceDir itself
// appears as a file, symlink, gitlink or nested repository rather than a directory.
func checkSurfaceContainerEntry(surfaceDir string, entry agentListingEntry) (bool, error) {
	clean := strings.TrimSuffix(entry.path, "/")
	if clean != canonicalRootRel && clean != surfaceDir {
		return false, nil
	}
	if isGitlinkOrNestedRepo(entry) {
		return true, fmt.Errorf("read %s: %s: %w", surfaceDir, safeAgentPath(clean), errAgentGitlink)
	}
	return true, fmt.Errorf("read %s: %w", surfaceDir, errPathComponentNotDir)
}

// lstatAgentLeaf inspects rel below rootDir without following any symlink along rel.
func lstatAgentLeaf(ctx context.Context, rootDir, rel string) (mode fs.FileMode, exists bool, err error) {
	if rootDir == "" {
		return 0, false, nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, contextopt.MaxDuration)
	defer cancel()
	dir, leaf, err := openOutputParent(probeCtx, rootDir, rel)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	info, err := dir.Lstat(leaf)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return info.Mode(), true, nil
}

// collectAgentSurfaceNames parses out with parseAgentListing, filters entries through
// selectEntry, sorts and deduplicates matched names, and reports whether their count <= limit.
func collectAgentSurfaceNames(
	ctx context.Context,
	out []byte,
	limit int,
	selectEntry func(agentListingEntry) (string, bool, error),
) ([]string, bool, error) {
	entries, err := parseAgentListing(out)
	if err != nil {
		return nil, false, err
	}
	var matched []string
	for i := 0; i < len(entries) && i < maxAgentListingRecords; i++ {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		name, ok, err := selectEntry(entries[i])
		if err != nil {
			return nil, false, err
		}
		if ok {
			matched = append(matched, name)
		}
	}
	slices.Sort(matched)
	matched = slices.Compact(matched)
	return matched, len(matched) <= limit, nil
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

// trackedPersonaNames parses a tagged ls-files listing into the sorted canonical persona file
// names directly under CanonicalAgentsRel, refusing any symlink or gitlink under that surface.
func trackedPersonaNames(ctx context.Context, rootDir string, out []byte, limit int) ([]string, error) {
	names, withinCap, err := collectAgentSurfaceNames(ctx, out, limit, func(entry agentListingEntry) (string, bool, error) {
		return selectPersonaEntry(ctx, rootDir, entry)
	})
	if err != nil {
		return nil, err
	}
	if !withinCap {
		return nil, fmt.Errorf("%s holds more than %d files", CanonicalAgentsRel, limit)
	}
	return names, nil
}

// selectPersonaEntry validates one listing entry against CanonicalAgentsRel and returns its
// persona file name when it is a direct .md entry.
func selectPersonaEntry(ctx context.Context, rootDir string, entry agentListingEntry) (string, bool, error) {
	if handled, err := checkSurfaceContainerEntry(CanonicalAgentsRel, entry); handled {
		return "", false, err
	}
	rest, ok := strings.CutPrefix(entry.path, CanonicalAgentsRel+"/")
	if !ok || rest == "" {
		return "", false, nil
	}
	if isGitlinkOrNestedRepo(entry) {
		return "", false, fmt.Errorf("%s: %w", safeAgentPath(strings.TrimSuffix(entry.path, "/")), errAgentGitlink)
	}
	if entry.mode == "120000" {
		return "", false, fmt.Errorf("%s: %w", safeAgentPath(entry.path), errPersonaNotRegular)
	}
	if strings.Contains(rest, "/") || !strings.HasSuffix(rest, ".md") {
		return "", false, nil
	}
	if err := checkUntrackedPersona(ctx, rootDir, entry); err != nil {
		return "", false, err
	}
	return rest, true, nil
}

// checkUntrackedPersona refuses an untracked persona path that exists as a non-regular file.
func checkUntrackedPersona(ctx context.Context, rootDir string, entry agentListingEntry) error {
	if !entry.untracked {
		return nil
	}
	mode, exists, err := lstatAgentLeaf(ctx, rootDir, entry.path)
	if err != nil {
		return fmt.Errorf("read %s: %w", CanonicalAgentsRel, err)
	}
	if exists && !mode.IsRegular() {
		return fmt.Errorf("%s: %w", safeAgentPath(entry.path), errPersonaNotRegular)
	}
	return nil
}

// trackedSkillNames parses a tagged ls-files listing into the sorted canonical skill directory
// names under CanonicalSkillsRel, refusing any symlink or gitlink under that surface.
func trackedSkillNames(ctx context.Context, rootDir string, out []byte, limit int) ([]string, error) {
	names, withinCap, err := collectAgentSurfaceNames(ctx, out, limit, func(entry agentListingEntry) (string, bool, error) {
		return selectSkillEntry(ctx, rootDir, entry)
	})
	if err != nil {
		return nil, err
	}
	if !withinCap {
		return nil, fmt.Errorf("%s holds more than %d skills", CanonicalSkillsRel, limit)
	}
	return names, nil
}

// selectSkillEntry validates one listing entry against CanonicalSkillsRel and returns its skill
// directory name when it is a direct <name>/SKILL.md entry.
func selectSkillEntry(ctx context.Context, rootDir string, entry agentListingEntry) (string, bool, error) {
	if handled, err := checkSurfaceContainerEntry(CanonicalSkillsRel, entry); handled {
		return "", false, err
	}
	rest, ok := strings.CutPrefix(entry.path, CanonicalSkillsRel+"/")
	if !ok || rest == "" {
		return "", false, nil
	}
	if isGitlinkOrNestedRepo(entry) {
		return "", false, fmt.Errorf("%s: %w", safeAgentPath(strings.TrimSuffix(entry.path, "/")), errAgentGitlink)
	}
	if entry.mode == "120000" {
		return "", false, trackedSkillSymlinkError(rest, entry.path)
	}
	if entry.untracked && !strings.Contains(rest, "/") {
		return "", false, checkUntrackedDirectSkillChild(ctx, rootDir, entry.path)
	}
	name, ok := directSkillEntryName(rest)
	return name, ok, nil
}

// trackedSkillSymlinkError returns the canonical refusal for an indexed symlink under
// CanonicalSkillsRel.
func trackedSkillSymlinkError(rest, rel string) error {
	if name, isEntry := directSkillEntryName(rest); isEntry {
		return fmt.Errorf("read canonical skill %s: %s: source must be regular", safeAgentPath(name), safeAgentPath(rel))
	}
	return fmt.Errorf("%s: %w", safeAgentPath(rel), errSkillDirSymlink)
}

// directSkillEntryName extracts <name> from "<name>/SKILL.md" when <name> contains no slash.
func directSkillEntryName(rest string) (string, bool) {
	name, ok := strings.CutSuffix(rest, "/"+SkillEntryName)
	return name, ok && name != "" && !strings.Contains(name, "/")
}

// checkUntrackedDirectSkillChild refuses an untracked symlink or non-regular entry directly
// under CanonicalSkillsRel while skipping plain files beside skills (such as a README).
func checkUntrackedDirectSkillChild(ctx context.Context, rootDir, rel string) error {
	mode, exists, err := lstatAgentLeaf(ctx, rootDir, rel)
	if err != nil {
		return fmt.Errorf("read %s: %w", CanonicalSkillsRel, err)
	}
	if !exists || mode.IsRegular() {
		return nil
	}
	return fmt.Errorf("%s: %w", safeAgentPath(rel), errSkillDirSymlink)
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
	probeCtx, cancel := context.WithTimeout(ctx, util.GitProbeTimeout)
	defer cancel()
	inRepository, err := util.GitWorktreePresent(probeCtx, rootDir)
	if err != nil {
		return nil, fmt.Errorf("list nested %s: detect Git work tree: %w", contextFileName, err)
	}
	if !inRepository {
		return nil, nil
	}
	out, err := runTrackedFilesProbe(probeCtx, rootDir, "nested "+contextFileName,
		(limit+2)*nestedContextPathBytes,
		"ls-files", "-z", "--cached", "--deduplicate", "--", nestedContextPathspec)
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
// (lintNestedContexts), every tracked or unignored persona (LintCanonicalPersonas) and every
// tracked or unignored skill (LintCanonicalSkillFiles), falling back to the directory walk for
// personas and skills when rootDir sits outside Git. Every surface runs, and one error returns
// per failed surface, so one run names each fix. compile-context, compile-context --verify
// (lintAgentText), the CLI audit and the MCP standards_audit (AuditAgentSources) all run it.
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
// AGENTS.md at source: every tracked nested AGENTS.md and every tracked or unignored persona
// and skill below rootDir (lintAgentSources). `praetorctl audit` and the MCP standards_audit
// both run it, so both return the same verdict: the [PASS] line with the counts, or a [FAIL]
// error joining every failed surface. Like LintContext it reads no manifest and has no opt-out.
func AuditAgentSources(ctx context.Context, rootDir, source string) (string, error) {
	lint, failures := lintAgentSources(ctx, rootDir, source)
	if len(failures) > 0 {
		return "", fmt.Errorf("[FAIL] Agent source caveman lint: %w", errors.Join(failures...))
	}
	return "[PASS] " + lint.summary() + ".", nil
}
