// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/managedasset"
	"github.com/cordanaLLM/praetor/internal/nodemanifest"
	"github.com/cordanaLLM/praetor/internal/readmegovernance"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// Adoption writes files whose bytes it later compares, and until now it told the adopter's
// formatter nothing about them. A repository that runs Prettier, gofmt or dprint over its own
// tree could fail `praetorctl audit` by running its own formatter -- the devcontainer was
// re-indented from spaces to tabs, forty lines changed with no semantic difference, and the
// audit reported "contains unrecognized edits". That sentence is accurate from praetor's side
// and misleading from the adopter's: it reads as a hand edit, so the first instinct is to hunt
// for one rather than to look at the formatter that swept the tree (#116).
//
// The contract "these bytes are mine" existed only in praetor's head. Composing the set once
// (formatter_inventory.go) is what lets it be told to anything else.

const (
	// managedIgnoreBegin and managedIgnoreEnd delimit the block adoption owns inside an
	// adopter's ignore file. Everything outside the markers belongs to the adopter and is
	// preserved on every re-run.
	managedIgnoreBegin = "# BEGIN praetor-managed artifacts (praetorctl adopt)"
	managedIgnoreEnd   = "# END praetor-managed artifacts"
	// packageYAMLFile is pnpm's form of package.json.
	packageYAMLFile = "package.yaml"
	// prettierIgnoreFile is the JS/TS ecosystem's ignore file. It is the first formatter to be
	// told, because it is the one that surfaced the defect; the set itself is language-neutral.
	prettierIgnoreFile = ".prettierignore"
	// maxIgnoreLines bounds the ignore file this rewrite reads (HISS-02).
	maxIgnoreLines = 4096
	// formatterIgnoreStep is the adoption step that declares the block, the name
	// adoption.decline takes.
	formatterIgnoreStep = "formatter-ignore"
)

// FormatterIgnoreFile is the formatter inventory reconciled by adoption when present.
const FormatterIgnoreFile = prettierIgnoreFile

// earlierManagedArtifacts is the list the releases before anchored patterns rendered: a frozen
// record of their block, so audit accepts it until a plain adopt replaces it. A file adoption
// writes now belongs in managedArtifacts alone.
func earlierManagedArtifacts(families []managedasset.Family) []string {
	paths := []string{
		manifestFile,
		lockFile,
		baselineFile,
		agentsFile,
		devcontainerFile,
		lefthookFile,
		evasionHookFile,
		rulesetFile,
		labelsFile,
		paperclipFile,
		auditorAgentFile,
		gatekeeperFile,
	}
	paths = append(paths, managedPathsOf(families)...)
	sort.Strings(paths)
	return paths
}

const (
	// managedFormatterHeader explains the block to whoever opens the ignore file.
	managedFormatterHeader = "# praetorctl audit owns this canonical content. A formatter rewrite fails;\n" +
		"# documentation text alone permits consistent LF/CRLF checkout conversion.\n"
	// historicalFormatterHeader is the comment adoption wrote before the documentation facet
	// joined the inventory. Only the comment changed, so audit still accepts it above the
	// pre-documentation inventory rather than failing every earlier adopter's ignore file as
	// stale; the next adopt run rewrites it to managedFormatterHeader.
	historicalFormatterHeader = "# praetorctl audit compares these byte for byte. A formatter that rewrites\n" +
		"# them fails the gate with an error that reads like a hand edit.\n"
)

// ManagedFormatterIgnoreBlock renders the exact formatter inventory for the managed asset
// families the active facets enable, in a repository that pins no upstream skill.
func ManagedFormatterIgnoreBlock(families []managedasset.Family) string {
	return renderFormatterIgnoreBlock(managedFormatterHeader, managedArtifacts(families, nil))
}

// formatterTailBlock is the managed-artifact block adoption owns at the tail of the
// formatter's ignore file.
func formatterTailBlock() managedTailBlock {
	return managedTailBlock{
		file: prettierIgnoreFile, begin: managedIgnoreBegin, end: managedIgnoreEnd,
		maxLines: maxIgnoreLines, duplicate: "duplicate or nested managed blocks",
	}
}

func renderFormatterIgnoreBlock(header string, paths []string) string {
	lines := strings.Split(strings.TrimSuffix(header, "\n"), "\n")
	return formatterTailBlock().render(append(lines, paths...))
}

// mergeManagedIgnore returns the ignore file content with the managed block present exactly
// once, preserving everything the adopter wrote around it.
//
// A re-run replaces the block rather than appending a second one, so the file converges instead
// of growing. An adopter's own entries are never touched: adoption owns the delimited region and
// nothing else.
func mergeManagedIgnore(existing string, families []managedasset.Family) (string, error) {
	return mergeFormatterIgnoreBlock(existing, ManagedFormatterIgnoreBlock(families))
}

func mergeFormatterIgnoreBlock(existing, block string) (string, error) {
	return formatterTailBlock().merge(existing, block)
}

// VerifyManagedFormatterIgnore accepts only a converged managed block for the enabled
// families: the current rendering, or one an earlier release wrote (acceptedFormatterBlocks).
func VerifyManagedFormatterIgnore(existing string, families []managedasset.Family) error {
	return verifyFormatterBlock(existing, families, nil)
}

func verifyFormatterBlock(existing string, families []managedasset.Family, pinnedSkills []string) error {
	for _, block := range acceptedFormatterBlocks(families, pinnedSkills) {
		merged, err := mergeFormatterIgnoreBlock(existing, block)
		if err != nil {
			return err
		}
		if merged == existing {
			return nil
		}
	}
	return fmt.Errorf("%s managed artifact block is stale", prettierIgnoreFile)
}

// acceptedFormatterBlocks returns the current rendering and the earlier ones: the unanchored
// list and, while no family is enabled, the same list under the comment written before the
// documentation facet.
func acceptedFormatterBlocks(families []managedasset.Family, pinnedSkills []string) []string {
	blocks := []string{
		renderFormatterIgnoreBlock(managedFormatterHeader, managedArtifacts(families, pinnedSkills)),
		renderFormatterIgnoreBlock(managedFormatterHeader, earlierManagedArtifacts(families)),
	}
	if len(families) == 0 {
		blocks = append(blocks, renderFormatterIgnoreBlock(historicalFormatterHeader, earlierManagedArtifacts(nil)))
	}
	return blocks
}

// VerifyFormatterIgnore checks the facet-aware inventory when Prettier is configured or an
// ignore file already exists. A configured formatter without the managed ignore file is stale.
// Without the file, warning names a package manifest that could not be read for a "prettier" key.
func VerifyFormatterIgnore(
	ctx context.Context, repoPath string, families []managedasset.Family,
) (warning string, err error) {
	full, err := repoFile(repoPath, prettierIgnoreFile)
	if err != nil {
		return "", err
	}
	data, exists, err := contextopt.ObserveSnapshot(ctx, full)
	if err != nil {
		return "", err
	}
	required, warning, err := formatterIgnoreRequired(ctx, repoPath)
	if err != nil {
		return "", err
	}
	if !exists {
		if required {
			return warning, fmt.Errorf("%s is required when Prettier is configured", prettierIgnoreFile)
		}
		return warning, nil
	}
	pinned, err := pinnedSkillNames(ctx, repoPath)
	if err != nil {
		return "", err
	}
	return "", verifyFormatterBlock(string(data), families, pinned)
}

// reconcileFormatterIgnore declares the managed artifacts to the adopter's formatter.
//
// Only an existing .prettierignore is updated, and one is created only where the repository
// actually runs Prettier. Dropping the file into a Go or Rust repository that has never heard of
// it would be adoption leaving litter, which is its own complaint (#64).
func reconcileFormatterIgnore(ctx context.Context, s *adoptSession) error {
	full, err := repoFile(s.repoPath, prettierIgnoreFile)
	if err != nil {
		return err
	}
	data, exists, err := contextopt.ObserveSnapshot(ctx, full)
	if err != nil {
		return err
	}
	applicable, err := formatterIgnoreApplicable(ctx, s)
	if err != nil || !applicable {
		return err
	}
	block, err := sessionFormatterBlock(ctx, s)
	if err != nil {
		return err
	}
	merged, err := mergeFormatterIgnoreBlock(string(data), block)
	if err != nil {
		return err
	}
	return publishFormatterIgnore(ctx, s, full, data, merged, exists)
}

// sessionManagedArtifacts is the managed inventory of the repository the session adopts.
func sessionManagedArtifacts(ctx context.Context, s *adoptSession) ([]string, error) {
	families, err := enabledManagedFamiliesForSession(ctx, s)
	if err != nil {
		return nil, fmt.Errorf("resolve the managed families for the inventory: %w", err)
	}
	pinned, err := pinnedSkillNames(ctx, s.repoPath)
	if err != nil {
		return nil, err
	}
	return managedArtifacts(families, pinned), nil
}

// sessionFormatterBlock renders the block for the repository the session adopts.
func sessionFormatterBlock(ctx context.Context, s *adoptSession) (string, error) {
	paths, err := sessionManagedArtifacts(ctx, s)
	if err != nil {
		return "", err
	}
	return renderFormatterIgnoreBlock(managedFormatterHeader, paths), nil
}

func formatterIgnoreApplicable(ctx context.Context, s *adoptSession) (bool, error) {
	runs, err := s.detectPrettier(ctx)
	if err != nil || runs {
		return runs, err
	}
	s.report.recordReconciled(prettierIgnoreFile,
		"No Prettier configuration found; managed artifacts not declared to a formatter this repository does not run")
	return false, nil
}

// prettierRuns reports whether Prettier formats the repository at repoPath: it holds an ignore
// file or a Prettier configuration. warning is formatterIgnoreRequired's.
func prettierRuns(ctx context.Context, repoPath string) (runs bool, warning string, err error) {
	full, err := repoFile(repoPath, prettierIgnoreFile)
	if err != nil {
		return false, "", err
	}
	_, exists, err := contextopt.ObserveSnapshot(ctx, full)
	if err != nil || exists {
		return exists, "", err
	}
	return formatterIgnoreRequired(ctx, repoPath)
}

// detectPrettier is prettierRuns for the session's repository, its warning recorded once however
// many steps ask.
func (s *adoptSession) detectPrettier(ctx context.Context) (bool, error) {
	runs, warning, err := prettierRuns(ctx, s.repoPath)
	if warning != "" && !slices.Contains(s.report.Warnings, warning) {
		s.report.addWarning("%s", warning)
	}
	return runs, err
}

func publishFormatterIgnore(
	ctx context.Context, s *adoptSession, full string, data []byte, merged string, exists bool,
) error {
	if merged == string(data) {
		s.report.recordReconciled(prettierIgnoreFile, "Managed artifacts already declared")
		return nil
	}
	if !s.opts.DryRun {
		if err := contextopt.ReplaceSnapshot(ctx, full, []byte(merged),
			contextopt.ReplaceOptions{Expected: data, Exists: exists, Mode: filePerm}); err != nil {
			return err
		}
	}
	if exists {
		s.report.recordReconciledAs(prettierIgnoreFile, actionAppend,
			"Preserved existing rules and declared the praetor-managed artifacts")
		return nil
	}
	s.report.recordCreated(prettierIgnoreFile, "Declared the praetor-managed artifacts to Prettier")
	return nil
}

// formatterIgnoreRequired reports whether the repository at repoPath configures Prettier: it
// holds one of prettierConfigFiles, or a package manifest that declares it (prettierKeyDeclared,
// whose warning it passes on).
func formatterIgnoreRequired(ctx context.Context, repoPath string) (required bool, warning string, err error) {
	for index := 0; index < len(prettierConfigFiles); index++ {
		full, err := repoFile(repoPath, prettierConfigFiles[index])
		if err != nil {
			return false, "", err
		}
		_, exists, err := contextopt.ObserveSnapshot(ctx, full)
		if err != nil {
			return false, "", err
		}
		if exists {
			return true, "", nil
		}
	}
	required, warning = prettierKeyDeclared(ctx, repoPath)
	return required, warning, ctx.Err()
}

// prettierKeyDeclared reports whether package.json or package.yaml holds a "prettier" key with a
// value other than null. A link inside the repository is followed, as Prettier follows it. A
// manifest that does not parse declares nothing, since Prettier cannot read it either. One that
// cannot be read (over 1 MiB, a folder, a link out of the repository) declares nothing and is
// named in warning: looking for the key must not fail a repository that passed without it.
func prettierKeyDeclared(ctx context.Context, repoPath string) (declared bool, warning string) {
	var unread []string
	for _, manifest := range []struct {
		file     string
		declares func(context.Context, []byte) bool
	}{{packageJSONFile, packageJSONDeclaresPrettier}, {packageYAMLFile, packageYAMLDeclaresPrettier}} {
		data, err := util.ReadConfinedLimited(repoPath, manifest.file, nodemanifest.MaxManifestBytes)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			unread = append(unread, fmt.Sprintf("%s cannot be read, so it declares no Prettier: %v", manifest.file, err))
		default:
			declared = declared || manifest.declares(ctx, data)
		}
	}
	return declared, strings.Join(unread, "; ")
}

func packageJSONDeclaresPrettier(ctx context.Context, data []byte) bool {
	value, found := packageJSONMember(ctx, data, "prettier")
	return found && value.Kind() != 'n'
}

func packageYAMLDeclaresPrettier(_ context.Context, data []byte) bool {
	var manifest map[string]any
	return yaml.Unmarshal(data, &manifest) == nil && manifest["prettier"] != nil
}

// readmeRangeIgnore reports whether the README block gets the range ignore: where Prettier runs.
// With formatter-ignore declined the repository's Prettier files are the operator's, so one
// adoption cannot read does not fail the run: the block keeps what content's block has.
func (s *adoptSession) readmeRangeIgnore(ctx context.Context, content string) (bool, error) {
	runs, err := s.detectPrettier(ctx)
	if err == nil || ctx.Err() != nil {
		return runs, err
	}
	declined, declineErr := ArtifactDeclined(s.declined, formatterIgnoreStep)
	if declineErr != nil || !declined {
		return false, errors.Join(err, declineErr)
	}
	s.report.addWarning("%s: cannot tell whether Prettier runs (%v); the block keeps the range ignore it has", readmeFile, err)
	return readmegovernance.RangeIgnored(content), nil
}

// prettierConfigFiles are the configuration files Prettier reads, in its order of precedence, as
// https://prettier.io/docs/configuration listed them on 2026-12-24.
var prettierConfigFiles = []string{
	".prettierrc",
	".prettierrc.json", ".prettierrc.yml", ".prettierrc.yaml", ".prettierrc.json5",
	".prettierrc.js", "prettier.config.js", ".prettierrc.ts", "prettier.config.ts",
	".prettierrc.mjs", "prettier.config.mjs", ".prettierrc.mts", "prettier.config.mts",
	".prettierrc.cjs", "prettier.config.cjs", ".prettierrc.cts", "prettier.config.cts",
	".prettierrc.toml",
}
