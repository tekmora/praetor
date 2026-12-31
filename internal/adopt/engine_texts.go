// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/editor"
	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/managedasset"
	"github.com/cordanaLLM/praetor/internal/util"
	secretsassets "github.com/cordanaLLM/praetor/tools/secrets"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
)

// engineTextEarlier is the note EngineTexts gives a file that holds a text an earlier engine wrote at its path.
const engineTextEarlier = "earlier engine text"

// readoptRemedy is the note of a file that holds an unknown text at a path whose earlier texts the engine does not record. Plain adoption
// writes a file only where none is, so deleting it and adopting again ends a finding in it, without --force.
func readoptRemedy() string {
	return "the engine writes this path and records no earlier text of it; if adoption wrote the file and nobody here changed it, " +
		"delete it, then run `" + util.PraetorCLI + " adopt`"
}

// editorFile reports whether the editor synthesis writes rel: a file it keeps current, or one the developer owns once it exists.
func editorFile(rel string) bool {
	return editor.IsPreservedEditorFile(rel) || slices.Contains(editor.OwnedPaths(), rel)
}

// enginePath is what the engine knows of one path it writes: the digests of the texts it writes there now, the earlier-text sets it keeps
// for that path (the ones adoption refreshes from, keyed by digest), and, where it keeps none, what ends a finding in the file.
type enginePath struct {
	current []string
	earlier []map[string]string
	remedy  string
}

// judge reports whether text is one of the path's texts, and the note that goes with it. A nil path knows none.
func (p *enginePath) judge(text []byte) (bool, string) {
	if p == nil {
		return false, ""
	}
	digest, _, err := util.CanonicalTextDigest(text)
	if err != nil {
		return false, ""
	}
	if slices.Contains(p.current, digest) {
		return true, ""
	}
	for _, set := range p.earlier {
		if _, known := set[digest]; known {
			return true, engineTextEarlier
		}
	}
	return false, p.remedy
}

// engineFiles is everything the engine writes into the repository at repoPath, as EngineTexts compares it.
type engineFiles struct {
	repoPath string
	manifest *config.Manifest
	families []managedasset.Family
	paths    map[string]*enginePath
	// editorsRendered records that the editor files joined paths; they are rendered only when an editorFile is asked about.
	editorsRendered bool
}

// EngineTexts returns a check of repository files against what the engine writes into the repository at repoPath. engine reports a file
// that holds, in one consistent line-ending style, a text the engine writes at rel, or one it records as written there before (the records
// adoption refreshes a file from); note is then empty or "earlier engine text". Without a manifest only the hook scripts are known (engine
// launcher, commit-msg script, evasion interceptor, checkpoint bundle). With one, so are the assets and hosted workflow of every managed family as rendered for
// this repository, the files a family moved away from, the hosted REUSE gate, the secrets gate program, the scaffolds of every flavor in
// every rendering (flavor.RenderedTemplates), security.yml with the manifest's HISS-12 exceptions, and the editor's Lua files. A facet or a
// profile the manifest no longer declares therefore leaves the files it wrote the engine's. Where engine is false and the engine records no
// earlier text of rel, note says what ends a finding in the file. Any other file is the repository's own.
func EngineTexts(ctx context.Context, repoPath string) (func(rel string, text []byte) (engine bool, note string, err error), error) {
	manifest, err := loadDeclaredManifest(ctx, repoPath)
	if err != nil {
		return nil, err
	}
	files := &engineFiles{repoPath: repoPath, manifest: manifest, paths: make(map[string]*enginePath)}
	if err := files.addHookScripts(); err != nil {
		return nil, err
	}
	if manifest != nil {
		if err := files.addAdopted(ctx); err != nil {
			return nil, err
		}
	}
	return func(rel string, text []byte) (bool, string, error) {
		return files.judge(ctx, rel, text)
	}, nil
}

// path returns the record of rel, creating it.
func (e *engineFiles) path(rel string) *enginePath {
	if e.paths[rel] == nil {
		e.paths[rel] = &enginePath{}
	}
	return e.paths[rel]
}

// write records text as one the engine writes at rel now.
func (e *engineFiles) write(rel, text string) error {
	digest, _, err := util.CanonicalTextDigest([]byte(text))
	if err != nil {
		return fmt.Errorf("digest of %s: %w", rel, err)
	}
	record := e.path(rel)
	record.current = append(record.current, digest)
	return nil
}

// addHookScripts records the engine launcher, the commit-msg script, the evasion interceptor and the checkpoint bundle, each with its
// earlier texts.
func (e *engineFiles) addHookScripts() error {
	for _, script := range []struct {
		rel, text string
		earlier   map[string]string
	}{
		{engineLauncherFile, engineLauncherScript, priorEngineLauncherDigests},
		{commitMessageScriptFile, commitMessageScript, priorCommitMessageScriptDigests},
		{evasionHookFile, buildBlockEvasionPY(), priorEvasionHookDigests},
		{evasionWordsFile, evasionShellWords, priorEvasionWordsDigests},
	} {
		if err := e.write(script.rel, script.text); err != nil {
			return err
		}
		e.path(script.rel).earlier = append(e.path(script.rel).earlier, script.earlier)
	}
	for rel, digest := range currentCheckpointDigests {
		record := e.path(rel)
		record.current = append(record.current, digest)
		record.earlier = append(record.earlier, priorCheckpointDigests[rel])
	}
	return nil
}

// addAdopted records what adoption writes into a repository with a manifest, beside the hook scripts.
func (e *engineFiles) addAdopted(ctx context.Context) error {
	families, err := renderedManagedFamilies(ctx, e.repoPath)
	if err != nil {
		return err
	}
	e.families = families
	if err := e.addScaffolds(ctx); err != nil {
		return err
	}
	if err := e.addSecretsGate(); err != nil {
		return err
	}
	return e.addReuseGate(ctx)
}

// renderedManagedFamilies returns every managed family as rendered for the repository at repoPath, whether or not its facet is declared:
// a file of a facet declined since is still the engine's.
func renderedManagedFamilies(ctx context.Context, repoPath string) ([]managedasset.Family, error) {
	families := managedasset.Families()
	for index := 0; index < len(families) && index < managedasset.MaxFamilies; index++ {
		var err error
		if families[index], err = FamilyForRepository(ctx, repoPath, families[index]); err != nil {
			return nil, err
		}
	}
	return families, nil
}

// scaffoldSources returns the profiles whose flavors scaffold, the declared one first, and the earlier texts the templates of every flavor
// record per path (flavor.TemplateItem.Prior).
func scaffoldSources(repoPath string) ([]string, map[string][]map[string]string) {
	profiles := []string{flavor.ResolutionProfile(repoPath)}
	earlier := make(map[string][]map[string]string)
	for _, flv := range flavor.List() {
		if !slices.Contains(profiles, flv.HISSProfile()) {
			profiles = append(profiles, flv.HISSProfile())
		}
		for _, item := range flv.RequiredTemplates() {
			if item.Prior != nil {
				earlier[item.Path] = append(earlier[item.Path], item.Prior)
			}
		}
	}
	return profiles, earlier
}

// addScaffolds records every flavor scaffold in every rendering, and for each path either its earlier texts or what ends a finding where
// none is recorded.
func (e *engineFiles) addScaffolds(ctx context.Context) error {
	profiles, earlier := scaffoldSources(e.repoPath)
	exceptions := makeSecretsEntries(config.ExceptionsFor(e.manifest.Exceptions, config.ExceptionRuleSecrets))
	for _, profile := range profiles {
		rendered, err := flavor.RenderedTemplates(ctx, e.repoPath, profile)
		if err != nil {
			return fmt.Errorf("render the flavor scaffolds of profile %q: %w", profile, err)
		}
		for _, body := range rendered {
			if err := e.addScaffold(body, exceptions); err != nil {
				return err
			}
			if earlier[body.Path] == nil {
				e.path(body.Path).remedy = readoptRemedy()
			}
		}
	}
	for rel, sets := range earlier {
		e.path(rel).earlier = append(e.path(rel).earlier, sets...)
	}
	return nil
}

// addScaffold records one rendering, and for security.yml the one with the manifest's HISS-12 exceptions beside the plain one.
func (e *engineFiles) addScaffold(body flavor.PlannedTemplate, exceptions []rules.Entry) error {
	if err := e.write(body.Path, body.Content); err != nil || body.Path != SecurityWorkflowPath {
		return err
	}
	excepted, err := secretsassets.RenderWorkflow(body.Content, exceptions)
	if err != nil {
		return fmt.Errorf("render %s with the HISS-12 exceptions: %w", body.Path, err)
	}
	return e.write(body.Path, excepted)
}

// addSecretsGate records the secrets gate program, of which no earlier text is recorded.
func (e *engineFiles) addSecretsGate() error {
	for _, rel := range secretsGatePaths() {
		data, err := secretsassets.Read(strings.TrimPrefix(rel, secretsassets.Directory+"/"))
		if err != nil {
			return err
		}
		if err := e.write(rel, string(data)); err != nil {
			return err
		}
		e.path(rel).remedy = readoptRemedy()
	}
	return nil
}

// addReuseGate records the hosted REUSE gate as this repository gets it now: for its default branch, the caller of the shared licence
// workflow for a plurano repository (gateOwner). Every other rendering is an earlier one (isReuseRendering).
func (e *engineFiles) addReuseGate(ctx context.Context) error {
	branch, err := reuseDefaultBranch(ctx, e.repoPath)
	if err != nil {
		return err
	}
	identity, _, err := resolveRepositoryIdentity(ctx, e.repoPath, nil)
	if err != nil {
		return err
	}
	if isPluranoOwner(gateOwner(identity.owner, e.manifest)) {
		return e.write(reuseWorkflowFile, renderPluranoLicenceWorkflow(branch, pluranoHoristesLicenceWorkflowSHA))
	}
	workflow, err := reuseWorkflow(branch)
	if err != nil {
		return err
	}
	return e.write(reuseWorkflowFile, workflow)
}

// addEditorFiles records the editor's Neovim files as adoption synthesizes them for this repository now. Synthesis walks the workspace, so
// it runs once, when one of them is asked about.
func (e *engineFiles) addEditorFiles(ctx context.Context) error {
	if e.editorsRendered {
		return nil
	}
	complexity, _, err := config.ResolveRepositoryComplexity(ctx, e.repoPath)
	if err != nil {
		return fmt.Errorf("resolve the complexity policy of the editor files: %w", err)
	}
	opts := editor.DefaultOptions()
	opts.WorkspaceRoot = e.repoPath
	opts.Editors = []string{editor.EditorNeovim}
	opts.Archetype = flavor.ResolutionProfile(e.repoPath)
	opts.Complexity = complexity
	opts.MaxWorkspaceFiles = util.DiscoveryEntriesCeiling
	set, err := editor.SynthesizeContext(ctx, opts)
	if err != nil {
		return fmt.Errorf("synthesize the editor files: %w", err)
	}
	for _, file := range set.Files {
		if err := e.write(file.Path, file.Content); err != nil {
			return err
		}
		e.path(file.Path).remedy = readoptRemedy()
	}
	e.editorsRendered = true
	return nil
}

// judge answers EngineTexts for one file. A text with mixed line endings has no digest and belongs to the repository: somebody edited it.
func (e *engineFiles) judge(ctx context.Context, rel string, text []byte) (bool, string, error) {
	if _, consistent := classifiableManagedText(text); !consistent {
		return false, "", nil
	}
	family, owned, err := managedFamilyOwning(e.families, rel)
	if err != nil {
		return false, "", err
	}
	if owned {
		return familyText(family, rel, text)
	}
	if slices.ContainsFunc(e.families, func(f managedasset.Family) bool { return f.MovedRendering(rel, text) }) {
		return true, engineTextEarlier, nil
	}
	if e.manifest == nil {
		engine, note := e.paths[rel].judge(text)
		return engine, note, nil
	}
	return e.judgeAdopted(ctx, rel, text)
}

// judgeAdopted answers for a file of a repository with a manifest that no managed family owns.
func (e *engineFiles) judgeAdopted(ctx context.Context, rel string, text []byte) (bool, string, error) {
	if editorFile(rel) {
		if err := e.addEditorFiles(ctx); err != nil {
			return false, "", err
		}
	}
	engine, note := e.paths[rel].judge(text)
	switch {
	case engine:
		return engine, note, nil
	case rel == reuseWorkflowFile:
		return earlierReuseGate(text, note)
	case rel == SecurityWorkflowPath:
		engine, note = e.earlierSecurityWorkflow(text, note)
	}
	return engine, note, nil
}

// familyText judges a managed path of family: its current text, or one adoption refreshes without --force (Family.PriorText).
func familyText(family managedasset.Family, rel string, text []byte) (bool, string, error) {
	current, err := ManagedFileIsCanonical(family, rel, text)
	if err != nil || current {
		return current, "", err
	}
	if family.PriorText(rel, text) {
		return true, engineTextEarlier, nil
	}
	return false, "", nil
}

// earlierReuseGate judges a hosted REUSE gate that is not the current rendering: an earlier one, or one for another default branch, is the
// engine's (isReuseRendering). A shared licence caller pinned by anything but a commit was edited.
func earlierReuseGate(text []byte, note string) (bool, string, error) {
	_, _, pinErr := normalisePluranoCaller(string(text))
	if pinErr == nil {
		rendering, err := isReuseRendering(text)
		if err != nil {
			return false, "", err
		}
		if rendering {
			return true, engineTextEarlier, nil
		}
	}
	return false, note, nil
}

// earlierSecurityWorkflow judges a security.yml carrying HISS-12 exceptions the manifest no longer declares so: adoption takes its own
// rendering of them off and writes the declared ones, so the file is the engine's where the text below them is (secretsassets.StripSettings).
func (e *engineFiles) earlierSecurityWorkflow(text []byte, note string) (bool, string) {
	normalized, _ := util.NormalizeLineEndings(string(text))
	plain, ok := secretsassets.StripSettings(normalized)
	if !ok || plain == normalized {
		return false, note
	}
	if engine, _ := e.paths[SecurityWorkflowPath].judge([]byte(plain)); engine {
		return true, engineTextEarlier
	}
	return false, note
}
