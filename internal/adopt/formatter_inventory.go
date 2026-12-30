// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"path"
	"slices"

	"github.com/cordanaLLM/praetor/internal/agentcontext"
	"github.com/cordanaLLM/praetor/internal/compiler"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/devcontainer"
	"github.com/cordanaLLM/praetor/internal/editor"
	"github.com/cordanaLLM/praetor/internal/gating"
	"github.com/cordanaLLM/praetor/internal/managedasset"
	figureassets "github.com/cordanaLLM/praetor/tools/figures"
	secretsassets "github.com/cordanaLLM/praetor/tools/secrets"
)

// The formatter inventory is composed from what the writers themselves name: their path
// constants and the listings they write from. A list kept beside them named twelve files while
// adoption wrote and compared many more (#116, #371).
//
// It holds every file adoption owns whole, keeps current or compares, and a directory where the
// set of files is variable. A file the repository owns in part is listed where audit or
// compile-context compares its bytes (AGENTS.md, the managed tail blocks of .gitattributes,
// .gitignore and the Makefile); the README governance block guards itself
// (readmegovernance.State.RangeIgnore). The manifest, which every gate reads as YAML, scaffolds
// handed over to the repository, settings adoption merges into and developer-owned editor files
// stay formatted.

// managedArtifacts returns, sorted, the ignore patterns of the inventory for the managed asset
// families the active facets enable (EnabledManagedFamilies) and the upstream skills the
// manifest pins (pinnedSkillNames). Every pattern is anchored at the repository root: an
// unanchored file name would match that name in every directory, such as the AGENTS.md of each
// workspace package.
func managedArtifacts(families []managedasset.Family, pinnedSkills []string) []string {
	paths := slices.Concat(
		governanceArtifacts(),
		agentArtifacts(pinnedSkills),
		hookArtifacts(),
		gateArtifacts(),
		editor.OwnedPaths(),
		familyArtifacts(families),
	)
	for index := range paths {
		paths[index] = "/" + paths[index]
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// governanceArtifacts are the records and forge settings adoption writes, and the files whose
// managed block audit compares.
func governanceArtifacts() []string {
	return []string{
		lockFile, config.ArchetypeDir + "/", baselineFile, gating.ReadmeBaselineFile,
		rulesetFile, labelsFile, makefileName, gitIgnoreFile, gitAttributesFile,
	}
}

// agentArtifacts are the canonical context and its projections, the personas and register skills
// with their client copies, and the upstream skills the manifest pins with theirs. Personas are
// a directory, since a repository adds its own and compile-context projects those too. Client
// skill directories hold the repository's own skills as well, so each copy is named.
func agentArtifacts(pinnedSkills []string) []string {
	paths := agentcontext.ContextFiles()
	personaDirs, skillDirs := agentcontext.ClientCopyDirs()
	for _, dir := range slices.Concat(personaDirs, []string{compiler.CanonicalAgentsRel,
		compiler.PluginAgentsRel, compiler.CanonicalSkillsRel, compiler.PluginSkillsRel}) {
		paths = append(paths, dir+"/")
	}
	for _, dir := range skillDirs {
		for _, name := range slices.Concat(config.RegisterSkillBundle(), pinnedSkills) {
			paths = append(paths, dir+"/"+name+"/")
		}
	}
	return paths
}

// hookArtifacts are the hook configuration, the scripts and launchers it runs, and the policy
// the checkpoint script reads.
func hookArtifacts() []string {
	return append([]string{lefthookFile, engineLauncherFile, commitMessageScriptFile, checkpointPolicy, evasionHookFile, engineMakefile},
		checkpointBundle...)
}

// familyArtifacts are the managed paths of families and, with the figure engine's family, the
// player lock reconcileFigurePlayerLock writes beside it.
func familyArtifacts(families []managedasset.Family) []string {
	paths := managedPathsOf(families)
	for index := 0; index < len(families) && index < managedasset.MaxFamilies; index++ {
		if families[index].Directory == figureassets.Directory {
			paths = append(paths, figureassets.PlayerLockFile)
		}
	}
	return paths
}

// gateArtifacts are the DevContainer bundle, the gate programs and workflows adoption writes
// outside the managed families, and the Paperclip harness with its rendering.
func gateArtifacts() []string {
	paths := append(devcontainer.UpdateBotBundleFiles(devcontainerFile), sourceArchiveGlob(),
		reuseWorkflowFile, reuseRequirementsFile, paperclipFile, paperclipRulesFile)
	return append(paths, secretsGatePaths()...)
}

// sourceArchiveGlob matches the parts of the DevContainer source archive, whose number varies.
func sourceArchiveGlob() string {
	return path.Join(path.Dir(devcontainerFile), devcontainer.SourceArchivePattern)
}

// secretsGatePaths are the files of the secrets gate program, in the order they are written.
func secretsGatePaths() []string {
	names := secretsassets.Names()
	paths := make([]string, 0, len(names))
	for index := 0; index < len(names) && index < secretsassets.MaxAssets; index++ {
		paths = append(paths, path.Join(secretsassets.Directory, names[index]))
	}
	return paths
}

// pinnedSkillNames returns the upstream skills the manifest at repoPath pins, whose copies
// compile-context writes and verifies beside the register skills; none without a manifest.
func pinnedSkillNames(ctx context.Context, repoPath string) ([]string, error) {
	manifest, err := loadDeclaredManifest(ctx, repoPath)
	if err != nil {
		return nil, fmt.Errorf("resolve the pinned skills for the formatter inventory: %w", err)
	}
	if manifest == nil {
		return nil, nil
	}
	var names []string
	sources := manifest.Skills.UpstreamSources()
	for index := 0; index < len(sources) && index < config.MaxUpstreamSkillSources; index++ {
		names = append(names, sources[index].Skills...)
	}
	return names, nil
}
