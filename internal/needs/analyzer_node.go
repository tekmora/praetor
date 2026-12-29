package needs

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"github.com/cordanaLLM/praetor/internal/nodemanifest"
	"github.com/cordanaLLM/praetor/internal/util"
)

// NodeAnalyzer extracts JavaScript/TypeScript and Svelte dependencies from package.json.
type NodeAnalyzer struct{}

// NewNodeAnalyzer initializes a NodeAnalyzer instance.
func NewNodeAnalyzer() *NodeAnalyzer {
	return &NodeAnalyzer{}
}

// Language returns the language identifier.
func (a *NodeAnalyzer) Language() string {
	return "typescript"
}

// Detect checks if the repository contains package.json.
func (a *NodeAnalyzer) Detect(repoPath string) bool {
	return util.FileExists(filepath.Join(repoPath, "package.json"))
}

// Analyze parses package.json and maps dependencies to capabilities of the typescript target
// framework.
func (a *NodeAnalyzer) Analyze(ctx context.Context, repoPath string, target Target) (*RepoNeeds, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	pkgData, err := readPackageJSON(filepath.Join(repoPath, "package.json"))
	if err != nil {
		return nil, fmt.Errorf("failed to read package.json: %w", err)
	}

	repoName, fallback := projectRepositoryName(pkgData.Name, repoPath)

	repoNeeds := &RepoNeeds{
		Version:            1,
		Repository:         repoName,
		RepositoryFallback: fallback,
		Language:           "typescript",
		Languages:          []string{"typescript", "svelte"},
		Capabilities:       CapabilityDeclaration{Required: make([]CapabilityKey, 0), Optional: make([]CapabilityKey, 0)},
		Dependencies:       make([]DependencyDemand, 0),
		UpdatedAt:          time.Now().UTC(),
	}

	allDeps := mergeDependencies(pkgData.Dependencies, pkgData.DevDependencies)
	for _, pkg := range slices.Sorted(maps.Keys(allDeps)) {
		demand := nodeClassifier.classify(pkg, allDeps[pkg], target.RoutingKit())
		repoNeeds.Dependencies = append(repoNeeds.Dependencies, demand)
		repoNeeds.Capabilities.Required = appendUniqueCap(repoNeeds.Capabilities.Required, demand.Capability)
	}
	target.applyTo(repoNeeds)

	if declErr := loadExistingDeclarations(ctx, repoPath, repoNeeds); declErr != nil {
		return nil, fmt.Errorf("failed to load existing declarations: %w", declErr)
	}
	calculateReadiness(repoNeeds)
	return repoNeeds, nil
}

// readPackageJSON reads the package.json at pkgPath through the one package.json reader
// (nodemanifest.ParseManifest) and keeps its dependencies and devDependencies. A range that names
// a pnpm catalog is replaced by the range the pnpm-lock.yaml that applies to the package records
// (nodemanifest.ReadPnpmLock). A repository without that lockfile states no version for it, so
// the range stays as declared.
func readPackageJSON(pkgPath string) (nodemanifest.Manifest, error) {
	// #nosec G304 -- pkgPath is filepath.Join(repoPath, "package.json") for a repository
	// the caller already selected; the filename is a constant, not user input.
	data, err := util.ReadFileLimited(pkgPath, nodemanifest.MaxManifestBytes)
	if err != nil {
		return nodemanifest.Manifest{}, fmt.Errorf("failed to read %q: %w", pkgPath, err)
	}
	pkg, err := nodemanifest.ParseManifest(data)
	if err != nil {
		return nodemanifest.Manifest{}, fmt.Errorf("failed to parse %q: %w", pkgPath, err)
	}
	if pkg = pkg.WithoutPeers(); !pkg.UsesCatalogs() {
		return pkg, nil
	}
	lock, exists, err := nodemanifest.ReadPnpmLock(filepath.Dir(pkgPath))
	if err != nil {
		return nodemanifest.Manifest{}, fmt.Errorf("failed to read the lockfile of %q: %w", pkgPath, err)
	}
	if !exists {
		return pkg, nil
	}
	if pkg, err = nodemanifest.ResolveCatalogs(pkg, lock); err != nil {
		return nodemanifest.Manifest{}, fmt.Errorf("failed to resolve the catalogs of %q: %w", pkgPath, err)
	}
	return pkg, nil
}

func mergeDependencies(deps, devDeps map[string]string) map[string]string {
	merged := make(map[string]string)
	for k, v := range deps {
		merged[k] = v
	}
	for k, v := range devDeps {
		merged[k] = v
	}
	return merged
}
