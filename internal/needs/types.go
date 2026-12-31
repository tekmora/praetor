package needs

import (
	"os"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// Fleet artifacts can contain private repository and dependency inventories.
	// New files and output directories remain accessible only to their owner.
	manifestFilePerm os.FileMode = util.SecureFilePerm
	outputDirPerm    os.FileMode = util.SecureDirPerm
)

// LanguageUnsupported is the language of a repository no signal identified. Such a
// repository is reported as skipped, never scored against a default framework.
const LanguageUnsupported = "unsupported"

// CapabilityKey represents a standardized architectural or runtime capability.
type CapabilityKey string

// CapabilityStatus describes whether a capability is supported by the target framework.
type CapabilityStatus string

const (
	StatusCovered          CapabilityStatus = "covered"
	StatusAdapterAvailable CapabilityStatus = "adapter_available"
	StatusGap              CapabilityStatus = "gap"
	StatusNative           CapabilityStatus = "native"
	// StatusNonGoal marks a demand whose capability the framework it is scored against
	// declares a non-goal (NonGoal): resolved by the declared alternative, never a gap.
	StatusNonGoal CapabilityStatus = "non_goal"
	// StatusDeclinedByPolicy marks a proposed replacement candidate that repository
	// dependency policy (such as depguard in .golangci.yml) forbids.
	StatusDeclinedByPolicy CapabilityStatus = "declined-by-policy"
)

// LibraryRelationshipKind distinguishes retained libraries from migration candidates.
type LibraryRelationshipKind string

const (
	RelationshipFoundation LibraryRelationshipKind = "foundation"
	RelationshipWrappedBy  LibraryRelationshipKind = "wrapped-by"
	RelationshipTooling    LibraryRelationshipKind = "tooling"
)

// LibraryRelationship describes a library's role, not interchangeable APIs.
// FrameworkPackage is a related adapter, never an import-replacement instruction.
// Basis applies to this relationship; retained foundations remain catalog-declared.
type LibraryRelationship struct {
	Kind             LibraryRelationshipKind `json:"kind" yaml:"kind"`
	FrameworkPackage string                  `json:"framework_package,omitempty" yaml:"framework_package,omitempty"`
	Basis            string                  `json:"basis" yaml:"basis"`
}

// DependencyDemand captures a single dependency requirement and its framework mapping.
// Decoding also reads the key it replaced as a deprecated alias (demand_alias.go).
type DependencyDemand struct {
	Package              string               `json:"package" yaml:"package"`
	Version              string               `json:"version,omitempty" yaml:"version,omitempty"`
	Language             string               `json:"language,omitempty" yaml:"language,omitempty"`
	Ecosystem            string               `json:"ecosystem,omitempty" yaml:"ecosystem,omitempty"`
	Capability           CapabilityKey        `json:"capability" yaml:"capability"`
	Status               CapabilityStatus     `json:"status" yaml:"status"`
	FrameworkReplacement string               `json:"framework_replacement,omitempty" yaml:"framework_replacement,omitempty"`
	TargetBuilderKit     string               `json:"target_builder_kit,omitempty" yaml:"target_builder_kit,omitempty"`
	Notes                string               `json:"notes,omitempty" yaml:"notes,omitempty"`
	Relationship         *LibraryRelationship `json:"relationship,omitempty" yaml:"relationship,omitempty"`

	// legacyKey records that decoding read the replacement from the deprecated key.
	legacyKey bool
}

// CapabilityDeclaration groups required and optional capabilities.
type CapabilityDeclaration struct {
	Required []CapabilityKey `json:"required" yaml:"required"`
	Optional []CapabilityKey `json:"optional,omitempty" yaml:"optional,omitempty"`
}

// NonGoal declares a capability a repository deliberately does not provide or use, why,
// and what a repository uses instead. A framework's declared non-goals resolve the demands
// of that capability in every repository scored against it (StatusNonGoal); a repository
// whose own code still uses a capability it declares a non-goal fails `needs scan --check`.
type NonGoal struct {
	Capability  CapabilityKey `json:"capability" yaml:"capability"`
	Rationale   string        `json:"rationale" yaml:"rationale"`
	Alternative string        `json:"alternative" yaml:"alternative"`
}

// ReadinessMetrics summarizes dependency mapping availability, not migration safety.
// Basis distinguishes catalog declarations from observed source; tests are not run.
type ReadinessMetrics struct {
	Basis               string  `json:"basis,omitempty" yaml:"basis,omitempty"`
	Score               float64 `json:"score" yaml:"score"` // 0.0 - 100.0%
	TotalThirdPartyDeps int     `json:"total_third_party_deps" yaml:"total_third_party_deps"`
	CoveredDeps         int     `json:"covered_deps" yaml:"covered_deps"`
	GapDeps             int     `json:"gap_deps" yaml:"gap_deps"`
	// NonGoalDeps counts the demands resolved as non-goals of the framework (StatusNonGoal).
	// Score counts them as mapped.
	NonGoalDeps int `json:"non_goal_deps,omitempty" yaml:"non_goal_deps,omitempty"`
}

// RepoNeeds is the declarative manifest of a repository's framework needs (.needs.yaml).
type RepoNeeds struct {
	Version    int      `json:"version" yaml:"version"`
	Repository string   `json:"repository" yaml:"repository"`
	Language   string   `json:"language" yaml:"language"`
	Languages  []string `json:"languages,omitempty" yaml:"languages,omitempty"`
	GoVersion  string   `json:"go_version,omitempty" yaml:"go_version,omitempty"`
	// Framework is the target framework the row was scored against; a row scored against
	// none omits it (ADR-0014 §4).
	Framework    string                `json:"framework,omitempty" yaml:"framework,omitempty"`
	BuilderKits  []string              `json:"builder_kits,omitempty" yaml:"builder_kits,omitempty"`
	Capabilities CapabilityDeclaration `json:"capabilities" yaml:"capabilities"`
	// NonGoals are the capabilities the repository declares it deliberately does not provide
	// or use (non_goals.go). A scan carries them over from the committed manifest.
	NonGoals     []NonGoal          `json:"non_goals,omitempty" yaml:"non_goals,omitempty"`
	Dependencies []DependencyDemand `json:"dependencies" yaml:"dependencies"`
	// StandardLibraryImports contains selected catalog imports observed in Go source.
	// They never contribute to third-party dependency counts or migration candidates.
	StandardLibraryImports []DependencyDemand `json:"standard_library_imports,omitempty" yaml:"standard_library_imports,omitempty"`
	Readiness              ReadinessMetrics   `json:"readiness" yaml:"readiness"`
	UpdatedAt              time.Time          `json:"updated_at" yaml:"updated_at"`
	// RepositoryFallback is why Repository is the name of the repository's directory, which
	// changes with every clone, worktree and CI workspace: neither the scanned project's own
	// manifest (a go.mod module path, a package.json name), the repository.name of
	// .standards.yaml nor the origin remote names the repository (nameRepository). It is
	// empty for a row one of them names, and never written into a .needs.yaml manifest.
	RepositoryFallback string `json:"repository_fallback,omitempty" yaml:"-"`
	// Path is the repository root a fleet aggregation scanned this row at. It is a local
	// path and never written into a .needs.yaml manifest.
	Path string `json:"path,omitempty" yaml:"-"`
	// Subprojects lists, relative to the repository root, the nested project directories
	// scanned and merged into this row.
	Subprojects []string `json:"subprojects,omitempty" yaml:"-"`
	// UnscannedSubprojects lists, relative to the repository root, the project directories
	// deeper than the sub-project depth bound. They are reported, not scanned.
	UnscannedSubprojects []string `json:"unscanned_subprojects,omitempty" yaml:"-"`
	// FailedSubprojects lists, relative to the repository root, the nested project
	// directories whose scan failed. Their demand is missing from this row; the root
	// project and every other sub-project are still scored.
	FailedSubprojects []SubprojectFailure `json:"failed_subprojects,omitempty" yaml:"-"`
	// Deprecations lists deprecated inputs this row was read from, such as a .needs.yaml
	// written with a former key. The CLI and the MCP report print them; a manifest written
	// from this row carries none of them.
	Deprecations []string `json:"deprecations,omitempty" yaml:"-"`
	// UmbrellaImports are the imports of the selected framework's umbrella package that
	// ReportRepoWithFramework found, each with the sub-package imports that would replace it
	// (umbrella.go). They depend on the selected framework and are never written into a
	// .needs.yaml manifest.
	UmbrellaImports []UmbrellaFinding `json:"umbrella_imports,omitempty" yaml:"-"`
	// Imports holds the raw Go import paths observed during AST analysis.
	Imports []string `json:"imports,omitempty" yaml:"-"`
	// Files holds the relative Go source file paths observed during AST analysis.
	Files []string `json:"files,omitempty" yaml:"-"`
	// ProjectImports maps each Go project directory (relative to repo root) to its observed imports.
	ProjectImports map[string][]string `json:"project_imports,omitempty" yaml:"-"`
}

// SubprojectFailure names a nested sub-project whose scan failed, with the error.
type SubprojectFailure struct {
	Dir   string `json:"dir"`
	Error string `json:"error"`
}

// FleetDuplicate names a checkout that fleet discovery collapsed onto the checkout kept for
// its repository: a linked worktree (the two share one git common directory), or a
// submodule checked out in one (see topology.ResolveCheckoutRepository).
type FleetDuplicate struct {
	Dir string `json:"dir"`
	Of  string `json:"of"`
}

// FrameworkPackage describes an exported package in the framework.
type FrameworkPackage struct {
	ImportPath string `json:"import_path"`
	// Module is the Go module containing the package when a capability contract
	// declares one; empty means the framework root module or an unknown owner.
	Module       string          `json:"module,omitempty"`
	Domain       string          `json:"domain"`
	Capabilities []CapabilityKey `json:"capabilities"`
	Description  string          `json:"description,omitempty"`
}

// FrameworkIndex represents the indexed capability offerings of the framework.
type FrameworkIndex struct {
	Basis    string `json:"basis,omitempty"`
	Name     string `json:"name"`
	RootPath string `json:"root_path"`
	Version  string `json:"version"`
	// Revision is the state of the checkout the index was observed from; nil for a declared framework and for a checkout without a
	// commit of its own. RevisionUnread is what of it git could not tell.
	Revision       *FrameworkRevision `json:"revision,omitempty"`
	RevisionUnread string             `json:"revision_unread,omitempty"`
	// Ecosystem is the package ecosystem a contract's third-party names belong to (go, npm,
	// pypi, cargo or system); empty means go.
	Ecosystem string `json:"ecosystem,omitempty"`
	// Contract names the capability contract file the inventory came from; empty when no
	// contract declared the packages.
	Contract     string                      `json:"contract,omitempty"`
	Packages     map[string]FrameworkPackage `json:"packages"`
	Capabilities map[CapabilityKey][]string  `json:"capabilities"` // capability -> list of import paths
	// Replacements maps third-party module paths (major-version suffix stripped) onto
	// every observed framework package whose contract entry replaces them, in import
	// order; reconciliation prefers the claimant declaring the demanded capability.
	Replacements map[string][]string `json:"replacements,omitempty"`
	// Adaptations maps third-party names onto the packages whose contract entry offers an
	// adapter for them (adapts): available, not a drop-in replacement.
	Adaptations map[string][]string `json:"adaptations,omitempty"`
	// Wrappers and Tooling map third-party names onto the packages whose contract entry
	// wraps them or is tooling for them; the library itself is retained.
	Wrappers map[string][]string `json:"wrappers,omitempty"`
	Tooling  map[string][]string `json:"tooling,omitempty"`
	// Foundations lists the third-party names the contract retains as foundations.
	Foundations []string `json:"foundations,omitempty"`
	// NonGoals are the capabilities the framework checkout's own .needs.yaml declares
	// non-goals; demands of them are resolved, not gaps (StatusNonGoal).
	NonGoals []NonGoal `json:"non_goals,omitempty"`
	// Umbrellas are the umbrella packages the contract describes, keyed by import path: the
	// packages that only group every subsystem's modules (framework_umbrella.go).
	Umbrellas map[string]FrameworkUmbrella `json:"umbrellas,omitempty"`
}

// GapDetail documents an unmet capability demand across the fleet.
type GapDetail struct {
	Capability    CapabilityKey `json:"capability"`
	ConsumerCount int           `json:"consumer_count"`
	Consumers     []string      `json:"consumers"`
	PackagesUsed  []string      `json:"packages_used"`
}

// FleetDemandReport aggregates all downstream needs across the fleet.
type FleetDemandReport struct {
	CoverageBasis       string    `json:"coverage_basis,omitempty"`
	GeneratedAt         time.Time `json:"generated_at"`
	FleetRoot           string    `json:"fleet_root"`
	Framework           string    `json:"framework"`
	TotalRepositories   int       `json:"total_repositories"`
	ScannedRepositories int       `json:"scanned_repositories"`
	// SkippedRepositories contains repositories with no supported language analyzer.
	SkippedRepositories []string `json:"skipped_repositories,omitempty"`
	// FailedRepositories counts discovered repositories whose scan returned an error.
	FailedRepositories int `json:"failed_repositories"`
	// ScanErrors records those failures, bounded by maxScanErrorsReported.
	ScanErrors          []string                   `json:"scan_errors,omitempty"`
	DemandFrequency     map[CapabilityKey]int      `json:"demand_frequency"`
	CapabilityConsumers map[CapabilityKey][]string `json:"capability_consumers"`
	Gaps                []GapDetail                `json:"gaps"`
	// FrameworkNonGoals are the selected framework's declared non-goals. The demands they
	// resolve are counted per row (ReadinessMetrics.NonGoalDeps), never as gaps.
	FrameworkNonGoals []NonGoal   `json:"framework_non_goals,omitempty"`
	Leaderboard       []RepoNeeds `json:"leaderboard"`
	// CoverageKnown is false when no repository could be scanned, in which case
	// OverallFleetCoverage carries no meaning and must not be rendered as a result.
	CoverageKnown        bool    `json:"coverage_known"`
	OverallFleetCoverage float64 `json:"overall_fleet_coverage"`
	// DuplicateCheckouts lists the linked worktrees, and the submodules checked out in
	// them, collapsed onto the checkout kept for their repository. They are not counted
	// in TotalRepositories.
	DuplicateCheckouts []FleetDuplicate `json:"duplicate_checkouts,omitempty"`
	// UnscannedSubprojects lists the project directories deeper than the sub-project depth
	// bound below their repository root, across the fleet.
	UnscannedSubprojects []string `json:"unscanned_subprojects,omitempty"`
	// FailedSubprojects lists the nested project directories whose scan failed, across
	// the fleet, each with its error. Their repositories' rows were still scored.
	FailedSubprojects []SubprojectFailure `json:"failed_subprojects,omitempty"`
}

// ReplacementAction defines an import or dependency substitution.
type ReplacementAction struct {
	File        string `json:"file"`
	OldImport   string `json:"old_import"`
	NewImport   string `json:"new_import"`
	Description string `json:"description"`
}

// MigrationPlan represents the planned actions to migrate a repo to the framework.
type MigrationPlan struct {
	Repository      string              `json:"repository"`
	Framework       string              `json:"framework"`
	AddedRequires   []string            `json:"added_requires"`
	DroppedRequires []string            `json:"dropped_requires"`
	Replacements    []ReplacementAction `json:"replacements"`
	GuideMarkdown   string              `json:"guide_markdown"`
	// Candidate evidence is descriptive; it cannot authorize mutation.
	FrameworkVersion    string   `json:"framework_version"`
	CoverageBasis       string   `json:"coverage_basis"`
	MappingAvailability float64  `json:"mapping_availability"`
	Status              string   `json:"status"`
	Blockers            []string `json:"blockers"`
}

// MigrationResult summarizes the outcome of an applied migration. Success is false
// when a migration step fails; Error and Warnings retain the failure details.
type MigrationResult struct {
	Repository   string   `json:"repository"`
	Branch       string   `json:"branch"`
	FilesChanged []string `json:"files_changed"`
	// Warnings preserves diagnostic details for incomplete migration steps.
	Warnings []string `json:"warnings,omitempty"`
	Success  bool     `json:"success"`
	Error    string   `json:"error,omitempty"`
}
