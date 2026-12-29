package config

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// RepositoryMetadata describes the identity and public metadata of the target repository.
type RepositoryMetadata struct {
	Owner       string   `yaml:"owner"`
	Name        string   `yaml:"name"`
	Visibility  string   `yaml:"visibility"`
	Description string   `yaml:"description"`
	Homepage    string   `yaml:"homepage"`
	Topics      []string `yaml:"topics"`
	// Source records the public repository this manifest was overlaid from, as
	// "<owner>/<name>". internal/operationalsync's owner overlay writes it because the
	// overlay rewrites Owner to the operational fork's own identity; every consumer that
	// must agree with files the overlay never touches (workflow repository guards in
	// internal/forge, and the ruleset context computation built on them) prefers Source
	// over Owner/Name so a fork's own tests pass against the public identity those files
	// still carry. Empty on the canonical repository and on any manifest that predates
	// the field.
	Source string `yaml:"source,omitempty"`
	// DefaultBranch declares the repository's default branch, the branch the branch protection
	// ruleset protects. Empty leaves it to the checkout (internal/forge.RepositoryDefaultBranch:
	// the origin remote's HEAD, then "main"). A checkout without that ref, such as a CI clone,
	// needs the declaration when the default branch is not main. ValidBranchName decides what
	// a declared name may be.
	DefaultBranch string `yaml:"default_branch,omitempty"`
	// Forge declares the kind of forge hosting the repository: github, forgejo or gitlab
	// (Forge). The Paperclip harness prescribes that forge's review push. Empty is GitHub on a
	// github.com origin remote; any other host requires it (RepositoryForge).
	Forge Forge `yaml:"forge,omitempty"`
}

// ComplexityPolicy defines bounds on code complexity and function size.
type ComplexityPolicy struct {
	MaxCyclomatic int `yaml:"max_cyclomatic"`
	MaxCognitive  int `yaml:"max_cognitive"`
	MaxFuncLOC    int `yaml:"max_func_loc"`
	MaxStatements int `yaml:"max_statements"`
}

// BranchReviewMode selects how pull-request review requirements are enforced.
type BranchReviewMode string

const (
	BranchReviewModeIndependent      BranchReviewMode = "independent"
	BranchReviewModeSingleMaintainer BranchReviewMode = "single_maintainer"
)

// UnmarshalYAML rejects unknown, empty, and non-string modes at the source
// boundary. The zero value remains valid only for manifests that omit the field.
func (m *BranchReviewMode) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return errors.New("branch protection review_mode must be a string enum")
	}
	mode := BranchReviewMode(node.Value)
	if mode != BranchReviewModeIndependent && mode != BranchReviewModeSingleMaintainer {
		return fmt.Errorf("unsupported branch protection review mode %q", mode)
	}
	*m = mode
	return nil
}

// BranchProtectionPolicy defines branch protection invariants. Single-maintainer
// mode changes only the effective review gate; the configured reviewer minimum is
// retained so returning to independent mode restores it.
type BranchProtectionPolicy struct {
	EnforceLinearHistory       bool             `yaml:"enforce_linear_history"`
	RequireSignedCommits       bool             `yaml:"require_signed_commits"`
	RequiredApprovingReviewers int              `yaml:"required_approving_reviewers"`
	DismissStaleReviews        bool             `yaml:"dismiss_stale_reviews"`
	ReviewMode                 BranchReviewMode `yaml:"review_mode,omitempty"`
	// StatusContexts declares required contexts that workflow job discovery cannot derive.
	// Only the repository override may set them; omission preserves existing policy digests.
	StatusContexts []string `yaml:"status_contexts,omitempty" json:",omitempty"`
	// StatusChecksApp pins every rendered required status check to the GitHub App with this
	// slug (for example "github-actions" -> integration_id 15368). Only the repository override
	// may set it; omission leaves checks unpinned and preserves existing policy digests.
	StatusChecksApp string `yaml:"status_checks_app,omitempty" json:",omitempty"`
	// StatusContextApps pins single required status checks to a GitHub App of their own, such as a
	// check a second App reports; StatusChecksApp stays the default of every other check. Only the
	// repository override may set it; omission preserves existing policy digests.
	StatusContextApps StatusContextApps `yaml:"status_context_apps,omitempty" json:",omitempty"`
	// MergeQueue declares that the default branch merges through a GitHub merge queue (#893).
	// The rendered ruleset then carries the merge_queue rule and requires only the status
	// contexts of workflows that trigger on merge_group, the one event a group runs. It is a
	// property of the repository, not of an archetype, so only .standards.yaml sets it.
	// Without the key the queue is on by default where GitHub offers one and every required check runs
	// for a merge group (forge.DecideMergeQueue). An explicit false turns that default off
	// (MergeQueueDeclaredFalse).
	MergeQueue bool `yaml:"merge_queue,omitempty" json:",omitempty"`
	// MergeQueueOff turns that default off and says why. It is repository-only and contradicts
	// MergeQueue.
	MergeQueueOff string `yaml:"merge_queue_off,omitempty" json:",omitempty"`
	// CodeQLDefaultSetup declares that the repository scans with CodeQL default setup, which
	// never runs for a merge group and has no workflow file to read. Under MergeQueue the
	// ruleset gates pull requests with a code_scanning rule instead of a status context. It is
	// repository-only, like MergeQueue. Both carry an omitempty JSON tag: the policy digest
	// (EffectivePolicy.seal) encodes the struct, and a repository that declares neither keeps
	// the digest it had before the keys existed.
	CodeQLDefaultSetup bool `yaml:"codeql_default_setup,omitempty" json:",omitempty"`
	// AllowedMergeMethods restricts merge methods for pull requests on the branch (merge, squash, rebase).
	AllowedMergeMethods []string `yaml:"allowed_merge_methods,omitempty" json:",omitempty"`
	// RequireExtraApprovalForUnattributedChanges requires approval for unattributed changes.
	// require_extra_approval_for_unattributed_changes is observed live (golusoris/golusoris ruleset 24664947, read 2026-10-16),
	// absent from the pinned schema (github/rest-api-description 51a4657888cc).
	RequireExtraApprovalForUnattributedChanges *bool `yaml:"require_extra_approval_for_unattributed_changes,omitempty" json:",omitempty"`
}

// branchProtectionKeys is the closed key set of a branch_protection section.
var branchProtectionKeys = []string{
	"enforce_linear_history", "require_signed_commits", "required_approving_reviewers",
	"dismiss_stale_reviews", "review_mode", "merge_queue", "merge_queue_off", "codeql_default_setup",
	"allowed_merge_methods", "require_extra_approval_for_unattributed_changes",
	"status_contexts", "status_checks_app", "status_context_apps",
}

// MergeMethod enum values supported by GitHub pull request rulesets.
const (
	MergeMethodMerge  = "merge"
	MergeMethodSquash = "squash"
	MergeMethodRebase = "rebase"
)

var knownMergeMethods = map[string]bool{
	MergeMethodMerge:  true,
	MergeMethodSquash: true,
	MergeMethodRebase: true,
}

// Validate checks merge methods, repository-declared status contexts and their App pins.
func (b BranchProtectionPolicy) Validate() error {
	if b.AllowedMergeMethods != nil {
		if len(b.AllowedMergeMethods) == 0 {
			return errors.New("allowed_merge_methods cannot be empty")
		}
		seen := make(map[string]bool, len(b.AllowedMergeMethods))
		for i := 0; i < len(b.AllowedMergeMethods) && i < 16; i++ {
			method := b.AllowedMergeMethods[i]
			if !knownMergeMethods[method] {
				return fmt.Errorf("unknown allowed_merge_method %q", method)
			}
			if seen[method] {
				return fmt.Errorf("duplicate allowed_merge_method %q", method)
			}
			seen[method] = true
		}
	}
	return errors.Join(validateStatusContexts(b.StatusContexts), validateStatusChecksApp(b.StatusChecksApp), b.StatusContextApps.validate(), b.validateMergeQueueOff())
}

// MergeQueueDeclaredFalse is the MergeQueueOff of a policy whose YAML says merge_queue: false and gives no reason, so an
// explicit false is told from an omitted key.
const MergeQueueDeclaredFalse = "merge_queue: false"

// maxMergeQueueOffReason bounds the reason in merge_queue_off.
const maxMergeQueueOffReason = 300

// validateMergeQueueOff accepts one line that says why the repository has no merge queue.
func (b BranchProtectionPolicy) validateMergeQueueOff() error {
	switch {
	case b.MergeQueueOff == "":
		return nil
	case b.MergeQueue:
		return errors.New("merge_queue: true and merge_queue_off contradict each other")
	case strings.TrimSpace(b.MergeQueueOff) != b.MergeQueueOff || strings.ContainsAny(b.MergeQueueOff, "\r\n") || len(b.MergeQueueOff) > maxMergeQueueOffReason:
		return fmt.Errorf("merge_queue_off is one line of at most %d bytes that says why, without outer spaces", maxMergeQueueOffReason)
	}
	return nil
}

// Equal reports whether b and other declare identical branch protection settings.
func (b BranchProtectionPolicy) Equal(other BranchProtectionPolicy) bool {
	if !b.scalarFieldsEqual(other) {
		return false
	}
	if !slices.Equal(b.AllowedMergeMethods, other.AllowedMergeMethods) || !slices.Equal(b.StatusContexts, other.StatusContexts) {
		return false
	}
	if !maps.Equal(b.StatusContextApps, other.StatusContextApps) {
		return false
	}
	return boolPointersEqual(b.RequireExtraApprovalForUnattributedChanges, other.RequireExtraApprovalForUnattributedChanges)
}

func (b BranchProtectionPolicy) scalarFieldsEqual(other BranchProtectionPolicy) bool {
	return b.EnforceLinearHistory == other.EnforceLinearHistory &&
		b.RequireSignedCommits == other.RequireSignedCommits &&
		b.RequiredApprovingReviewers == other.RequiredApprovingReviewers &&
		b.DismissStaleReviews == other.DismissStaleReviews &&
		b.ReviewMode == other.ReviewMode &&
		b.StatusChecksApp == other.StatusChecksApp &&
		b.MergeQueue == other.MergeQueue &&
		b.MergeQueueOff == other.MergeQueueOff &&
		b.CodeQLDefaultSetup == other.CodeQLDefaultSetup
}

func boolPointersEqual(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// UnmarshalYAML distinguishes an omitted review mode from an explicitly null
// value before decoding the remaining branch-protection fields normally. Keys are
// checked here because yaml.Node.Decode drops the caller's KnownFields setting, so a
// misspelled key would otherwise be discarded while the section reads as configured.
func (b *BranchProtectionPolicy) UnmarshalYAML(node *yaml.Node) error {
	mergeMethods, err := validateBranchProtectionNodes(node)
	if err != nil {
		return err
	}
	type rawBranchProtectionPolicy BranchProtectionPolicy
	var decoded rawBranchProtectionPolicy
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	if mergeMethods != nil && len(mergeMethods.Content) == 0 {
		return errors.New("allowed_merge_methods cannot be empty")
	}
	policy := BranchProtectionPolicy(decoded)
	if policyMember(node, "merge_queue") != nil && !policy.MergeQueue && policy.MergeQueueOff == "" {
		policy.MergeQueueOff = MergeQueueDeclaredFalse
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	*b = policy
	return nil
}

// validateBranchProtectionNodes checks node shapes before YAML decoding.
func validateBranchProtectionNodes(node *yaml.Node) (*yaml.Node, error) {
	if err := requireKnownKeys(node, "branch_protection", branchProtectionKeys); err != nil {
		return nil, err
	}
	if err := errors.Join(
		validateStatusContextNodes(policyMember(node, "status_contexts")),
		validateStatusChecksAppNode(policyMember(node, "status_checks_app")),
		validateStatusContextAppsNode(policyMember(node, "status_context_apps")),
		validateMergeQueueOffNode(policyMember(node, "merge_queue_off")),
	); err != nil {
		return nil, err
	}
	reviewMode := policyMember(node, "review_mode")
	if reviewMode != nil && (reviewMode.Kind != yaml.ScalarNode || reviewMode.Tag != "!!str") {
		return nil, errors.New("branch protection review_mode must be a string enum")
	}
	mergeMethods := policyMember(node, "allowed_merge_methods")
	if mergeMethods != nil && mergeMethods.Kind != yaml.SequenceNode {
		return nil, errors.New("allowed_merge_methods must be a list")
	}
	return mergeMethods, nil
}

// validateMergeQueueOffNode refuses a merge_queue_off without a reason: it would decode like an omitted
// key and leave the default on.
func validateMergeQueueOffNode(node *yaml.Node) error {
	if node != nil && (node.Kind != yaml.ScalarNode || node.Tag != "!!str" || node.Value == "") {
		return errors.New("merge_queue_off must be a string that says why the repository has no merge queue")
	}
	return nil
}

// EffectiveReviewRequirements resolves the review gate used by every ruleset
// consumer. An omitted mode retains the historical independent-review behavior.
func (b BranchProtectionPolicy) EffectiveReviewRequirements() (int, bool, error) {
	if b.RequiredApprovingReviewers < 0 {
		return 0, false, errors.New("required approving review count cannot be negative")
	}
	switch b.ReviewMode {
	case "", BranchReviewModeIndependent:
		return b.RequiredApprovingReviewers, true, nil
	case BranchReviewModeSingleMaintainer:
		return 0, false, nil
	default:
		return 0, false, fmt.Errorf("unsupported branch protection review mode %q", b.ReviewMode)
	}
}

// MemoryPolicy is the ADR-0002 memory-allocation dimension. Each control is a ban, so true
// is the stricter value on both: ZeroFrameMalloc joins over StandardHeap.
type MemoryPolicy struct {
	ZeroFrameMalloc    bool `yaml:"zero_frame_malloc"`
	BannedAllocInTicks bool `yaml:"banned_alloc_in_ticks"`
}

// ErrorUnwrapMode is the ADR-0002 error-unwrap dimension. StrictBan joins over
// AllowWithComment; the empty value means no layer declared the dimension.
type ErrorUnwrapMode string

const (
	ErrorUnwrapsAllowWithComment ErrorUnwrapMode = "allow_with_comment"
	ErrorUnwrapsStrictBan        ErrorUnwrapMode = "strict_ban"
)

// UnmarshalYAML rejects unknown, empty, and non-string modes at the source boundary.
func (m *ErrorUnwrapMode) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return errors.New("error_unwraps must be a string enum")
	}
	mode := ErrorUnwrapMode(node.Value)
	if mode == "" || !mode.known() {
		return fmt.Errorf("unsupported error_unwraps mode %q", mode)
	}
	*m = mode
	return nil
}

func (m ErrorUnwrapMode) known() bool {
	return m == "" || m == ErrorUnwrapsAllowWithComment || m == ErrorUnwrapsStrictBan
}

// SupplyChainPolicy defines supply chain provenance requirements.
type SupplyChainPolicy struct {
	SLSALevel     int  `yaml:"slsa_level"`
	EnforceCosign bool `yaml:"enforce_cosign"`
	RequireSBOM   bool `yaml:"require_sbom"`
}

// Overrides contains explicit project-level policy overrides. Numeric and boolean
// controls can only increase strictness; review mode is the bounded exception.
type Overrides struct {
	Complexity       *ComplexityPolicy       `yaml:"complexity,omitempty"`
	BranchProtection *BranchProtectionPolicy `yaml:"branch_protection,omitempty"`
	SupplyChain      *SupplyChainPolicy      `yaml:"supply_chain,omitempty"`
	// Actions governs the repository's GitHub Actions workflow permissions. It is modelled here
	// because it is load-bearing in the same way branch protection is and was not modelled at
	// all: a bot-opened pull request is either possible or it is not, and a release flow built
	// on one fails on a red main with nothing reporting the setting that caused it (#153).
	// The audit compares it with the live value and fails on drift, plan reports it, and
	// nothing writes it to the forge yet (docs/guides/actions-live-checks.md).
	Actions *ActionsPolicy `yaml:"actions,omitempty"`
	// CI governs `ci filter` (HISS-18): internal/cifilter reads it through EffectiveCI, so
	// setting either switch to false makes the filter run more gates, never fewer.
	CI *CIPolicy `yaml:"ci,omitempty"`
}

// EffectiveCI returns the manifest's CI policy, or DefaultCIPolicy when the manifest declares
// no `overrides.ci` block. A declared block is read as written: a key it omits is false, the
// stricter setting.
func (o Overrides) EffectiveCI() CIPolicy {
	if o.CI == nil {
		return DefaultCIPolicy()
	}
	return *o.CI
}

// DefaultCIPolicy is the HISS-18 behaviour a repository gets without an `overrides.ci`
// block: diff-aware filtering on, and docs-only or state-only changes skip heavy gates.
func DefaultCIPolicy() CIPolicy {
	return CIPolicy{DiffAwareFiltering: true, SkipHeavyGatesOnDocsOrState: true}
}

// ActionsPolicy declares GitHub Actions workflow permissions for a repository.
type ActionsPolicy struct {
	// DefaultWorkflowPermissions is the GITHUB_TOKEN default: "read" or "write".
	DefaultWorkflowPermissions string `yaml:"default_workflow_permissions"`
	// AllowCreateAndApprovePullRequests decides whether a workflow may open or approve a pull
	// request. release-please, dependency bumpers and flavor sync all need it; a repository
	// whose release flow does not should leave it false.
	AllowCreateAndApprovePullRequests bool `yaml:"allow_create_and_approve_pull_requests"`
}

// CIPolicy declares diff-aware gating intent (HISS-18).
type CIPolicy struct {
	// DiffAwareFiltering false makes `ci filter` select the full verification matrix for
	// every change set.
	DiffAwareFiltering bool `yaml:"diff_aware_filtering"`
	// SkipHeavyGatesOnDocsOrState false makes a docs-only or state-only change run the full
	// matrix instead of skipping the race and security gates.
	SkipHeavyGatesOnDocsOrState bool `yaml:"skip_heavy_gates_on_docs_or_state"`
}

// ReceiptAnchor pins the Ed25519 public key that `gate verify` accepts. The canonical
// manifest declares it so the schema is complete; internal/lockdown reads it through its
// own narrow parse of the same file.
type ReceiptAnchor struct {
	PublicKey string `yaml:"public_key"`
}

// Manifest represents the parsed .standards.yaml file.
type Manifest struct {
	Version    int                `yaml:"version"`
	Repository RepositoryMetadata `yaml:"repository"`
	Profiles   []string           `yaml:"profiles"`
	Facets     []string           `yaml:"facets"`
	// Flavors pins the flavor each component is audited against, replacing detection for
	// every command that resolves a flavor (`flavor audit`, `flavor apply`, `gate run`, adoption,
	// the Hindsight distiller and the pre-push hook) and winning over the not-applicable skip
	// (FlavorPin, #1103, #1111).
	Flavors   []FlavorPin `yaml:"flavors,omitempty"`
	Overrides Overrides   `yaml:"overrides,omitempty"`
	// Receipt and Needs are consumed by internal/lockdown and internal/needs through their
	// own narrow parses of this same file. They are declared here because this is the
	// canonical manifest type: a schema that omits keys the file legitimately carries
	// cannot tell a real key from a typo.
	Receipt *ReceiptAnchor         `yaml:"receipt,omitempty"`
	Needs   map[string]interface{} `yaml:"needs,omitempty"`
	// Adoption records which generated surfaces this repository accepts. It belongs in the
	// manifest rather than in a command flag so the decision survives the next adoption run
	// instead of depending on whoever typed the command.
	Adoption *AdoptionPolicy `yaml:"adoption,omitempty"`
	// Register selects the text register per audience surface and task class. It is
	// repository-only and stays out of ResolvedPolicy, so no fleet or profile layer can set
	// it and the resolved policy never changes because of it (ADR-0010).
	Register *RegisterPolicy `yaml:"register,omitempty"`
	// Editors selects the editor configurations `praetorctl adopt`, onboarding and
	// `praetorctl editors` generate. An absent key keeps every supported editor, the behaviour
	// before the key existed; a present list, empty included, selects exactly what it names
	// (#202). Ids are resolved and rejected by internal/editor, which owns the editor set.
	Editors []string `yaml:"editors,omitempty"`
	// AgentClients selects the vendor context projections compile-context writes and
	// verifies, with the same absent-versus-present rule as Editors. Ids are resolved and
	// rejected by internal/agentcontext, which owns the projection registry.
	AgentClients []string `yaml:"agent_clients,omitempty"`
	// HISS declares the exceptions to the adopted HISS directives this repository documents
	// (hiss.exceptions). It is repository-only and stays out of ResolvedPolicy, like Register:
	// no fleet or profile layer can loosen a repository's rule. The audit's scan and the
	// generated harnesses read it through Manifest.CleanupGotoException, so both grant exactly
	// the same exception.
	HISS *HISSPolicy `yaml:"hiss,omitempty"`
	// Documentation tunes the locked documentation gate within bounds: larger Markdown
	// inventory bounds and style exclusions for partial, generated and fixture Markdown. The
	// gate reads it from this file at run time (#532, #534).
	Documentation *DocumentationPolicy `yaml:"documentation,omitempty"`
	// HostedGates selects how the managed hosted gates treat a draft pull request: the
	// fail-closed step by default, or the job-level skip the audit accepts only behind a proven
	// aggregate (#857). It is repository-only, like Documentation.
	HostedGates *HostedGatesPolicy `yaml:"hosted_gates,omitempty"`
	// Verification raises the bounds of the discovery walk that reads the repository's languages
	// and build markers (VerificationPolicy), for every run that walks it: adoption, `praetorctl
	// paperclip harness` and the audit's Paperclip gate. It is repository-only, like Documentation.
	Verification *VerificationPolicy `yaml:"verification,omitempty"`
	// MCP tunes the standards-mcp server for this repository: the size above which a tool
	// result is offloaded to a pointer line, or 0 to serve every result inline (MCPPolicy). It
	// is repository-only, like Verification.
	MCP *MCPPolicy `yaml:"mcp,omitempty"`
	// DocsSurfaces maps the repository's user-facing surfaces to the documentation that
	// describes them; `praetorctl docs references --base=<rev>` fails a change that touches a
	// surface without its documentation (#608). It is repository-only, like Register and HISS.
	DocsSurfaces []DocsSurface `yaml:"docs_surfaces,omitempty"`
	// WorkflowRuns declares the workflows the audit's live run check should expect to fail or
	// not to have run yet, each with a reason (#612). It is repository-only and stays out of
	// ResolvedPolicy, like HISS.
	WorkflowRuns *WorkflowRunsPolicy `yaml:"workflow_runs,omitempty"`
	// DevContainer holds the settings `praetorctl devcontainer` reads beside the profiles and
	// facets: the freshness bounds of the committed bundle (#338). It is repository-only, like
	// Documentation.
	DevContainer *DevContainerPolicy `yaml:"devcontainer,omitempty"`
	// Generated declares the repository's generated artefacts and the marker of the one change
	// allowed to edit them (ADR-0017). Praetor's own artefacts are built in; this section
	// declines one of them or adds the repository's own. It is repository-only, like Register.
	Generated *GeneratedPolicy `yaml:"generated,omitempty"`
	// Exceptions is the repository's declared per-file exception list (AGENTS.md rule 14): one
	// rule waived for one path or glob, with a reason and an expiry at most MaxExceptionDays
	// ahead. The gate owning an entry's rule reads it and fails on the files of an expired one.
	// It is repository-only, like Register.
	Exceptions []Exception `yaml:"exceptions,omitempty"`
	// ClangTidy declares the lanes that run clang-tidy, which the translation-unit coverage
	// gate (internal/tidycoverage) checks every tracked C/C++ translation unit against.
	ClangTidy *ClangTidyPolicy `yaml:"clang_tidy,omitempty"`
	// Security holds the settings of the security gates: the OpenVEX document the Go
	// vulnerability gate reads (security.go_vex, internal/govuln). It is repository-only, like
	// Documentation.
	Security *SecurityPolicy `yaml:"security,omitempty"`
	// Backlog caps each backlog category (backlog.caps.<category>.max and .action). It is a
	// policy layer like overrides.complexity: the effective policy joins it with the caps of the
	// pinned profiles and facets and of the external documents, and a cap only tightens
	// (backlog_caps.go, #792).
	Backlog *BacklogSection `yaml:"backlog,omitempty"`
	// Radar declares the repository's research and upstream radar: radar.registry names the
	// source registry `praetorctl radar` reads (internal/radar, #818). It is repository-only,
	// like Documentation.
	Radar *RadarPolicy `yaml:"radar,omitempty"`
	// API declares what the locked Go API compatibility workflow needs to build the repository's
	// modules: api.system_packages, the Debian packages it installs first (#849). It is
	// repository-only, like Documentation.
	API *APIPolicy `yaml:"api,omitempty"`
	// Efficiency configures the efficiency ledger sources and model classifications (#870).
	// It is repository-only, like Documentation and Radar.
	Efficiency *EfficiencyPolicy `yaml:"efficiency,omitempty"`
	// UI configures the user-interface accessibility and responsiveness gates
	// (order engine-fr-rule-checks-20261027): input_latency_ms (1..10000) and routes (default ["/"]).
	// It is repository-only and stays out of ResolvedPolicy, like Gate and Documentation.
	UI *UIPolicy `yaml:"ui,omitempty"`
	// Skills declares pinned upstream skill libraries (skills.upstream). It is repository-only,
	// like Documentation.
	Skills *SkillsPolicy `yaml:"skills,omitempty"`
	// Forge configures the repository text policy (engine-fr-rule-checks-20261027).
	Forge *ForgeTextPolicy `yaml:"forge,omitempty"`
	// Gate configures the anti-direct-merge gating pipeline: declared_verify_timeout sets the stage
	// bound for the declared-verification stage. It is repository-only and stays out of ResolvedPolicy.
	Gate *GatePolicy `yaml:"gate,omitempty"`
	// Release configures release governance gates such as release.e2e end-to-end test evidence
	// per feature and fix commit since the last release tag (order engine-release-feature-e2e-gate-20261027).
	// It is repository-only and stays out of ResolvedPolicy.
	Release *ReleasePolicy `yaml:"release,omitempty"`
	// Licensing configures the licensing gate checks: copyright holder format, etc.
	// (order engine-fr-rule-checks-20261027).
	Licensing *LicensingPolicy `yaml:"licensing,omitempty"`
}

// AdoptionPolicy declares generated artefacts this repository refuses.
//
// A repository can have a real reason to refuse one. README.md is the common case: a project
// that pins a published artefact to a digest over its source set has README.md inside that
// set, so injecting a badge invalidates the artefact's provenance and fails the project's own
// gate, for a badge (#145).
type AdoptionPolicy struct {
	Decline []string `yaml:"decline,omitempty"`
}

// ResolvedPolicy is the composite unbypassable policy produced by lattice join (supremum).
// Memory and ErrorUnwraps are omitted from JSON while unset, so a snapshot retained before
// those dimensions existed still re-seals to the digest it recorded.
type ResolvedPolicy struct {
	Complexity       ComplexityPolicy
	BranchProtection BranchProtectionPolicy
	SupplyChain      SupplyChainPolicy
	Linters          []string
	DevFeatures      []string
	Memory           MemoryPolicy    `json:",omitzero"`
	ErrorUnwraps     ErrorUnwrapMode `json:",omitempty"`
	// Backlog is omitted while no layer declares a cap, so a policy without caps keeps the
	// digest it had before the dimension existed (backlog_caps.go).
	Backlog BacklogCaps `json:",omitzero"`
}

// LoadManifest reads and parses a .standards.yaml file through the bounded regular-file read
// every manifest reader shares (readConfigFile).
func LoadManifest(path string) (*Manifest, error) {
	data, err := readConfigFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("failed to read manifest at %s: %w", path, err)
	}

	return parseManifest(path, data)
}

// ParseManifest is LoadManifest for manifest bytes the caller already holds, such as the
// manifest of a base commit read through git: the same decoder and every validation, with name
// standing for the path in errors.
func ParseManifest(name string, data []byte) (*Manifest, error) {
	return parseManifest(name, data)
}

// parseManifest decodes manifest YAML data from path and validates all schema constraints,
// returning the parsed Manifest or an error.
func parseManifest(path string, data []byte) (*Manifest, error) {
	m, err := DecodeManifest(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse manifest at %s: %w", path, err)
	}
	if err := ValidateManifest(m); err != nil {
		return nil, fmt.Errorf("failed to validate manifest at %s: %w", path, err)
	}
	return m, nil
}

// ValidateManifest runs the canonical manifest validations against an already-decoded Manifest.
func ValidateManifest(m *Manifest) error {
	if m == nil {
		return nil
	}
	for i := 0; i < len(manifestValidators); i++ {
		if err := manifestValidators[i](m); err != nil {
			return err
		}
	}
	return nil
}

// manifestValidators are the policy checks parseManifest applies to a decoded manifest, in order;
// the first that fails names the manifest's error. A table keeps parseManifest at constant
// complexity however many sections the manifest gains (HISS-04).
var manifestValidators = [...]func(*Manifest) error{
	validateManifestForgeText,
	validateManifestReviewPolicy,
	validateManifestRegister,
	validateManifestRepository,
	func(m *Manifest) error { return m.HISS.validate() },
	validateManifestDocumentation,
	validateManifestHostedGates,
	func(m *Manifest) error { return ValidateDocsSurfaces(m.DocsSurfaces) },
	func(m *Manifest) error { return ValidateFlavorPins(m.Flavors) },
	validateManifestActions,
	validateManifestDevContainer,
	// The repository-only sections no other one refers to are checked together, so one
	// manifest reports all of their errors at once.
	func(m *Manifest) error {
		return errors.Join(ValidateGenerated(m.Generated), ValidateExceptions(m.Exceptions, time.Now()),
			ValidateClangTidy(m.ClangTidy))
	},
	validateManifestSecurity,
	validateManifestRadar,
	validateManifestAPI,
	validateManifestEfficiency,
	validateManifestUI,
	validateManifestSkills,
	validateManifestGate,
	validateManifestRelease,
	validateManifestLicensing,
}

// DecodeManifest parses the manifest with no unknown fields, so a misspelled key is an
// error rather than a silently ignored line. A key that is quietly dropped reads as
// configured while the repository is governed by the built-in defaults instead, which
// silently loosens policy exactly where an operator believed they had tightened it. A second
// YAML document is refused for the same reason: it used to be ignored here while other
// readers of the file acted on whichever document they decoded (BUG-857). An empty manifest
// decodes to the zero Manifest.
//
// It is LoadManifest's decoder without the policy validations, for a reader that already holds
// the manifest bytes, such as a lock builder, so no reader decodes a manifest by other rules.
func DecodeManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := util.DecodeYAMLDocument(data, &m, util.YAMLDocumentOptions{KnownFields: true, AllowEmpty: true}); err != nil {
		return nil, err
	}
	return &m, nil
}

// RenderManifest is the one text Praetor writes a new manifest as (adopt, init, onboarding):
// one document yamllint's default rules accept, from util.EncodeYAMLDocument. yaml.Marshal's
// text, which each writer used before, opens with no document start and runs a
// register.sources digest past 80 columns, so an adopter linting its tree failed on it (BUG-782).
func RenderManifest(m *Manifest) ([]byte, error) {
	if m == nil {
		return nil, errors.New("render manifest: no manifest")
	}
	data, err := util.EncodeYAMLDocument(m)
	if err != nil {
		return nil, fmt.Errorf("render manifest: %w", err)
	}
	return data, nil
}

func validateManifestReviewPolicy(m *Manifest) error {
	if m == nil || m.Overrides.BranchProtection == nil {
		return nil
	}
	if err := m.Overrides.BranchProtection.Validate(); err != nil {
		return err
	}
	_, _, err := m.Overrides.BranchProtection.EffectiveReviewRequirements()
	return err
}

// validateManifestRepository rejects a repository.source or repository.default_branch that is
// set and malformed.
func validateManifestRepository(m *Manifest) error {
	if err := validateManifestRepositorySource(m); err != nil {
		return err
	}
	if m == nil || m.Repository.DefaultBranch == "" || ValidBranchName(m.Repository.DefaultBranch) {
		return nil
	}
	return fmt.Errorf("repository.default_branch %q must be %s", m.Repository.DefaultBranch, branchNameRule)
}

// validateManifestRepositorySource rejects a repository.source that is not an "<owner>/<name>"
// identity. Empty is valid: it is the canonical repository's shape, and the shape every
// manifest had before the field existed. A source equal to owner/name is valid too -- it is
// redundant, not wrong, and manifestIdentity in internal/forge reads it the same either way.
func validateManifestRepositorySource(m *Manifest) error {
	if m == nil || m.Repository.Source == "" || ValidRepositoryIdentity(m.Repository.Source) {
		return nil
	}
	return fmt.Errorf("repository.source %q is not an owner/name identity", m.Repository.Source)
}

// ValidRepositoryIdentity reports whether value is an "<owner>/<name>" repository identity: two
// nonempty parts joined by exactly one slash.
func ValidRepositoryIdentity(value string) bool {
	owner, name, ok := strings.Cut(value, "/")
	return ok && owner != "" && name != "" && !strings.Contains(name, "/")
}

// DefaultPolicy returns a baseline default policy. Its function-length limit is
// hiss.DefaultMaxFuncLOC, the length the scanner and the audit enforce; it used to be 100,
// so a plan or sync preview promised a length no audit accepted (BUG-309).
func DefaultPolicy() *ResolvedPolicy {
	return &ResolvedPolicy{
		Complexity: ComplexityPolicy{
			MaxCyclomatic: 15,
			MaxCognitive:  20,
			MaxFuncLOC:    hiss.DefaultMaxFuncLOC,
			MaxStatements: 75,
		},
		BranchProtection: BranchProtectionPolicy{
			EnforceLinearHistory:       true,
			RequireSignedCommits:       false,
			RequiredApprovingReviewers: 1,
			DismissStaleReviews:        true,
			ReviewMode:                 BranchReviewModeIndependent,
		},
		// Level 0, so a profile that releases nothing (org-health, upstream-fork) resolves to the
		// level it declares; a default of 1 joined over it, and the audit, which measures the
		// level from the workflow files (#330), would demand provenance it has no release for.
		SupplyChain: SupplyChainPolicy{
			SLSALevel:     0,
			EnforceCosign: false,
			RequireSBOM:   false,
		},
		Linters:      []string{"govet"},
		DevFeatures:  []string{"common-utils"},
		ErrorUnwraps: ErrorUnwrapsAllowWithComment,
	}
}

// Join computes the supremum (monotonic maximum/strictest) between two policies.
// Lattice rule: "Highest Standard Wins".
func Join(a, b *ResolvedPolicy) *ResolvedPolicy {
	if a == nil && b == nil {
		return DefaultPolicy()
	}
	if a == nil {
		return clonePolicy(b)
	}
	if b == nil {
		return clonePolicy(a)
	}

	return &ResolvedPolicy{
		Complexity:       joinComplexity(a.Complexity, b.Complexity),
		BranchProtection: joinBranchProtection(a.BranchProtection, b.BranchProtection),
		SupplyChain:      joinSupplyChain(a.SupplyChain, b.SupplyChain),
		// Linters and DevFeatures: cumulative deduplicated union.
		Linters:      unionStrings(a.Linters, b.Linters),
		DevFeatures:  unionStrings(a.DevFeatures, b.DevFeatures),
		Memory:       joinMemory(a.Memory, b.Memory),
		ErrorUnwraps: joinErrorUnwraps(a.ErrorUnwraps, b.ErrorUnwraps),
		Backlog:      joinBacklog(a.Backlog, b.Backlog),
	}
}

// joinComplexity keeps the lower positive cap (greatest lower bound); zero is no bound.
func joinComplexity(a, b ComplexityPolicy) ComplexityPolicy {
	return ComplexityPolicy{
		MaxCyclomatic: minPositive(a.MaxCyclomatic, b.MaxCyclomatic),
		MaxCognitive:  minPositive(a.MaxCognitive, b.MaxCognitive),
		MaxFuncLOC:    minPositive(a.MaxFuncLOC, b.MaxFuncLOC),
		MaxStatements: minPositive(a.MaxStatements, b.MaxStatements),
	}
}

// joinBranchProtection keeps every enabled control and the higher reviewer count. A
// policy-layer join never enables the repository-only review relaxation.
func joinBranchProtection(a, b BranchProtectionPolicy) BranchProtectionPolicy {
	return BranchProtectionPolicy{
		EnforceLinearHistory:       a.EnforceLinearHistory || b.EnforceLinearHistory,
		RequireSignedCommits:       a.RequireSignedCommits || b.RequireSignedCommits,
		DismissStaleReviews:        a.DismissStaleReviews || b.DismissStaleReviews,
		RequiredApprovingReviewers: max(a.RequiredApprovingReviewers, b.RequiredApprovingReviewers),
		ReviewMode:                 joinReviewMode(a.ReviewMode, b.ReviewMode),
		MergeQueue:                 a.MergeQueue || b.MergeQueue,
		MergeQueueOff:              cmp.Or(b.MergeQueueOff, a.MergeQueueOff),
		CodeQLDefaultSetup:         a.CodeQLDefaultSetup || b.CodeQLDefaultSetup,
		StatusContexts:             slices.Clone(a.StatusContexts),
		StatusChecksApp:            a.StatusChecksApp,
		StatusContextApps:          maps.Clone(a.StatusContextApps),
		AllowedMergeMethods:        joinAllowedMergeMethods(a.AllowedMergeMethods, b.AllowedMergeMethods),
		RequireExtraApprovalForUnattributedChanges: joinExtraApproval(a.RequireExtraApprovalForUnattributedChanges, b.RequireExtraApprovalForUnattributedChanges),
	}
}

func joinAllowedMergeMethods(a, b []string) []string {
	if len(b) > 0 {
		return slices.Clone(b)
	}
	if len(a) > 0 {
		return slices.Clone(a)
	}
	return nil
}

func joinExtraApproval(a, b *bool) *bool {
	if b != nil {
		val := *b
		return &val
	}
	if a != nil {
		val := *a
		return &val
	}
	return nil
}

// joinSupplyChain keeps the higher SLSA level and every mandatory attestation.
func joinSupplyChain(a, b SupplyChainPolicy) SupplyChainPolicy {
	return SupplyChainPolicy{
		SLSALevel:     max(a.SLSALevel, b.SLSALevel),
		EnforceCosign: a.EnforceCosign || b.EnforceCosign,
		RequireSBOM:   a.RequireSBOM || b.RequireSBOM,
	}
}

// joinMemory keeps every allocation ban: ZeroFrameMalloc joins over StandardHeap.
func joinMemory(a, b MemoryPolicy) MemoryPolicy {
	return MemoryPolicy{
		ZeroFrameMalloc:    a.ZeroFrameMalloc || b.ZeroFrameMalloc,
		BannedAllocInTicks: a.BannedAllocInTicks || b.BannedAllocInTicks,
	}
}

// joinErrorUnwraps: StrictBan joins over AllowWithComment, and a declared mode over an
// undeclared one. An unknown mode is preserved so digest verification can reject it.
func joinErrorUnwraps(a, b ErrorUnwrapMode) ErrorUnwrapMode {
	switch {
	case !a.known():
		return a
	case !b.known():
		return b
	case a == ErrorUnwrapsStrictBan || b == ErrorUnwrapsStrictBan:
		return ErrorUnwrapsStrictBan
	case a == "":
		return b
	default:
		return a
	}
}

func clonePolicy(p *ResolvedPolicy) *ResolvedPolicy {
	clone := *p
	clone.Linters = append([]string(nil), p.Linters...)
	clone.DevFeatures = append([]string(nil), p.DevFeatures...)
	clone.BranchProtection.AllowedMergeMethods = slices.Clone(p.BranchProtection.AllowedMergeMethods)
	clone.BranchProtection.StatusContexts = slices.Clone(p.BranchProtection.StatusContexts)
	clone.BranchProtection.StatusContextApps = maps.Clone(p.BranchProtection.StatusContextApps)
	if p.BranchProtection.RequireExtraApprovalForUnattributedChanges != nil {
		val := *p.BranchProtection.RequireExtraApprovalForUnattributedChanges
		clone.BranchProtection.RequireExtraApprovalForUnattributedChanges = &val
	}
	return &clone
}

// DeclaresMergeQueue reports whether the overrides declare a merge queue on the default branch.
// Only .standards.yaml sets it (ArchetypeControls.validate refuses it in a catalog layer), so
// the overrides answer for the resolved policy before that policy is resolved.
func (o Overrides) DeclaresMergeQueue() bool {
	return o.BranchProtection != nil && o.BranchProtection.MergeQueue
}

// ApplyOverrides applies project-level overrides on top of the resolved policy.
// ReviewMode is the sole explicit relaxation; every other control stays monotonic.
func (p *ResolvedPolicy) ApplyOverrides(o Overrides) {
	if o.Complexity != nil {
		p.Complexity.applyOverride(o.Complexity)
	}
	if o.BranchProtection != nil {
		p.BranchProtection.applyOverride(o.BranchProtection)
	}
	if o.SupplyChain != nil {
		p.SupplyChain.applyOverride(o.SupplyChain)
	}
}

// tightenPositive lowers *current to override when override is a stricter positive cap.
func tightenPositive(current *int, override int) {
	if override > 0 {
		*current = minPositive(*current, override)
	}
}

// applyOverride keeps the stricter (lower, positive) complexity caps.
func (c *ComplexityPolicy) applyOverride(o *ComplexityPolicy) {
	tightenPositive(&c.MaxCyclomatic, o.MaxCyclomatic)
	tightenPositive(&c.MaxCognitive, o.MaxCognitive)
	tightenPositive(&c.MaxFuncLOC, o.MaxFuncLOC)
	tightenPositive(&c.MaxStatements, o.MaxStatements)
}

// applyOverride keeps stricter branch settings while allowing the explicit review mode.
func (b *BranchProtectionPolicy) applyOverride(o *BranchProtectionPolicy) {
	mode := b.ReviewMode
	if o.ReviewMode != "" {
		mode = o.ReviewMode
	}
	*b = joinBranchProtection(*b, *o)
	b.ReviewMode = mode
	if o.StatusContexts != nil {
		b.StatusContexts = slices.Clone(o.StatusContexts)
	}
	if o.StatusChecksApp != "" {
		b.StatusChecksApp = o.StatusChecksApp
	}
	if o.StatusContextApps != nil {
		b.StatusContextApps = maps.Clone(o.StatusContextApps)
	}
	if o.AllowedMergeMethods != nil {
		b.AllowedMergeMethods = slices.Clone(o.AllowedMergeMethods)
	}
	if o.RequireExtraApprovalForUnattributedChanges != nil {
		val := *o.RequireExtraApprovalForUnattributedChanges
		b.RequireExtraApprovalForUnattributedChanges = &val
	}
}

// joinReviewMode preserves invalid input for downstream rejection while ensuring
// policy-layer joins never enable the repository-only relaxation implicitly.
func joinReviewMode(a, b BranchReviewMode) BranchReviewMode {
	if !knownBranchReviewMode(a) {
		return a
	}
	if !knownBranchReviewMode(b) {
		return b
	}
	return BranchReviewModeIndependent
}

func knownBranchReviewMode(mode BranchReviewMode) bool {
	return mode == "" || mode == BranchReviewModeIndependent || mode == BranchReviewModeSingleMaintainer
}

// applyOverride keeps the stricter supply-chain settings.
func (s *SupplyChainPolicy) applyOverride(o *SupplyChainPolicy) {
	*s = joinSupplyChain(*s, *o)
}

func minPositive(a, b int) int {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a < b {
		return a
	}
	return b
}

func unionStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	var result []string
	for _, item := range a {
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}
	for _, item := range b {
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}
	return result
}
