package flavor

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/templates"
)

// TemplateItem defines a template file required by a flavor.
//
// Every template states where its content comes from, exactly one way: Source names an
// embedded body flavor apply renders, Producer names the command that writes the file
// instead, and ContentFunc is the hook a flavor registered from outside this package may
// supply. A template with none of the three has no content behind it, and flavor apply
// reports it as an error rather than writing a placeholder (#336).
type TemplateItem struct {
	Path        string `json:"path"`
	Description string `json:"description"`

	// Source is the body scaffolded at Path: a path below the repository's templates/
	// directory, such as "go/ci-go.yml.tmpl", rendered by templates.RenderFile. It used to
	// be a switch on the file's base name with a one-line "# <file> configuration" comment
	// as its default, so a workflow, a gitleaks config or a harness was scaffolded as a
	// comment and then scored present (BUG-028, BUG-029).
	Source string `json:"source,omitempty"`

	// Producer names the command that owns the file when flavor apply must not write it:
	// .standards.yaml is written by adoption from the operator's declared profile, and
	// CLAUDE.md is compiled from AGENTS.md. A second, flavor-side generator for either
	// would be a second implementation of one artifact (HISS-19), so flavor apply defers
	// these to their producer and the audit still requires them.
	Producer string `json:"producer,omitempty"`

	ContentFunc func(repoName string, owner string) string `json:"-"`

	// Resolve reads what a body that depends on the repository needs from it. It returns the
	// facts the body renders against (templates.Context fields beyond Owner and RepoName, such
	// as Node) and what the repository lacks for the body to work as written, "" when it lacks
	// nothing. flavor apply writes no body whose requirement is unmet, --force included, and
	// lists it under ApplyReport.UnmetTemplates; the audit still requires the file. Adoption
	// makes every job of a scaffolded workflow a required status check, so a workflow that
	// installs from a lockfile CI's checkout lacks hands the repository a check no pull request
	// can pass. The context bounds any probe Resolve runs, such as asking Git whether a file
	// it needs is committed.
	Resolve func(ctx context.Context, repoPath string) (facts templates.Context, missing string) `json:"-"`

	// Notes returns what flavor apply says about a body it wrote or refreshed, one line each:
	// what the file leaves to the repository (ApplyReport.Notes).
	Notes func(repoPath string) []string `json:"-"`

	// Variants lists the facts the branches of the body read: one templates.Context for each combination of the values Resolve can hand it,
	// every other field empty. RenderedTemplates renders each of them, so a scaffold written before a fact of the repository changed is still
	// known as the engine's text. A body reading a fact no variant varies fails TestTemplateVariantsCoverEveryFact. A value no list can hold,
	// such as the owner, the name or the UI routes, has none.
	Variants []templates.Context `json:"-"`

	// Prior maps the digest (util.CanonicalTextDigest) of every text an earlier release
	// scaffolded at Path to what produced it. A file at Path holding one of them, in one
	// consistent line-ending style, is Praetor output nobody edited: flavor apply refreshes it
	// to the current rendering in that style without --force, and lists it under
	// ApplyReport.RefreshedTemplates, so a plain adoption moves it on. An edited copy matches no
	// digest and stays until --force. While Resolve withholds the body any file there is kept:
	// an earlier text is listed under ApplyReport.UnmetTemplates with why it was not refreshed,
	// any other file is reported skipped. rust-systems' rustfmt.toml declares the texts that
	// named one edition for every crate (priorRustfmtDigests, #567).
	Prior map[string]string `json:"-"`

	// Sibling names another flavor that scaffolds a body of its own at Path, and the earlier texts that one
	// wrote. They are not in Prior, because the two bodies check different things: apply without --force
	// keeps a file holding one, and a note names that flavor and --force.
	Sibling SiblingTexts `json:"-"`

	// AltPaths lists equally valid alternatives to Path. A repository satisfies the
	// template when Path or any AltPath is present, and scaffolding is skipped in that
	// case. This exists because ecosystems rename their configuration without changing
	// its meaning: ESLint 9 replaced .eslintrc.json with eslint.config.*, and a workspace
	// commonly carries its compiler options in tsconfig.base.json. Demanding the older
	// name makes a conforming repository fail, and scaffolding it writes a second,
	// contradictory config that the toolchain then ignores.
	AltPaths []string `json:"alt_paths,omitempty"`

	// Search declares a configuration its tool finds by looking for several file names in a
	// fixed order and reading the first one present. Every name satisfies the template the
	// way an AltPath does, except that only the first name present is the configuration:
	// that file alone is validated, a later one is never read, and the audit reports a
	// shadowed file in FlavorAuditReport.ShadowedTemplates. Path must be one of the names; it
	// is the one flavor apply scaffolds when the repository carries none of them. A template
	// declares Search or AltPaths, not both.
	Search *ConfigSearch `json:"search,omitempty"`

	// Validator decides whether a file at Path or an AltPath satisfies the template, the
	// way SettingItem.Validator does for settings. A template with no validator is
	// satisfied by a regular file alone. Presence used to be the whole check, so the
	// comment-only placeholder the scaffolder wrote scored the template compliant.
	Validator func(content []byte) bool `json:"-"`
}

// SiblingTexts are the earlier texts another flavor's body left at a template's path (TemplateItem.Sibling).
type SiblingTexts struct {
	// Flavor is the name of the flavor that wrote them.
	Flavor string
	// Prior is that flavor's TemplateItem.Prior at the same path.
	Prior map[string]string
}

// ConfigSearch is the list of file names a tool looks for, in the order it looks, reading the
// first one present and ignoring the rest (TemplateItem.Search).
type ConfigSearch struct {
	// Tool names the program that searches, as reports name it.
	Tool string `json:"tool"`
	// Names lists every name the tool looks for, the one it reads first at the front.
	Names []string `json:"names"`
	// Reads, when set, decides whether the tool takes a present name as its configuration:
	// ruff reads pyproject.toml only where it has a [tool.ruff] table. A name it does not read
	// counts as absent. Such a search names the configuration in use by content, so not even
	// --force writes Path beside another name it reads (templateDisposition).
	Reads func(repoPath, name string) bool `json:"-"`
	// Valid, when set, judges the content of one name in place of the template's Validator, for a tool
	// that takes its configuration in another form from each file.
	Valid func(name string, content []byte) bool `json:"-"`
}

// valid reports whether content is a configuration the template accepts under name.
func (t TemplateItem) valid(name string, content []byte) bool {
	if t.Search != nil && t.Search.Valid != nil {
		return t.Search.Valid(name, content)
	}
	return t.Validator == nil || t.Validator(content)
}

// namesByContent reports whether t's search decides by content which file the tool reads.
func (t TemplateItem) namesByContent() bool { return t.Search != nil && t.Search.Reads != nil }

// reads reports whether the tool searching for t takes the present name as its configuration.
func (t TemplateItem) reads(repoPath, name string) bool {
	return t.Search == nil || t.Search.Reads == nil || t.Search.Reads(repoPath, name)
}

// names returns every name t is accepted under, in lookup order: the tool's search order
// where t declares one, otherwise Path and then its AltPaths.
func (t TemplateItem) names() []string {
	if t.Search != nil {
		return t.Search.Names
	}
	return append([]string{t.Path}, t.AltPaths...)
}

// SettingItem defines a configuration setting required by a flavor.
type SettingItem struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Description string `json:"description"`

	// Producer names the command that writes the setting when flavor apply does not render it,
	// as TemplateItem.Producer does for a template: adoption's hook step writes lefthook.yml and
	// `praetorctl editors generate` writes the editor settings, each from inputs a flavor does
	// not hold. flavor apply lists such a setting as deferred to its producer. The branch ruleset
	// (forge.RepositoryRulesetPath) has none: apply renders it (applySettings). A setting with
	// neither is an apply error.
	Producer string `json:"producer,omitempty"`

	// Validator decides whether the file's content satisfies the setting. A setting with
	// no validator is satisfied by its presence alone, which is all that can be claimed
	// for a file with no checkable shape. The field used to be declared and never
	// assigned or called, so the audit counted a setting valid on existence while the
	// CLI printed "N/N valid": an empty lefthook.yml and a ruleset file holding prose
	// both scored as configuration.
	Validator func(content []byte) bool `json:"-"`
}

// validYAMLMapping reports whether content parses as a non-empty YAML mapping.
//
// A configuration file is a mapping of keys to values, so a scalar, a sequence, an empty
// document and a file that does not parse at all are all rejected: none of them configures
// the tool that reads the path. An empty mapping is rejected with them: `{}` parses, and a
// lefthook.yml holding it installs exactly as many hooks as a file that is not there.
func validYAMLMapping(content []byte) bool {
	var document map[string]any
	if err := yaml.Unmarshal(content, &document); err != nil {
		return false
	}
	return len(document) > 0
}

// validJSONObject reports whether content parses as a non-empty JSON object.
//
// Strict JSON, matching the line internal/clientsetup draws for the client configuration it
// merges: comments and trailing commas are rejected rather than tolerated, so a file this
// audit reports as valid is one every JSON consumer can also read. An object with no members
// is rejected for the same reason an empty YAML mapping is: `{}` configures nothing.
func validJSONObject(content []byte) bool {
	return jsonObject(content, strictjson.StrictJSON)
}

// validJSONCObject reports whether content parses as a non-empty object of JSON with Comments.
// It is the validator of a path its consumer documents as JSONC (strictjson.DialectOf), which
// among the catalog's settings is .vscode/settings.json: VS Code reads that file with line
// comments, block comments and trailing commas, so the audit counting such a file invalid told
// the operator to fix a file that is not broken (#316). Everything else validJSONObject
// refuses stays refused.
func validJSONCObject(content []byte) bool {
	return jsonObject(content, strictjson.JSONC)
}

// maxSettingJSONDepth bounds the nesting of one audited JSON document, the bound
// internal/editor holds the same .vscode files to when it merges them.
const maxSettingJSONDepth = 128

// jsonObject reads content through the one bounded JSON reader (internal/strictjson, HISS-19)
// in dialect and reports whether it is an object with at least one member. A document that
// repeats a member name in one object is not valid: which value its consumer keeps is the
// consumer's choice, and `editors verify` refuses the same file. Names are compared exactly,
// because a settings object carries case-sensitive glob patterns as names.
func jsonObject(content []byte, dialect strictjson.Dialect) bool {
	var document map[string]json.RawMessage
	err := strictjson.Decode(content, &document, strictjson.Options{
		MaxBytes: maxSettingBytes,
		MaxDepth: maxSettingJSONDepth,
		Names:    strictjson.ExactNames,
		Dialect:  dialect,
	})
	return err == nil && len(document) > 0
}

// ToolchainItem defines an external CLI tool or compiler required by a flavor.
type ToolchainItem struct {
	Binary       string `json:"binary"`
	Purpose      string `json:"purpose"`
	InstallGuide string `json:"install_guide"`

	// AltBinaries lists other binaries that satisfy the same purpose, such as pnpm or
	// yarn in place of npm.
	AltBinaries []string `json:"alt_binaries,omitempty"`

	// ProjectLocal allows the tool to be resolved from the repository's own
	// node_modules/.bin rather than $PATH. Node projects pin their compilers as
	// devDependencies and invoke them through the package manager, so requiring a
	// global install reports a missing toolchain for a repository that builds fine.
	ProjectLocal bool `json:"project_local,omitempty"`

	// Markers limits the item to a repository holding at least one of these detection markers,
	// matched as util.MarkerExists matches them; an item without Markers applies to every
	// repository of the flavor. A flavor spanning several build engines names an engine only
	// where its input is: os-image asks for packer in a Packer template tree, not in a kernel
	// forge or an mkosi image that builds without it (#615).
	Markers []string `json:"markers,omitempty"`
}

// appliesTo reports whether the item concerns the repository at repoPath (Markers).
func (tc ToolchainItem) appliesTo(repoPath string) bool {
	return len(tc.Markers) == 0 || util.AnyMarkerExists(repoPath, tc.Markers)
}

// Flavor represents an authoritative repository engineering archetype.
type Flavor interface {
	Name() string
	Description() string
	Detect(repoPath string) bool
	RequiredTemplates() []TemplateItem
	RequiredSettings() []SettingItem
	RequiredToolchains() []ToolchainItem
	HISSProfile() string
}

// MultiProfile is the optional interface of a flavor that serves profiles beyond its primary
// HISSProfile. Profile resolution tries the flavors whose primary profile it is first, then
// these, so a secondary claim never outranks a flavor built for the profile (#1103).
type MultiProfile interface {
	AlsoImplements() []string
}

var (
	registryMu sync.RWMutex
	registry   = builtinFlavors()
	// detectionOrder is the precedence order, derived from the same list that builds the
	// registry rather than restated. Keeping one source is the whole point: the previous
	// second copy could omit a registered flavor, which then fell through to map iteration
	// order and had no stable precedence at all.
	detectionOrder = builtinFlavorList()
)

// Register registers a flavor archetype into the global registry. A replacement keeps the
// position the original held, so re-registering cannot silently reorder detection.
func Register(f Flavor) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, replacing := registry[f.Name()]; replacing {
		for i := 0; i < len(detectionOrder) && i < maxDetectionCandidates; i++ {
			if detectionOrder[i].Name() == f.Name() {
				detectionOrder[i] = f
				break
			}
		}
	} else {
		detectionOrder = append(detectionOrder, f)
	}
	registry[f.Name()] = f
}

// Get returns the flavor by name, or an error if unregistered.
func Get(name string) (Flavor, error) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	f, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf("unknown flavor: %q", name)
	}
	return f, nil
}

// List returns all registered flavors in detection precedence order. It used to range over the
// registry map, so the command that prints the catalog produced a different order on every run.
func List() []Flavor {
	registryMu.RLock()
	defer registryMu.RUnlock()
	res := make([]Flavor, 0, len(detectionOrder))
	res = append(res, detectionOrder...)
	return res
}

// maxDetectionCandidates bounds the detection scan (HISS-02).
//
// Detection has one entry point, Resolve (resolve.go). The catalog-wide Detect it replaces
// ignored the repository's profile, so adoption and flavor apply scaffolded a flavor the
// profile did not name while the audit measured another (BUG-940). Its go-library fallback
// was removed earlier for the same reason: callers acted on the guess as fact.
const maxDetectionCandidates = 64

// CheckFileExists is an internal helper for flavor detection.
func CheckFileExists(path string) bool {
	return util.PathExists(path)
}
