package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// Archetype is the one decoded form of a profile or facet catalog file: its identity,
// its descriptive header and every lattice dimension it contributes. The catalog index,
// the effective-policy loader and DevContainer feature resolution all read catalog files
// through decodeArchetype, so the schema has exactly one reader.
type Archetype struct {
	ID                    string
	Name                  string
	Description           string
	Runtime               string
	Complexity            ComplexityOverride
	Controls              ArchetypeControls
	ReleaseTestLevels     []string
	DevFeaturesByLanguage map[string][]DevContainerFeature
	Backlog               BacklogCaps
}

// ArchetypeControls are the lattice dimensions an archetype contributes besides
// complexity, which keeps its override form because each limit carries field provenance.
// The zero value contributes nothing: it is the identity of Join.
type ArchetypeControls struct {
	BranchProtection BranchProtectionPolicy
	SupplyChain      SupplyChainPolicy
	Memory           MemoryPolicy
	ErrorUnwraps     ErrorUnwrapMode
	Linters          []string
	DevFeatures      []DevContainerFeature
}

// archetypeDocument is the closed schema of one catalog file. It is decoded with unknown
// fields refused, so a misspelled or unsupported key fails the file instead of silently
// contributing nothing while the archetype reads as configured.
type archetypeDocument struct {
	ID                    string                 `yaml:"id"`
	Name                  string                 `yaml:"name"`
	Description           string                 `yaml:"description"`
	Runtime               string                 `yaml:"runtime"`
	Complexity            yaml.Node              `yaml:"complexity"`
	Memory                MemoryPolicy           `yaml:"memory"`
	ErrorUnwraps          ErrorUnwrapMode        `yaml:"error_unwraps"`
	BranchProtection      BranchProtectionPolicy `yaml:"branch_protection"`
	SupplyChain           SupplyChainPolicy      `yaml:"supply_chain"`
	ReleaseTestLevels     []string               `yaml:"release_test_levels"`
	Linters               []string               `yaml:"linters"`
	DevContainerFeatures  yaml.Node              `yaml:"devcontainer_features"`
	DevFeaturesByLanguage yaml.Node              `yaml:"devcontainer_features_by_language"`
	Backlog               BacklogSection         `yaml:"backlog"`
}

// ArchetypeKeys returns every key the closed archetype schema decodes, sorted: a top-level key
// as written (linters) and a key inside a section joined to it with a dot
// (branch_protection.review_mode); complexity and backlog list their nested limits
// (backlog.caps.defects.max). It is read from archetypeDocument itself, so a key added to
// the schema appears here without a second list; the declarative-coverage manifest
// (.config/archetype-coverage.yaml) must bind each one (internal/archetypecoverage). A key the
// decoder accepts but validate refuses in a catalog file, such as branch_protection.review_mode,
// is included: the manifest records it as refused.
func ArchetypeKeys() []string {
	document := reflect.TypeFor[archetypeDocument]()
	node := reflect.TypeFor[yaml.Node]()
	var keys []string
	for i := 0; i < document.NumField(); i++ {
		field := document.Field(i)
		key := yamlKey(field)
		switch {
		case key == "complexity":
			for _, name := range complexityNames() {
				keys = append(keys, key+"."+name)
			}
		case key == "backlog":
			for _, category := range BacklogCategories() {
				keys = append(keys, backlogField(category, "max"), backlogField(category, "action"))
			}
		case field.Type.Kind() == reflect.Struct && field.Type != node:
			for j := 0; j < field.Type.NumField(); j++ {
				keys = append(keys, key+"."+yamlKey(field.Type.Field(j)))
			}
		default:
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

// yamlKey is the mapping key a struct field decodes from: its yaml tag without options.
func yamlKey(field reflect.StructField) string {
	key, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
	return key
}

// decodeArchetype checks the bounded document shape every policy source shares, then
// decodes the closed archetype schema. A missing or blank id defaults to the file stem.
func decodeArchetype(ctx context.Context, path string, data []byte) (Archetype, error) {
	if _, err := decodePolicyDocument(ctx, data); err != nil {
		return Archetype{}, fmt.Errorf("parse archetype %s: %w", path, err)
	}
	var doc archetypeDocument
	if err := util.DecodeYAMLStrict(data, &doc); err != nil {
		return Archetype{}, fmt.Errorf("parse archetype %s: %w", path, err)
	}
	archetype, err := doc.archetype(path)
	if err != nil {
		return Archetype{}, fmt.Errorf("archetype %s: %w", path, err)
	}
	return archetype, nil
}

// archetype constructs an Archetype model from the parsed document at path, decoding complexity
// limits, devcontainer features, and language-specific settings.
func (d *archetypeDocument) archetype(path string) (Archetype, error) {
	id := strings.TrimSpace(d.ID)
	if id == "" {
		id = strings.TrimSuffix(filepath.Base(path), ".yaml")
	}
	complexity, err := decodeComplexityLimits(declaredNode(&d.Complexity), true)
	if err != nil {
		return Archetype{}, err
	}
	features, err := decodeFeatureSequence(declaredNode(&d.DevContainerFeatures))
	if err != nil {
		return Archetype{}, err
	}
	byLanguage, err := decodeLanguageFeatureMap(declaredNode(&d.DevFeaturesByLanguage))
	if err != nil {
		return Archetype{}, err
	}
	controls := ArchetypeControls{
		BranchProtection: d.BranchProtection, SupplyChain: d.SupplyChain, Memory: d.Memory,
		ErrorUnwraps: d.ErrorUnwraps, Linters: d.Linters, DevFeatures: features,
	}
	if err := controls.validate(); err != nil {
		return Archetype{}, err
	}
	if err := validatePolicyNames(d.ReleaseTestLevels); err != nil {
		return Archetype{}, fmt.Errorf("release_test_levels: %w", err)
	}
	return Archetype{
		ID: id, Name: d.Name, Description: d.Description, Runtime: d.Runtime,
		Complexity: complexity, Controls: controls, ReleaseTestLevels: d.ReleaseTestLevels,
		DevFeaturesByLanguage: byLanguage, Backlog: d.Backlog.Caps,
	}, nil
}

// declaredNode returns nil for a key the document omitted, which decodes to a zero Node.
func declaredNode(node *yaml.Node) *yaml.Node {
	if node.Kind == 0 {
		return nil
	}
	return node
}

// validate holds decoded controls and those a ResolvePolicy caller builds directly to
// one contract: review_mode is a repository-only relaxation no catalog layer may set,
// counts cannot be negative, and names stay within the bounds the digest verifies.
func (c ArchetypeControls) validate() error {
	if c.BranchProtection.StatusContexts != nil {
		return errors.New("branch_protection.status_contexts is a repository-only setting")
	}
	if c.BranchProtection.StatusChecksApp != "" {
		return errors.New("branch_protection.status_checks_app is a repository-only setting")
	}
	if c.BranchProtection.StatusContextApps != nil {
		return errors.New("branch_protection.status_context_apps is a repository-only setting")
	}
	if c.BranchProtection.ReviewMode != "" {
		return errors.New("branch_protection.review_mode is a repository-only setting")
	}
	if slices.Contains([]bool{c.BranchProtection.MergeQueue, c.BranchProtection.MergeQueueOff != "", c.BranchProtection.CodeQLDefaultSetup}, true) {
		return errors.New("branch_protection.merge_queue, merge_queue_off and codeql_default_setup are repository-only settings")
	}
	if min(c.BranchProtection.RequiredApprovingReviewers, c.SupplyChain.SLSALevel) < 0 {
		return errors.New("required_approving_reviewers and slsa_level cannot be negative")
	}
	if err := c.BranchProtection.Validate(); err != nil {
		return err
	}
	return c.validateNames()
}

// validateNames bounds the declared error-unwrap mode, DevContainer features and linter names.
func (c ArchetypeControls) validateNames() error {
	if !c.ErrorUnwraps.known() {
		return fmt.Errorf("unsupported error_unwraps mode %q", c.ErrorUnwraps)
	}
	if len(c.DevFeatures) > maxDevContainerFeatures {
		return errors.New("devcontainer_features exceeds bounds")
	}
	if err := validatePolicyNames(c.Linters); err != nil {
		return fmt.Errorf("linters: %w", err)
	}
	return nil
}

// contribution is the controls' share of a policy layer, joined after complexity.
func (c ArchetypeControls) contribution(result *ResolvedPolicy) {
	result.BranchProtection = c.BranchProtection
	result.SupplyChain = c.SupplyChain
	result.Memory = c.Memory
	result.ErrorUnwraps = c.ErrorUnwraps
	result.Linters = append([]string(nil), c.Linters...)
	refs := make([]string, 0, len(c.DevFeatures))
	for i := 0; i < len(c.DevFeatures) && i < maxDevContainerFeatures; i++ {
		refs = append(refs, c.DevFeatures[i].Ref)
	}
	result.DevFeatures = refs
}

// ProfileReleaseTestLevels returns the release_test_levels declared for each profile in
// .config/archetypes/<profile>.yaml under root, falling back to the shipped catalog when root
// does not carry that profile file.
func ProfileReleaseTestLevels(ctx context.Context, root string, profiles []string) (map[string][]string, error) {
	result := make(map[string][]string, len(profiles))
	for i := 0; i < len(profiles) && i < maxLockEntries; i++ {
		profile := strings.TrimSpace(profiles[i])
		if profile == "" {
			continue
		}
		archetype, ok, err := loadProfileArchetype(ctx, root, profile)
		if err != nil {
			return nil, err
		}
		if ok && len(archetype.ReleaseTestLevels) > 0 {
			result[profile] = append([]string(nil), archetype.ReleaseTestLevels...)
		}
	}
	return result, nil
}

var shippedProfileArchetypeYAML = map[string]string{
	"app-service":        "id: app-service\nrelease_test_levels:\n  - unit\n  - integration\n  - e2e\n  - load_soak\n  - recovery_restore\n",
	"closed-private":     "id: closed-private\n",
	"container-image":    "id: container-image\nrelease_test_levels:\n  - smoke\n",
	"framework":          "id: framework\n",
	"gitops-infra":       "id: gitops-infra\nrelease_test_levels:\n  - smoke\n",
	"library-client":     "id: library-client\nrelease_test_levels:\n  - unit\n  - integration\n",
	"native-gpu-systems": "id: native-gpu-systems\nrelease_test_levels:\n  - unit\n  - integration\n",
	"org-health":         "id: org-health\n",
	"os-image":           "id: os-image\nrelease_test_levels:\n  - smoke\n",
	"pages-site":         "id: pages-site\n",
	"planning-artifacts": "id: planning-artifacts\n",
	"template-seed":      "id: template-seed\n",
	"upstream-fork":      "id: upstream-fork\n",
	"web-package":        "id: web-package\nrelease_test_levels:\n  - unit\n  - e2e\n  - a11y\n",
}

// loadProfileArchetype loads the archetype definition for profile from local configuration in
// root or falls back to shipped embedded catalog YAML definitions.
func loadProfileArchetype(ctx context.Context, root, profile string) (Archetype, bool, error) {
	var localArch Archetype
	foundLocal := false
	if root != "" {
		path := filepath.Join(root, ".config", "archetypes", profile+".yaml")
		data, err := contextopt.ReadSnapshot(ctx, path)
		if err == nil {
			arch, decErr := decodeArchetype(ctx, path, data)
			if decErr != nil || len(arch.ReleaseTestLevels) > 0 {
				return arch, decErr == nil, decErr
			}
			localArch, foundLocal = arch, true
		} else if !errors.Is(err, os.ErrNotExist) {
			return Archetype{}, false, err
		}
	}
	src, ok := shippedProfileArchetypeYAML[profile]
	if !ok {
		if foundLocal {
			return localArch, true, nil
		}
		return Archetype{}, false, fmt.Errorf("profile %q: %w", profile, ErrLockSourceMissing)
	}
	arch, decErr := decodeArchetype(ctx, profile+".yaml", []byte(src))
	return arch, decErr == nil, decErr
}
