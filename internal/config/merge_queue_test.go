package config

import (
	"encoding/json"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Positive: the repository override declares a merge queue and CodeQL default setup, and the
// resolved policy carries both. Negative: a policy that declares neither does not.
func TestMergeQueueOverrideReachesThePolicy(t *testing.T) {
	var overrides Overrides
	if err := yaml.Unmarshal([]byte("branch_protection:\n  merge_queue: true\n  codeql_default_setup: true\n"), &overrides); err != nil {
		t.Fatal(err)
	}
	if !overrides.DeclaresMergeQueue() {
		t.Fatal("the override declares a merge queue")
	}
	policy := DefaultPolicy()
	policy.ApplyOverrides(overrides)
	if !policy.BranchProtection.MergeQueue || !policy.BranchProtection.CodeQLDefaultSetup {
		t.Fatalf("policy = %+v", policy.BranchProtection)
	}
	plain := DefaultPolicy()
	plain.ApplyOverrides(Overrides{})
	if plain.BranchProtection.MergeQueue || plain.BranchProtection.CodeQLDefaultSetup || (Overrides{}).DeclaresMergeQueue() {
		t.Fatalf("a repository that declares nothing must not get a queue: %+v", plain.BranchProtection)
	}
	if (Overrides{BranchProtection: &BranchProtectionPolicy{}}).DeclaresMergeQueue() {
		t.Fatal("an override section without the key declares no queue")
	}
}

// Negative: a catalog layer cannot set either key, and a misspelling is refused as an unknown
// key. Boundary: the effective policy digest of a repository that declares neither is the one it
// had before the keys existed, because both carry an omitempty JSON tag.
func TestMergeQueueIsRepositoryOnly(t *testing.T) {
	for _, key := range []string{"merge_queue", "codeql_default_setup"} {
		controls := ArchetypeControls{}
		controls.BranchProtection = BranchProtectionPolicy{MergeQueue: key == "merge_queue", CodeQLDefaultSetup: key != "merge_queue"}
		if err := controls.validate(); err == nil || !strings.Contains(err.Error(), "repository-only") {
			t.Fatalf("%s in a catalog layer: %v", key, err)
		}
	}
	var overrides Overrides
	if err := yaml.Unmarshal([]byte("branch_protection:\n  merge_queues: true\n"), &overrides); err == nil {
		t.Fatal("a misspelled key was accepted")
	}
	joined := joinBranchProtection(BranchProtectionPolicy{MergeQueue: true}, BranchProtectionPolicy{})
	if !joined.MergeQueue {
		t.Fatal("a join keeps a declared queue")
	}
}

// readMergeQueuePolicy resolves a branch_protection section of the overrides.
func readMergeQueuePolicy(section string) (*ResolvedPolicy, error) {
	var overrides Overrides
	if err := yaml.Unmarshal([]byte("branch_protection:\n"+section), &overrides); err != nil {
		return nil, err
	}
	policy := DefaultPolicy()
	policy.ApplyOverrides(overrides)
	return policy, nil
}

// An explicit merge_queue: false is told from an omitted key: it turns the default off. A reason beside it stays the
// reason, and true is no false.
func TestMergeQueueExplicitFalse(t *testing.T) {
	for section, want := range map[string]string{
		"  merge_queue: false\n":                                MergeQueueDeclaredFalse,
		"  merge_queue: false\n  merge_queue_off: co-authors\n": "co-authors",
		"  merge_queue: true\n":                                 "",
		"  review_mode: independent\n":                          "",
	} {
		policy, err := readMergeQueuePolicy(section)
		if err != nil || policy.BranchProtection.MergeQueueOff != want {
			t.Errorf("%q: off = %q, %v; want %q", section, policy.BranchProtection.MergeQueueOff, err, want)
		}
	}
}

// merge_queue_off reaches the policy with its reason and survives a join. Boundary: a policy without the
// key keeps its digest, by the omitempty JSON tag.
func TestMergeQueueOffReachesThePolicy(t *testing.T) {
	policy, err := readMergeQueuePolicy("  merge_queue_off: squashes add bot co-authors\n")
	if err != nil || policy.BranchProtection.MergeQueueOff != "squashes add bot co-authors" || policy.BranchProtection.MergeQueue {
		t.Fatalf("policy = %+v, %v", policy, err)
	}
	if policy.BranchProtection.Equal(DefaultPolicy().BranchProtection) {
		t.Error("a policy with the key equals one without it")
	}
	if joined := joinBranchProtection(policy.BranchProtection, BranchProtectionPolicy{}); joined.MergeQueueOff == "" {
		t.Error("a join drops the reason")
	}
	if data, err := json.Marshal(DefaultPolicy().BranchProtection); err != nil || strings.Contains(string(data), "MergeQueueOff") {
		t.Errorf("the key is in the digest of a policy without it: %s, %v", data, err)
	}
}

// Negative: an empty reason, one that spans lines or is too long, one beside merge_queue: true, and one in
// a catalog layer are refused.
func TestMergeQueueOffNeedsAReason(t *testing.T) {
	const noReason, oneLine = "must be a string that says why", "one line of at most"
	for section, want := range map[string]string{
		"  merge_queue_off: ''\n":                               noReason,
		"  merge_queue_off:\n":                                  noReason,
		"  merge_queue_off: false\n":                            noReason,
		"  merge_queue_off: \"two\\nlines\"\n":                  oneLine,
		"  merge_queue_off: ' x'\n":                             oneLine,
		"  merge_queue_off: " + strings.Repeat("x", 301) + "\n": oneLine,
		"  merge_queue_off: why\n  merge_queue: true\n":         "contradict each other",
	} {
		if _, err := readMergeQueuePolicy(section); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", section, err, want)
		}
	}
	if _, err := readMergeQueuePolicy("  merge_queue_off: " + strings.Repeat("x", 300) + "\n"); err != nil {
		t.Errorf("a reason of 300 bytes: %v", err)
	}
	controls := ArchetypeControls{}
	controls.BranchProtection.MergeQueueOff = "why"
	if err := controls.validate(); err == nil || !strings.Contains(err.Error(), "repository-only") {
		t.Errorf("merge_queue_off in a catalog layer: %v", err)
	}
}

// A catalog layer may not say merge_queue: false either: the value is repository-only, and the way out is to drop the
// key there.
func TestMergeQueueExplicitFalseIsRepositoryOnly(t *testing.T) {
	var document archetypeDocument
	if err := yaml.Unmarshal([]byte("branch_protection:\n  merge_queue: false\n"), &document); err != nil {
		t.Fatal(err)
	}
	err := ArchetypeControls{BranchProtection: document.BranchProtection}.validate()
	if err == nil || !strings.Contains(err.Error(), "repository-only") {
		t.Errorf("merge_queue: false in a catalog layer: %v", err)
	}
}
