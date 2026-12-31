// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"slices"
	"testing"
)

// A required check is a name. Positive: one that a workflow with merge_group reports too is no finding and no omission.
// Negative: a check only the workflow without the trigger reports stays one. Boundary: a queued workflow that requires no
// check of that name, here by running on merge_group alone, leaves the finding.
func TestMergeQueueFindings_SameNameInAQueuedWorkflow(t *testing.T) {
	job := func(id, name string) string {
		return "  " + id + ":\n    name: " + name + "\n    runs-on: ubuntu-26.04\n    steps:\n      - run: make\n"
	}
	queued := "on: [pull_request, merge_group]\njobs:\n" + job("gate", "Shared")
	alone := "on: [pull_request]\njobs:\n" + job("own", "Shared")
	groupOnly := "on: merge_group\njobs:\n" + job("gate", "Shared")
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"same name only":        {map[string]string{"gate.yml": queued, "own.yml": alone}, nil},
		"and one of its own":    {map[string]string{"gate.yml": queued, "own.yml": alone + job("extra", "Extra")}, []string{"Extra"}},
		"no queued reporter":    {map[string]string{"own.yml": alone}, []string{"Shared"}},
		"merge_group runs only": {map[string]string{"gate.yml": groupOnly, "own.yml": alone}, []string{"Shared"}},
	} {
		root := triggerRepository(t, tc.files)
		findings, err := MergeQueueFindings(t.Context(), root, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var found []string
		for _, finding := range findings {
			found = append(found, finding.Contexts...)
		}
		omitted, err := QueueOmissions(t.Context(), root, nil, true)
		if err != nil || !slices.Equal(found, tc.want) || (len(omitted) == 0) != (tc.want == nil) {
			t.Errorf("%s: findings %q, want %q; omissions %q: %v", name, found, tc.want, omitted, err)
		}
	}
}
