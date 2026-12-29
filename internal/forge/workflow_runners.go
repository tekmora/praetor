// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"slices"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"go.yaml.in/yaml/v3"
)

// WorkflowRunnerLabels lists the runner labels a workflow document's jobs run on, each once,
// job by job in job ID order: a runs-on string, every string of a runs-on list, and every
// label under a runs-on mapping's labels key (ghworkflow.RunnerLabels). A value holding an
// expression (${{ ... }}) is resolved only when the workflow runs, so it names no label here;
// nor does a runner group. The document is read through the parser every workflow audit here
// uses (ghworkflow.Parse), and one with more jobs than the package bounds (maxJobsPerFile) is
// refused rather than read in part.
func WorkflowRunnerLabels(data []byte) ([]string, error) {
	spec, err := ghworkflow.Parse(data)
	if err != nil {
		return nil, err
	}
	ids := sortedJobIDs(spec.Jobs)
	var labels []string
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		runsOn := spec.Jobs[ids[i]].RunsOn
		for _, label := range ghworkflow.RunnerLabels(&runsOn) {
			if !slices.Contains(labels, label) {
				labels = append(labels, label)
			}
		}
	}
	return labels, nil
}

// hostedRunner requires a single standard GitHub-hosted label. Inspect the shape
// before RunnerLabels drops groups and expressions that could select another pool.
// https://docs.github.com/en/actions/reference/runners/github-hosted-runners
func hostedRunner(runsOn yaml.Node) bool {
	if runsOn.Kind != yaml.ScalarNode && (runsOn.Kind != yaml.SequenceNode || len(runsOn.Content) != 1) {
		return false
	}
	labels := ghworkflow.RunnerLabels(&runsOn)
	if len(labels) != 1 {
		return false
	}
	switch labels[0] {
	case "ubuntu-latest", "ubuntu-slim", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04",
		"ubuntu-22.04-arm", "ubuntu-24.04-arm", "ubuntu-26.04-arm",
		"windows-latest", "windows-2022", "windows-2025", "windows-2025-vs2026", "windows-11-arm", "windows-11-vs2026-arm",
		"macos-latest", "macos-15", "macos-26", "macos-15-intel", "macos-26-intel", "xcode-27":
		return true
	default:
		return false
	}
}
