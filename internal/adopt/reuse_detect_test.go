// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/supplychain"
)

const twoGates = "two licence gates now"

// ownWorkflow is a workflow of the repository's own whose one job id holds the lines body.
func ownWorkflow(id, body string) string {
	return "name: own\non: [pull_request]\njobs:\n  " + id + ":\n    runs-on: ubuntu-26.04\n" + body
}

func ownSteps(steps string) string { return ownWorkflow("own", "    steps:\n"+steps) }

// twoGateWarnings returns the warnings saying that two gates may run.
func twoGateWarnings(rep *AdoptReport) []string {
	return slices.DeleteFunc(slices.Clone(rep.Warnings), func(warning string) bool { return !strings.Contains(warning, twoGates) })
}

// gatedRepo is a REUSE repository adopted once, so it holds the hosted gate and the hook job.
func gatedRepo(t *testing.T, name string) (repo, source string) {
	t.Helper()
	repo, source = newTestRepo(t, name), newAdoptLockSource(t)
	mustWrite(t, filepath.Join(repo, supplychain.ReuseFile), "version = 1\n")
	rep := adoptWithSource(t, repo, source, false)
	if !hasReuseGate(t, repo) || len(twoGateWarnings(rep)) != 0 {
		t.Fatalf("%s: the first adoption wrote no gate, or warned about its own files: %q", name, rep.Warnings)
	}
	return repo, source
}

// hasReuseGate reports whether repo holds the hosted gate and the hook job, and fails unless it
// holds both or neither.
func hasReuseGate(t *testing.T, repo string) bool {
	t.Helper()
	gate := fileExists(filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile)))
	hook := strings.Contains(mustRead(t, filepath.Join(repo, lefthookFile)), reuseLintJob+":")
	if gate != hook {
		t.Errorf("hosted gate %v, hook job %v", gate, hook)
	}
	return gate
}

// Positive: whatever a workflow or a script of the repository runs, the gate and the hook stay, and
// one warning names the file that holds the word and the way out. So does a repository whose gate an
// earlier adoption left out for such a file: it gets the gate back.
func TestAdopt_NothingOfTheRepositoryRemovesTheGate(t *testing.T) {
	composite := "runs:\n  using: composite\n  steps:\n    - run: reuse lint\n      shell: bash\n"
	for name, tc := range map[string]struct{ file, text string }{
		"own command": {".github/workflows/own.yml", ownSteps("      - run: reuse lint\n")},
		"own action":  {".github/workflows/own.yml", ownSteps("      - uses: fsfe/reuse-action@v6\n")},
		"own check":   {".github/workflows/own.yml", ownWorkflow("licence", "    name: REUSE lint\n    steps:\n      - run: make licence\n")},
		"mention":     {".github/workflows/own.yml", ownSteps("      - run: echo https://github.com/fsfe/reuse-tool\n")},
		"composite":   {".github/actions/licence/action.yml", composite},
		"shell":       {"tools/check.sh", "REUSE lint\n"},
		"script":      {"scripts/licence.py", "# runs reuse lint\n"},
		"makefile":    {"Makefile", "licence:\n\treuse lint\n"},
		"package":     {"package.json", `{"name":"n","private":true,"scripts":{"licence":"reuse lint"}}` + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			repo, source := gatedRepo(t, "beside-own")
			mustWrite(t, filepath.Join(repo, filepath.FromSlash(tc.file)), tc.text)
			// The state an earlier release left: its own removal of the gate.
			if err := os.Remove(filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile))); err != nil {
				t.Fatal(err)
			}
			rep := adoptWithSource(t, repo, source, false)
			if !hasReuseGate(t, repo) {
				t.Fatalf("no gate: %+v", rep.ActionDetails)
			}
			warned := twoGateWarnings(rep)
			way := "add " + reuseGateStep + " to adoption.decline in " + manifestFile
			if len(warned) != 1 || !strings.Contains(warned[0], tc.file) || !strings.Contains(warned[0], way) ||
				!strings.Contains(warned[0], "remove yours") {
				t.Errorf("warnings: %q", rep.Warnings)
			}
		})
	}
}

// Positive: a tracked script below an ignored folder is a second gate too, though git grep --untracked skips it.
func TestAdopt_WarnsAboutATrackedIgnoredGate(t *testing.T) {
	repo, source := gatedRepo(t, "ignored-second-gate")
	writeTracked(t, repo, "build/licence.sh", "reuse lint\n")
	ignore := filepath.Join(repo, ".gitignore")
	mustWrite(t, ignore, "build/\n"+mustRead(t, ignore))
	warned := twoGateWarnings(adoptWithSource(t, repo, source, false))
	if len(warned) != 1 || !strings.Contains(warned[0], "build/licence.sh") {
		t.Errorf("warnings: %q", warned)
	}
}

// Behind a merge queue a job of the repository's own that reports the hosted check without merge_group is no finding: the
// hosted job reports the name for the group. Negative: a second job of that workflow that nothing else reports is named.
func TestAdopt_QueueRequiresTheSharedCheckName(t *testing.T) {
	own := ownWorkflow("licence", "    name: REUSE lint\n    steps:\n      - run: make licence\n")
	extra := "  extra:\n    name: Extra check\n    runs-on: ubuntu-26.04\n    steps:\n      - run: make extra\n"
	for name, tc := range map[string]struct {
		workflow string
		omitted  []string
	}{
		"same name alone": {own, nil},
		"with another":    {own + extra, []string{"Extra check"}},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newTestRepo(t, "queue-one-name")
			mustWrite(t, filepath.Join(repo, supplychain.ReuseFile), "version = 1\n")
			mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\noverrides:\n  branch_protection:\n    merge_queue: true\n")
			mustWrite(t, filepath.Join(repo, ".github", "workflows", "own.yml"), tc.workflow)
			assertQueueOmits(t, adoptWithSource(t, repo, newAdoptLockSource(t), false), tc.omitted)
			required, requiredErr := forge.RulesetStatusContexts([]byte(mustRead(t, filepath.Join(repo, filepath.FromSlash(rulesetFile)))))
			findings, err := forge.MergeQueueFindings(t.Context(), repo, nil)
			if err != nil || requiredErr != nil || !slices.Contains(required, forge.HostedReuseCheck) ||
				len(forge.RequiredWithoutMergeGroup(findings, required)) != 0 {
				t.Errorf("required %q, findings %+v: %v %v", required, findings, err, requiredErr)
			}
		})
	}
}

// assertQueueOmits fails unless rep warns that own.yml leaves exactly the checks omitted unrequired, and nothing when none is.
func assertQueueOmits(t *testing.T, rep *AdoptReport, omitted []string) {
	t.Helper()
	lines := slices.DeleteFunc(slices.Clone(rep.Warnings), func(warning string) bool {
		return !strings.Contains(warning, "own.yml: not required by the merge queue ruleset")
	})
	named := len(lines) == 1 && strings.HasSuffix(lines[0], "gate merges on "+strings.Join(omitted, ", "))
	if len(omitted) == 0 && len(lines) != 0 || len(omitted) != 0 && !named {
		t.Errorf("want the checks %q alone named not required: %q", omitted, lines)
	}
}

// Negative: prose, code outside the searched places and a longer word warn about nothing.
func TestAdopt_WarnsOnlyWhereAGateCouldBe(t *testing.T) {
	repo, source := gatedRepo(t, "no-second-gate")
	for file, text := range map[string]string{
		"README.md":                 "Run reuse lint.\n",
		"src/app.py":                "# reuse the connection\n",
		".github/workflows/own.yml": ownSteps("      - run: echo reusable reused\n"),
		"scripts/cache.sh":          "reused=1\nreuse_port=2\n",
	} {
		mustWrite(t, filepath.Join(repo, filepath.FromSlash(file)), text)
	}
	if rep := adoptWithSource(t, repo, source, false); !hasReuseGate(t, repo) || len(twoGateWarnings(rep)) != 0 {
		t.Errorf("warnings: %q", rep.Warnings)
	}
}

// The ruleset requires the check once where a job of the repository's own reports it too, on a
// first adoption and beside a gate that is there; neither run stops.
func TestAdopt_OneRequiredCheckForTwoJobsOfTheName(t *testing.T) {
	own := ownWorkflow("licence", "    name: REUSE lint\n    steps:\n      - run: make licence\n")
	for name, gated := range map[string]bool{"first adoption": false, "beside the gate": true} {
		t.Run(name, func(t *testing.T) {
			repo, source := newTestRepo(t, "one-check"), newAdoptLockSource(t)
			mustWrite(t, filepath.Join(repo, supplychain.ReuseFile), "version = 1\n")
			if gated {
				adoptWithSource(t, repo, source, false)
			}
			mustWrite(t, filepath.Join(repo, ".github", "workflows", "own.yml"), own)
			adoptWithSource(t, repo, source, false)
			rules := mustRead(t, filepath.Join(repo, filepath.FromSlash(rulesetFile)))
			if !hasReuseGate(t, repo) || strings.Count(rules, `"context": "REUSE lint"`) != 1 {
				t.Errorf("gate or ruleset:\n%s", rules)
			}
		})
	}
}

// The decline takes the gate, the hook job and the lock away as before, and warns about no second
// gate.
func TestAdopt_DeclineRemovesGateHookAndLock(t *testing.T) {
	repo, source := gatedRepo(t, "declined-after")
	mustWrite(t, lockPath(repo), retiredLock(t, "spdx.txt"))
	mustWrite(t, filepath.Join(repo, ".github", "workflows", "own.yml"), ownSteps("      - run: reuse lint\n"))
	manifest := filepath.Join(repo, manifestFile)
	text := mustRead(t, manifest)
	if strings.Contains(text, "\nadoption:\n") {
		text = strings.Replace(text, "\nadoption:\n", "\nadoption:\n  decline: ["+reuseGateStep+"]\n", 1)
	} else {
		text += "adoption:\n  decline: [" + reuseGateStep + "]\n"
	}
	mustWrite(t, manifest, text)
	rep := adoptWithSource(t, repo, source, false)
	if hasReuseGate(t, repo) || fileExists(lockPath(repo)) || len(twoGateWarnings(rep)) != 0 {
		t.Errorf("declined: lock %v, warnings %q", fileExists(lockPath(repo)), rep.Warnings)
	}
}
