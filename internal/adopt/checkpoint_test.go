package adopt

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// checkpointFixtureTexts are stand-in texts for every file of the checkpoint bundle.
var checkpointFixtureTexts = map[string]string{
	checkpointScript:   "#!/usr/bin/env python3\nprint('shared')\n",
	checkpointCommon:   "class HookError(Exception):\n    pass\n",
	checkpointLauncher: "#!/bin/sh\nexec python3 \"$@\"\n",
}

// writeCheckpointBundle writes a stand-in for every file of the checkpoint bundle under root.
func writeCheckpointBundle(t *testing.T, root string) {
	t.Helper()
	for _, name := range checkpointBundle {
		mustWrite(t, filepath.Join(root, filepath.FromSlash(name)), checkpointFixtureTexts[name])
	}
}

func checkpointSourceFixture(t *testing.T, complete bool) string {
	t.Helper()
	root := t.TempDir()
	if complete {
		writeCheckpointBundle(t, root)
	}
	return root
}

func checkpointSession(t *testing.T, source string) *adoptSession {
	t.Helper()
	return &adoptSession{repoPath: newTestRepo(t, "checkpoint-adoption"), repoName: "fixture",
		identity: repoIdentity{owner: "acme", name: "widget"}, opts: AdoptOptions{LockSourceRoot: source}, report: &AdoptReport{}}
}

// TestCheckpointPolicyNamesTheResolvedRepository pins BUG-852 for the checkpoint policy: the
// repository is the resolved identity, never the checkout directory or a default owner, and
// an unresolved identity installs no part of the lifecycle.
func TestCheckpointPolicyNamesTheResolvedRepository(t *testing.T) {
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	data, err := checkpointPolicyJSON(t.Context(), session)
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Repository string `json:"repository"`
	}
	if err := json.Unmarshal(data, &policy); err != nil || policy.Repository != "acme/widget" {
		t.Fatalf("policy repository = %q (err %v), want the resolved acme/widget, not the checkout directory",
			policy.Repository, err)
	}
	unresolved := checkpointSession(t, checkpointSourceFixture(t, true))
	unresolved.identity = repoIdentity{owner: "", name: "widget"}
	ready, err := reconcileCheckpointBundle(t.Context(), unresolved, false)
	if !errors.Is(err, errCheckpointIdentity) || ready {
		t.Fatalf("unresolved identity must refuse the lifecycle: ready=%v err=%v", ready, err)
	}
	for _, name := range []string{checkpointScript, checkpointCommon, checkpointPolicy} {
		if _, statErr := os.Stat(filepath.Join(unresolved.repoPath, filepath.FromSlash(name))); !os.IsNotExist(statErr) {
			t.Fatalf("unresolved identity still installed %s: %v", name, statErr)
		}
	}
}

func TestAdoptCheckpointBundleAddsJobsAndLocalPolicy(t *testing.T) {
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	ready, err := reconcileCheckpointBundle(context.Background(), session, false)
	if err != nil || !ready {
		t.Fatalf("complete source was not installed: ready=%v err=%v", ready, err)
	}
	for _, name := range []string{checkpointScript, checkpointCommon, checkpointLauncher, checkpointPolicy} {
		if _, err := os.Stat(filepath.Join(session.repoPath, filepath.FromSlash(name))); err != nil {
			t.Fatalf("missing installed checkpoint file %s: %v", name, err)
		}
	}
	yaml := buildLefthookYAMLFor(lefthookShape{languages: lefthookJobLanguages}, ready)
	if !strings.Contains(yaml, "agent-checkpoint-tool:") || !strings.Contains(yaml, "agent-checkpoint-stop:") {
		t.Fatal("complete bundle did not enable both lifecycle jobs")
	}
	policy := mustRead(t, filepath.Join(session.repoPath, filepath.FromSlash(checkpointPolicy)))
	if !strings.Contains(policy, `"publish": false`) || !strings.Contains(policy, `"require_pr": false`) {
		t.Fatalf("adoption policy is not local-only: %s", policy)
	}
}

func TestAdoptCheckpointBundleMissingSourceFailsClosedWithoutJobs(t *testing.T) {
	session := checkpointSession(t, checkpointSourceFixture(t, false))
	ready, err := reconcileCheckpointBundle(context.Background(), session, false)
	if err == nil || ready {
		t.Fatalf("incomplete source was accepted: ready=%v err=%v", ready, err)
	}
	if _, statErr := os.Stat(filepath.Join(session.repoPath, filepath.FromSlash(checkpointScript))); !os.IsNotExist(statErr) {
		t.Fatalf("partial checkpoint script was installed: %v", statErr)
	}
	if strings.Contains(buildLefthookYAMLFor(lefthookShape{languages: lefthookJobLanguages}, ready), "agent-checkpoint-tool:") {
		t.Fatal("incomplete source enabled checkpoint job")
	}
}

func TestAdoptCheckpointBundleCancellationIsRejected(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := reconcileCheckpointBundle(ctx, checkpointSession(t, checkpointSourceFixture(t, true)), false); err == nil {
		t.Fatal("cancelled checkpoint bootstrap succeeded")
	}
}

func TestAdoptCheckpointBundlePreservesNonDefaultPolicy(t *testing.T) {
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	mustWrite(t, filepath.Join(session.repoPath, filepath.FromSlash(checkpointPolicy)), `{"version":1,"enabled":true,"commit_after_minutes":7,"commit_after_files":3,"on_stop":true,"publish":false,"remote":"origin","base":"main","repository":"fixture/repo","branch_prefixes":["fix/"],"require_pr":false}`+"\n")
	ready, err := reconcileCheckpointBundle(context.Background(), session, false)
	if err != nil || !ready {
		t.Fatalf("non-default policy disabled lifecycle: ready=%v err=%v", ready, err)
	}
	if !strings.Contains(buildLefthookYAMLFor(lefthookShape{languages: lefthookJobLanguages}, ready), "agent-checkpoint-stop:") || !strings.Contains(mustRead(t, filepath.Join(session.repoPath, filepath.FromSlash(checkpointPolicy))), `"commit_after_minutes":7`) {
		t.Fatal("existing policy was not preserved while enabling jobs")
	}
}

func TestAdoptCheckpointBundleRunsActualEvaluator(t *testing.T) {
	// Capture the required interpreter before the Git fixture isolates PATH.
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("checkpoint integration requires python3: %v", err)
	}
	session := checkpointSession(t, checkpointSourceFixture(t, false))
	for _, name := range checkpointBundle {
		data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(session.opts.LockSourceRoot, filepath.FromSlash(name)), string(data))
	}
	ready, err := reconcileCheckpointBundle(context.Background(), session, false)
	if err != nil || !ready {
		t.Fatalf("actual source was not installed: ready=%v err=%v", ready, err)
	}
	if err := os.WriteFile(filepath.Join(session.repoPath, ".git", "HEAD"), []byte("ref: refs/heads/checkpoint/fixture\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, err := util.WithCommandEnvironment(t.Context(), withoutDetachedJobEnv(os.Environ()))
	if err != nil {
		t.Fatal(err)
	}
	res, err := util.RunCommandBytes(ctx, session.repoPath, python, util.MaxCommandOutputBytes,
		"-B", filepath.FromSlash(checkpointScript), "--event", "tool", "--json", "--marker")
	raw := append(res.Stdout, res.Stderr...)
	if err != nil {
		t.Fatalf("actual checkpoint evaluator failed: %v (%s)", err, raw)
	}
	line := strings.TrimSpace(string(raw))
	line = strings.TrimPrefix(line, "PRAETOR_CHECKPOINT_RESULT=")
	var result map[string]any
	if err := json.Unmarshal([]byte(line), &result); err != nil {
		t.Fatalf("evaluator did not return marked JSON: %v (%s)", err, raw)
	}
	if result["schema_version"] != float64(1) || result["publication_status"] != "not_due" || result["commit_due"] != true {
		t.Fatalf("unexpected evaluator result: %v", result)
	}
}

// Positive: beside a canonical hook policy, --force keeps a complete vendored checkpoint bundle
// whose scripts differ from the source bundle, so policy and scripts stay one version (BUG-858).
func TestAdoptCheckpointBundle_Positive_VendoredScriptsSurviveForce(t *testing.T) {
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	session.opts.Force = true
	writeCheckpointBundle(t, session.repoPath)
	vendoredScript := "#!/usr/bin/env python3\nprint('vendored')\n"
	vendoredCommon := "class HookError(Exception):\n    pass\n# vendored\n"
	mustWrite(t, filepath.Join(session.repoPath, filepath.FromSlash(checkpointScript)), vendoredScript)
	mustWrite(t, filepath.Join(session.repoPath, filepath.FromSlash(checkpointCommon)), vendoredCommon)
	ready, err := reconcileCheckpointBundle(context.Background(), session, true)
	if err != nil || !ready {
		t.Fatalf("vendored bundle: ready=%v err=%v", ready, err)
	}
	if got := mustRead(t, filepath.Join(session.repoPath, filepath.FromSlash(checkpointScript))); got != vendoredScript {
		t.Fatalf("--force replaced the vendored checkpoint script:\n%s", got)
	}
	if got := mustRead(t, filepath.Join(session.repoPath, filepath.FromSlash(checkpointCommon))); got != vendoredCommon {
		t.Fatalf("--force replaced the vendored common script:\n%s", got)
	}
}

// Negative: on the vendored path, a kept script paired with a missing bundle file is refused
// before any missing file or policy is written, preventing a mismatched checkpoint.py/common.py
// pair (engine-stop-checkpoint-timeout-20261206).
func TestAdoptCheckpointBundle_Negative_VendoredRefusesMissingBesideKept(t *testing.T) {
	cases := []struct {
		name, keptRel, keptText, missingRel string
	}{
		{"edited common without checkpoint", checkpointCommon, "class HookError(Exception):\n    pass\n# lacks listed_worktrees\n", checkpointScript},
		{"edited checkpoint without common", checkpointScript, "#!/usr/bin/env python3\nprint('vendored')\n", checkpointCommon},
		{"prior common without checkpoint", checkpointCommon, firstPriorCheckpointText(t, checkpointCommon), checkpointScript},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session := checkpointSession(t, checkpointSourceFixture(t, true))
			session.opts.Force = true
			keptPath := filepath.Join(session.repoPath, filepath.FromSlash(tc.keptRel))
			mustWrite(t, keptPath, tc.keptText)
			ready, err := reconcileCheckpointBundle(t.Context(), session, true)
			if err == nil || ready || !strings.Contains(err.Error(), tc.keptRel) || !strings.Contains(err.Error(), tc.missingRel) {
				t.Fatalf("ready=%v err=%v, want refusal naming %s and %s", ready, err, tc.keptRel, tc.missingRel)
			}
			if got := mustRead(t, keptPath); got != tc.keptText {
				t.Fatalf("kept file %s was modified:\n%s", tc.keptRel, got)
			}
			for _, absent := range []string{tc.missingRel, checkpointPolicy} {
				if fileExists(filepath.Join(session.repoPath, filepath.FromSlash(absent))) {
					t.Errorf("%s was written beside a kept %s", absent, tc.keptRel)
				}
			}
		})
	}
}

// Boundary: on the vendored path, missing files are still installed when nothing is kept (all
// absent, or remaining files match the verified source), while an unverified symlink refuses
// (engine-stop-checkpoint-timeout-20261206).
func TestAdoptCheckpointBundle_Boundary_VendoredInstallsWhenNothingKeptAndRefusesSymlink(t *testing.T) {
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	for _, rel := range []string{checkpointCommon, checkpointLauncher} {
		mustWrite(t, filepath.Join(session.repoPath, filepath.FromSlash(rel)), checkpointFixtureTexts[rel])
	}
	if ready, err := reconcileCheckpointBundle(t.Context(), session, true); err != nil || !ready {
		t.Fatalf("missing checkpoint.py beside current bundle: ready=%v err=%v", ready, err)
	}
	if got := mustRead(t, filepath.Join(session.repoPath, filepath.FromSlash(checkpointScript))); got != checkpointFixtureTexts[checkpointScript] {
		t.Fatalf("missing checkpoint.py not installed: %q", got)
	}
	linked := checkpointSession(t, checkpointSourceFixture(t, true))
	writeCheckpointBundle(t, linked.repoPath)
	commonPath := filepath.Join(linked.repoPath, filepath.FromSlash(checkpointCommon))
	if err := os.Remove(commonPath); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside.py")
	mustWrite(t, target, checkpointFixtureTexts[checkpointCommon])
	if err := os.Symlink(target, commonPath); err != nil {
		t.Skipf("symlink unsupported on this host: %v", err)
	}
	if ready, err := reconcileCheckpointBundle(t.Context(), linked, true); err == nil || ready {
		t.Fatalf("symlinked vendored common.py accepted: ready=%v err=%v", ready, err)
	}
}

// Boundary: audit does not read the checkpoint bundle, so without a canonical policy too --force
// keeps a drifted script byte for byte. The lifecycle is then unavailable, the generated
// lefthook.yml carries no checkpoint job, and the missing common.py is not installed beside it.
func TestAdopt_Boundary_ForceKeepsDriftedCheckpointScriptLifecycleUnavailable(t *testing.T) {
	repoPath := newTestRepo(t, "drifted-checkpoint")
	drifted := "print('stale')\n"
	mustWrite(t, filepath.Join(repoPath, filepath.FromSlash(checkpointScript)), drifted)
	source := newAdoptLockSource(t)
	writeCheckpointBundle(t, source)
	rep, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: source, Path: repoPath, Force: true})
	if err != nil {
		t.Fatalf("Adopt --force: %v", err)
	}
	assertNoIssues(t, rep)
	if got := mustRead(t, filepath.Join(repoPath, filepath.FromSlash(checkpointScript))); got != drifted {
		t.Fatalf("--force replaced a drifted checkpoint script: %q", got)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "checkpoint lifecycle unavailable: existing "+checkpointScript+" differs") {
		t.Fatalf("lifecycle not reported unavailable: %v", rep.Warnings)
	}
	if fileExists(filepath.Join(repoPath, filepath.FromSlash(checkpointCommon))) {
		t.Error("common.py was installed beside a kept checkpoint.py")
	}
	if got := mustRead(t, filepath.Join(repoPath, lefthookFile)); got != buildLefthookYAMLFor(lefthookShape{languages: lefthookJobLanguages}, false) {
		t.Error("lefthook.yml carries checkpoint jobs while the lifecycle is unavailable")
	}
}

// Boundary: through a full adopt --force, a lefthook.yml reaching the canonical policy only
// through remotes still protects the vendored checkpoint script, not just the configuration.
func TestAdopt_Boundary_ForceKeepsCheckpointScriptBesideRemoteCanonicalPolicy(t *testing.T) {
	repoPath := newTestRepo(t, "remote-canonical-lefthook")
	remote := "remotes:\n  - git_url: https://github.com/cordanaLLM/praetor\n    ref: v1.0.0\n    configs: [.config/lefthook/praetor.yml]\n"
	mustWrite(t, filepath.Join(repoPath, lefthookFile), remote)
	vendored := "#!/usr/bin/env python3\nprint('vendored')\n"
	mustWrite(t, filepath.Join(repoPath, filepath.FromSlash(checkpointScript)), vendored)
	source := newAdoptLockSource(t)
	writeCheckpointBundle(t, source)
	rep, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: source, Path: repoPath, Force: true})
	if err != nil {
		t.Fatalf("Adopt --force: %v", err)
	}
	assertNoIssues(t, rep)
	if got := mustRead(t, filepath.Join(repoPath, lefthookFile)); got != remote {
		t.Fatalf("--force replaced a configuration reaching the canonical policy through remotes:\n%s", got)
	}
	if got := mustRead(t, filepath.Join(repoPath, filepath.FromSlash(checkpointScript))); got != vendored {
		t.Fatalf("--force replaced the vendored checkpoint script:\n%s", got)
	}
}

// detachedJobEnvKeys are the variables a cheap-lane job sets that make the checkpoint defer
// (.config/lefthook/scripts/checkpoint.py _detached_job_deferral); the same set the Python tests
// clear (DETACHED_ENV_KEYS in test_checkpoint.py).
var detachedJobEnvKeys = []string{"PRAETOR_DETACHED_JOB", "GIT_SSH_COMMAND", "GIT_TERMINAL_PROMPT", "GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR"}

// withoutDetachedJobEnv returns env without the detached-job variables, so a test that expects a
// due checkpoint does not see a deferral when the test process itself runs inside such a job.
func withoutDetachedJobEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if !slices.Contains(detachedJobEnvKeys, key) {
			out = append(out, entry)
		}
	}
	return out
}
