// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dogfood_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dogfood"
	"github.com/cordanaLLM/praetor/internal/repairrun"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const statusRouting = "version: 1\ntiers:\n  local:\n    target_tasks: [ci_debugging]\n    models:\n      - id: fixture-model\n" +
	"        family: openai\n        cost_per_m_in: 0\n        cost_per_m_out: 0\ngovernance:\n  exhaustion_threshold_percent: 80\n"

// statusSource is a source repository of one empty commit below root, and that commit.
func statusSource(t *testing.T, root string) (source, commit string) {
	t.Helper()
	ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	source = filepath.Join(root, "source")
	for _, args := range [][]string{{"init", "-q", "--template=", source},
		{"-C", source, "commit", "-q", "--allow-empty", "--no-gpg-sign", "-m", "source"}} {
		if out, err := util.RunGit(ctx, root, args...); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	out, err := util.RunGit(ctx, source, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return source, strings.TrimSpace(out)
}

// statusFile writes data to name below root, readable by the owner alone, and returns its path.
func statusFile(t *testing.T, root, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// statusConfig writes a repair execution configuration whose provider is never reached, and returns it with its state folder.
func statusConfig(t *testing.T) (path, state string) {
	t.Helper()
	root := t.TempDir()
	source, commit := statusSource(t, root)
	policy, err := dogfood.CanonicalRepairPolicy(dogfood.RepairPolicy{RoutingConfig: statusFile(t, root, "routing.yaml",
		[]byte(statusRouting)), Task: "ci_debugging", InputTokens: 1000, OutputTokens: 1000, MaxCost: 1},
		config.AbsentRegisterAuthority())
	if err != nil {
		t.Fatal(err)
	}
	state = filepath.Join(root, "state")
	data, err := json.Marshal(repairrun.Config{Version: 1, SourceRoot: source, SourceSHA: commit, StateDir: state,
		AllowedFiles: []string{"internal/fixture/value.go"}, TestPackages: []string{"./internal/fixture"}, TimeoutSeconds: 300,
		MaxPatchBytes: 4096, RepairPolicy: policy, Provider: repairrun.ProviderConfig{BaseURL: "https://provider.example/v1",
			TokenCommand: filepath.Join(root, "token"), TokenCommandSHA256: strings.Repeat("a", 64), Model: "fixture-model",
			MaxOutputTokens: 1024, MaxInputBytes: 8192}})
	if err != nil {
		t.Fatal(err)
	}
	return statusFile(t, root, "execution.json", data), state
}

// recordStartedAttempt leaves in state what an attempt of the job status names leaves when it is cut off after its start.
func recordStartedAttempt(t *testing.T, state string, status *repairrun.Report) {
	t.Helper()
	attempt := filepath.Join(state, status.ExecutionKey)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(attempt, 0o700); err != nil {
		t.Fatal(err)
	}
	start, err := json.Marshal(map[string]any{"version": 1, "execution_key": status.ExecutionKey, "source_sha": status.SourceSHA,
		"config_sha256": status.ConfigSHA256, "started_at": "2026-12-26T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	statusFile(t, state, "execution.lock", nil)
	statusFile(t, attempt, "started.json", start)
}

// statusRead is what the status reader answers, which must be an answer.
func statusRead(t *testing.T, configPath, reportPath string) *repairrun.Report {
	t.Helper()
	report, err := repairrun.Status(t.Context(), configPath, reportPath)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	return report
}

// requireJob refuses a status that does not read status with job as the state of its one job, that of case-a.
func requireJob(t *testing.T, report *repairrun.Report, status, job string) {
	t.Helper()
	if report.Status != status || len(report.Jobs) != 1 || report.Jobs[0].CaseID != "case-a" || report.Jobs[0].Status != job {
		t.Fatalf("want %s with case-a %s: %+v", status, job, report)
	}
}

// requireUnproven refuses a status that does not name the waived case, and that case alone, as unproven.
func requireUnproven(t *testing.T, report *repairrun.Report) {
	t.Helper()
	if len(report.Unproven) != 1 || report.Unproven[0].CaseID != "public-unread" ||
		!strings.Contains(report.Unproven[0].Reason, "rerun required") {
		t.Errorf("unproven: %+v", report.Unproven)
	}
}

// moveFolder renames from to to.
func moveFolder(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

// The status reader keeps the recorded attempt of a failed case readable when the checkout of a verified, waived case beside it
// is gone, and names that case. An edited entry with the checkout at hand still refuses the report.
func TestRepairStatusReadsAnAttemptBesideAnUnprovenCase(t *testing.T) {
	if err := repairrun.ExecutionSupported(); err != nil {
		t.Skipf("repair execution unavailable on this platform: %v", err)
	}
	reportPath, checkout, reword := dogfood.SaveWaivedSuite(t)
	configPath, state := statusConfig(t)
	first := statusRead(t, configPath, reportPath)
	requireJob(t, first, "ready", "ready")
	recordStartedAttempt(t, state, first)
	before := statusRead(t, configPath, reportPath)
	requireJob(t, before, "consumed", "interrupted")
	if first.Unproven != nil || before.Unproven != nil {
		t.Errorf("with the checkout at hand: %+v %+v", first.Unproven, before.Unproven)
	}
	moveFolder(t, checkout, checkout+".gone")
	after := statusRead(t, configPath, reportPath)
	requireJob(t, after, "consumed", "interrupted")
	requireUnproven(t, after)
	if !slices.Equal(after.Jobs, before.Jobs) {
		t.Errorf("the attempt reads differently: %+v, was %+v", after.Jobs, before.Jobs)
	}
	moveFolder(t, checkout+".gone", checkout)
	reword()
	if report, err := repairrun.Status(t.Context(), configPath, reportPath); err == nil ||
		!strings.Contains(err.Error(), "does not declare") {
		t.Errorf("edited entry: %+v %v", report, err)
	}
}
