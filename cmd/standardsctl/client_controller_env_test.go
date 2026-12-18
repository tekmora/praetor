package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/clientid"
	"github.com/cordanaLLM/praetor/internal/clientsetup"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/workstation"
)

const controllerEnvBefore = "{\n  \"theme\": \"dark\",\n  \"env\": {\n    \"API_TIMEOUT_MS\": \"1200000\"\n  },\n  \"permissions\": {\"allow\": [\"Bash(git status)\"]}\n}\n"

// controllerEnvFixture is a temp host: a home directory below root, a workstation settings
// document declaring checkout (none when empty), and the --manifest that selects no install.
type controllerEnvFixture struct {
	root, home, checkout, settings string
	common                         []string
}

func newControllerEnvFixture(t *testing.T, declare bool) controllerEnvFixture {
	t.Helper()
	clearPermissionEnvironment(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fixture home needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	fixture := controllerEnvFixture{root: root, home: home, checkout: filepath.Join(root, "controller-checkout"),
		settings: filepath.Join(home, ".claude", "settings.json")}
	document := "update:\n  branch: main\n"
	if declare {
		document = "hooks:\n  controller_checkout: " + strconv.Quote(fixture.checkout) + "\n"
	}
	doc := writeFixtureFile(t, root, "workstation.yaml", document)
	fixture.common = []string{"--workstation-config", doc, "--manifest", filepath.Join(root, "missing-install.json"), "--home", home}
	return fixture
}

func (f controllerEnvFixture) run(t *testing.T, action string, extra ...string) (controllerEnvReport, error) {
	t.Helper()
	args := append([]string{"controller-env", action}, f.common...)
	out, err := captureStdout(t, func() error { return runClients(append(args, extra...)) })
	var report controllerEnvReport
	if out != "" {
		if jsonErr := json.Unmarshal([]byte(out), &report); jsonErr != nil {
			t.Fatalf("controller-env %s must print one JSON report: %v\n%s", action, jsonErr, out)
		}
	}
	return report, err
}

func controllerEnvRowFor(t *testing.T, report controllerEnvReport, client clientid.ID) controllerEnvRow {
	t.Helper()
	for _, row := range report.Clients {
		if row.Client == string(client) {
			return row
		}
	}
	t.Fatalf("report lists no %s row: %+v", client, report)
	return controllerEnvRow{}
}

// assertEveryClientListed fails unless the report carries one row per known client, with the
// finding and source of every unsupported one.
func assertEveryClientListed(t *testing.T, report controllerEnvReport) {
	t.Helper()
	if len(report.Clients) != len(clientid.Known()) {
		t.Fatalf("report lists %d clients, want one per known client (%d): %+v", len(report.Clients), len(clientid.Known()), report.Clients)
	}
	for _, id := range clientid.Known() {
		row := controllerEnvRowFor(t, report, id)
		support, _ := clientsetup.ControllerEnvSupportFor(id)
		if !support.Supported && (row.Status != controllerEnvUnsupported || row.Detail != support.Detail || row.Source == "") {
			t.Errorf("%s: row = %+v, want an unsupported row with its finding and source", id, row)
		}
	}
}

func TestClientControllerEnv_Positive_PlanApplyVerify(t *testing.T) {
	fixture := newControllerEnvFixture(t, true)
	writeFixtureFile(t, fixture.home, ".claude/settings.json", controllerEnvBefore)
	candidate := fixture.assertPlan(t)
	fixture.assertApply(t, candidate)
	fixture.assertReplayAndVerify(t)
}

// assertPlan plans into a new directory, checks that the settings file is untouched and the
// candidate keeps every foreign key, and returns the candidate.
func (f controllerEnvFixture) assertPlan(t *testing.T) string {
	t.Helper()
	planDir := filepath.Join(f.root, "plan")
	report, err := f.run(t, "plan", "--out", planDir)
	if err != nil || report.Status != controllerEnvPlanned || report.Variable != config.ControllerCheckoutEnv {
		t.Fatalf("plan = %+v, %v", report, err)
	}
	assertEveryClientListed(t, report)
	if got := readFixtureFile(t, f.home, ".claude/settings.json"); got != controllerEnvBefore {
		t.Fatalf("planning changed the settings file: %s", got)
	}
	candidate := readFixtureFile(t, planDir, "claude/claude-settings.json")
	for _, want := range []string{`"` + config.ControllerCheckoutEnv + `"`, `"theme": "dark"`, `"API_TIMEOUT_MS": "1200000"`, `"allow": ["Bash(git status)"]`} {
		if !strings.Contains(candidate, want) {
			t.Errorf("candidate lacks %s: %s", want, candidate)
		}
	}
	return candidate
}

// assertApply applies into a new directory and checks the planned bytes and the exact backup.
func (f controllerEnvFixture) assertApply(t *testing.T, candidate string) {
	t.Helper()
	applyDir := filepath.Join(f.root, "apply")
	report, err := f.run(t, "apply", "--out", applyDir)
	if err != nil || report.Status != controllerEnvConfigured || controllerEnvRowFor(t, report, clientsetup.Claude).Status != controllerEnvConfigured {
		t.Fatalf("apply = %+v, %v", report, err)
	}
	if applied := readFixtureFile(t, f.home, ".claude/settings.json"); applied != candidate {
		t.Fatalf("apply did not publish the planned bytes:\n%s", applied)
	}
	if readFixtureFile(t, applyDir, "claude/config.before") != controllerEnvBefore {
		t.Fatal("the backup is not the exact prior file")
	}
}

// assertReplayAndVerify checks that a second apply changes nothing and leaves no backup, and
// that verify then reports the settings configured.
func (f controllerEnvFixture) assertReplayAndVerify(t *testing.T) {
	t.Helper()
	applied := readFixtureFile(t, f.home, ".claude/settings.json")
	replayDir := filepath.Join(f.root, "replay")
	report, err := f.run(t, "apply", "--out", replayDir)
	if err != nil || controllerEnvRowFor(t, report, clientsetup.Claude).Status != controllerEnvUnchanged {
		t.Fatalf("second apply = %+v, %v", report, err)
	}
	if readFixtureFile(t, f.home, ".claude/settings.json") != applied {
		t.Fatal("second apply changed the settings file: not byte-identical")
	}
	if _, statErr := os.Stat(replayDir); statErr == nil {
		t.Error("an apply that changed nothing left a backup directory")
	}
	report, err = f.run(t, "verify")
	if err != nil || report.Status != controllerEnvConfigured {
		t.Fatalf("verify = %+v, %v", report, err)
	}
}

func TestClientControllerEnv_Negative_DriftAndBadInput(t *testing.T) {
	fixture := newControllerEnvFixture(t, true)
	writeFixtureFile(t, fixture.home, ".claude/settings.json", controllerEnvBefore)
	report, err := fixture.run(t, "verify")
	if err == nil || report.Status != controllerEnvDrifted || controllerEnvRowFor(t, report, clientsetup.Claude).Status != controllerEnvDrifted {
		t.Fatalf("verify over a file without the variable = %+v, %v; want drift and an error", report, err)
	}
	if got := readFixtureFile(t, fixture.home, ".claude/settings.json"); got != controllerEnvBefore {
		t.Fatalf("verify changed the settings file: %s", got)
	}
	for name, args := range map[string][]string{
		"plan without --out":      {"controller-env", "plan"},
		"verify with --out":       {"controller-env", "verify", "--out", filepath.Join(fixture.root, "x")},
		"unknown action":          {"controller-env", "rewrite"},
		"positional argument":     {"controller-env", "verify", "extra"},
		"missing action":          {"controller-env"},
		"apply without --out":     {"controller-env", "apply"},
		"bare clients subcommand": {"controller-env-typo"},
	} {
		args = append(args, fixture.common...)
		if err := runClients(args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestClientControllerEnv_Negative_MalformedSettingsFailClosed(t *testing.T) {
	fixture := newControllerEnvFixture(t, true)
	jsonc := "{\n  // note\n  \"env\": {}\n}\n"
	writeFixtureFile(t, fixture.home, ".claude/settings.json", jsonc)
	outDir := filepath.Join(fixture.root, "apply")
	report, err := fixture.run(t, "apply", "--out", outDir)
	if err == nil || report.Status != controllerEnvFailed || controllerEnvRowFor(t, report, clientsetup.Claude).Status != controllerEnvFailed {
		t.Fatalf("apply over JSONC = %+v, %v; want a failed row and an error", report, err)
	}
	if got := readFixtureFile(t, fixture.home, ".claude/settings.json"); got != jsonc {
		t.Fatalf("a refused merge changed the settings file: %s", got)
	}
}

func TestClientControllerEnv_Negative_UnsupportedClientsAreListedNotWritten(t *testing.T) {
	fixture := newControllerEnvFixture(t, true)
	report, err := fixture.run(t, "apply", "--out", filepath.Join(fixture.root, "apply"))
	if err != nil {
		t.Fatal(err)
	}
	assertEveryClientListed(t, report)
	for _, id := range [...]clientid.ID{clientid.Codex, clientid.Gemini, clientid.AGY, clientid.OpenCodeV1, clientid.ClaudeLocal} {
		if row := controllerEnvRowFor(t, report, id); row.Status != controllerEnvUnsupported || row.Target != "" {
			t.Errorf("%s: row = %+v, want unsupported without a target", id, row)
		}
	}
	entries, err := os.ReadDir(fixture.home)
	if err != nil || len(entries) != 1 || entries[0].Name() != ".claude" {
		t.Fatalf("home holds %v (%v); only the claude settings root may appear", entries, err)
	}
	if got := readFixtureFile(t, fixture.home, ".claude/settings.json"); !strings.Contains(got, config.ControllerCheckoutEnv) {
		t.Fatalf("a new settings file lacks the variable: %s", got)
	}
}

func TestClientControllerEnv_Boundary_UndeclaredAndEmptyFile(t *testing.T) {
	undeclared := newControllerEnvFixture(t, false)
	report, err := undeclared.run(t, "apply", "--out", filepath.Join(undeclared.root, "apply"))
	if err != nil || report.Status != controllerEnvUndeclared || len(report.Clients) != 0 {
		t.Fatalf("undeclared apply = %+v, %v", report, err)
	}
	if entries, readErr := os.ReadDir(undeclared.home); readErr != nil || len(entries) != 0 {
		t.Fatalf("an undeclared checkout wrote to home: %v (%v)", entries, readErr)
	}
	empty := newControllerEnvFixture(t, true)
	writeFixtureFile(t, empty.home, ".claude/settings.json", "")
	report, err = empty.run(t, "apply", "--out", filepath.Join(empty.root, "apply"))
	if err != nil || controllerEnvRowFor(t, report, clientsetup.Claude).Status != controllerEnvConfigured {
		t.Fatalf("empty settings file = %+v, %v", report, err)
	}
}

// TestWorkstationRefresh_Positive_ReconcilesControllerEnvironment verifies the refresh path
// renders the declared checkout even when nothing is stale, keeps foreign keys, backs the old
// file up below the manifest directory, and a second run changes nothing.
func TestWorkstationRefresh_Positive_ReconcilesControllerEnvironment(t *testing.T) {
	dir, head, manifestPath := refreshFixture(t)
	writeManifestAt(t, manifestPath, head)
	fixture := newControllerEnvFixture(t, true)
	writeFixtureFile(t, fixture.home, ".claude/settings.json", controllerEnvBefore)
	first := fixture.refresh(t, dir)
	if first.Refreshed || first.ControllerEnv == nil || controllerEnvRowFor(t, *first.ControllerEnv, clientsetup.Claude).Status != controllerEnvConfigured {
		t.Fatalf("first refresh = %+v", first)
	}
	assertEveryClientListed(t, *first.ControllerEnv)
	settings := readFixtureFile(t, fixture.home, ".claude/settings.json")
	if !strings.Contains(settings, config.ControllerCheckoutEnv) || !strings.Contains(settings, `"theme": "dark"`) {
		t.Fatalf("settings after refresh: %s", settings)
	}
	assertControllerEnvBackups(t, manifestPath, 1)
	second := fixture.refresh(t, dir)
	if controllerEnvRowFor(t, *second.ControllerEnv, clientsetup.Claude).Status != controllerEnvUnchanged ||
		readFixtureFile(t, fixture.home, ".claude/settings.json") != settings {
		t.Fatalf("second refresh = %+v; want unchanged and byte-identical settings", second)
	}
	assertControllerEnvBackups(t, manifestPath, 1)
}

// refresh runs `workstation install --if-stale` for the checkout dir against the fixture host.
func (f controllerEnvFixture) refresh(t *testing.T, dir string) workstationRefreshReport {
	t.Helper()
	out, err := captureStdout(t, func() error {
		return runWorkstationInstall(context.Background(), []string{"--if-stale", "--source", dir,
			"--workstation-config", f.common[1], "--home", f.home})
	})
	if err != nil {
		t.Fatalf("refresh: %v\n%s", err, out)
	}
	var report workstationRefreshReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("refresh must print one JSON report: %v\n%s", err, out)
	}
	return report
}

// assertControllerEnvBackups fails unless exactly want settings backups exist below the
// manifest directory.
func assertControllerEnvBackups(t *testing.T, manifestPath string, want int) {
	t.Helper()
	backups, err := filepath.Glob(filepath.Join(filepath.Dir(manifestPath), "controller-env", "*", "claude", "config.before"))
	if err != nil || len(backups) != want {
		t.Fatalf("backups = %v (%v), want %d below the manifest directory", backups, err, want)
	}
}

// TestWorkstationRefresh_Negative_ForeignCheckoutAndFailureStayLoud verifies that a source
// that is not the engine's checkout never touches the clients, and that a failed projection
// prints its rows and returns the error.
func TestWorkstationRefresh_Negative_ForeignCheckoutAndFailureStayLoud(t *testing.T) {
	dir, head, manifestPath := refreshFixture(t)
	writeManifestAt(t, manifestPath, head)
	fixture := newControllerEnvFixture(t, true)
	args := func(source string) []string {
		return []string{"--if-stale", "--source", source, "--workstation-config", fixture.common[1], "--home", fixture.home}
	}
	if _, err := captureStdout(t, func() error { return runWorkstationInstall(context.Background(), args(t.TempDir())) }); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(fixture.home); err != nil || len(entries) != 0 {
		t.Fatalf("a foreign checkout reached the clients: %v (%v)", entries, err)
	}
	writeFixtureFile(t, fixture.home, ".claude/settings.json", "{\n  // comment\n}\n")
	out, err := captureStdout(t, func() error { return runWorkstationInstall(context.Background(), args(dir)) })
	if err == nil || !strings.Contains(out, `"controller_env"`) || !strings.Contains(out, controllerEnvFailed) {
		t.Fatalf("a failed projection must print its rows and return the error: %v\n%s", err, out)
	}
}

// TestReportWorkstationInstall_Positive_AppendsControllerEnvironment verifies the install
// path appends the step to the install result and leaves the result untouched when nothing is
// declared.
func TestReportWorkstationInstall_Positive_AppendsControllerEnvironment(t *testing.T) {
	declared := newControllerEnvFixture(t, true)
	result := workstation.Result{ManifestPath: filepath.Join(declared.root, "config", "install.json"),
		Manifest: config.InstallManifest{Version: config.InstallManifestVersion}}
	flags := operatorSettingsFlags{workstation: declared.common[1]}
	out, err := captureStdout(t, func() error {
		return reportWorkstationInstall(context.Background(), result, flags, declared.home)
	})
	var report workstationInstallReport
	if err != nil || json.Unmarshal([]byte(out), &report) != nil || report.ControllerEnv == nil || report.ManifestPath != result.ManifestPath {
		t.Fatalf("declared install report = %v\n%s", err, out)
	}
	if !strings.Contains(readFixtureFile(t, declared.home, ".claude/settings.json"), config.ControllerCheckoutEnv) {
		t.Error("the install did not render the variable")
	}
	quiet := newControllerEnvFixture(t, false)
	out, err = captureStdout(t, func() error {
		return reportWorkstationInstall(context.Background(), result, operatorSettingsFlags{workstation: quiet.common[1]}, quiet.home)
	})
	if err != nil || strings.Contains(out, "controller_env") {
		t.Fatalf("undeclared install report = %v\n%s", err, out)
	}
	if entries, readErr := os.ReadDir(quiet.home); readErr != nil || len(entries) != 0 {
		t.Fatalf("an undeclared checkout wrote to home: %v (%v)", entries, readErr)
	}
}

// TestLazyControllerEnvOut_Boundary covers the lazy backup directory: nothing exists until the
// first client asks, a second ask reuses it, and an existing directory is refused.
func TestLazyControllerEnvOut_Boundary(t *testing.T) {
	base := filepath.Join(t.TempDir(), "parent", "stamp")
	out := lazyControllerEnvOut(t.Context(), base, true)
	if _, err := os.Stat(base); err == nil {
		t.Fatal("the directory exists before the first client asked")
	}
	first, err := out(clientsetup.Claude)
	if err != nil || first != filepath.Join(base, "claude") {
		t.Fatalf("first = %q, %v", first, err)
	}
	if second, err := out(clientsetup.Codex); err != nil || second != filepath.Join(base, "codex") {
		t.Fatalf("second = %q, %v", second, err)
	}
	if _, err := lazyControllerEnvOut(t.Context(), base, true)(clientsetup.Claude); err == nil {
		t.Error("an existing backup directory was reused")
	}
	if _, err := lazyControllerEnvOut(t.Context(), filepath.Join(t.TempDir(), "absent", "stamp"), false)(clientsetup.Claude); err == nil {
		t.Error("a missing parent was created without parents")
	}
}
