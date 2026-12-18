package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/clientid"
	"github.com/cordanaLLM/praetor/internal/clientsetup"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/internal/workstation"
)

// overlapRefusal is the text of the one overlap refusal every client publication shares
// (separatedClientPublicationPaths).
const overlapRefusal = "must not contain each other"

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
	settings := filepath.Join(t.TempDir(), "settings.json")
	first, err := out(clientsetup.Claude, settings)
	if err != nil || first != filepath.Join(base, "claude") {
		t.Fatalf("first = %q, %v", first, err)
	}
	if second, err := out(clientsetup.Codex, settings); err != nil || second != filepath.Join(base, "codex") {
		t.Fatalf("second = %q, %v", second, err)
	}
	if _, err := lazyControllerEnvOut(t.Context(), base, true)(clientsetup.Claude, settings); err == nil {
		t.Error("an existing backup directory was reused")
	}
	if _, err := lazyControllerEnvOut(t.Context(), filepath.Join(t.TempDir(), "absent", "stamp"), false)(clientsetup.Claude, settings); err == nil {
		t.Error("a missing parent was created without parents")
	}
}

// TestLazyControllerEnvOut_Negative_OverlapIsRefusedBeforeCreation verifies that a base that
// is, holds or lies inside a client's settings file is refused on the ask, with parents or not,
// and that nothing was created: the home below which the settings would live stays absent.
func TestLazyControllerEnvOut_Negative_OverlapIsRefusedBeforeCreation(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	settings := filepath.Join(home, ".claude", "settings.json")
	for name, base := range map[string]string{
		"the settings file":       settings,
		"below the settings file": filepath.Join(settings, "plan"),
		"the settings folder":     filepath.Dir(settings),
		"the home of the folder":  home,
	} {
		for _, parents := range [...]bool{false, true} {
			if _, err := lazyControllerEnvOut(t.Context(), base, parents)(clientsetup.Claude, settings); err == nil || !strings.Contains(err.Error(), overlapRefusal) {
				t.Errorf("%s (parents %v): err = %v; want the overlap refusal", name, parents, err)
			}
		}
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("a refused overlap created %v (%v)", entries, err)
	}
}

// TestLazyControllerEnvOut_Negative_CaseVariantLeafIsRefusedBeforeCreation verifies that a base
// that spells the absent settings file in another letter case, or lies below that spelling, is
// refused on the ask, with parents or not, and that nothing was created in the settings folder:
// where the file system folds case (Windows, the default macOS volume) the folder created there
// would be the settings path itself, and a spelling compare of the two paths cannot tell.
func TestLazyControllerEnvOut_Negative_CaseVariantLeafIsRefusedBeforeCreation(t *testing.T) {
	claude := filepath.Join(t.TempDir(), "home", ".claude")
	if err := os.MkdirAll(claude, util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(claude, "settings.json")
	for name, base := range map[string]string{
		"upper-case leaf":         filepath.Join(claude, "SETTINGS.JSON"),
		"mixed-case leaf":         filepath.Join(claude, "Settings.json"),
		"below a mixed-case leaf": filepath.Join(claude, "Settings.json", "plan"),
	} {
		for _, parents := range [...]bool{false, true} {
			if _, err := lazyControllerEnvOut(t.Context(), base, parents)(clientsetup.Claude, settings); err == nil || !strings.Contains(err.Error(), overlapRefusal) {
				t.Errorf("%s (parents %v): err = %v; want the overlap refusal", name, parents, err)
			}
		}
	}
	if entries, err := os.ReadDir(claude); err != nil || len(entries) != 0 {
		t.Fatalf("a refused case variant created %v (%v)", entries, err)
	}
}

// assertNothingCreated fails unless the fixture's settings file is still absent and the
// settings folder (made by the test, empty) still holds nothing: a refused run left no folder
// at the settings path and no plan or backup beside it.
func (f controllerEnvFixture) assertNothingCreated(t *testing.T, label string) {
	t.Helper()
	if _, err := os.Lstat(f.settings); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s: the settings path exists after a refused run: %v", label, err)
	}
	if entries, err := os.ReadDir(filepath.Dir(f.settings)); err != nil || len(entries) != 0 {
		t.Errorf("%s: the settings folder holds %v (%v)", label, entries, err)
	}
}

// TestClientControllerEnv_Negative_OutOverlappingSettingsIsRefusedBeforeCreation verifies that
// --out naming the settings file, a path below it, the settings folder or the home that holds
// it is refused for plan and apply, with the overlap in the row, while the settings folder
// exists and the settings file does not: nothing is created, least of all a folder at the
// settings path that a plan would then fill and report as success.
func TestClientControllerEnv_Negative_OutOverlappingSettingsIsRefusedBeforeCreation(t *testing.T) {
	for name, out := range map[string]func(controllerEnvFixture) string{
		"the settings file":       func(f controllerEnvFixture) string { return f.settings },
		"below the settings file": func(f controllerEnvFixture) string { return filepath.Join(f.settings, "plan") },
		"the settings folder":     func(f controllerEnvFixture) string { return filepath.Dir(f.settings) },
		"the home":                func(f controllerEnvFixture) string { return f.home },
	} {
		for _, action := range [...]string{controllerEnvPlan, controllerEnvApply} {
			fixture := newControllerEnvFixture(t, true)
			if err := os.Mkdir(filepath.Dir(fixture.settings), util.SecureDirPerm); err != nil {
				t.Fatal(err)
			}
			label := action + " --out " + name
			report, err := fixture.run(t, action, "--out", out(fixture))
			row := controllerEnvRowFor(t, report, clientsetup.Claude)
			if err == nil || report.Status != controllerEnvFailed || row.Status != controllerEnvFailed || !strings.Contains(row.Detail, overlapRefusal) {
				t.Errorf("%s: report = %+v, err = %v; want a failed row naming the overlap", label, report, err)
			}
			fixture.assertNothingCreated(t, label)
		}
	}
}

// TestClientControllerEnv_Negative_OutCaseVariantOfSettingsIsRefusedBeforeCreation verifies that
// --out naming the absent settings file in another letter case is refused for plan and apply,
// with the overlap in the row, and that nothing is created in the settings folder.
func TestClientControllerEnv_Negative_OutCaseVariantOfSettingsIsRefusedBeforeCreation(t *testing.T) {
	for _, action := range [...]string{controllerEnvPlan, controllerEnvApply} {
		fixture := newControllerEnvFixture(t, true)
		if err := os.Mkdir(filepath.Dir(fixture.settings), util.SecureDirPerm); err != nil {
			t.Fatal(err)
		}
		label := action + " --out SETTINGS.JSON"
		report, err := fixture.run(t, action, "--out", filepath.Join(filepath.Dir(fixture.settings), "SETTINGS.JSON"))
		row := controllerEnvRowFor(t, report, clientsetup.Claude)
		if err == nil || report.Status != controllerEnvFailed || row.Status != controllerEnvFailed || !strings.Contains(row.Detail, overlapRefusal) {
			t.Errorf("%s: report = %+v, err = %v; want a failed row naming the overlap", label, report, err)
		}
		fixture.assertNothingCreated(t, label)
	}
}

// TestClientControllerEnv_Negative_OutThroughSymlinkAliasIsRefused verifies that the overlap is
// judged on resolved locations: --out spelled through a symlink to the home resolves to the
// settings file and is refused before anything is created.
func TestClientControllerEnv_Negative_OutThroughSymlinkAliasIsRefused(t *testing.T) {
	fixture := newControllerEnvFixture(t, true)
	if err := os.Mkdir(filepath.Dir(fixture.settings), util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(fixture.root, "home-alias")
	if err := os.Symlink(fixture.home, alias); err != nil {
		t.Skipf("symlinks unavailable on this leg: %v", err)
	}
	out := filepath.Join(alias, ".claude", "settings.json")
	report, err := fixture.run(t, "plan", "--out", out)
	if row := controllerEnvRowFor(t, report, clientsetup.Claude); err == nil || row.Status != controllerEnvFailed || !strings.Contains(row.Detail, overlapRefusal) {
		t.Errorf("plan --out through an alias: report = %+v, err = %v; want a failed row naming the overlap", report, err)
	}
	fixture.assertNothingCreated(t, "alias")
}

// TestClientControllerEnv_Positive_OutBesideSettingsFileStaysValid verifies that a separate new
// directory is still valid when it lies inside the settings folder next to the settings file:
// the plan is written there and the settings file keeps its bytes.
func TestClientControllerEnv_Positive_OutBesideSettingsFileStaysValid(t *testing.T) {
	fixture := newControllerEnvFixture(t, true)
	writeFixtureFile(t, fixture.home, ".claude/settings.json", controllerEnvBefore)
	out := filepath.Join(filepath.Dir(fixture.settings), "plan-out")
	report, err := fixture.run(t, "plan", "--out", out)
	if err != nil || report.Status != controllerEnvPlanned {
		t.Fatalf("plan --out beside the settings file = %+v, %v", report, err)
	}
	if got := readFixtureFile(t, fixture.home, ".claude/settings.json"); got != controllerEnvBefore {
		t.Errorf("planning changed the settings file: %s", got)
	}
	if candidate := readFixtureFile(t, out, "claude/claude-settings.json"); !strings.Contains(candidate, config.ControllerCheckoutEnv) {
		t.Errorf("the plan lacks the variable: %s", candidate)
	}
}

// symlinkSettings makes the fixture's claude settings a symlink to a real copy of
// controllerEnvBefore below the fixture root: the settings file itself, or with folder the
// folder that holds it. It returns the real file and skips the test where symlinks are
// unavailable.
func (f controllerEnvFixture) symlinkSettings(t *testing.T, folder bool) string {
	t.Helper()
	realFile := writeFixtureFile(t, f.root, "real-claude/settings.json", controllerEnvBefore)
	link, target := f.settings, realFile
	if folder {
		link, target = filepath.Dir(f.settings), filepath.Dir(realFile)
	} else if err := os.MkdirAll(filepath.Dir(link), util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable on this leg: %v", err)
	}
	return realFile
}

// assertSymlinkLeftAlone fails unless the real settings file kept its bytes and the fixture's
// settings path (the file or its folder) is still a symlink.
func (f controllerEnvFixture) assertSymlinkLeftAlone(t *testing.T, label, realFile string, folder bool) {
	t.Helper()
	link := f.settings
	if folder {
		link = filepath.Dir(f.settings)
	}
	if got, err := os.ReadFile(realFile); err != nil || string(got) != controllerEnvBefore {
		t.Errorf("%s: the file behind the symlink changed: %q (%v)", label, got, err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("%s: the symlink was replaced: %v (%v)", label, info, err)
	}
}

// assertRefusalRow fails unless row states the symlink refusal with the manual step of its
// case: the variable and the declared checkout, and for a symlinked folder the step that keeps
// settings.json, not the one that replaces the link with a file.
func (f controllerEnvFixture) assertRefusalRow(t *testing.T, label string, row controllerEnvRow, folder bool) {
	t.Helper()
	wants := []string{"symlink", "by hand", config.ControllerCheckoutEnv + "=" + f.checkout, replaceFileLink}
	unwanted := replaceFolderLink
	if folder {
		wants, unwanted = []string{"symlink", "by hand", config.ControllerCheckoutEnv + "=" + f.checkout, replaceFolderLink, "settings.json inside the folder it points to"}, replaceFileLink
	}
	for _, want := range wants {
		if !strings.Contains(row.Detail, want) {
			t.Errorf("%s: row detail %q lacks %q", label, row.Detail, want)
		}
	}
	if strings.Contains(row.Detail, unwanted) {
		t.Errorf("%s: row detail %q names the other case's step %q", label, row.Detail, unwanted)
	}
}

// guideSymlinkProblems lists what the controller-checkout guide text gets wrong about the manual
// step of a symlinked settings file or folder: it must give the engine's own step for each case
// (replaceFileLink, replaceFolderLink), so a reader whose ~/.claude is the symlink is not told
// to replace it with a regular file. Backticks around code spans are ignored.
func guideSymlinkProblems(guide string) []string {
	flat := strings.ReplaceAll(strings.Join(strings.Fields(guide), " "), "`", "")
	var problems []string
	for _, want := range [...]string{replaceFileLink, replaceFolderLink, "settings.json inside the folder the symlink points to"} {
		if !strings.Contains(flat, want) {
			problems = append(problems, "does not say "+strconv.Quote(want))
		}
	}
	return problems
}

// TestControllerEnv_Boundary_GuideGivesTheSymlinkStepPerCase keeps the reference bullet of the
// controller-checkout guide in line with the refusal text of the code: one step for a symlinked
// settings file, another for a symlinked folder.
func TestControllerEnv_Boundary_GuideGivesTheSymlinkStepPerCase(t *testing.T) {
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "controller-checkout.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range guideSymlinkProblems(string(guide)) {
		t.Errorf("controller-checkout.md: the reference bullet %s", problem)
	}
}

// TestControllerEnv_Negative_GuideSymlinkCheckCatchesTheOneStepWording plants the bullet as it
// read before: one step for both cases, replacing the symlink with a regular file. Every needle
// is reported, and the code gives the file step for a file link and the folder step for a
// folder link.
func TestControllerEnv_Negative_GuideSymlinkCheckCatchesTheOneStepWording(t *testing.T) {
	old := "with the manual step (set the variable in the `env` member of the file the symlink points to, or replace the symlink with a regular file) in the row's `detail`"
	if problems := guideSymlinkProblems(old); len(problems) != 3 {
		t.Errorf("the one-step wording gave %v, want all three facts reported", problems)
	}
	target := filepath.Join("home", ".claude", "settings.json")
	if got := symlinkRecovery(target, target, "/c"); !strings.Contains(got, replaceFileLink) || strings.Contains(got, replaceFolderLink) {
		t.Errorf("a symlinked file gets %q, want the file step only", got)
	}
	if got := symlinkRecovery(target, filepath.Dir(target), "/c"); !strings.Contains(got, replaceFolderLink) || strings.Contains(got, replaceFileLink) {
		t.Errorf("a symlinked folder gets %q, want the folder step only", got)
	}
}

// TestClientControllerEnv_Negative_SymlinkedSettingsStayRefused verifies that a settings file
// or folder that is a symlink is never written through by `clients controller-env`: apply and
// verify fail with a non-zero exit, the row states the manual step, and neither the file behind
// the symlink nor the symlink changes.
func TestClientControllerEnv_Negative_SymlinkedSettingsStayRefused(t *testing.T) {
	for name, folder := range map[string]bool{"settings file symlink": false, "settings folder symlink": true} {
		fixture := newControllerEnvFixture(t, true)
		realFile := fixture.symlinkSettings(t, folder)
		outDir := filepath.Join(fixture.root, "apply")
		report, err := fixture.run(t, "apply", "--out", outDir)
		row := controllerEnvRowFor(t, report, clientsetup.Claude)
		if err == nil || report.Status != controllerEnvFailed || row.Status != controllerEnvFailed {
			t.Errorf("%s: apply = %+v, %v; want a failed row and an error", name, report, err)
		}
		fixture.assertRefusalRow(t, name, row, folder)
		if _, statErr := os.Stat(outDir); statErr == nil {
			t.Errorf("%s: a refused apply left a backup directory", name)
		}
		if _, verifyErr := fixture.run(t, "verify"); verifyErr == nil {
			t.Errorf("%s: verify over a symlinked settings path exited zero", name)
		}
		fixture.assertSymlinkLeftAlone(t, name, realFile, folder)
	}
}

// TestWorkstationInstall_Negative_SymlinkedSettingsAreStatedNotFailed verifies that a workstation
// install and a refresh list a symlinked settings file or folder as a refused row with the
// manual step, write nothing, and keep the exit code of the install.
func TestWorkstationInstall_Negative_SymlinkedSettingsAreStatedNotFailed(t *testing.T) {
	for name, folder := range map[string]bool{"settings file symlink": false, "settings folder symlink": true} {
		fixture := newControllerEnvFixture(t, true)
		realFile := fixture.symlinkSettings(t, folder)
		result := workstation.Result{ManifestPath: filepath.Join(fixture.root, "config", "install.json"),
			Manifest: config.InstallManifest{Version: config.InstallManifestVersion}}
		out, err := captureStdout(t, func() error {
			return reportWorkstationInstall(context.Background(), result, operatorSettingsFlags{workstation: fixture.common[1]}, fixture.home)
		})
		var report workstationInstallReport
		if err != nil || json.Unmarshal([]byte(out), &report) != nil || report.ControllerEnv == nil {
			t.Fatalf("%s: install report = %v\n%s; want the install's exit code kept", name, err, out)
		}
		row := controllerEnvRowFor(t, *report.ControllerEnv, clientsetup.Claude)
		if report.ControllerEnv.Status != controllerEnvRefused || row.Status != controllerEnvRefused {
			t.Errorf("%s: controller_env = %+v, want a refused report and row", name, report.ControllerEnv)
		}
		fixture.assertRefusalRow(t, name, row, folder)
		assertControllerEnvBackups(t, result.ManifestPath, 0)
		fixture.assertSymlinkLeftAlone(t, name, realFile, folder)
	}
	dir, head, manifestPath := refreshFixture(t)
	writeManifestAt(t, manifestPath, head)
	fixture := newControllerEnvFixture(t, true)
	realFile := fixture.symlinkSettings(t, true)
	refreshed := fixture.refresh(t, dir)
	if refreshed.ControllerEnv == nil || controllerEnvRowFor(t, *refreshed.ControllerEnv, clientsetup.Claude).Status != controllerEnvRefused {
		t.Fatalf("refresh = %+v, want a refused claude row and the refresh's exit code kept", refreshed)
	}
	fixture.assertSymlinkLeftAlone(t, "refresh", realFile, true)
}

// notTextSettings is a settings file the read contract refuses without a symlink: invalid UTF-8.
const notTextSettings = "{\"env\": {}}\n\xff\xfe"

// notTextDetail is the whole read error a failed row carries for notTextSettings, and the text
// the controller-checkout guide quotes for it.
const notTextDetail = "observe settings: source must be UTF-8 text without NUL bytes"

// notTextRowProblems lists what is wrong with row as the row of a settings file that is not
// UTF-8 text: not failed, a detail that is not the whole read error (a symlink's manual step, or
// a longer text that merely contains a part of it), or a leftover "by hand" step.
func notTextRowProblems(row controllerEnvRow) []string {
	var problems []string
	if row.Status != controllerEnvFailed {
		problems = append(problems, "status "+strconv.Quote(row.Status)+", want failed")
	}
	if row.Detail != notTextDetail {
		problems = append(problems, "detail "+strconv.Quote(row.Detail)+", want exactly "+strconv.Quote(notTextDetail))
	}
	if strings.Contains(row.Detail, "by hand") {
		problems = append(problems, "detail states a manual step")
	}
	return problems
}

// assertNotTextRowFailed fails unless row is a failed row that carries exactly the read error,
// not the symlink refusal's manual step, and the settings file kept its bytes.
func (f controllerEnvFixture) assertNotTextRowFailed(t *testing.T, label string, row controllerEnvRow) {
	t.Helper()
	if problems := notTextRowProblems(row); len(problems) > 0 {
		t.Errorf("%s: row = %+v: %s", label, row, strings.Join(problems, "; "))
	}
	if got := readFixtureFile(t, f.home, ".claude/settings.json"); got != notTextSettings {
		t.Errorf("%s: the settings file changed: %q", label, got)
	}
}

// TestControllerEnv_Negative_NotTextRowCheckComparesTheWholeDetail plants rows the former
// substring check let through: a detail that only contains "UTF-8 text", and the symlink
// refusal's manual step. Each is a problem; the real row is none.
func TestControllerEnv_Negative_NotTextRowCheckComparesTheWholeDetail(t *testing.T) {
	for name, row := range map[string]controllerEnvRow{
		"substring only":     {Status: controllerEnvFailed, Detail: "settings are UTF-8 text but were refused for another reason"},
		"prefixed read text": {Status: controllerEnvFailed, Detail: "claude: " + notTextDetail},
		"symlink refusal":    {Status: controllerEnvFailed, Detail: "is a symlink: set the variable by hand; UTF-8 text"},
		"refused status":     {Status: controllerEnvRefused, Detail: notTextDetail},
	} {
		if problems := notTextRowProblems(row); len(problems) == 0 {
			t.Errorf("%s: %+v passed the non-text row check", name, row)
		}
	}
	if problems := notTextRowProblems(controllerEnvRow{Status: controllerEnvFailed, Detail: notTextDetail}); len(problems) != 0 {
		t.Errorf("the real non-text row is a problem: %v", problems)
	}
}

// guideQuoteProblems lists what the controller-checkout guide text gets wrong about the read
// error of a settings file that is not UTF-8 text: it must quote the detail a failed row carries
// in code, with the words that tell that case from a symlink refusal kept apart.
func guideQuoteProblems(guide, detail string) []string {
	flat := strings.Join(strings.Fields(guide), " ")
	var problems []string
	if !strings.Contains(flat, "`"+detail+"`") {
		problems = append(problems, "does not quote the failed row detail "+strconv.Quote(detail))
	}
	if !strings.Contains(flat, "A file that is not UTF-8 text is a failed read on every path") {
		problems = append(problems, "does not say a file that is not UTF-8 text is a failed read on every path")
	}
	return problems
}

// TestControllerEnv_Boundary_GuideQuotesTheNonTextFailure keeps the reference bullet of the
// controller-checkout guide in line with the code: the detail it quotes for a settings file that
// is not UTF-8 text is the detail the failed row carries when `clients controller-env apply` runs
// over one.
func TestControllerEnv_Boundary_GuideQuotesTheNonTextFailure(t *testing.T) {
	fixture := newControllerEnvFixture(t, true)
	writeFixtureFile(t, fixture.home, ".claude/settings.json", notTextSettings)
	report, err := fixture.run(t, "apply", "--out", filepath.Join(fixture.root, "apply"))
	if err == nil {
		t.Fatal("apply over non-text settings exited zero")
	}
	detail := controllerEnvRowFor(t, report, clientsetup.Claude).Detail
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "controller-checkout.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range guideQuoteProblems(string(guide), detail) {
		t.Errorf("controller-checkout.md: the reference bullet %s", problem)
	}
}

// TestControllerEnv_Negative_GuideQuoteCheckCatchesTheOldWording plants the reference bullet as
// it read before the text failure was told from the symlink refusal (a non-text file "refused
// and reported"), and a quote that drifted from the code's detail: both are problems.
func TestControllerEnv_Negative_GuideQuoteCheckCatchesTheOldWording(t *testing.T) {
	old := "The read contract of `clients apply` holds: a settings file that is a symlink or not UTF-8\ntext is refused and reported, never replaced."
	if problems := guideQuoteProblems(old, notTextDetail); len(problems) != 2 {
		t.Errorf("the old wording gave %v, want both the quote and the failed-read sentence reported", problems)
	}
	drifted := "A file that is not UTF-8 text is a failed read on every path: the row is `failed` with `observe settings: source must be text`."
	if problems := guideQuoteProblems(drifted, notTextDetail); len(problems) != 1 || !strings.Contains(problems[0], "quote") {
		t.Errorf("a drifted quote gave %v, want one problem naming the quote", problems)
	}
}

// TestControllerEnv_Negative_NonTextSettingsFailControllerEnvAndInstall verifies the split the
// controller-checkout guide states: a settings file that is not UTF-8 text is a failed row with
// the read error and a non-zero exit from `clients controller-env` and from a workstation
// install, where a symlink is a refused row that keeps the install's exit code.
func TestControllerEnv_Negative_NonTextSettingsFailControllerEnvAndInstall(t *testing.T) {
	fixture := newControllerEnvFixture(t, true)
	writeFixtureFile(t, fixture.home, ".claude/settings.json", notTextSettings)
	report, err := fixture.run(t, "apply", "--out", filepath.Join(fixture.root, "apply"))
	if err == nil || report.Status != controllerEnvFailed {
		t.Errorf("apply over non-text settings = %+v, %v; want a failed report and an error", report, err)
	}
	fixture.assertNotTextRowFailed(t, "apply", controllerEnvRowFor(t, report, clientsetup.Claude))
	if _, verifyErr := fixture.run(t, "verify"); verifyErr == nil {
		t.Error("verify over non-text settings exited zero")
	}
	result := workstation.Result{ManifestPath: filepath.Join(fixture.root, "config", "install.json"),
		Manifest: config.InstallManifest{Version: config.InstallManifestVersion}}
	out, err := captureStdout(t, func() error {
		return reportWorkstationInstall(context.Background(), result, operatorSettingsFlags{workstation: fixture.common[1]}, fixture.home)
	})
	var installed workstationInstallReport
	if err == nil || json.Unmarshal([]byte(out), &installed) != nil || installed.ControllerEnv == nil {
		t.Fatalf("install over non-text settings = %v\n%s; want the rows printed and an error", err, out)
	}
	if installed.ControllerEnv.Status != controllerEnvFailed {
		t.Errorf("install report status = %q, want %q", installed.ControllerEnv.Status, controllerEnvFailed)
	}
	fixture.assertNotTextRowFailed(t, "install", controllerEnvRowFor(t, *installed.ControllerEnv, clientsetup.Claude))
	assertControllerEnvBackups(t, result.ManifestPath, 0)
}

// TestWorkstationRefresh_Negative_NonTextSettingsFailTheRefresh verifies the refresh half of the
// same guide statement: a settings file that is not UTF-8 text prints a failed row and returns
// the error from `workstation install --if-stale`.
func TestWorkstationRefresh_Negative_NonTextSettingsFailTheRefresh(t *testing.T) {
	dir, head, manifestPath := refreshFixture(t)
	writeManifestAt(t, manifestPath, head)
	fixture := newControllerEnvFixture(t, true)
	writeFixtureFile(t, fixture.home, ".claude/settings.json", notTextSettings)
	out, err := captureStdout(t, func() error {
		return runWorkstationInstall(context.Background(), []string{"--if-stale", "--source", dir,
			"--workstation-config", fixture.common[1], "--home", fixture.home})
	})
	var refreshed workstationRefreshReport
	if err == nil || json.Unmarshal([]byte(out), &refreshed) != nil || refreshed.ControllerEnv == nil {
		t.Fatalf("refresh over non-text settings = %v\n%s; want the rows printed and an error", err, out)
	}
	fixture.assertNotTextRowFailed(t, "refresh", controllerEnvRowFor(t, *refreshed.ControllerEnv, clientsetup.Claude))
	assertControllerEnvBackups(t, manifestPath, 0)
}

// expiredContext is a context whose deadline passed a minute ago, as a build that used the
// whole install bound leaves it.
func expiredContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Minute))
	t.Cleanup(cancel)
	return ctx
}

// TestReportWorkstationInstall_Boundary_ExpiredInstallDeadlineStillReconciles verifies that the
// controller-environment step has its own bound: with the install's deadline already spent, the
// install path and the refresh path (reconcileControllerEnv) still render the variable and exit
// zero.
func TestReportWorkstationInstall_Boundary_ExpiredInstallDeadlineStillReconciles(t *testing.T) {
	installed := newControllerEnvFixture(t, true)
	result := workstation.Result{ManifestPath: filepath.Join(installed.root, "config", "install.json"),
		Manifest: config.InstallManifest{Version: config.InstallManifestVersion}}
	out, err := captureStdout(t, func() error {
		return reportWorkstationInstall(expiredContext(t), result, operatorSettingsFlags{workstation: installed.common[1]}, installed.home)
	})
	var report workstationInstallReport
	if err != nil || json.Unmarshal([]byte(out), &report) != nil || report.ControllerEnv == nil ||
		controllerEnvRowFor(t, *report.ControllerEnv, clientsetup.Claude).Status != controllerEnvConfigured {
		t.Fatalf("install over an expired deadline = %v\n%s; want the step done under its own bound", err, out)
	}
	if !strings.Contains(readFixtureFile(t, installed.home, ".claude/settings.json"), config.ControllerCheckoutEnv) {
		t.Error("the install step did not render the variable")
	}
	refreshed := newControllerEnvFixture(t, true)
	settings := config.DefaultOperatorSettings()
	settings.Hooks.ControllerCheckout = refreshed.checkout
	manifestPath := filepath.Join(refreshed.root, "config", "install.json")
	got, err := reconcileControllerEnv(expiredContext(t), settings, refreshed.home, manifestPath, time.Now())
	if err != nil || got == nil || controllerEnvRowFor(t, *got, clientsetup.Claude).Status != controllerEnvConfigured {
		t.Fatalf("reconcile over an expired deadline = %+v, %v; want the step done under its own bound", got, err)
	}
}

// declaring returns the fixture with its workstation document declaring checkout.
func (f controllerEnvFixture) declaring(t *testing.T, checkout string) controllerEnvFixture {
	t.Helper()
	writeFixtureFile(t, f.root, "workstation.yaml", "hooks:\n  controller_checkout: "+strconv.Quote(checkout)+"\n")
	f.checkout = checkout
	return f
}

// verifyDrift runs `clients controller-env verify` over a host whose settings lack the variable
// and fails unless it exits non-zero with a drifted report; it returns the report.
func (f controllerEnvFixture) verifyDrift(t *testing.T) controllerEnvReport {
	t.Helper()
	report, err := f.run(t, "verify")
	if err == nil || report.Status != controllerEnvDrifted {
		t.Fatalf("verify over a host without the variable = %+v, %v; want drift and an error", report, err)
	}
	return report
}

// assertDeclaredPathNotice runs `clients controller-env verify` and a workstation install for a
// fixture declaring declared, and fails unless both name a notice exactly when want, and the
// install still renders the variable.
func assertDeclaredPathNotice(t *testing.T, name, declared string, want bool) {
	t.Helper()
	fixture := newControllerEnvFixture(t, true).declaring(t, declared)
	verified := fixture.verifyDrift(t)
	result := workstation.Result{ManifestPath: filepath.Join(fixture.root, "config", "install.json"),
		Manifest: config.InstallManifest{Version: config.InstallManifestVersion}}
	out, err := captureStdout(t, func() error {
		return reportWorkstationInstall(context.Background(), result, operatorSettingsFlags{workstation: fixture.common[1]}, fixture.home)
	})
	var installed workstationInstallReport
	if err != nil || json.Unmarshal([]byte(out), &installed) != nil || installed.ControllerEnv == nil {
		t.Fatalf("%s: install report = %v\n%s", name, err, out)
	}
	for label, notice := range map[string]string{"verify": verified.Notice, "install": installed.ControllerEnv.Notice} {
		if (notice != "") != want || want && !strings.Contains(notice, "declared checkout") {
			t.Errorf("%s, %s: notice %q, want one: %v", name, label, notice, want)
		}
	}
	if !strings.Contains(readFixtureFile(t, fixture.home, ".claude/settings.json"), config.ControllerCheckoutEnv) {
		t.Errorf("%s: the notice must not stop the projection", name)
	}
}

// TestControllerEnv_Boundary_DeclaredPathWithoutRepositoryRootIsNamed verifies that `clients
// controller-env verify` and a workstation install name a declared checkout the hook can never
// match (a folder inside a repository, outside any, or missing) in the report's notice, still
// project it, and stay silent for a repository root.
func TestControllerEnv_Boundary_DeclaredPathWithoutRepositoryRootIsNamed(t *testing.T) {
	repo := t.TempDir()
	if _, err := runGitFixture(t, repo, "init", "-q"); err != nil {
		t.Skipf("git unavailable on this leg: %v", err)
	}
	sub := filepath.Join(repo, "internal")
	if err := os.Mkdir(sub, util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	assertDeclaredPathNotice(t, "repository root", repo, false)
	assertDeclaredPathNotice(t, "folder inside a repository", sub, true)
	assertDeclaredPathNotice(t, "folder outside any repository", t.TempDir(), true)
	assertDeclaredPathNotice(t, "missing folder", filepath.Join(repo, "absent"), true)
}

// TestParseControllerEnvOptions pins what the option parser accepts and refuses, each row by its
// error text: no action and an unknown one get the usage line, plan and apply need --out, verify
// takes none, and a positional argument is refused for every action. The accepted rows keep the
// action and --out they were given.
func TestParseControllerEnvOptions(t *testing.T) {
	for name, tc := range map[string]struct {
		args    []string
		wantErr string
		action  string
		out     string
	}{
		"no arguments":             {args: nil, wantErr: controllerEnvUsage},
		"unknown action":           {args: []string{"apply-all", "--out", "x"}, wantErr: controllerEnvUsage},
		"empty action":             {args: []string{""}, wantErr: controllerEnvUsage},
		"plan without --out":       {args: []string{controllerEnvPlan}, wantErr: "plan and apply require --out"},
		"apply without --out":      {args: []string{controllerEnvApply}, wantErr: "plan and apply require --out"},
		"verify with --out":        {args: []string{controllerEnvVerify, "--out", "x"}, wantErr: "verify does not accept --out"},
		"plan with a positional":   {args: []string{controllerEnvPlan, "--out", "x", "extra"}, wantErr: "accepts no positional arguments"},
		"verify with a positional": {args: []string{controllerEnvVerify, "extra"}, wantErr: "accepts no positional arguments"},
		"plan with --out":          {args: []string{controllerEnvPlan, "--out", "x"}, action: controllerEnvPlan, out: "x"},
		"apply with --out":         {args: []string{controllerEnvApply, "--out=y"}, action: controllerEnvApply, out: "y"},
		"verify alone":             {args: []string{controllerEnvVerify}, action: controllerEnvVerify},
	} {
		opts, err := parseControllerEnvOptions(tc.args)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: err = %v; want %q", name, err, tc.wantErr)
			}
			continue
		}
		if err != nil || opts.action != tc.action || opts.out != tc.out {
			t.Errorf("%s: opts = %+v, err = %v; want action %q out %q", name, opts, err, tc.action, tc.out)
		}
	}
}
