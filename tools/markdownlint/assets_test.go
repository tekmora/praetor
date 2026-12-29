package markdownlint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

func TestLockedAssetInventory(t *testing.T) {
	want := []string{"package.json", "package-lock.json", "markdownlint-cli2.yaml", "verify.mjs", "no-private-scratch-links.mjs"}
	got := Names()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("asset names = %v, want %v", got, want)
	}
	if _, err := Read("outside"); err == nil {
		t.Fatal("unknown asset accepted")
	}
}

func TestEmbeddedAssetCheckoutBytesPinnedToLF(t *testing.T) {
	attributes, err := os.ReadFile("../../.gitattributes")
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []string{
		".gitattributes text eol=lf",
		"tools/markdownlint/* text eol=lf",
	} {
		if !containsExactLFLine(string(attributes), policy) {
			t.Fatalf("embedded Markdown gate checkout policy lacks exact LF line %q", policy)
		}
	}
	for _, name := range Names() {
		data, err := Read(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "\r") {
			t.Fatalf("embedded Markdown gate asset %s contains a carriage return", name)
		}
	}
}

func TestContainsExactLFLine(t *testing.T) {
	tests := []struct {
		name string
		text string
		want bool
	}{
		{name: "positive", text: "* text=auto\n.gitattributes text eol=lf\n", want: true},
		{name: "negative comment", text: "# .gitattributes text eol=lf\n", want: false},
		{name: "boundary suffix", text: ".gitattributes text eol=lf-extra\n", want: false},
		{name: "boundary CRLF", text: ".gitattributes text eol=lf\r\n", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := containsExactLFLine(test.text, ".gitattributes text eol=lf"); got != test.want {
				t.Fatalf("containsExactLFLine() = %t, want %t", got, test.want)
			}
		})
	}
}

func containsExactLFLine(text, want string) bool {
	if strings.Contains(text, "\r") {
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		if line == want {
			return true
		}
	}
	return false
}

// TestPackageLockPinsEveryInstalledPackage checks that the shipped package.json names its direct
// dependencies and pins the katex and re2js overrides to exact releases, and that the lock pins
// every package it installs (Positive: the shipped files pass; the assertions fail on any drift).
func TestPackageLockPinsEveryInstalledPackage(t *testing.T) {
	manifestData, err := Read("package.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Dependencies map[string]string `json:"dependencies"`
		Overrides    map[string]string `json:"overrides"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatalf("decode package manifest: %v", err)
	}
	parse5Version := manifest.Dependencies["parse5"]
	if parse5Version == "" {
		t.Fatal("parse5 not listed in package.json dependencies")
	}
	wantDirect := map[string]string{
		"js-yaml":                   "5.5.0",
		"jsonc-parser":              "3.3.1",
		"markdownlint":              "0.42.1",
		"micromark":                 "4.0.3",
		"micromark-extension-mdxjs": "3.0.0",
		"parse5":                    parse5Version,
		"smol-toml":                 "1.9.1",
	}
	assertDirectDependencies(t, manifest.Dependencies, wantDirect)
	// micromark-extension-math, which markdownlint pins, asks for katex ^0.16.0, and every
	// release in that range carries GHSA-238p-pmpm-9mq7 (fixed in 0.18.2), so the manifest
	// overrides katex to one exact release (#793). markdownlint 0.42.1 pins re2js 2.9.1, above
	// the 2.8.7 fix for GHSA-gg6h-894w-4m9c; the re2js override retains an exact newer release.
	wantOverrides := map[string]string{"katex": "0.19.1", "re2js": "2.10.0"}
	if !maps.Equal(manifest.Overrides, wantOverrides) {
		t.Fatalf("overrides = %v, want %v", manifest.Overrides, wantOverrides)
	}

	data, err := Read("package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version      string            `json:"version"`
			Resolved     string            `json:"resolved"`
			Integrity    string            `json:"integrity"`
			Dependencies map[string]string `json:"dependencies"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		t.Fatalf("decode package lock: %v", err)
	}
	if lock.LockfileVersion != 3 {
		t.Fatalf("lockfileVersion = %d, want 3", lock.LockfileVersion)
	}
	assertDirectDependencies(t, lock.Packages[""].Dependencies, wantDirect)
	for name, pkg := range lock.Packages {
		if name == "" {
			continue
		}
		if pkg.Version == "" || pkg.Resolved == "" || pkg.Integrity == "" {
			t.Fatalf("%s lacks exact version, source, or integrity", name)
		}
	}
	if lock.Packages["node_modules/markdownlint"].Version != "0.42.1" {
		t.Fatal("markdownlint is not pinned to 0.42.1")
	}
	if lock.Packages["node_modules/micromark"].Version != "4.0.3" {
		t.Fatal("micromark is not pinned to 4.0.3")
	}
	if lock.Packages["node_modules/micromark-extension-mdx-jsx"].Version != "3.0.2" {
		t.Fatal("micromark-extension-mdx-jsx is not pinned to 3.0.2")
	}
	if lock.Packages["node_modules/micromark-extension-mdxjs"].Version != "3.0.0" {
		t.Fatal("micromark-extension-mdxjs is not pinned to 3.0.0")
	}
	if lock.Packages["node_modules/parse5"].Version != parse5Version {
		t.Fatalf("parse5 lock version %q does not match manifest %q", lock.Packages["node_modules/parse5"].Version, parse5Version)
	}
	for name, version := range wantOverrides {
		if got := lock.Packages["node_modules/"+name].Version; got != version {
			t.Fatalf("the lock installs %s %q, not the overridden %s", name, got, version)
		}
	}
	// verify.mjs loads js-yaml (the .standards.yaml documentation block and the lint
	// configuration), markdownlint (the style rules), and jsonc-parser and smol-toml (inline
	// markdownlint-configure-file comments) from the locked install, so all four are direct
	// dependencies installed at the top level.
	for name, version := range map[string]string{
		"js-yaml": "5.5.0", "markdownlint": "0.42.1", "jsonc-parser": "3.3.1", "smol-toml": "1.9.1",
	} {
		if lock.Packages["node_modules/"+name].Version != version {
			t.Fatalf("%s is not installed at the top level pinned to %s", name, version)
		}
	}
}

// TestParse5PlantedMismatchCaught invokes the dependency validation path with a planted wrong
// parse5 version and verifies the check rejects it (Negative: planted mismatch refused).
func TestParse5PlantedMismatchCaught(t *testing.T) {
	manifestData, err := Read("package.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatalf("decode package manifest: %v", err)
	}
	real := manifest.Dependencies["parse5"]
	if real == "" {
		t.Fatal("parse5 not listed in package.json dependencies")
	}
	stale := maps.Clone(manifest.Dependencies)
	stale["parse5"] = "0.0.0-planted"
	if msg := directDependencyMismatch(manifest.Dependencies, stale); msg == "" {
		t.Fatal("planted parse5 mismatch not detected by dependency validation")
	}
}

// lockedPackageNames returns the package name of every entry of an npm v3 lock, nested copies
// included: node_modules/a/node_modules/b names b.
func lockedPackageNames(t *testing.T, data []byte) []string {
	t.Helper()
	var lock struct {
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		t.Fatalf("decode package lock: %v", err)
	}
	names := make([]string, 0, len(lock.Packages))
	for key := range lock.Packages {
		if index := strings.LastIndex(key, "node_modules/"); index >= 0 {
			names = append(names, key[index+len("node_modules/"):])
		}
	}
	slices.Sort(names)
	return names
}

// The shipped lock must install neither braces, which carries GHSA-vfj7-8cjw-p6xm with no fixed
// release, nor micromatch or markdownlint-cli2, the two packages that pulled it in (#736).
// Positive: the current lock is free of all three. Negative: the lock shipped before #736
// installs each. Boundary: a nested copy counts as installed, and a name that only starts with a
// banned one does not.
func TestPackageLockInstallsNoBraces(t *testing.T) {
	banned := []string{"braces", "markdownlint-cli2", "micromatch"}
	current, err := Read("package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range lockedPackageNames(t, current) {
		if slices.Contains(banned, name) {
			t.Fatalf("the shipped lock installs %s", name)
		}
	}
	prior, err := os.ReadFile(filepath.Join("testdata", "prior", "package-lock.markdownlint-cli2-micromatch.json"))
	if err != nil {
		t.Fatal(err)
	}
	priorNames := lockedPackageNames(t, prior)
	for _, name := range banned {
		if !slices.Contains(priorNames, name) {
			t.Fatalf("the prior lock fixture no longer installs %s", name)
		}
	}
	nested := lockedPackageNames(t, []byte(`{"packages": {"": {}, "node_modules/a/node_modules/braces": {},
		"node_modules/braces-extra": {}}}`))
	if !slices.Equal(nested, []string{"braces", "braces-extra"}) {
		t.Fatalf("nested lock names = %v", nested)
	}
}

// directDependencyMismatch returns a non-empty message when got and want differ in size or value.
func directDependencyMismatch(got, want map[string]string) string {
	if len(got) != len(want) {
		return fmt.Sprintf("direct dependencies = %v, want %v", got, want)
	}
	for name, version := range want {
		if got[name] != version {
			return fmt.Sprintf("direct dependency %s = %q, want %q", name, got[name], version)
		}
	}
	return ""
}

// assertDirectDependencies fails the test when got and want differ.
func assertDirectDependencies(t *testing.T, got, want map[string]string) {
	t.Helper()
	if msg := directDependencyMismatch(got, want); msg != "" {
		t.Fatal(msg)
	}
}

func TestRunnerUsesLockedInstallWithoutNpx(t *testing.T) {
	data, err := Read("verify.mjs")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{
		`"ci", "--ignore-scripts", "--no-audit", "--no-fund"`, "spawnSync", "timeout",
		"MAX_CAPTURE_BYTES", "MAX_DIAGNOSTIC_OUTPUT_BYTES", "MAX_DIAGNOSTIC_OUTPUT_LINES", "emitBounded",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("runner lacks %q", required)
		}
	}
	if strings.Contains(text, "npx") {
		t.Fatal("runner must not resolve tools through npx")
	}
	for _, required := range []string{
		"const scratchFiles = inventory(root, settings)",
		"const selection = styleSelection(scratchFiles, settings, ",
		"const styleFiles = selection.styled",
		"runScratchRule(root, temporary, scratchFiles, false)",
		"runMarkdownlint(root, temporary, styleFiles, true, settings)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("runner does not keep privacy scanning broader than style lint: missing %q", required)
		}
	}
}

// markdownlint-cli2 read .markdownlint* and .markdownlint-cli2.* files from its working directory
// and every directory down to a linted file, and a .markdownlint.* file there replaced the locked
// rules (#533); it also pulled braces into the lock (#736). The runner lints through the
// markdownlint library in a child process of verify.mjs, handing it file text as strings and the
// locked config, so the library opens no file and finds no configuration. The self-test (make
// docs-lint-test) proves loosening and tightening files have no effect.
func TestRunnerLintsThroughTheLibrary(t *testing.T) {
	data, err := Read("verify.mjs")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{
		`const MARKDOWNLINT_ENTRY = "./lib/exports-sync.mjs";`,
		"const results = lint({ ...options, strings: { [files[index]]: readLintSource(files[index]) } });",
		"child ?? [process.execPath, script, LINT_MODE, temporary];",
		"command(file, [...leading, ...all[index]], {\n      cwd: root,",
		"hermeticConfigSelfTest(temporary);",
		"lintOutputSelfTest(temporary);",
		"mathSelfTest(temporary);",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("runner does not lint hermetically through the library: missing %q", required)
		}
	}
	for _, forbidden := range []string{"markdownlint-cli2-bin", `"micromatch"`, "lint({ files", "files: files"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("runner still reaches %s", forbidden)
		}
	}
}

// The gate validates the .standards.yaml documentation block itself because the hosted workflow
// runs it without praetorctl, and audit validates it through internal/config. Both must apply
// the same ranges: every bound verify.mjs and the private-link rule declare equals its Go twin.
func TestDocumentationSettingsMirrorConfig(t *testing.T) {
	want := map[string]map[string]int{
		"verify.mjs": {
			"DEFAULT_MAX_FILES":         config.DefaultDocumentationMaxFiles,
			"MAX_FILES_CEILING":         config.DocumentationMaxFilesCeiling,
			"DEFAULT_MAX_FILE_BYTES":    config.DefaultDocumentationMaxFileBytes,
			"MAX_FILE_BYTES_CEILING":    config.DocumentationMaxFileBytesCeiling,
			"MAX_STYLE_EXCLUSIONS":      config.MaxDocumentationStyleExclusions,
			"MAX_STYLE_EXCLUSION_BYTES": config.MaxDocumentationStyleExclusionBytes,
			"MAX_MANIFEST_BYTES":        contextopt.MaxSourceBytes,
			// The lint budget in seconds; verify.mjs refuses a value below 1 as config does.
			"DEFAULT_LINT_TIMEOUT_SECONDS": config.DefaultDocumentationLintTimeoutSeconds,
			"LINT_TIMEOUT_SECONDS_CEILING": config.DocumentationLintTimeoutSecondsCeiling,
		},
		"no-private-scratch-links.mjs": {
			"MAX_FILES":      config.DocumentationMaxFilesCeiling,
			"MAX_FILE_BYTES": config.DocumentationMaxFileBytesCeiling,
		},
	}
	for name, constants := range want {
		declared := scriptConstants(t, name)
		for constant, value := range constants {
			got, found := declared[constant]
			if !found || got != value {
				t.Errorf("%s declares %s = %d (found=%v), want %d", name, constant, got, found, value)
			}
		}
	}
	if _, found := scriptConstants(t, "verify.mjs")["MAX_FILES"]; found {
		t.Error("verify.mjs still declares a fixed MAX_FILES beside the declared bounds")
	}
}

// hostedJobMargin is the part of the hosted job's time limit outside the gate deadline: checkout
// and Node setup before the gate, the figure checks after it. The locked install, the private-link
// rule and every lint child run inside the deadline.
const hostedJobMargin = 2 * time.Minute

// jobTimeout reads the one timeout-minutes line of a workflow text.
func jobTimeout(workflow string) (time.Duration, error) {
	matches := regexp.MustCompile(`(?m)^    timeout-minutes: ([0-9]+)$`).FindAllStringSubmatch(workflow, 2)
	if len(matches) != 1 {
		return 0, fmt.Errorf("workflow declares %d job timeouts, want 1", len(matches))
	}
	minutes, err := strconv.Atoi(matches[0][1])
	if err != nil {
		return 0, fmt.Errorf("timeout-minutes %q: %w", matches[0][1], err)
	}
	return time.Duration(minutes) * time.Minute, nil
}

// deadlineFits refuses a gate deadline that, with the margin, outlasts the hosted job's limit, and
// a lint budget ceiling past the deadline, which no lint child could ever reach.
func deadlineFits(limit, deadline, ceiling time.Duration) error {
	if deadline+hostedJobMargin > limit {
		return fmt.Errorf("gate deadline %s plus %s exceeds the hosted job limit %s", deadline, hostedJobMargin, limit)
	}
	if ceiling > deadline {
		return fmt.Errorf("lint budget ceiling %s outlasts the gate deadline %s", ceiling, deadline)
	}
	return nil
}

// Lint children run one after another, so their budgets alone do not keep the gate inside the
// hosted job: the gate deadline does, and a run past it fails with a report before the runner
// cancels the job without one (#784). Positive: the shipped deadline plus the margin fits the
// shipped job limit, verify.mjs names that limit, its main run starts the deadline, every command
// takes the time left, and the self-test replays a batch stopped by the deadline. Negative: a
// 9-minute job limit, a budget ceiling one second past the deadline, and a workflow without a
// limit or with two are refused. Boundary: a limit exactly at the deadline plus the margin, and a
// ceiling equal to the deadline, fit.
func TestGateDeadlineFitsHostedJob(t *testing.T) {
	constants := scriptConstants(t, "verify.mjs")
	deadlineSeconds, ok := constants["GATE_DEADLINE_SECONDS"]
	if !ok {
		t.Fatal("verify.mjs declares no GATE_DEADLINE_SECONDS")
	}
	deadline := time.Duration(deadlineSeconds) * time.Second
	ceiling := time.Duration(config.DocumentationLintTimeoutSecondsCeiling) * time.Second
	limit, err := jobTimeout(Workflow)
	if err != nil {
		t.Fatal(err)
	}
	if named := time.Duration(constants["HOSTED_JOB_MINUTES"]) * time.Minute; named != limit {
		t.Fatalf("verify.mjs names a %s job limit; Workflow declares %s", named, limit)
	}
	if err := deadlineFits(limit, deadline, ceiling); err != nil {
		t.Fatal(err)
	}
	data, err := Read("verify.mjs")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"withGateDeadline(GATE_DEADLINE_SECONDS * 1_000, () => {",
		"const limit = commandLimit(options.timeout ?? DEFAULT_COMMAND_TIMEOUT_MS);", "timeout: limit.ms,",
		"timeoutReport: (deadline) => lintBudgetReport(", "lintBudgetSelfTest(temporary);",
		"gateDeadlineSelfTest(temporary);", "onlyModeSelfTest(temporary);", "changedSinceSelfTest(temporary);"} {
		if !strings.Contains(string(data), required) {
			t.Fatalf("verify.mjs lacks %q", required)
		}
	}
	if err := deadlineFits(deadline+hostedJobMargin, deadline, deadline); err != nil {
		t.Fatalf("boundary: %v", err)
	}
	for _, refused := range [][3]time.Duration{{9 * time.Minute, deadline, ceiling}, {limit, deadline, deadline + time.Second}} {
		if err := deadlineFits(refused[0], refused[1], refused[2]); err == nil {
			t.Fatalf("deadlineFits(%s, %s, %s) accepted", refused[0], refused[1], refused[2])
		}
	}
	for _, text := range []string{"jobs: {}\n", "    timeout-minutes: 10\n    timeout-minutes: 20\n"} {
		if _, err := jobTimeout(text); err == nil {
			t.Fatalf("jobTimeout(%q) accepted", text)
		}
	}
}

func scriptConstants(t *testing.T, name string) map[string]int {
	t.Helper()
	data, err := Read(name)
	if err != nil {
		t.Fatal(err)
	}
	constants := map[string]int{}
	for _, match := range regexp.MustCompile(`(?m)^const ([A-Z_]+) = ([0-9_]+);$`).FindAllStringSubmatch(string(data), -1) {
		value, err := strconv.Atoi(strings.ReplaceAll(match[2], "_", ""))
		if err != nil {
			t.Fatalf("%s constant %s: %v", name, match[1], err)
		}
		constants[match[1]] = value
	}
	return constants
}

// Windows refuses to spawn a .cmd or .bat file without a shell (CVE-2024-27980), and a shell
// with an argument list is deprecated (DEP0190). The runner must reach npm through the Node
// binary on Windows, and its self-test must replay that resolution on every platform.
func TestRunnerStartsNpmWithoutWindowsBatchShim(t *testing.T) {
	data, err := Read("verify.mjs")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{
		`path.join(path.dirname(execPath), "node_modules", "npm", "bin", "npm-cli.js")`,
		"return { file: execPath, args: [cli, ...args] };",
		"npmInvocation(process.platform, process.execPath, NPM_CI_ARGS)",
		"npmInvocationSelfTest(temporary);",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("runner lacks Windows-safe npm resolution %q", required)
		}
	}
	for _, forbidden := range []string{`"npm.cmd"`, `'npm.cmd'`, "shell: true", `"cmd.exe"`} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("runner spawns npm through %s, which fails with EINVAL or needs a shell on Windows", forbidden)
		}
	}
}

func TestPrivateLinkDiagnosticsAreGloballyBounded(t *testing.T) {
	data, err := Read("no-private-scratch-links.mjs")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{
		"const MAX_FINDINGS = 64", "MAX_DIAGNOSTIC_FIELD_CHARS", "PRAETOR-MD002", "capFindings",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("private-link rule lacks bounded diagnostic contract %q", required)
		}
	}
}

// Positive: FS serves exactly the inventory Read returns, SourceFile is the file carrying this
// package's embed directive, and Workflow reports StatusContext as its job name.
func TestFamilySurfacePositive(t *testing.T) {
	for _, name := range Names() {
		want, err := Read(name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := fs.ReadFile(FS(), name)
		if err != nil || string(got) != string(want) {
			t.Fatalf("FS %s differs from Read: %v", name, err)
		}
	}
	source, err := os.ReadFile(filepath.Base(SourceFile))
	if err != nil || !strings.Contains(string(source), "\n//go:embed "+strings.Join(Names(), " ")+"\n") {
		t.Fatalf("%s does not carry the inventory directive: %v", SourceFile, err)
	}
	if !strings.Contains(Workflow, "\n    name: "+StatusContext+"\n") || !strings.Contains(Workflow, "node "+Directory+"/verify.mjs") {
		t.Fatal("Workflow does not run the gate under its status context")
	}
}

// Negative: FS holds no file beyond the inventory, and Read refuses a path escaping it.
func TestFamilySurfaceNegative(t *testing.T) {
	entries, err := fs.ReadDir(FS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !slices.Contains(Names(), entry.Name()) {
			t.Fatalf("embedded tree carries %s outside the inventory", entry.Name())
		}
	}
	if _, err := Read("../assets.go"); err == nil {
		t.Fatal("Read accepted a path outside the inventory")
	}
}

// Boundary: the inventory fills MaxAssets exactly and Names returns a private copy.
func TestFamilySurfaceBoundary(t *testing.T) {
	names := Names()
	if len(names) != MaxAssets {
		t.Fatalf("inventory holds %d assets, MaxAssets is %d", len(names), MaxAssets)
	}
	names[0] = "mutated"
	if Names()[0] != "package.json" {
		t.Fatal("Names exposed the inventory for mutation")
	}
}

// Step names and the figure script the documentation workflow binds (docs/adr/0016-figures-for-
// adopters.md, operator decision 4 and section 1): the figure step runs check, then sources,
// right after the Markdown step, in the one job whose name is StatusContext.
const (
	markdownStepName = "Verify public Markdown"
	figureStepName   = "Verify figures"
	figureScript     = "node tools/figures/build.mjs check\nnode tools/figures/build.mjs sources"
)

// figureStepFault reads a documentation workflow through forge.WorkflowRuns and names the first
// way its figure step breaks the binding above, or returns "" when it holds.
func figureStepFault(doc string) string {
	runs, err := forge.WorkflowRuns([]byte(doc))
	if err != nil {
		return err.Error()
	}
	markdown, figures := slices.IndexFunc(runs, stepNamed(markdownStepName)), slices.IndexFunc(runs, stepNamed(figureStepName))
	switch {
	case markdown < 0 || figures < 0:
		return "the workflow lacks the Markdown or the figure step"
	case runs[markdown].JobName != StatusContext:
		return "the Markdown step's job is not named " + StatusContext
	case runs[figures].Job != runs[markdown].Job:
		return "the figure step runs in job " + runs[figures].Job + ", not in " + runs[markdown].Job
	case runs[figures].Index != runs[markdown].Index+1:
		return "the figure step is not the step right after the Markdown step"
	case runs[figures].Script != figureScript:
		return "the figure step runs " + strconv.Quote(runs[figures].Script)
	case slices.ContainsFunc(runs, func(run forge.WorkflowRun) bool { return run.Job != runs[markdown].Job }):
		return "the workflow runs commands outside the documentation job"
	}
	return ""
}

func stepNamed(name string) func(forge.WorkflowRun) bool {
	return func(run forge.WorkflowRun) bool { return run.Name == name }
}

// mutateWorkflow replaces old with replacement in Workflow once, failing when old is absent so
// a fixture never silently tests the unchanged text.
func mutateWorkflow(t *testing.T, old, replacement string) string {
	t.Helper()
	if !strings.Contains(Workflow, old) {
		t.Fatalf("Workflow lacks %q", old)
	}
	return strings.Replace(Workflow, old, replacement, 1)
}

const (
	markdownBaseExpr = ghworkflow.HostedGateBase
	markdownScript   = `node tools/markdownlint/verify.mjs ${BASE:+--changed-since "$BASE"}`
	markdownStep     = "      - name: Verify public Markdown" + ghworkflow.HostedGateStepIf +
		"\n        env:\n          BASE: " + markdownBaseExpr + "\n" +
		"        run: " + markdownScript + "\n"
	figureStep = "      - name: Verify figures" + ghworkflow.HostedGateStepIf +
		"\n        run: |\n          node tools/figures/build.mjs check\n          node tools/figures/build.mjs sources\n"
)

// markdownStepFault checks that the Verify public Markdown step passes the pull-request base SHA
// through env BASE to --changed-since without interpolating a GitHub expression into run:
// (Order: engine-hiss18-emitted-templates-20261027).
func markdownStepFault(doc string) string {
	spec, err := ghworkflow.Parse([]byte(doc))
	if err != nil {
		return err.Error()
	}
	steps, err := ghworkflow.RunSteps(&spec)
	if err != nil {
		return err.Error()
	}
	index := slices.IndexFunc(steps, func(step ghworkflow.RunStep) bool {
		return strings.TrimSpace(step.Step.Name) == markdownStepName
	})
	if index < 0 {
		return "the workflow lacks the Markdown step"
	}
	step := steps[index].Step
	baseNode := util.YAMLMappingValue(&step.Env, "BASE")
	baseVal := ""
	if baseNode != nil {
		baseVal = strings.TrimSpace(baseNode.Value)
	}
	switch {
	case strings.Contains(step.Run, "${{"):
		return "the Markdown step interpolates a GitHub expression into run"
	case baseVal != strings.Join(strings.Fields(strings.TrimPrefix(markdownBaseExpr, ">-")), " "):
		return "the Markdown step env BASE is " + strconv.Quote(baseVal)
	case strings.TrimSpace(step.Run) != markdownScript:
		return "the Markdown step runs " + strconv.Quote(strings.TrimSpace(step.Run))
	}
	return ""
}

func TestWorkflowChangedSinceBase(t *testing.T) {
	if fault := markdownStepFault(Workflow); fault != "" {
		t.Fatal(fault)
	}
	cases := map[string]struct{ doc, fault string }{
		"whole tree on PR": {
			mutateWorkflow(t, "        run: "+markdownScript+"\n", "        run: node tools/markdownlint/verify.mjs\n"),
			"runs \"node tools/markdownlint/verify.mjs\"",
		},
		"missing BASE env": {
			mutateWorkflow(t, "        env:\n          BASE: "+markdownBaseExpr+"\n", ""),
			"env BASE is \"\"",
		},
		"wrong BASE env": {
			mutateWorkflow(t, markdownBaseExpr, "${{ github.base_ref }}"),
			"env BASE is \"${{ github.base_ref }}\"",
		},
		"no base of a merge group": {
			mutateWorkflow(t, markdownBaseExpr, "${{ "+ghworkflow.PullRequestBaseField+" }}"),
			"env BASE is \"${{ github.event.pull_request.base.sha }}\"",
		},
		"direct expression in run": {
			mutateWorkflow(t, markdownScript, "node tools/markdownlint/verify.mjs --changed-since ${{ github.event.pull_request.base.sha }}"),
			"interpolates a GitHub expression into run",
		},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			if fault := markdownStepFault(test.doc); !strings.Contains(fault, test.fault) {
				t.Fatalf("markdownStepFault = %q, want one naming %q", fault, test.fault)
			}
		})
	}
}

// Positive: this repository's own hosted gate is the locked text, byte for byte, so the lint
// gates that read the copy (scripts/test_emitted_hook_lint.py) judge what adoption writes.
// Negative: the copy with one byte changed differs. Boundary: its CRLF checkout differs too; the
// audit accepts one, but the lint gates read the bytes.
func TestWorkflowIsTheRepositoryCopy(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(WorkflowFile)))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != Workflow {
		t.Fatalf("%s differs from the locked workflow in %s", WorkflowFile, SourceFile)
	}
	changed := bytes.Replace(data, []byte("timeout-minutes: 10"), []byte("timeout-minutes: 11"), 1)
	crlf := bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n"))
	if string(changed) == Workflow || string(crlf) == Workflow {
		t.Fatal("a changed copy compares equal to the locked workflow")
	}
}

// Positive: the shipped Workflow holds the binding and the hosted gate shape
// (ghworkflow.HostedGateFault), and forge derives exactly one required status context from it,
// StatusContext, so branch-protection reconciliation is unchanged.
func TestWorkflowFigureStepPositive(t *testing.T) {
	if fault := figureStepFault(Workflow); fault != "" {
		t.Fatal(fault)
	}
	spec, err := ghworkflow.Parse([]byte(Workflow))
	if err != nil {
		t.Fatal(err)
	}
	if err := ghworkflow.HostedGateFault(&spec, "documentation", ghworkflow.HostedGateDefaultBranch); err != nil {
		t.Fatalf("the workflow departs from the hosted gate shape: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	contexts, err := forge.RequiredStatusContextsPlanned(ctx, t.TempDir(), map[string][]byte{WorkflowFile: []byte(Workflow)})
	if err != nil || !slices.Equal(contexts, []string{StatusContext}) {
		t.Fatalf("required status contexts = %v, %v; want [%s]", contexts, err, StatusContext)
	}
}

// Negative: a reordered, trimmed, weakened, relocated, renamed or missing figure step is refused,
// and so is a second job running commands beside the documentation job.
func TestWorkflowFigureStepNegative(t *testing.T) {
	const otherJob = "  figures:\n    name: Figures\n    runs-on: ubuntu-26.04\n    steps:\n"
	cases := map[string]struct{ doc, fault string }{
		"reordered":     {mutateWorkflow(t, markdownStep+figureStep, figureStep+markdownStep), "not the step right after"},
		"sources gone":  {mutateWorkflow(t, "          node tools/figures/build.mjs sources\n", ""), "runs \"node tools/figures/build.mjs check\""},
		"check gone":    {mutateWorkflow(t, "          node tools/figures/build.mjs check\n", ""), "runs \"node tools/figures/build.mjs sources\""},
		"sources muted": {mutateWorkflow(t, "build.mjs sources\n", "build.mjs sources || true\n"), "sources || true"},
		"other job":     {mutateWorkflow(t, figureStep, "") + otherJob + figureStep, "runs in job figures"},
		"second job":    {Workflow + otherJob + "      - run: make docs\n", "outside the documentation job"},
		"job renamed":   {mutateWorkflow(t, "    name: "+StatusContext+"\n", "    name: Docs\n"), "not named " + StatusContext},
		"step missing":  {mutateWorkflow(t, figureStep, ""), "lacks the Markdown or the figure step"},
		"not YAML":      {"jobs: [\n", "parse workflow"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			if fault := figureStepFault(test.doc); !strings.Contains(fault, test.fault) {
				t.Fatalf("figure step fault = %q, want one naming %q", fault, test.fault)
			}
		})
	}
}

// Boundary: an action between the two steps breaks "right after" although no run step sits
// between them, and the two figure commands swapped are not the bound script; the figure step as
// the job's last step, and a trailing blank line after it, still hold.
func TestWorkflowFigureStepBoundary(t *testing.T) {
	between := mutateWorkflow(t, markdownStep, markdownStep+"      - uses: actions/cache@v5\n")
	swapped := mutateWorkflow(t, figureStep, "      - name: Verify figures\n        run: |\n"+
		"          node tools/figures/build.mjs sources\n          node tools/figures/build.mjs check\n")
	for doc, want := range map[string]string{between: "not the step right after", swapped: "build.mjs sources\\nnode"} {
		if fault := figureStepFault(doc); !strings.Contains(fault, want) {
			t.Fatalf("figure step fault = %q, want one naming %q", fault, want)
		}
	}
	if !strings.HasSuffix(Workflow, figureStep) {
		t.Fatal("the figure step is not the job's last step")
	}
	if fault := figureStepFault(Workflow + "\n"); fault != "" {
		t.Fatalf("a trailing blank line breaks the figure step: %s", fault)
	}
}

// priorTextDir holds every earlier text a digest in priorDigests names. A file is named after
// the managed file it once was: praetor-docs.* for WorkflowFile, <asset>.* for an asset.
// The prior markdownlint 0.42.0 and re2js 2.9.1 texts precede the markdownlint 0.42.1,
// re2js 2.10.0 and parse5 8.1.1 lock update.
var priorTextDir = filepath.Join("testdata", "prior")

// priorTextPath maps a testdata/prior file name to the managed path it was shipped at.
func priorTextPath(name string) string {
	if strings.HasPrefix(name, "praetor-docs.") {
		return WorkflowFile
	}
	asset, _, _ := strings.Cut(name, ".")
	for _, candidate := range Names() {
		if strings.HasPrefix(candidate, asset+".") {
			return Directory + "/" + candidate
		}
	}
	return ""
}

func lfDigest(data []byte) string {
	sum := sha256.Sum256([]byte(strings.ReplaceAll(string(data), "\r\n", "\n")))
	return hex.EncodeToString(sum[:])
}

// Positive: every file under testdata/prior reproduces exactly one digest of PriorDigests,
// mapped to the managed path the file was shipped at, and every digest is reproduced.
func TestPriorDigestsReproduce(t *testing.T) {
	entries, err := os.ReadDir(priorTextDir)
	if err != nil {
		t.Fatal(err)
	}
	digests := PriorDigests()
	if len(entries) != len(digests) {
		t.Fatalf("testdata/prior holds %d texts for %d digests", len(entries), len(digests))
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(priorTextDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		rel, known := digests[lfDigest(data)]
		if want := priorTextPath(entry.Name()); !known || want == "" || rel != want {
			t.Fatalf("%s: digest maps to %q (known=%v), want %q", entry.Name(), rel, known, want)
		}
	}
}

// Negative: the current texts are not prior texts, and PriorDigests hands out a copy.
func TestPriorDigestsExcludeCurrentTexts(t *testing.T) {
	digests := PriorDigests()
	current := map[string][]byte{WorkflowFile: []byte(Workflow)}
	for _, name := range Names() {
		data, err := Read(name)
		if err != nil {
			t.Fatal(err)
		}
		current[Directory+"/"+name] = data
	}
	for rel, data := range current {
		if _, listed := digests[lfDigest(data)]; listed {
			t.Fatalf("the current text of %s is listed as an earlier text", rel)
		}
	}
	for digest := range digests {
		delete(digests, digest)
	}
	if len(PriorDigests()) == 0 {
		t.Fatal("PriorDigests exposed its map for mutation")
	}
}

// Boundary: a text differing from an earlier one by a single trailing byte, or by carriage
// returns alone, maps as the file-name convention says.
func TestPriorDigestsBoundary(t *testing.T) {
	entries, err := os.ReadDir(priorTextDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no earlier texts: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(priorTextDir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	// A Windows checkout may convert testdata to CRLF; the fixtures below start from LF.
	data := []byte(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	digests := PriorDigests()
	if _, known := digests[lfDigest(append(data, '\n'))]; known {
		t.Fatal("an earlier text with one more byte is listed")
	}
	if _, known := digests[lfDigest([]byte(strings.ReplaceAll(string(data), "\n", "\r\n")))]; !known {
		t.Fatal("the CRLF form of an earlier text does not reduce to its listed digest")
	}
	if got := priorTextPath("markdownlint-cli2.v1.yaml"); got != Directory+"/markdownlint-cli2.yaml" {
		t.Fatalf("asset naming convention maps to %q", got)
	}
	if got := priorTextPath("unknown.v1.txt"); got != "" {
		t.Fatalf("an unknown prior file maps to %q", got)
	}
}

func TestCheckNodeVersion(t *testing.T) {
	floor, err := nodeFloor()
	if err != nil {
		t.Fatal(err)
	}
	pos := []struct{ input, want string }{
		{"24", "24"},
		{"24.22.1", "24.22.1"},
		{"v26.12.1", "v26.12.1"},
		{"26\n", "26"},
		{"26\r\n", "26"},
		{"lts/*", "lts/*"},
		{"lts/iron", "lts/iron"},
		{"lts/-1", "lts/-1"},
		{"node", "node"},
		{strconv.Itoa(floor), strconv.Itoa(floor)},
	}
	for _, tc := range pos {
		got, err := CheckNodeVersion([]byte(tc.input))
		if err != nil || got != tc.want {
			t.Fatalf("CheckNodeVersion(%q) = %q, %v; want %q, nil", tc.input, got, err, tc.want)
		}
	}
	neg := []string{
		"", "   \n\t ", "# comment\n24", "24\n26", "24 # x",
		"banana", "20.1.0", "v18", ">=24", strconv.Itoa(floor - 1),
	}
	for _, input := range neg {
		if got, err := CheckNodeVersion([]byte(input)); err == nil {
			t.Fatalf("CheckNodeVersion(%q) = %q, want error", input, got)
		}
	}
	if _, err := CheckNodeVersion([]byte("")); err == nil || !strings.Contains(err.Error(), "falls back") {
		t.Fatalf("blank file error %v does not name the fallback", err)
	}
	if _, err := CheckNodeVersion([]byte(strconv.Itoa(floor - 1))); err == nil || !strings.Contains(err.Error(), "engines") {
		t.Fatalf("below-floor error %v does not name engines", err)
	}
}

func TestNodeFloorFailsClosed(t *testing.T) {
	cases := []struct {
		name      string
		engine    string
		wantFloor int
		wantErr   bool
	}{
		{name: "exact >=22.12.0", engine: ">=22.12.0", wantFloor: 22},
		{name: "caret", engine: "^22", wantErr: true},
		{name: "empty", engine: "", wantErr: true},
		{name: "non-numeric", engine: ">=x", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseNodeFloor(tc.engine)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseNodeFloor(%q) = %d, want error", tc.engine, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseNodeFloor(%q) unexpected error: %v", tc.engine, err)
			}
			if got != tc.wantFloor {
				t.Fatalf("parseNodeFloor(%q) = %d, want %d", tc.engine, got, tc.wantFloor)
			}
		})
	}
}

// Positive, negative and boundary: ParseNodeFloor reads >= minimums with up to three numeric
// segments and refuses every other form.
func TestParseNodeFloorSemver(t *testing.T) {
	cases := []struct {
		name      string
		engine    string
		wantFloor NodeVersion
		wantErr   bool
	}{
		{name: "semver >=22.23.4", engine: ">=22.23.4", wantFloor: NodeVersion{22, 23, 4}},
		{name: "two-part >=22.12", engine: ">=22.12", wantFloor: NodeVersion{22, 12, 0}},
		{name: "single-part >=20", engine: ">=20", wantFloor: NodeVersion{20, 0, 0}},
		{name: "outer spaces", engine: " >=22.23.4 ", wantFloor: NodeVersion{22, 23, 4}},
		{name: "spaced", engine: ">= 22.23.4", wantErr: true},
		{name: "prefixed", engine: ">=v22.23.4", wantErr: true},
		{name: "extra segment", engine: ">=22.23.4.0", wantErr: true},
		{name: "caret", engine: "^22", wantErr: true},
		{name: "empty", engine: "", wantErr: true},
		{name: "non-numeric", engine: ">=x.y", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseNodeFloor(tc.engine)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseNodeFloor(%q) = %s, want error", tc.engine, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseNodeFloor(%q) unexpected error: %v", tc.engine, err)
			}
			if got != tc.wantFloor {
				t.Fatalf("ParseNodeFloor(%q) = %s, want %s", tc.engine, got, tc.wantFloor)
			}
		})
	}
}

// Negative: ParseNodeFloor's error names no file, so a preset caller is not pointed at the gate's
// package.json; the gate's own reader adds that path.
func TestParseNodeFloorErrorOmitsFilePath(t *testing.T) {
	_, err := ParseNodeFloor("^22")
	if err == nil {
		t.Fatal("ParseNodeFloor(^22) expected error, got nil")
	}
	if strings.Contains(err.Error(), "package.json") {
		t.Fatalf("ParseNodeFloor error %q should not name package.json", err.Error())
	}
	_, err = parseNodeFloor("^22")
	if err == nil {
		t.Fatal("parseNodeFloor(^22) expected error, got nil")
	}
	if !strings.Contains(err.Error(), Directory+"/package.json") {
		t.Fatalf("parseNodeFloor error %q does not contain %s/package.json", err.Error(), Directory)
	}
}

// TestParseNodeVersion accepts release tags and rejects malformed or overflowing segments.
func TestParseNodeVersion(t *testing.T) {
	want := NodeVersion{22, 23, 4}
	if got, err := ParseNodeVersion("v22.23.4"); err != nil || got != want {
		t.Fatalf("ParseNodeVersion(v22.23.4) = %v, %v, want %v", got, err, want)
	}
	for _, input := range [...]string{"22.23.4.0", "22.x.4", "22..4", "22.23.18446744073709551616"} {
		if got, err := ParseNodeVersion(input); err == nil {
			t.Errorf("ParseNodeVersion(%q) = %v, want error", input, got)
		}
	}
}

// Boundary: Compare orders versions by major, minor and patch, and equal versions compare 0.
func TestNodeVersionCompare(t *testing.T) {
	base := NodeVersion{22, 23, 4}
	if got := base.Compare(base); got != 0 {
		t.Errorf("%s.Compare(%s) = %d, want 0", base, base, got)
	}
	for _, next := range [...]NodeVersion{{23, 0, 0}, {22, 24, 0}, {22, 23, 5}} {
		if got := base.Compare(next); got != -1 {
			t.Errorf("%s.Compare(%s) = %d, want -1", base, next, got)
		}
		if got := next.Compare(base); got != 1 {
			t.Errorf("%s.Compare(%s) = %d, want 1", next, base, got)
		}
	}
}

func setupNodeStepFault(workflowYAML string) string {
	spec, err := ghworkflow.Parse([]byte(workflowYAML))
	if err != nil {
		return "parse workflow: " + err.Error()
	}
	job, ok := spec.Jobs["documentation"]
	if !ok {
		return "workflow lacks documentation job"
	}
	var setupNode *ghworkflow.Step
	for i := range job.Steps {
		if strings.HasPrefix(job.Steps[i].Uses, "actions/setup-node@") {
			setupNode = &job.Steps[i]
			break
		}
	}
	if setupNode == nil {
		return "workflow lacks setup-node step"
	}
	if _, hasVersion := setupNode.With["node-version"]; hasVersion {
		if _, hasFile := setupNode.With["node-version-file"]; hasFile {
			return "setup-node step declares both node-version and node-version-file"
		}
		return "setup-node step declares fixed node-version"
	}
	file, hasFile := setupNode.With["node-version-file"]
	if !hasFile {
		return "setup-node step lacks node-version-file"
	}
	filePath, ok := file.(string)
	if !ok || filePath != NodeVersionFile {
		return fmt.Sprintf("setup-node step uses %q, want %s", file, NodeVersionFile)
	}
	return ""
}

func TestWorkflowTakesNodeFromTheVersionFile(t *testing.T) {
	if fault := setupNodeStepFault(Workflow); fault != "" {
		t.Fatalf("Workflow fault: %s", fault)
	}
	plantedCases := map[string]struct {
		mutated   string
		wantFault string
	}{
		"fixed node-version: 24": {
			mutated:   mutateWorkflow(t, "          node-version-file: .node-version\n", "          node-version: \"24\"\n"),
			wantFault: "declares fixed node-version",
		},
		"other file": {
			mutated:   mutateWorkflow(t, "          node-version-file: .node-version\n", "          node-version-file: .other-node-version\n"),
			wantFault: ".other-node-version",
		},
		"both keys": {
			mutated:   mutateWorkflow(t, "          node-version-file: .node-version\n", "          node-version-file: .node-version\n          node-version: \"24\"\n"),
			wantFault: "declares both node-version and node-version-file",
		},
	}
	for name, tc := range plantedCases {
		t.Run(name, func(t *testing.T) {
			fault := setupNodeStepFault(tc.mutated)
			if !strings.Contains(fault, tc.wantFault) {
				t.Fatalf("setupNodeStepFault() = %q, want fault containing %q", fault, tc.wantFault)
			}
		})
	}
}

// Positive: the shipped text reads the file, and so do the earlier texts released after the file
// (before-review-concurrency, empty-group-base). Negative: every text older than the file names its release, so an
// unedited copy that a locked engine keeps is told apart. Boundary: a copy reading another file is
// not read as this one.
func TestReadsNodeVersionFile(t *testing.T) {
	if !ReadsNodeVersionFile([]byte(Workflow)) {
		t.Fatal("the shipped workflow does not read the version file")
	}
	entries, err := filepath.Glob(filepath.Join(priorTextDir, "praetor-docs.*"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("no earlier workflow texts: %v", err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(entry)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(entry)
		afterFile := strings.Contains(name, "before-review-concurrency") || strings.Contains(name, "empty-group-base")
		if ReadsNodeVersionFile(data) != afterFile {
			t.Fatalf("%s: reads the version file = %v, want %v", entry, !afterFile, afterFile)
		}
	}
	other := mutateWorkflow(t, "node-version-file: .node-version", "node-version-file: .nvmrc")
	if ReadsNodeVersionFile([]byte(other)) {
		t.Fatal("a copy reading .nvmrc counts as reading the version file")
	}
}
