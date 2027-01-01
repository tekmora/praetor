// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"path/filepath"
	"strings"
	"testing"
)

// The pre-commit jobs of the files below, as a group list and as a flow mapping of JSON.
const (
	groupedCalls = "      group:\n        jobs:\n          - run: " + contextCall + "\n          - run: " + auditCall + "\n"
	jsonCalls    = `{"pre-commit":{"commands":{"context-check":{"run":"` + contextCall + `"},` +
		`"hiss-audit":{"run":"` + auditCall + `"}}}}`
	tomlCalls = "[pre-commit.commands.context-check]\nrun = \"" + contextCall + "\"\n" +
		"[pre-commit.commands.hiss-audit]\nrun = \"" + auditCall + "\"\n"
)

// Negative: lefthook runs the run line or the script of an entry and drops a group beside it, so
// calls inside such a group are not verified.
func TestAuditLefthook_Negative_GroupBesideRunOrScript(t *testing.T) {
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: "pre-commit:\n  jobs:\n    - name: governance\n" +
		"      run: \"true\"\n" + groupedCalls}), "pre-commit/jobs/governance may run it")
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: "pre-commit:\n  jobs:\n    - script: noop.sh\n" +
		"      runner: sh\n" + groupedCalls}), "pre-commit/scripts/noop.sh may run it")
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: "pre-commit:\n  jobs:\n    - name: gov\n      run: " +
		contextCall + "\n" + groupedCalls + "    - run: " + auditCall + "\n"}), "pre-commit/jobs/gov: group beside run or script")
}

// Negative: a file lefthook reads besides the main one that sets pre-commit leaves the main
// file's jobs open, whatever it says there; the audit neither verifies nor refuses then, and
// names the file.
func TestAuditLefthook_Negative_OtherFileSetsPreCommit(t *testing.T) {
	const local = "lefthook-local.yml"
	sets := " sets pre-commit"
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"local replaces a group": {map[string]string{
			lefthookFile: "pre-commit:\n  jobs:\n    - name: governance\n" + groupedCalls,
			local:        "pre-commit:\n  jobs:\n    - name: governance\n      run: \"true\"\n"}, local + sets},
		"commented JSON": {map[string]string{lefthookFile: "extends: [gov.jsonc]\n" + governanceJobs,
			"gov.jsonc": "{\n  /* governance */ \"pre-commit\": { \"commands\": { \"hiss-audit\": { \"skip\": true } } }\n}\n"},
			"gov.jsonc" + sets},
		"run template": {map[string]string{
			lefthookFile: "extends: [gov.yml]\n" + strings.NewReplacer(contextCall, `"true"`, auditCall, `"true"`).Replace(governanceJobs),
			"gov.yml":    governanceJobs,
			local:        strings.NewReplacer(contextCall, `"{cmd}"`, auditCall, `"{cmd}"`).Replace(governanceJobs)}, "gov.yml" + sets},
		"calls only in an extended file": {map[string]string{lefthookFile: "extends: ['hooks/*.yml']\n",
			"hooks/a.yml": "extends: [deeper/b.yaml]\n", "deeper/b.yaml": governanceJobs}, "deeper/b.yaml" + sets},
		"calls only in the local file": {map[string]string{lefthookFile: "# nothing committed\n",
			local: governanceJobs}, local + sets},
		"local switches a job off": {map[string]string{lefthookFile: governanceJobs,
			local: "pre-commit:\n  commands:\n    hiss-audit:\n      skip: true\n"}, local + sets},
		"local excludes a job": {map[string]string{lefthookFile: governanceJobs,
			local: "pre-commit:\n  exclude_tags:\n    - hiss-audit\n"}, local + sets},
		"empty jobs key": {map[string]string{lefthookFile: governanceJobs,
			local: "pre-commit:\n  jobs:\n  #  - name: lint\n"}, local + sets},
		"toml local": {map[string]string{lefthookFile: governanceJobs,
			"lefthook-local.toml": "[pre-commit.commands.hiss-audit]\nskip = true\n"}, "lefthook-local.toml" + sets},
		"no call anywhere": {map[string]string{lefthookFile: "# nothing\n",
			local: "pre-commit:\n  commands:\n    lint:\n      run: golangci-lint run\n"}, local + sets},
		"setting in the local file": {map[string]string{lefthookFile: governanceJobs, local: "rc: hook.rc\n"},
			local + ": setting rc: can change what every job runs"},
		"unknown format": {map[string]string{lefthookFile: "extends: [gov.conf]\n", "gov.conf": governanceJobs},
			"gov.conf cannot be read"},
	} {
		t.Run(name, func(t *testing.T) { mustWarn(t, lefthookRepo(t, tc.files), tc.want) })
	}
}

// Boundary: a file that says nothing about pre-commit leaves the main file's jobs as they are:
// no pre-commit key, a key with nothing but comments below it, or another hook.
func TestAuditLefthook_Boundary_OtherFileSaysNothingAboutPreCommit(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"commented local": {"lefthook-local.yml": "pre-commit:\n  # commands:\n  #   gofmt:\n  #     skip: true\n"},
		"another hook":    {"lefthook-local.yml": "pre-push:\n  commands:\n    t:\n      run: make test\n"},
		"empty local":     {"lefthook-local.yml": "# mine\n"},
		"commented JSONC": {"lefthook-local.jsonc": "{// mine\n}\n"},
		"null in extends": {"extra.yml": "pre-commit:\n"},
		"later main name": {".lefthook.yml": "pre-commit:\n  skip: true\n"},
	} {
		t.Run(name, func(t *testing.T) {
			files[lefthookFile] = governanceJobs
			if _, extended := files["extra.yml"]; extended {
				files[lefthookFile] = "extends: [extra.yml]\n" + governanceJobs
			}
			mustVerify(t, lefthookRepo(t, files))
		})
	}
}

// The main configuration is the one lefthook loads. YAML and plain JSON are verified
// (Positive); JSONC and TOML that set pre-commit are not, and are not refused either (Negative).
func TestAuditLefthook_Boundary_MainFileNames(t *testing.T) {
	for name, body := range map[string]string{
		"lefthook.yaml": governanceJobs, ".lefthook.yml": governanceJobs, ".config/lefthook.yml": governanceJobs,
		"lefthook.json": jsonCalls,
	} {
		t.Run(name, func(t *testing.T) {
			root := lefthookRepo(t, map[string]string{name: body})
			mustVerify(t, root)
			if got, err := AuditGitHookConfig(t.Context(), nil, root); err != nil || got.File != name {
				t.Fatalf("%+v, %v", got, err)
			}
		})
	}
	for name, body := range map[string]string{"lefthook.jsonc": "// mine\n" + jsonCalls, "lefthook.toml": tomlCalls} {
		t.Run(name, func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, map[string]string{name: body}), name+" sets pre-commit and is neither YAML nor plain JSON")
		})
	}
}

// Boundary: a step names the launcher where the checkout holds it, praetorctl where it does not.
func TestAuditLefthook_Boundary_StepNamesTheProgram(t *testing.T) {
	const add = "To be verified, add to pre-commit.commands of lefthook.yml the job praetor-compile-context with run "
	mustMiss(t, lefthookRepo(t, mainFile(lintOnly)), add+"'"+contextCall+"' and the job praetor-audit with run '"+auditCall+"'")
	bare := t.TempDir()
	mustWrite(t, filepath.Join(bare, lefthookFile), lintOnly)
	mustMiss(t, bare, add+"'praetorctl compile-context --verify' and the job praetor-audit with run 'praetorctl audit --offline'")
}

// The installed lefthook hook is judged by the main file lefthook loads, whatever its name
// (Positive), and refused for a checkout that holds none (Negative).
func TestAuditInstalledGitHook_OtherMainName(t *testing.T) {
	root, hooks := hookRunnerRepo(t, false, "")
	installTestHook(t, hooks, lefthookHookExcerpt, 0o700)
	if got, err := AuditInstalledGitHook(t.Context(), root); err == nil || !strings.Contains(err.Error(), "lefthook.yml is missing") {
		t.Fatalf("no configuration: %q, %v", got, err)
	}
	mustWrite(t, filepath.Join(root, filepath.FromSlash(engineLauncherFile)), engineLauncherScript)
	mustWrite(t, filepath.Join(root, "lefthook.yaml"), governanceJobs)
	got, err := AuditInstalledGitHook(t.Context(), root)
	if err != nil || !strings.HasSuffix(got, "lefthook.yaml) verified active.") {
		t.Fatalf("lefthook.yaml: %q, %v", got, err)
	}
}
