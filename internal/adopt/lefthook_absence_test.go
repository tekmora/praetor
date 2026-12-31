// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"path/filepath"
	"strings"
	"testing"
)

// onlyJob is a lefthook.yml whose one pre-commit job runs run, keys added to the job.
func onlyJob(run, keys string) string {
	return "pre-commit:\n  commands:\n    gov:\n      run: |\n        " + strings.ReplaceAll(run, "\n", "\n        ") +
		"\n" + keys
}

// Positive: absence is proven, and the audit fails, where no job runs or each one is one command
// of a tool that never runs praetorctl.
func TestAuditLefthook_Positive_ProvenAbsent(t *testing.T) {
	for _, run := range []string{
		"gofmt -l .", "goimports -w {staged_files} && git add {staged_files}", "golangci-lint run --fix ./...",
		"go test ./...", "go vet ./... # types", "go mod verify", "go build -o /dev/null .", "prettier --check .",
		"eslint --fix {staged_files}", "biome check .", "tsc --noEmit", "ruff check .", "black --check {all_files}",
		"mypy src", "pytest -k \"not slow\"", "cargo fmt --check", "cargo clippy -- -D warnings", "shellcheck {1}",
		"shfmt -d .", "yamllint '*.yml'", "actionlint", "markdownlint .", "codespell", "gitleaks protect --staged",
		"typos", "actionlint -shellcheck= -pyflakes='' ci.yml", "cargo fmt -- --config max_width=100", "prettier --config .prettierrc --check .",
	} {
		t.Run(run, func(t *testing.T) {
			mustMiss(t, lefthookRepo(t, map[string]string{lefthookFile: onlyJob(run, "")}), "pre-commit/commands/gov")
		})
	}
	mustMiss(t, lefthookRepo(t, map[string]string{lefthookFile: "pre-commit:\n  parallel: true\n  exclude_tags: slow\n" +
		"  jobs:\n    - name: fmt\n      glob: '*.go'\n      stage_fixed: true\n      skip: [merge, rebase]\n" +
		"      run: gofmt -l .\n    - name: gov\n      skip: true\n      run: " + auditCall + "\n"}), "pre-commit/commands/fmt")
	mustMiss(t, lefthookRepo(t, map[string]string{lefthookFile: "pre-push:\n  scripts:\n    gate.sh:\n      runner: sh\n"}),
		"no pre-commit job runs")
}

// Negative: everything else that does not verify warns: the audit reads no shell, no script and
// no tool it does not know, so it cannot say that the command does not run.
func TestAuditLefthook_Negative_AbsenceNotProven(t *testing.T) {
	for _, run := range []string{
		"true", "make gate", "npm run gate", "sh scripts/gov.sh", "bash scripts/gov.ksh", "./gofmt", "go run ./tools/gate",
		"go generate ./...", "go test -exec ./gate.sh ./...", "go test '-exec=./gate.sh' ./...", `go test -"exec" ./gate.sh ./...`, "go build -toolexec=./gate.sh .", "go -C tools test",
		"actionlint -shellcheck=./gate.sh ci.yml", "actionlint --pyflakes ./gate.sh", "cargo test --config target.x.runner=./gate.sh",
		"mypy --python-executable ./gate.sh .", "go build -ldflags=-extld=./gate.sh .", "go build -ldflags '-s -extld ./gate.sh' .",
		"go build -ldflags=-extar=./gate.sh .", "mypy --python-exec ./gate.sh .", "go test -exec=\" ./gate.sh\" ./...",
		"cargo test --config target.x.runner=./gate.sh -- --nocapture",
		"cargo run", "gofmt -l . && make gate", "gofmt -l .; make gate", "gofmt -l . | sh", "gofmt -l . > log",
		"gofmt $(cat list)", "$TOOL ./...", "{gov} ./...", "gofmt -l .\nmake gate", "cd tools && sh gov.sh", "cd -- tools",
		"pushd tools", "X=1 gofmt -l .", "git add . && gofmt -l .", "gofmt && git add . && make gate",
	} {
		t.Run(run, func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: onlyJob(run, "")}),
				"pre-commit/commands/gov may run it")
		})
	}
	for name, keys := range map[string]string{
		"root": "      root: svc/\n", "env": "      env: {PATH: ./stub}\n", "arguments": "      args: '; make gate'\n",
		"files": "      files: make gate\n", "condition command": "      skip:\n        - run: make gate\n",
		"other case": "      Run: make gate\n",
	} {
		t.Run(name, func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: onlyJob("gofmt -l .", keys)}),
				"pre-commit/commands/gov may run it")
		})
	}
}

// Negative: what may run a program besides the run lines of the jobs keeps absence unproven: a
// group, a script, a setup step, a key or a shape lefthook reads and the audit does not.
func TestAuditLefthook_Negative_HookRunsMoreThanLines(t *testing.T) {
	const tool = "      run: gofmt -l .\n"
	for name, body := range map[string]string{
		"group root": "  jobs:\n    - name: go\n      root: svc/\n      group:\n        jobs:\n          - run: sh ./gov.sh\n",
		"group":      "  jobs:\n    - group:\n        jobs:\n          - run: gofmt -l .\n",
		"script":     "  scripts:\n    gov.sh:\n      runner: sh\n",
		"script job": "  jobs:\n    - script: gov.sh\n      runner: sh\n",
		"setup":      "  setup:\n    - run: make gate\n  commands:\n    fmt:\n" + tool,
		"hook files": "  files: make gate\n  commands:\n    fmt:\n" + tool,
		"Jobs":       "  Jobs:\n    - run: " + auditCall + "\n",
		"Commands":   "  Commands:\n    gov:\n      run: " + auditCall + "\n",
		"a list":     "  commands:\n    - run: " + auditCall + "\n",
		"number":     "  commands:\n    7:\n      run: " + auditCall + "\n",
		"not a job":  "  jobs:\n    - make gate\n",
		"null run":   "  commands:\n    gov:\n      run:\n",
		"Run":        "  commands:\n    gov:\n      Run: " + auditCall + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: "pre-commit:\n" + body}), "may run it")
		})
	}
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: "pre-commit: make gate\n"}), "setting pre-commit")
}

// Boundary: a run or script key beside a group, with no value too, is not the form of a group,
// so the calls in the group are not verified.
func TestAuditLefthook_Boundary_EmptyRunBesideGroup(t *testing.T) {
	group := "      group:\n        jobs:\n          - run: " + contextCall + "\n          - run: " + auditCall + "\n"
	for _, key := range []string{"run:", "run: \"\"", "script:"} {
		mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: "pre-commit:\n  jobs:\n    - name: g\n      " + key + "\n" +
			group}), "key "+strings.Split(key, ":")[0]+" the audit does not read")
	}
}

// Negative: with exclude_tags, a name or a tag that is not text may be what lefthook excludes,
// so the job is not verified. Boundary: without exclude_tags it changes nothing.
func TestAuditLefthook_Negative_ExclusionOfValuesThatAreNotText(t *testing.T) {
	const reason = "a name or tag that is not text beside exclude_tags"
	tagged := governanceJobs + "      tags: [1]\n"
	excluding := func(body, value string) string {
		return strings.Replace(body, "pre-commit:\n", "pre-commit:\n  exclude_tags: "+value+"\n", 1)
	}
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: excluding(tagged, "[1]")}), reason)
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: excluding(governanceJobs, "7")}), reason)
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: excluding("pre-commit:\n  jobs:\n    - run: "+
		contextCall+"\n    - name: 7\n      run: "+auditCall+"\n", `["7"]`)}), reason)
	mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: tagged}))
}

// Boundary: a checkout with lefthook-local.yml alone runs that file, so it warns where the
// file's hook may run the commands, in the gate and with the hook installed.
func TestAuditLefthook_Boundary_LocalFileAlone(t *testing.T) {
	const local = "lefthook-local.yml"
	root := lefthookRepo(t, map[string]string{local: governanceJobs})
	got, err := AuditGitHookConfig(t.Context(), nil, root)
	if err != nil || !got.Unverified || got.File != local || !strings.Contains(got.Line, "lefthook.yml is missing") {
		t.Fatalf("%+v, %v", got, err)
	}
	installed, hooks := hookRunnerRepo(t, false, "")
	mustWrite(t, filepath.Join(installed, local), governanceJobs)
	installTestHook(t, hooks, lefthookHookExcerpt, 0o700)
	if line, err := AuditInstalledGitHook(t.Context(), installed); err != nil || !strings.HasPrefix(line, "[WARN] ") {
		t.Fatalf("installed: %q, %v", line, err)
	}
}

// Negative: a local file alone whose hook runs nothing leaves the configuration missing, and a
// local file never hides a .pre-commit-config.yaml that fails.
func TestAuditLefthook_Negative_LocalFileNeverMasks(t *testing.T) {
	const local = "lefthook-local.yml"
	for _, body := range []string{"pre-push:\n  commands:\n    t:\n      run: make test\n", "pre-commit:\n  # nothing\n",
		"pre-commit:\n  skip: true\n", strings.Replace(governanceJobs, "pre-commit:\n", "pre-commit:\n  skip: true\n", 1)} {
		_, err := AuditGitHookConfig(t.Context(), nil, lefthookRepo(t, map[string]string{local: body}))
		if err == nil || !strings.Contains(err.Error(), "lefthook.yml configuration is missing") {
			t.Fatalf("%q: %v", body, err)
		}
	}
	for _, body := range []string{governanceJobs, "pre-commit:\n  skip: true\n"} {
		root := lefthookRepo(t, map[string]string{local: body, preCommitConfigFile: "repos: []\n"})
		_, err := AuditGitHookConfig(t.Context(), nil, root)
		if err == nil || !strings.Contains(err.Error(), preCommitConfigFile+" does not run") {
			t.Fatalf("framework beside %q: %v", body, err)
		}
	}
}

// Boundary: an absolute extends path is not read, inside the repository too, and the warning
// says that and no other reason.
func TestAuditLefthook_Boundary_AbsoluteExtends(t *testing.T) {
	root := lefthookRepo(t, map[string]string{"gov.yml": "colors: false\n"})
	absolute := filepath.ToSlash(filepath.Join(root, "gov.yml"))
	mustWrite(t, filepath.Join(root, lefthookFile), "extends: ['"+absolute+"']\n"+governanceJobs)
	mustWarn(t, root, "extends "+absolute+" is an absolute path")
	got, err := AuditGitHookConfig(t.Context(), nil, root)
	if err != nil || strings.Contains(got.Line, "outside the repository") {
		t.Fatalf("%+v, %v", got, err)
	}
}
