// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
)

func cmdFromLine(t *testing.T, line string) shellCommand {
	t.Helper()
	fields, err := scriptFields(line)
	if err != nil {
		t.Fatalf("scriptFields(%q): %v", line, err)
	}
	cmds := scriptCommands(fields)
	if len(cmds) == 0 {
		t.Fatalf("no commands in %q", line)
	}
	return parseShellCommand(cmds[0])
}

// Step 1: Script named after the tool.
// Count: node tools/markdownlint/verify.mjs (T=markdownlint),
// python3 -B scripts/test_hiss_semgrep.py (T=semgrep), ./scripts/run-gitleaks.sh (T=gitleaks).
// Must not count: python3 scripts/notsemgrepish.py, echo semgrep.
func TestCommandRunsTool_ScriptTools(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name      string
		line      string
		tool      string
		wantMatch bool
	}{
		{
			name:      "node markdownlint script in directory",
			line:      "node tools/markdownlint/verify.mjs",
			tool:      "markdownlint",
			wantMatch: true,
		},
		{
			name:      "python3 semgrep script with -B flag and underscore words",
			line:      "python3 -B scripts/test_hiss_semgrep.py",
			tool:      "semgrep",
			wantMatch: true,
		},
		{
			name:      "direct executable script named run-gitleaks.sh",
			line:      "./scripts/run-gitleaks.sh",
			tool:      "gitleaks",
			wantMatch: true,
		},
		{
			name:      "notsemgrepish is not a word match for semgrep",
			line:      "python3 scripts/notsemgrepish.py",
			tool:      "semgrep",
			wantMatch: false,
		},
		{
			name:      "echo semgrep is not a script execution",
			line:      "echo semgrep",
			tool:      "semgrep",
			wantMatch: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := cmdFromLine(t, tc.line)
			got := commandRunsTool(ctx, cmd, config.DeclaredLinter{Name: tc.tool}, nil, nil)
			if got != tc.wantMatch {
				t.Fatalf("commandRunsTool(%q, %q) = %v; want %v", tc.line, tc.tool, got, tc.wantMatch)
			}
		})
	}
}

func TestScriptPathMatchesTool_3D_Positive(t *testing.T) {
	tests := []struct {
		path string
		tool string
	}{
		{"run-clang-tidy.py", "clang-tidy"},
		{"clang_tidy_run.sh", "clang-tidy"},
		{"scripts/ci/clang-tidy/run.py", "clang-tidy"},
		{"scripts/ci/clang_tidy/run.py", "clang-tidy"},
		{"tools/run-golangci-lint.sh", "golangci-lint"},
	}
	for _, tc := range tests {
		if !scriptPathMatchesTool(tc.path, tc.tool) {
			t.Errorf("scriptPathMatchesTool(%q, %q) = false; want true", tc.path, tc.tool)
		}
	}
}

func TestScriptPathMatchesTool_3D_Negative(t *testing.T) {
	tests := []struct {
		path string
		tool string
	}{
		{"clang-tidyx.py", "clang-tidy"},
		{"xclang-tidy.py", "clang-tidy"},
		{"scripts/notsemgrepish.py", "semgrep"},
		{"scripts/ci/other.py", "clang-tidy"},
	}
	for _, tc := range tests {
		if scriptPathMatchesTool(tc.path, tc.tool) {
			t.Errorf("scriptPathMatchesTool(%q, %q) = true; want false", tc.path, tc.tool)
		}
	}
}

func TestScriptPathMatchesTool_3D_Boundary(t *testing.T) {
	tests := []struct {
		path      string
		tool      string
		wantMatch bool
	}{
		{"clang-tidy", "clang-tidy", true},
		{"clang-tidy.py", "clang-tidy", true},
		{"", "clang-tidy", false},
		{"run-clang-tidy.py", "", false},
		{"test_semgrep_run.py", "semgrep", true},
	}
	for _, tc := range tests {
		got := scriptPathMatchesTool(tc.path, tc.tool)
		if got != tc.wantMatch {
			t.Errorf("scriptPathMatchesTool(%q, %q) = %v; want %v", tc.path, tc.tool, got, tc.wantMatch)
		}
	}
}

// Step 2: go tool and go run runners.
// `go tool [flags] T` and `go run [flags] <path ending /T or /T@version>` count for T.
func TestCommandRunsTool_GoRunners(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name      string
		line      string
		tool      string
		wantMatch bool
	}{
		{
			name:      "go tool with -modfile flag",
			line:      "go tool -modfile=tools/go/go.mod gitleaks detect",
			tool:      "gitleaks",
			wantMatch: true,
		},
		{
			name:      "go tool without flags",
			line:      "go tool gitleaks detect",
			tool:      "gitleaks",
			wantMatch: true,
		},
		{
			name:      "go run with versioned import path",
			line:      "go run github.com/golangci/golangci-lint/cmd/golangci-lint@v1.60.0 run",
			tool:      "golangci-lint",
			wantMatch: true,
		},
		{
			name:      "go run with local path",
			line:      "go run ./cmd/gitleaks detect",
			tool:      "gitleaks",
			wantMatch: true,
		},
		{
			name:      "go run unrelated command",
			line:      "go run ./cmd/other",
			tool:      "gitleaks",
			wantMatch: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := cmdFromLine(t, tc.line)
			got := commandRunsTool(ctx, cmd, config.DeclaredLinter{Name: tc.tool}, nil, nil)
			if got != tc.wantMatch {
				t.Fatalf("commandRunsTool(%q, %q) = %v; want %v", tc.line, tc.tool, got, tc.wantMatch)
			}
		})
	}
}

// TestParseTargetLineDelimiter checks which rule supplies the ui-gates prerequisite.
func TestParseTargetLineDelimiter(t *testing.T) {
	for _, tc := range [...]struct {
		line string
		want bool
	}{
		{`aux\:tag verify-all: ui-gates`, true},
		{"verify-all:: ui-gates", true},
		{"NAME := aux\n$(NAME) verify-all: ui-gates", true},
		{"$(NAME) verify-all: ui-gates\nNAME := aux", false},
		{"verify-all ::= ui-gates", false},
		{"$(UNKNOWN) verify-all: ui-gates", false},
		{"$(SRCS:.c=.o) verify-all: ui-gates", false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(tc.line), 0o600); err != nil {
			t.Fatal(err)
		}
		targets := readRootMakefile(t.Context(), dir)
		def, found := targets["verify-all"]
		if found != tc.want {
			t.Errorf("%q: found verify-all = %v, want %v", tc.line, found, tc.want)
		} else if found && !slices.Equal(def.prerequisites, []string{"ui-gates"}) {
			t.Errorf("%q: verify-all prerequisites = %q", tc.line, def.prerequisites)
		}
	}
}

// Step 3: Makefile variables expansion.
// Before reading a recipe line expand $(VAR) and ${VAR} from simple assignments
// in the root Makefile (=, :=, ::=, ?=), one level, at most 64 variables;
// an unknown variable stays as written.
func TestMakeVariableExpansion(t *testing.T) {
	lines := []string{
		"GO_SEC := go tool -modfile=tools/go/go.mod",
		"LINTER = golangci-lint",
		"FLAGS ::= --verbose",
		"EXTRA ?= check",
	}

	vars := collectMakeVariables(lines)
	if len(vars) != 4 {
		t.Fatalf("expected 4 collected variables, got %d: %+v", len(vars), vars)
	}

	tests := []struct {
		input string
		want  string
	}{
		{
			input: "$(GO_SEC) gitleaks detect",
			want:  "go tool -modfile=tools/go/go.mod gitleaks detect",
		},
		{
			input: "${LINTER} run ${FLAGS}",
			want:  "golangci-lint run --verbose",
		},
		{
			input: "$(UNKNOWN_VAR) gitleaks detect",
			want:  "$(UNKNOWN_VAR) gitleaks detect",
		},
		{
			input: "${UNDEFINED_VAR} ${EXTRA}",
			want:  "${UNDEFINED_VAR} check",
		},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			got := expandMakeVariables(tc.input, vars)
			if got != tc.want {
				t.Fatalf("expandMakeVariables(%q) = %q; want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestCommandRunsTool_OptionNamedAfterTool(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name      string
		line      string
		tool      string
		wantMatch bool
	}{
		{
			name:      "python3 script with --gitleaks flag",
			line:      `python3 -I tools/ci/secret_scan.py --gitleaks "$gitleaks"`,
			tool:      "gitleaks",
			wantMatch: true,
		},
		{
			name:      "python3 script with --gitleaks= value flag",
			line:      `python3 tools/ci/secret_scan.py --gitleaks=/usr/bin/gitleaks`,
			tool:      "gitleaks",
			wantMatch: true,
		},
		{
			name:      "direct repo script with --gitleaks",
			line:      `./tools/ci/secret_scan.py --gitleaks "$gitleaks"`,
			tool:      "gitleaks",
			wantMatch: true,
		},
		{
			name:      "near-miss --not-gitleaks must not count",
			line:      `python3 -I tools/ci/secret_scan.py --not-gitleaks "$gitleaks"`,
			tool:      "gitleaks",
			wantMatch: false,
		},
		{
			name:      "echo --gitleaks is not run by an interpreter or repo path",
			line:      `echo --gitleaks`,
			tool:      "gitleaks",
			wantMatch: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := cmdFromLine(t, tc.line)
			got := commandRunsTool(ctx, cmd, config.DeclaredLinter{Name: tc.tool}, nil, nil)
			if got != tc.wantMatch {
				t.Fatalf("commandRunsTool(%q, %q) = %v; want %v", tc.line, tc.tool, got, tc.wantMatch)
			}
		})
	}
}

func TestCommandRunsTool_RunnerSpecs(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name      string
		line      string
		tool      string
		wantMatch bool
	}{
		{
			name:      "pipx run with quoted version pinned spec",
			line:      `pipx run "yamllint==${YAMLLINT_VERSION}" .`,
			tool:      "yamllint",
			wantMatch: true,
		},
		{
			name:      "pipx run with >= version spec",
			line:      `pipx run 'yamllint>=1.2.0' .`,
			tool:      "yamllint",
			wantMatch: true,
		},
		{
			name:      "pipx run with ~= version spec",
			line:      `pipx run "yamllint~=1.2.0" .`,
			tool:      "yamllint",
			wantMatch: true,
		},
		{
			name:      "npx with quoted @version spec and flags",
			line:      `npx --yes "markdownlint-cli2@${MARKDOWNLINT_VERSION}"`,
			tool:      "markdownlint",
			wantMatch: true,
		},
		{
			name:      "go run with version spec and env var",
			line:      `go run "github.com/golangci/golangci-lint/cmd/golangci-lint@${VERSION}" run`,
			tool:      "golangci-lint",
			wantMatch: true,
		},
		{
			name:      "docker run with image tag and env var",
			line:      `docker run --rm ghcr.io/aquasecurity/trivy:${TRIVY_VERSION} fs .`,
			tool:      "trivy",
			wantMatch: true,
		},
		{
			name:      "near-miss pipx run yamllint-extra must not count",
			line:      `pipx run yamllint-extra`,
			tool:      "yamllint",
			wantMatch: false,
		},
		{
			name:      "near-miss pipx run with versioned yamllint-extra must not count",
			line:      `pipx run "yamllint-extra==1.0"`,
			tool:      "yamllint",
			wantMatch: false,
		},
		{
			name:      "near-miss uvx yamllint-extra must not count",
			line:      `uvx yamllint-extra`,
			tool:      "yamllint",
			wantMatch: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := cmdFromLine(t, tc.line)
			got := commandRunsTool(ctx, cmd, config.DeclaredLinter{Name: tc.tool}, nil, nil)
			if got != tc.wantMatch {
				t.Fatalf("commandRunsTool(%q, %q) = %v; want %v", tc.line, tc.tool, got, tc.wantMatch)
			}
		})
	}
}

func TestCommandRunsTool_WrapperPrograms(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name      string
		line      string
		tool      string
		wantMatch bool
	}{
		{
			name:      "xargs -r shellcheck -x",
			line:      `xargs -r shellcheck -x`,
			tool:      "shellcheck",
			wantMatch: true,
		},
		{
			name:      "xargs with -I placeholder flag",
			line:      `xargs -I {} shellcheck {}`,
			tool:      "shellcheck",
			wantMatch: true,
		},
		{
			name:      "xargs with multiple value flags",
			line:      `xargs -n 1 -P 4 shellcheck`,
			tool:      "shellcheck",
			wantMatch: true,
		},
		{
			name:      "find -exec shellcheck",
			line:      `find . -name '*.sh' -exec shellcheck {} +`,
			tool:      "shellcheck",
			wantMatch: true,
		},
		{
			name:      "env with VAR=x assignments",
			line:      `env VAR=x shellcheck -x`,
			tool:      "shellcheck",
			wantMatch: true,
		},
		{
			name:      "sudo shellcheck",
			line:      `sudo shellcheck -x`,
			tool:      "shellcheck",
			wantMatch: true,
		},
		{
			name:      "time shellcheck",
			line:      `time shellcheck -x`,
			tool:      "shellcheck",
			wantMatch: true,
		},
		{
			name:      "nice -n 10 shellcheck",
			line:      `nice -n 10 shellcheck -x`,
			tool:      "shellcheck",
			wantMatch: true,
		},
		{
			name:      "near-miss xargs echo shellcheck must not count",
			line:      `xargs echo shellcheck`,
			tool:      "shellcheck",
			wantMatch: false,
		},
		{
			name:      "near-miss find -exec echo shellcheck must not count",
			line:      `find . -exec echo shellcheck {} +`,
			tool:      "shellcheck",
			wantMatch: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := cmdFromLine(t, tc.line)
			got := commandRunsTool(ctx, cmd, config.DeclaredLinter{Name: tc.tool}, nil, nil)
			if got != tc.wantMatch {
				t.Fatalf("commandRunsTool(%q, %q) = %v; want %v", tc.line, tc.tool, got, tc.wantMatch)
			}
		})
	}
}

// A target stays reachable when the prerequisite and the rule head name it by the same variable.
func TestMeasureWorkflowLinters_VariablePrerequisite(t *testing.T) {
	for _, tc := range []struct {
		name, makefile string
		want           bool
	}{
		{"whole name", "LINT := lint-go\nci: $(LINT)\n$(LINT):\n\ttrivy config .\n", true},
		{"part of a path", "STAMPS := build/stamps\nci: $(STAMPS)/lint\n$(STAMPS)/lint:\n\ttrivy config .\n", true},
		{"literal rule", "LINT := lint-go\nci: test ${LINT}\nlint-go:\n\ttrivy config .\n", true},
		{"two names in one variable", "ALL := test lint-go\nci: $(ALL)\nlint-go:\n\ttrivy config .\n", true},
		{"fixed after the rule", "ci: $(LINT)\nLINT := lint-go\nlint-go:\n\ttrivy config .\n", false},
		{"name taken out by a function", "SKIP := lint-go\nALL := test lint-go\nci: $(filter-out $(SKIP) docs,$(ALL))\ntest:\n\ttrue\nlint-go:\n\ttrivy config .\n", false},
		{"condition that is empty", "LINT := lint-go\nci: $(if $(EMPTY), $(LINT) )\n$(LINT):\n\ttrivy config .\n", false},
		{"list over the bound of a line", "LONG := " + strings.Repeat("x", 4000) + "\nLINT := lint-go\nci: $(LINT)" + strings.Repeat(" $(LONG)", 3) +
			"\nlint-go:\n\ttrivy config .\n", false},
		{"another target", "LINT := lint-go\nci: $(OTHER)\n$(LINT):\n\ttrivy config .\n", false},
	} {
		root := t.TempDir()
		writeTestPackageJSON(t, root, "Makefile", tc.makefile)
		writeTestPackageJSON(t, root, ".github/workflows/ci.yml", "jobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make ci\n")
		got, err := MeasureWorkflowLinters(t.Context(), root, []config.DeclaredLinter{{Name: "trivy"}})
		if err != nil || got.Present["trivy"] != tc.want {
			t.Errorf("%s: %+v, %v, want %t", tc.name, got, err, tc.want)
		}
	}
}

// TestMeasureWorkflowLinters_EquivalentRecipes checks that runner expansion preserves
// both the mode and the exit code while still crediting the separate program declaration.
func TestMeasureWorkflowLinters_EquivalentRecipes(t *testing.T) {
	candidates := []config.DeclaredLinter{
		{Name: "checkov", Equivalents: []config.LinterEquivalent{{Program: "trivy", Mode: "config", ExitCode: "1"}}},
		{Name: "trivy"},
	}
	for _, tc := range []struct {
		name, command string
		want          bool
	}{
		{"make target", "make scan", true},
		{"chained package scripts", "npm run scan", true},
		{"nonbinding package script", "npm run report", false},
		{"wrong container mode", "podman run --rm -- aquasec/trivy:1 fs --exit-code 1 .", false},
		{"wrapped image", "xargs -n 1 docker run -v src:/src -- aquasec/trivy:1 config --exit-code=1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTestPackageJSON(t, root, "Makefile", "scan:\n\ttrivy config --exit-code 1 .\n")
			writeTestPackageJSON(t, root, "package.json", `{"scripts":{"scan":"npm run lint","lint":"trivy config --exit-code 1 .","report":"trivy config ."}}`)
			writeTestPackageJSON(t, root, ".github/workflows/ci.yml", "jobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: "+tc.command+"\n")
			got, err := MeasureWorkflowLinters(t.Context(), root, candidates)
			if err != nil || !got.Present["trivy"] || got.Present["checkov"] != tc.want {
				t.Fatalf("got %+v, %v, want trivy and checkov=%t", got, err, tc.want)
			}
		})
	}
}
