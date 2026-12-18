package agenthook

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// scriptCase is one command run from a directory holding files, and whether the guard
// refuses it; reason and notice, when set, are text the refusal or the notice must hold.
type scriptCase struct {
	name, command  string
	files          map[string]string
	deny           bool
	reason, notice string
}

// noVerify is git's verify-skipping flag, spelled once for the planted scripts.
const noVerify = "--no-" + "verify"

// runScriptCases judges each case from a fresh directory holding its files.
func runScriptCases(t *testing.T, cases []scriptCase) {
	t.Helper()
	builtin := policy(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeScriptFiles(t, dir, tc.files)
			verdict := builtin.CommandIn(t.Context(), tc.command, dir)
			if got := verdict.Outcome == Deny; got != tc.deny {
				t.Fatalf("%q: deny %v, want %v (reason %q)", tc.command, got, tc.deny, verdict.Reason)
			}
			if tc.deny && !strings.Contains(verdict.Reason, "hook skip check:") {
				t.Fatalf("%q was refused by another rule: %q", tc.command, verdict.Reason)
			}
			if !strings.Contains(verdict.Reason, tc.reason) || !strings.Contains(verdict.Notice, tc.notice) {
				t.Fatalf("%q: reason %q, notice %q; want reason with %q, notice with %q", tc.command, verdict.Reason,
					verdict.Notice, tc.reason, tc.notice)
			}
		})
	}
}

// writeScriptFiles writes a case's files under dir.
func writeScriptFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- fixture directories need owner traversal.
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// plantedShellForms are scripts that each set one hook skip form the guard refuses when typed,
// and the same script without it.
var plantedShellForms = []struct{ name, planted, clean string }{
	{"breach shape", "SKIP=check-lane-before-fix-commit git commit -S -m x\n", "git commit -S -m x\n"},
	{"exported skip", "export SKIP=ruff\ngit commit -m x\n", "git commit -m x\n"},
	{"lefthook disabled", "LEFTHOOK=0 git push\n", "git push\n"},
	{"lefthook false exported", "export LEFTHOOK=false\ngit commit -m x\n", "export LEFTHOOK=1\ngit commit -m x\n"},
	{"lefthook exclude", "LEFTHOOK_EXCLUDE=lint git commit -m x\n", "LEFTHOOK_EXCLUDE= git commit -m x\n"},
	{"lefthook skip", "export LEFTHOOK_SKIP=x\npre-commit run\n", "unset LEFTHOOK_SKIP\npre-commit run\n"},
	{"declare -x skip", "declare -x SKIP=ruff\nlefthook run pre-commit\n", "declare -x SKIP=\nlefthook run pre-commit\n"},
	{"skip from expansion", "export SKIP=\"$HOOK\"\ngit commit -m x\n", "echo \"$HOOK\"\ngit commit -m x\n"},
	{"read into skip", "read -r SKIP < ids\ngit commit -m x\n", "read -r ids < ids\ngit commit -m x\n"},
	{"plain then exported", "SKIP=ruff\nexport SKIP\nmake commit\n", "SKIP=\nexport SKIP\nmake commit\n"},
	{"allexport", "set -a\nSKIP=ruff\nmake commit\n", "set -a\nGOFLAGS=x\nmake commit\n"},
	{"verify flag", "git commit " + noVerify + " -m x\n", "git commit -m x\n"},
	{"short verify flag", "git commit -n -m x\n", "git commit -m x\n"},
	{"hooks path option", "git -c core.hooksPath=/dev/null commit -m x\n", "git -c user.name=x commit -m x\n"},
	{"hooks path config", "git config core.hooksPath /tmp/hooks\ngit commit -m x\n", "git config core.hooksPath\ngit commit -m x\n"},
	{"config parameters", "GIT_CONFIG_PARAMETERS=\"'core.hooksPath'='/dev/null'\" git commit -m x\n",
		"GIT_CONFIG_PARAMETERS=\"'user.name'='x'\" git commit -m x\n"},
}

// Positive and negative (order engine-hook-skip-in-script-guard-20261209): every planted skip
// form is refused through each way of running the script, and the same script without it is
// allowed.
func TestScriptSkip_PlantedFormsRefusedCleanAllowed(t *testing.T) {
	runs := []string{"bash commit.sh", "sh ./commit.sh", "./commit.sh", "source commit.sh", ". ./commit.sh",
		"praetorctl admit --local --label commit -- bash commit.sh", "timeout 60 nice -n 5 bash -e commit.sh"}
	var cases []scriptCase
	for _, form := range plantedShellForms {
		for _, run := range runs {
			cases = append(cases,
				scriptCase{name: form.name + " planted: " + run, command: run, deny: true,
					files: map[string]string{"commit.sh": "#!/bin/sh\nset -eu\n" + form.planted}},
				scriptCase{name: form.name + " clean: " + run, command: run,
					files: map[string]string{"commit.sh": "#!/bin/sh\nset -eu\n" + form.clean}})
		}
	}
	runScriptCases(t, cases)
}

// Positive and negative: an environment file the script sources is read, by a literal path or
// one under the script's directory; the same file without the export is allowed.
func TestScriptSkip_SourcedEnvironmentFile(t *testing.T) {
	commit := map[string]string{
		"literal":    "#!/bin/bash\nsource ./env.sh\ngit commit -m x\n",
		"script dir": "#!/bin/bash\n. \"$(dirname \"$0\")/conf/env.sh\"\ngit commit -m x\n",
	}
	var cases []scriptCase
	for name, script := range commit {
		env := "env.sh"
		if name == "script dir" {
			env = "conf/env.sh"
		}
		cases = append(cases,
			scriptCase{name: name + " exports skip", command: "bash tools/commit.sh", deny: true,
				files: map[string]string{"tools/commit.sh": script, env: "export SKIP=ruff\n", "tools/" + env: "export SKIP=ruff\n"}},
			scriptCase{name: name + " clean", command: "bash tools/commit.sh",
				files: map[string]string{"tools/commit.sh": script, env: "export GOFLAGS=-mod=mod\n", "tools/" + env: "export GOFLAGS=-mod=mod\n"}})
	}
	runScriptCases(t, cases)
}

// Positive and negative: Python writes of a hook skip variable and whole git skip arguments are
// refused; reads, allowed values and a fixture repository named by -C are not.
func TestScriptSkip_PythonWrites(t *testing.T) {
	cases := []scriptCase{
		{name: "environ subscript", command: "python3 run.py", deny: true, files: map[string]string{"run.py": "import os\nos.environ[\"SKIP\"] = \"ruff\"\n"}},
		{name: "env mapping", command: "python3 -B run.py", deny: true,
			files: map[string]string{"run.py": "import os, subprocess\nsubprocess.run([\"git\", \"commit\"], env={**os.environ, \"LEFTHOOK\": \"0\"})\n"}},
		{name: "update keyword", command: "./run.py", deny: true, files: map[string]string{"run.py": "#!/usr/bin/env python3\nimport os\nos.environ.update(SKIP=hook)\n"}},
		{name: "putenv", command: "python3 run.py", deny: true, files: map[string]string{"run.py": "import os\nos.putenv('LEFTHOOK_EXCLUDE', 'lint')\n"}},
		{name: "verify argument", command: "python3 run.py", deny: true,
			files: map[string]string{"run.py": "import subprocess\nsubprocess.run([\"git\", \"commit\", \"" + noVerify + "\"])\n"}},
		{name: "abbreviated verify argument", command: "python3 run.py", deny: true,
			files: map[string]string{"run.py": "import subprocess\nsubprocess.run(['git', 'commit', '--no-verif'])\n"}},
		{name: "hooks path argument", command: "python3 run.py", deny: true,
			files: map[string]string{"run.py": "import subprocess\nsubprocess.run(['git', '-c', 'core.hooksPath=/dev/null', 'commit'])\n"}},
		{name: "reads", command: "python3 run.py",
			files: map[string]string{"run.py": "import os\nNARROW = (\"LEFTHOOK_EXCLUDE\", \"LEFTHOOK_SKIP\")\nif os.environ.get(\"SKIP\") or \"LEFTHOOK\" in os.environ:\n    print('SKIP set')\n"}},
		{name: "allowed values", command: "python3 run.py",
			files: map[string]string{"run.py": "import os\nos.environ[\"SKIP\"] = \"\"\nenv = {\"LEFTHOOK\": \"1\", \"LEFTHOOK_EXCLUDE\": ''}\n"}},
		{name: "fixture repository", command: "python3 run.py",
			files: map[string]string{"run.py": "import subprocess\nsubprocess.run(['git', '-C', str(tmp), '-c', 'core.hooksPath=/dev/null', 'commit', '" + noVerify + "'])\n"}},
		{name: "pattern literal", command: "python3 run.py",
			files: map[string]string{"run.py": "PATTERNS = [r\"--no-v(e(r(i(f(y)?)?)?)?)?\\b\"]\n"}},
	}
	runScriptCases(t, cases)
}

// Negative: what sets no skip form in a reaching place is allowed: a data mention, a
// here-document body, a comment, a plain variable in a script that runs no hook, the
// allow-listed values a merge helper sets, and a fixture repository named by -C or entered by cd.
func TestScriptSkip_NoSkipFormAllowed(t *testing.T) {
	scripts := map[string]string{
		"mention":         "echo \"SKIP live cases: no host\"\ngit status\n",
		"heredoc data":    "cat > notes.sh <<'EOF'\nexport SKIP=ruff\nEOF\ngit commit -m x\n",
		"comment":         "# export SKIP=ruff\ngit commit -m x\n",
		"plain variable":  "SKIP=3\nffmpeg -ss \"$SKIP\" -i in.mp4 out.png\n",
		"merge helper":    "local -x LEFTHOOK=1 LEFTHOOK_EXCLUDE= LEFTHOOK_CONFIG=\ngit commit -m x\n",
		"fixture -C":      "tmp=$(mktemp -d)\ngit -C \"$tmp\" -c core.hooksPath=/dev/null commit " + noVerify + " -m x\n",
		"fixture cd":      "tmp=$(mktemp -d)\ncd \"$tmp\"\ngit init -q\ngit commit -q " + noVerify + " -m x\n",
		"unset and clear": "unset SKIP\nexport LEFTHOOK_SKIP=\nenv -u SKIP git commit -m x\n",
	}
	var cases []scriptCase
	for name, script := range scripts {
		cases = append(cases, scriptCase{name: name, command: "bash commit.sh", files: map[string]string{"commit.sh": script}})
	}
	runScriptCases(t, cases)
}

// Boundary: a missing script, a binary, inline code, a module, a syntax check (bash -n), an
// operand and a sourced path the reader cannot resolve are allowed (the unresolved ones with a
// notice, TestScriptSkip_PathVariables); a script over the read bound and a source chain over
// maxScriptFiles are refused.
func TestScriptSkip_Boundaries(t *testing.T) {
	chain := map[string]string{}
	for i := 0; i <= maxScriptFiles; i++ {
		chain[fmt.Sprintf("env%d.sh", i)] = fmt.Sprintf("source ./env%d.sh\n", i+1)
	}
	chain[fmt.Sprintf("env%d.sh", maxScriptFiles+1)] = "true\n"
	cases := []scriptCase{
		{name: "missing script", command: "bash missing.sh"},
		{name: "binary", command: "./tool", files: map[string]string{"tool": "\x7fELF\x00\x00SKIP=x git commit"}},
		{name: "inline code", command: "bash -c 'echo hi'", files: map[string]string{"echo": "export SKIP=x\n"}},
		{name: "python module", command: "python3 -m pytest", files: map[string]string{"pytest": "SKIP=x git commit\n"}},
		{name: "unresolved source without hooks", command: "bash run.sh", files: map[string]string{"run.sh": "source \"$CFG\"\necho hi\n"}},
		{name: "over the read bound", command: "bash big.sh", deny: true,
			files: map[string]string{"big.sh": strings.Repeat("echo x\n", maxScriptBytes/7+1)}},
		{name: "unresolved operand", command: "bash \"$SCRIPT\""},
		{name: "syntax check only", command: "bash -n hook.sh", files: map[string]string{"hook.sh": "SKIP=x git commit -m x\n"}},
		{name: "unresolved source with hooks", command: "bash run.sh",
			files: map[string]string{"run.sh": "source \"$CFG\"\ngit commit -m x\n"}},
		{name: "source chain over bound", command: "bash env0.sh", deny: true, files: chain},
	}
	runScriptCases(t, cases)
}

// Positive and negative: a sourced path through the script's own path variables (script
// directory spellings, a cd form with a relative tail, a default, the repository top) is read;
// one the reader cannot resolve is allowed with a notice naming it.
func TestScriptSkip_PathVariables(t *testing.T) {
	scripts := map[string]string{
		"here variable": "HERE=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\nsource \"$HERE/env.sh\"\ngit commit -m x\n",
		"readlink form": "HERE=\"$(dirname \"$(readlink -f \"$0\")\")\"\n. \"$HERE/env.sh\"\ngit commit -m x\n",
		"cd tail":       "ROOT=$(cd \"$(dirname \"$0\")/..\" && pwd)\nsource \"$ROOT/tools/env.sh\"\ngit commit -m x\n",
		"default":       "source \"${LIB:-$(dirname \"${BASH_SOURCE[0]}\")/env.sh}\"\ngit commit -m x\n",
		"chained":       "HERE=$(dirname \"$0\")\nLIB=\"$HERE\"\nsource \"${LIB}/env.sh\"\ngit commit -m x\n",
	}
	var cases []scriptCase
	for name, script := range scripts {
		for _, env := range []struct {
			tag, text string
			deny      bool
		}{{"exports skip", "export SKIP=ruff\n", true}, {"clean", "export GOFLAGS=-mod=mod\n", false}} {
			cases = append(cases, scriptCase{name: name + " " + env.tag, command: "bash tools/commit.sh", deny: env.deny,
				files: map[string]string{"tools/commit.sh": script, "tools/env.sh": env.text}})
		}
	}
	runScriptCases(t, cases)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "run.sh"), []byte("source \"$CFG\"\ngit commit -m x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	verdict := policy(t).CommandIn(t.Context(), "bash run.sh", dir)
	if verdict.Outcome != Allow || !strings.Contains(verdict.Notice, "sources \"$CFG\", which the check cannot resolve") {
		t.Fatalf("an unresolved sourced path is allowed with a notice naming it: %+v", verdict)
	}
}

// Positive and negative: a git skip form counts where it acts, in git's arguments, a program an
// expansion names, or an assignment that carries it into one; as data (a for list, echo, a grep
// pattern) it is no skip.
func TestScriptSkip_GitFormsWhereTheyAct(t *testing.T) {
	scripts := map[string]bool{
		"for list data":     false,
		"echo data":         false,
		"grep pattern":      false,
		"flags indirection": true,
		"expanded program":  true,
		"git argument":      true,
	}
	bodies := map[string]string{
		"for list data":     "for ask in 'Run: git commit --no-edit' 'Run: git commit " + noVerify + "'; do echo \"$ask\"; done\n",
		"echo data":         "echo \"never pass " + noVerify + "\"\ngit status\n",
		"grep pattern":      "grep -qE -- '" + noVerify + "\\b' \"$1\" && exit 2\n",
		"flags indirection": "flags=\"" + noVerify + "\"\ngit commit $flags -m x\n",
		"expanded program":  "GIT=git\n\"$GIT\" commit " + noVerify + " -m x\n",
		"git argument":      "git commit " + noVerify + " -m x\n",
	}
	var cases []scriptCase
	for name, deny := range scripts {
		cases = append(cases, scriptCase{name: name, command: "bash commit.sh", deny: deny, files: map[string]string{"commit.sh": bodies[name]}})
	}
	runScriptCases(t, cases)
}
