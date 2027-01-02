// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The engine calls of the generated lefthook.yml, and its two pre-commit governance jobs.
const (
	contextCall = "sh .config/lefthook/engine.sh compile-context --verify"
	auditCall   = "sh .config/lefthook/engine.sh audit --offline"
	contextJob  = "    context-check:\n      run: " + contextCall + "\n"
	auditJob    = "    hiss-audit:\n      run: " + auditCall + "\n"

	governanceJobs = "pre-commit:\n  commands:\n" + contextJob + auditJob
)

// lefthookRepo writes files (slash paths) below a new directory, beside the current hook launcher.
func lefthookRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, filepath.FromSlash(engineLauncherFile)), engineLauncherScript)
	for name, body := range files {
		mustWrite(t, filepath.Join(root, filepath.FromSlash(name)), body)
	}
	return root
}

// auditWith is lefthook.yml holding the context job and an audit job whose run line is run.
func auditWith(run string) string {
	return "pre-commit:\n  commands:\n" + contextJob + "    hiss-audit:\n      run: |\n        " +
		strings.ReplaceAll(run, "\n", "\n        ") + "\n"
}

// mustVerify fails unless the gate passes root's configuration, its line holding every want.
func mustVerify(t *testing.T, root string, want ...string) {
	t.Helper()
	got, err := AuditGitHookConfig(t.Context(), nil, root)
	if err != nil || got.Unverified || got.Runner != string(runnerLefthook) || !strings.HasPrefix(got.Line, "[PASS] ") {
		t.Fatalf("not verified: %+v, %v", got, err)
	}
	mustHold(t, got.Line, want)
}

// mustWarn fails unless the gate accepts root's configuration as unverified, naming every want.
func mustWarn(t *testing.T, root string, want ...string) {
	t.Helper()
	got, err := AuditGitHookConfig(t.Context(), nil, root)
	if err != nil || !got.Unverified || got.Runner != string(runnerLefthook) || !strings.HasPrefix(got.Line, "[WARN] ") {
		t.Fatalf("not a warning: %+v, %v", got, err)
	}
	mustHold(t, got.Line, append([]string{"cannot confirm that a commit runs"}, want...))
}

// mustMiss fails unless the gate refuses root's configuration, naming every want.
func mustMiss(t *testing.T, root string, want ...string) {
	t.Helper()
	got, err := AuditGitHookConfig(t.Context(), nil, root)
	if err == nil || !strings.HasPrefix(err.Error(), "[FAIL] ") {
		t.Fatalf("not refused: %+v, %v", got, err)
	}
	mustHold(t, err.Error(), append([]string{"has no pre-commit job of its own for "}, want...))
}

// mustHold fails unless text holds every want.
func mustHold(t *testing.T, text string, want []string) {
	t.Helper()
	for _, part := range want {
		if !strings.Contains(text, part) {
			t.Errorf("lacks %q: %s", part, text)
		}
	}
}

// Positive: one plain job per command is verified, however the one engine call is spelled,
// with comments, a closing ";" and redirections, and in groups.
func TestAuditLefthook_Positive_PlainEngineCall(t *testing.T) {
	for name, run := range map[string]string{
		"launcher": auditCall, "bare": "praetorctl audit", "legacy name": "standardsctl audit --offline",
		"stderr to stdout": auditCall + " 2>&1", "to stderr": auditCall + " >&2", "descriptor": auditCall + " 1>&2",
		"to null": auditCall + " >/dev/null 2>&1", "from null": auditCall + " 2>&1 < /dev/null",
		"comments": "# gate\n" + auditCall + " # before a commit", "closing": auditCall + ";",
	} {
		t.Run(name, func(t *testing.T) { mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: auditWith(run)})) })
	}
	mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: "pre-commit:\n  parallel: true\n  jobs:\n" +
		"    - group:\n        piped: true\n        jobs:\n          - run: " + contextCall + "\n" +
		"          - name: gov\n            run: " + auditCall + "\n            skip: false\n"}))
}

// Negative: a command is missing where nothing runs before a commit that could be it: an empty or
// comment-only file, jobs no git state starts, jobs before a push only, and tools that never run
// praetorctl. Boundary: one engine job beside none for the other command warns.
func TestAuditLefthook_Negative_Missing(t *testing.T) {
	const both = "for 'praetorctl compile-context --verify' and 'praetorctl audit' (no "
	for name, body := range map[string]string{
		"comment only": "# praetorctl audit\n", "empty": "", "no jobs": "pre-commit:\n  commands: {}\n",
		"other kind": "pre-commit:\n  commands:\n    fmt:\n      glob: '*.go'\n      run: gofmt -l {staged_files}\n" +
			"    lint:\n      run: golangci-lint run\n",
		"pre-push only": strings.Replace(governanceJobs, "pre-commit:", "pre-push:", 1),
		"hook skipped":  strings.Replace(governanceJobs, "pre-commit:\n", "pre-commit:\n  skip: true\n", 1),
		"jobs skipped":  strings.ReplaceAll(governanceJobs, "      run:", "      skip: true\n      run:"),
		"never only":    strings.ReplaceAll(governanceJobs, "      run:", "      only: false\n      run:"),
		"excluded": strings.Replace(governanceJobs, "pre-commit:\n",
			"pre-commit:\n  exclude_tags: [context-check, hiss-audit]\n", 1),
		"extends absent": "extends: [missing.yml]\n",
	} {
		t.Run(name, func(t *testing.T) { mustMiss(t, lefthookRepo(t, map[string]string{lefthookFile: body}), both) })
	}
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: "pre-commit:\n  commands:\n" + contextJob}),
		"'praetorctl audit' (pre-commit/commands/context-check may run it)")
	mustMiss(t, lefthookRepo(t, map[string]string{lefthookFile: "extends: missing.yml\n"}), "only as a list", "no pre-commit job runs")
}

// Boundary: a job that calls the command and leaves open that it runs is unverified and names why: a filter, a condition, an
// environment that can put another program first, a step before it, other arguments, or a program called by its path.
func TestAuditLefthook_Boundary_JobInDoubt(t *testing.T) {
	job := "pre-commit/commands/hiss-audit: "
	for reason, keys := range map[string]string{
		"filtered by glob": "glob: '*.go'", "filtered by files": "files: git ls-files", "filtered by exclude": "exclude: ['*']",
		"filtered by file_types": "file_types: symlink", "run in another directory (root)": "root: sub/",
		"conditional on skip": "skip: [merge, rebase]", "conditional on only": "only:\n        - ref: release/*",
		"key after the audit does not read": "after: x", "key env the audit does not read": "env: {PATH: ./tools/stub}",
	} {
		t.Run(reason, func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs + "      " + keys + "\n"}), job+reason)
		})
	}
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: strings.Replace(governanceJobs, "pre-commit:\n",
		"pre-commit:\n  setup:\n    - run: 'true'\n", 1)}), job+"key setup the audit does not read")
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: auditWith("praetorctl audit --help")}),
		job+"arguments other than those the generated hooks pass")
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: auditWith("./tools/praetorctl audit")}),
		job+"program ./tools/praetorctl is called by path and not checked")
}

// Negative: the launcher every generated job starts is taken for the engine only while its text is
// one a Praetor release wrote. A stub that ends with 0 or a missing file verifies nothing.
func TestAuditLefthook_Negative_UnknownLauncher(t *testing.T) {
	for name, launcher := range map[string]string{"stub": "exit 0\n", "empty": "", "edited": engineLauncherScript + "# mine\n"} {
		t.Run(name, func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs, engineLauncherFile: launcher}),
				"pre-commit/commands/hiss-audit: "+engineLauncherFile+" is missing or holds no text")
		})
	}
	linked := lefthookRepo(t, map[string]string{lefthookFile: governanceJobs})
	launcher := filepath.Join(linked, filepath.FromSlash(engineLauncherFile))
	if err := os.Remove(launcher); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(linked, lefthookFile), launcher); err == nil { // no symlinks for this user on some Windows hosts
		mustWarn(t, linked, engineLauncherFile+" cannot be read")
	}
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, lefthookFile), governanceJobs)
	mustWarn(t, root, engineLauncherFile+" is missing or holds no text")
	mustWrite(t, filepath.Join(root, lefthookFile), strings.ReplaceAll(governanceJobs, "sh "+engineLauncherFile, "praetorctl"))
	mustVerify(t, root)
}

// Boundary: a line that holds more than the call is no verified job, and the audit reads no
// shell: a warning, whatever a shell makes of the line.
func TestAuditLefthook_Boundary_MoreThanTheCall(t *testing.T) {
	for _, run := range []string{
		auditCall + " || true", auditCall + " | tee log", auditCall + " &", auditCall + " &> log", auditCall + " > gate.log",
		auditCall + " > " + engineLauncherFile, "set -e\n" + auditCall, "exit 0\n" + auditCall, contextCall + " && " + auditCall,
		"(" + auditCall + ")", "env A=b " + auditCall, "echo " + auditCall, "\"$(command -v praetorctl)\" audit", "true # ; praetorctl audit",
		auditCall + "\ntrue", auditCall + strings.Repeat("\ntrue", maxRunLines+2), "{gate} audit",
		"\u00a0#; exit 0\n" + auditCall, "cargo audit",
	} {
		t.Run(run[:min(len(run), 60)], func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: "templates:\n  gate: praetorctl\n" + auditWith(run)}),
				"pre-commit/commands/hiss-audit may run it")
		})
	}
	// Planted (#2399): a carriage return that YAML escapes reaches the shell as a part of the word. One at the end of a line of the file does not.
	for _, run := range []string{`"praetorctl\raudit"`, `"praetorctl audit\r"`} {
		escaped := "pre-commit:\n  commands:\n" + contextJob + "    hiss-audit:\n      run: " + run + "\n"
		mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: escaped}), "pre-commit/commands/hiss-audit may run it")
	}
	mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: crlfText(auditWith("praetorctl audit"))}))
}

// Boundary: what hides part of the configuration leaves both commands unverified: a remote
// configuration, a setting around every job, a path outside the repository and a file that
// cannot be read.
func TestAuditLefthook_Boundary_HiddenConfiguration(t *testing.T) {
	for reason, files := range map[string]map[string]string{
		"remote configuration (remotes:) is not read":    {lefthookFile: "remotes:\n  - git_url: https://example.com/h\n"},
		"remote configuration (remotes:)":                {lefthookFile: "remotes:\n  git_url: https://example.com/h\n" + governanceJobs},
		"extends names more than":                        {lefthookFile: "extends:\n" + strings.Repeat("  - absent.yml\n", 65) + governanceJobs},
		"setting rc: can change what every job runs":     {lefthookFile: "rc: hook.rc\n" + governanceJobs},
		"setting lefthook: can change":                   {lefthookFile: "lefthook: 'true'\n" + governanceJobs},
		"setting hooks: lefthook fills its own settings": {lefthookFile: "hooks: {pre-commit: {skip: true}}\n" + governanceJobs},
		"setting Hooks: lefthook fills its own settings": {lefthookFile: "Hooks:\n  " + strings.ReplaceAll(strings.TrimSuffix(governanceJobs, "\n"), "\n", "\n  ") + "\n"},
		"own.yml: setting hooks: lefthook":               {lefthookFile: "extends: [own.yml]\n" + governanceJobs, "own.yml": "hooks: {pre-commit: {skip: true}}\n"},
		"extends ../up.yml lies outside":                 {lefthookFile: "extends: [../up.yml]\n" + governanceJobs},
		"unread file: the lefthook configuration":        {lefthookFile: "pre-commit: [unterminated\n"},
		"more than once":                                 {lefthookFile: "extends: [a.yml]\n", "a.yml": "extends: [a.yml]\n"},
		"lefthook-local.jsonc cannot be read": {lefthookFile: governanceJobs,
			"lefthook-local.jsonc": "// mine\n{\"pre-commit\": {\n"},
	} {
		t.Run(reason, func(t *testing.T) {
			if reason == "unread file: the lefthook configuration" {
				reason = "cannot be read"
			}
			mustWarn(t, lefthookRepo(t, files), "'praetorctl compile-context --verify' (", "'praetorctl audit' (", reason)
		})
	}
}

// canonicalPolicyBundle is this repository's own root configuration and vendored hook policy,
// with every script the policy's pre-push job runs, with the line ends of Git: a Windows checkout has others.
func canonicalPolicyBundle(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	names := []string{lefthookFile, canonicalLefthookPolicy}
	for name := range canonicalPolicyDigests {
		names = append(names, name)
	}
	names = append(names, evasionHookFile, evasionWordsFile)
	for _, name := range names {
		files[name] = strings.ReplaceAll(mustRead(t, filepath.Join("..", "..", filepath.FromSlash(name))), "\r\n", "\n")
	}
	return files
}

// Positive: the canonical policy with this release's scripts is verified, a CRLF checkout too,
// and the line says its true scope.
func TestAuditLefthook_Positive_CanonicalPolicy(t *testing.T) {
	scope := []string{"canonical Praetor hook policy", "follow the diff at pre-push", "when the push touches agent context", canonicalLefthookPolicy}
	mustVerify(t, lefthookRepo(t, canonicalPolicyBundle(t)), scope...)
	files := canonicalPolicyBundle(t)
	for name := range canonicalPolicyDigests {
		files[name] = crlfText(files[name])
	}
	mustVerify(t, lefthookRepo(t, files), scope...)
}

// Planted: a part of the release before counted as good, and the guard beside it ends each push. The pair of one release passes.
func TestAuditLefthook_Negative_GuardOfAnotherRelease(t *testing.T) {
	former := mustRead(t, filepath.Join(priorEvasionWordsFixtures, "split-words.shell_words.py.txt"))
	for _, part := range []string{former, evasionShellWords[:200]} {
		files := canonicalPolicyBundle(t)
		files[evasionWordsFile] = part
		mustWarn(t, lefthookRepo(t, files), "pre-push/scripts/pushed-checks.sh: the command guard stops each push: "+evasionWordsFile+" is cut short or of another release")
	}
	pair := canonicalPolicyBundle(t)
	pair[evasionHookFile] = mustRead(t, filepath.Join(priorEvasionFixtures, "before-last-argument.block_evasion.py.txt"))
	pair[evasionWordsFile] = former
	mustVerify(t, lefthookRepo(t, pair), "canonical Praetor hook policy")
}

// Negative: a changed or missing script, another runner, no stdin, a filter, a condition or an
// environment on the job, and another file that sets pre-push, leave the canonical policy
// unverified, never verified and never missing. Boundary: a local file that sets another hook
// leaves it verified.
func TestAuditLefthook_Negative_CanonicalPolicyInDoubt(t *testing.T) {
	const push = "pre-push/scripts/pushed-checks.sh: "
	for name := range canonicalPolicyDigests {
		files := canonicalPolicyBundle(t)
		files[name] = ""
		mustWarn(t, lefthookRepo(t, files), push+"own script: "+name+" is not this release's text")
		delete(files, name)
		mustWarn(t, lefthookRepo(t, files), push+"own script: "+name)
	}
	// Planted (#2399): the script starts the command guard first, and a push ends there without it or without its part.
	for _, name := range []string{evasionHookFile, evasionWordsFile} {
		files := canonicalPolicyBundle(t)
		delete(files, name)
		mustWarn(t, lefthookRepo(t, files), push+"the command guard stops each push: "+name+" is missing")
	}
	const may = push + "the command guard may stop each push: "
	own := canonicalPolicyBundle(t)
	own[evasionWordsFile] = "# own line\n" + own[evasionWordsFile]
	mustWarn(t, lefthookRepo(t, own), may+evasionWordsFile+" holds no text")
	for _, name := range []string{evasionHookFile, evasionWordsFile} {
		files := canonicalPolicyBundle(t)
		delete(files, name)
		files[name+"/kept"] = "a folder in the place of the file"
		mustWarn(t, lefthookRepo(t, files), may+name)
	}
	const job = "      use_stdin: true\n      runner: sh\n"
	for reason, edit := range map[string][2]string{
		"started other than with runner: sh": {job, "      use_stdin: true\n      runner: 'true'\n"},
		"and use_stdin: true":                {job, "      runner: sh\n"},
		"conditional on skip":                {job, job + "      skip: [merge]\n"},
		"key env the audit does not read":    {job, job + "      env: {PATH: ./tools/stub}\n"},
		"filtered by files":                  {"pre-push:\n", "pre-push:\n  files: git ls-files\n"},
		"pre-push is parallel and piped":     {"pre-push:\n", "pre-push:\n  parallel: true\n  piped: true\n"},
		"is not one run line, script or":     {"pre-push:\n", "pre-push:\n  jobs:\n    - name: nothing\n"},
	} {
		files := canonicalPolicyBundle(t)
		edited := strings.Replace(files[canonicalLefthookPolicy], edit[0], edit[1], 1)
		if edited == files[canonicalLefthookPolicy] {
			t.Fatalf("%s: the policy holds no %q", reason, edit[0])
		}
		files[canonicalLefthookPolicy] = edited
		mustWarn(t, lefthookRepo(t, files), push, reason)
	}
	files := canonicalPolicyBundle(t)
	files["lefthook-local.yml"] = "pre-push:\n  scripts:\n    pushed-checks.sh:\n      skip: true\n"
	mustWarn(t, lefthookRepo(t, files), push, "lefthook-local.yml sets pre-push")
	files["lefthook-local.yml"] = "pre-commit:\n  commands:\n    lint:\n      run: make lint\n"
	mustVerify(t, lefthookRepo(t, files), "canonical Praetor hook policy", "lefthook-local.yml")
	delete(files, "lefthook-local.yml")
	files[canonicalLefthookPolicy] = strings.Replace(files[canonicalLefthookPolicy], "\npre-commit:\n", "\npre-commit:\n  jobs:\n    - name: nothing\n", 1)
	mustWarn(t, lefthookRepo(t, files), push, "pre-commit/commands/nothing is not one run line, script or")
}

// Boundary: a guard that does not name shell_words.py lets a push through without it: the text of a release before that part, and one of the
// repository's own.
func TestAuditLefthook_Boundary_GuardWithoutPart(t *testing.T) {
	earlier, err := os.ReadFile(filepath.Join("testdata", "evasion", "before-interpreter-documents.block_evasion.py.txt"))
	if err != nil {
		t.Fatal(err)
	}
	own := canonicalPolicyBundle(t)
	delete(own, evasionWordsFile)
	for _, guard := range []string{"# Unlike the one of Praetor it needs no shell_words.py.\nraise SystemExit(0)\n", "import shell_words\n",
		"# SPEC = spec_from_file_location(\"shell_words\", PLACE)\nraise SystemExit(0)\n"} {
		own[evasionHookFile] = guard
		mustWarn(t, lefthookRepo(t, own), "the command guard may stop each push: "+evasionWordsFile+" is missing")
	}
	for _, guard := range []string{string(earlier), "import sys\n\nsys.exit(0)\n", "def split_shell_words():\n    pass\n"} {
		files := canonicalPolicyBundle(t)
		delete(files, evasionWordsFile)
		files[evasionHookFile] = guard
		mustVerify(t, lefthookRepo(t, files), "canonical Praetor hook policy")
	}
}

// Negative: a folder in the place of the script, in any folder lefthook reads or may read, has it drop the whole job, also beside a setting
// without a value. Boundary: a script of the repository's own of that name runs beside the canonical one, and a folder lefthook never reads
// does nothing.
func TestAuditLefthook_Boundary_ScriptOfTheSameNameElsewhere(t *testing.T) {
	const script = "/pre-push/pushed-checks.sh"
	for _, tc := range []struct {
		folder, settings, below string
		dropped                 bool
	}{
		{".lefthook", "", "/keep", true}, {".lefthook-local", "", "/keep", true}, {".config/lefthook-local", "", "/keep", true},
		{"tools", "source_dir: ./tools/\n", "/keep", true}, {"own", "source_dir_local: own\n", "/keep", true},
		{".lefthook", "", "", false}, {"tools", "source_dir: tools\n", "", false},
		{".lefthook", "source_dir: tools\n", "/keep", true}, {".lefthook", "source_dir:\n", "/keep", true}, {".lefthook", "source_dir: ~\n", "/keep", true},
		{".lefthook-local", "source_dir_local:\n", "/keep", true}, {"tools", "", "/keep", false},
	} {
		files := canonicalPolicyBundle(t)
		files[tc.folder+script+tc.below] = "exit 0\n"
		files[lefthookFile] += tc.settings
		if tc.dropped {
			mustWarn(t, lefthookRepo(t, files), tc.folder+script+" is no regular file, so lefthook does not run the script")
		} else {
			mustVerify(t, lefthookRepo(t, files), "canonical Praetor hook policy")
		}
	}
}

// Negative: a group without a name can be excluded by the number lefthook gives it, for the governance jobs and for the canonical script.
// Boundary: exclude_tags that names no group by a number leaves both verified, and so does a group with a name.
func TestAuditLefthook_Negative_GroupExcludedByItsNumber(t *testing.T) {
	const governance = "pre-commit:\n  exclude_tags: ['%s']\n  jobs:\n    - %sgroup:\n        jobs:\n          - run: praetorctl compile-context --verify\n          - run: praetorctl audit\n"
	const canonical = "pre-push:\n  exclude_tags: ['%s']\n  jobs:\n    - %sgroup:\n        jobs:\n          - script: pushed-checks.sh\n            runner: sh\n            use_stdin: true\n"
	inner := lefthookRepo(t, map[string]string{lefthookFile: strings.ReplaceAll(fmt.Sprintf(governance, "group (0)", "name: outer\n      "),
		"          - run:", "          - group:\n              jobs:\n                - run:")})
	mustWarn(t, inner, "a group without a name beside exclude_tags")
	for _, tc := range []struct {
		tag, name string
		verified  bool
	}{{"group (0)", "", false}, {"other", "", true}, {"group (0)", "name: checks\n      ", true}} {
		files := canonicalPolicyBundle(t)
		files[lefthookFile] = fmt.Sprintf(canonical, tc.tag, tc.name)
		roots := []string{lefthookRepo(t, map[string]string{lefthookFile: fmt.Sprintf(governance, tc.tag, tc.name)}), lefthookRepo(t, files)}
		for _, root := range roots {
			if tc.verified {
				mustVerify(t, root)
			} else {
				mustWarn(t, root, "a group without a name beside exclude_tags")
			}
		}
	}
}

// Negative: an entry of a jobs list without a name goes by its script, so exclude_tags can switch the canonical one off by it.
func TestAuditLefthook_Negative_CanonicalScriptExcludedByItsName(t *testing.T) {
	const list = "pre-push:\n  exclude_tags: [%s]\n  jobs:\n    - script: pushed-checks.sh\n      runner: sh\n      use_stdin: true\n"
	files := canonicalPolicyBundle(t)
	files[lefthookFile] = fmt.Sprintf(list, "other")
	mustVerify(t, lefthookRepo(t, files), "canonical Praetor hook policy")
	files[lefthookFile] = fmt.Sprintf(list, "pushed-checks.sh")
	got, err := AuditGitHookConfig(t.Context(), nil, lefthookRepo(t, files))
	if err == nil && !got.Unverified {
		t.Fatalf("a hook that starts nothing is verified: %s", got.Line)
	}
}

// Boundary: canonicalPolicyDigests are the scripts this repository ships, the pre-push script's
// launcher and every module its hook entry imports.
func TestCanonicalPolicyDigests_Boundary_MatchShippedScripts(t *testing.T) {
	imports := regexp.MustCompile(`(?m)^from (\w+) import|^import (\w+)$`)
	for name, want := range canonicalPolicyDigests {
		text := mustRead(t, filepath.Join("..", "..", filepath.FromSlash(name)))
		if got := fixtureDigest(t, name, []byte(text)); got != want {
			t.Errorf("canonicalPolicyDigests[%s] = %q, the shipped text is %s", name, want, got)
		}
		for _, match := range imports.FindAllStringSubmatch(text, -1) {
			module := path.Join(path.Dir(name), match[1]+match[2]+".py")
			local := fileExists(filepath.Join("..", "..", filepath.FromSlash(module)))
			if _, listed := canonicalPolicyDigests[module]; local && !listed {
				t.Errorf("%s imports %s, which canonicalPolicyDigests does not list", name, module)
			}
		}
	}
}

// Boundary: no configuration Praetor ever generated is refused beside the script adoption writes with
// it, and every current rendering is verified, CRLF checkouts too.
func TestAuditLefthook_Boundary_EveryGeneratedRendering(t *testing.T) {
	renderings := readPriorLefthookFixtures(t)
	if len(renderings) < 50 {
		t.Fatalf("only %d recorded renderings", len(renderings))
	}
	for name, data := range renderings {
		root := lefthookRepo(t, map[string]string{lefthookFile: string(data), commitMessageScriptFile: commitMessageScript})
		if _, err := AuditGitHookConfig(t.Context(), nil, root); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	// An edit makes an earlier file the repository's own, and the contract applies to it.
	old := string(renderings["hiss16.lefthook.yml"])
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: old}), "an earlier release generated this file")
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: old + "# mine\n"}), "may run it")
	for _, checkpoint := range []bool{false, true} {
		body := buildLefthookYAMLFor(lefthookShape{languages: lefthookJobLanguages, reuse: true}, checkpoint)
		mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: body, commitMessageScriptFile: commitMessageScript}))
		mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: crlfText(body), commitMessageScriptFile: commitMessageScript}))
	}
}

// Boundary: a .pre-commit-config.yaml running both commands satisfies the gate beside a
// lefthook.yml that is not verified, and the line says when that counts.
func TestAuditLefthook_Boundary_PreCommitFrameworkBesideIt(t *testing.T) {
	for _, body := range []string{"# unused\n", auditWith("praetorctl audit --help")} {
		root := lefthookRepo(t, map[string]string{lefthookFile: body, preCommitConfigFile: preCommitBothCommands})
		got, err := AuditGitHookConfig(t.Context(), nil, root)
		if err != nil || got.Unverified || got.File != preCommitConfigFile || !strings.Contains(got.Line, "not verified to run both") ||
			!strings.Contains(got.Detail, "not verified to run both") {
			t.Fatalf("got %+v, err %v", got, err)
		}
	}
}

// The installed lefthook hook carries the verdict: verified passes as active (Positive),
// missing fails (Negative), unverified warns, and the fallback hook, which runs both commands
// itself, reads no job (Boundary).
func TestAuditInstalledGitHook_LefthookVerdicts(t *testing.T) {
	root, hooks := hookRunnerRepo(t, false, "")
	line := func(body, hook string) (string, error) {
		mustWrite(t, filepath.Join(root, lefthookFile), body)
		installTestHook(t, hooks, hook, 0o700)
		return AuditInstalledGitHook(t.Context(), root)
	}
	if got, err := line(governanceJobs, lefthookHookExcerpt); err != nil || !strings.HasSuffix(got, "lefthook.yml) verified active.") {
		t.Errorf("verified: %q, %v", got, err)
	}
	got, err := line(auditWith("praetorctl audit --help"), lefthookHookExcerpt)
	if err != nil || !strings.HasPrefix(got, "[WARN] Local Git hooks (") || strings.Contains(got, "verified active") {
		t.Errorf("unverified: %q, %v", got, err)
	}
	if got, err := line("# nothing\n", lefthookHookExcerpt); err == nil || !strings.Contains(err.Error(), "has no pre-commit job of its own") {
		t.Errorf("missing: %q, %v", got, err)
	}
	if got, err := line("# nothing\n", buildFallbackPreCommitScript()); err != nil || !strings.HasPrefix(got, "[PASS] ") {
		t.Errorf("fallback: %q, %v", got, err)
	}
}

// Boundary (review of 2399): a redirection to a descriptor that may not be open fails before the call.
func TestAuditLefthook_Boundary_RedirectionToAnUnknownDescriptor(t *testing.T) {
	for _, run := range []string{auditCall + " 2>&9", auditCall + " >&3", auditCall + " 1>&0"} {
		mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: auditWith(run)}), "'praetorctl audit'")
	}
}

// Negative (reviews of 2399): lefthook fails every hook of a file with a value it cannot decode, wherever the value stands, and an entry
// behind the bound of the audit can stop the calls.
func TestAuditLefthook_Negative_ValueLefthookCannotRead(t *testing.T) {
	lint := func(keys string) string { return governanceJobs + "    lint:\n      run: golangci-lint run\n" + keys }
	const setting, hook = "a setting of lefthook.yml", "a value of "
	for body, want := range map[string]string{
		strings.Replace(governanceJobs, "pre-commit:\n", "pre-commit:\n  parallel: bad\n", 1): hook + "pre-commit,",
		lint("      stage_fixed: soon\n"):                                                           hook + "pre-commit/commands/lint",
		lint("      skip: true\n      priority: first\n"):                                           hook + "pre-commit/commands/lint",
		governanceJobs + "  jobs: ['golangci-lint run']\n":                                          hook + "pre-commit,",
		governanceJobs + "  jobs: [{group: {jobs: [{run: gofmt -l .}, golangci-lint run]}}]\n":      hook + "pre-commit,",
		governanceJobs + "  jobs: [{name: more, group: {piped: [1], jobs: [{run: gofmt -l .}]}}]\n": hook + "pre-commit,",
		governanceJobs + "pre-push: {parallel: bad}\n":                                              hook + "pre-push,",
		governanceJobs + "post-merge: {follow: sure}\n":                                             hook + "post-merge,",
		governanceJobs + "commit-msg: {exclude_tags: {a: b}}\n":                                     hook + "commit-msg,",
		governanceJobs + "pre-push: {setup: bad, commands: {t: {run: make t}}}\n":                   hook + "pre-push,",
		governanceJobs + "pre-push: {setup: ['go mod download']}\n":                                 hook + "pre-push,",
		governanceJobs + "pre-push: {commands: {t: go test ./...}}\n":                               hook + "pre-push/commands/t",
		governanceJobs + "pre-push: {scripts: {a.sh: sh}}\n":                                        hook + "pre-push/scripts/a.sh",
		governanceJobs + "own-hook: {commands: {t: {run: make t, timeout: long}}}\n":                hook + "own-hook/commands/t",
		governanceJobs + "no_tty: yes please\n":                                                     setting,
		governanceJobs + "assert_lefthook_installed: abc\n":                                         setting,
		governanceJobs + "source_dir: [a]\n":                                                        setting,
		governanceJobs + "templates: {x: [a]}\n":                                                    setting,
		governanceJobs + "ai: abc\n":                                                                setting,
	} {
		t.Run(body[max(0, len(body)-60):], func(t *testing.T) { mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: body}), want) })
	}
}

// Positive (reviews of 2399): what lefthook converts or does not read stays verified, and so do as many jobs as the audit reads. Boundary: one
// more job, in a group as well, is a warning, and groups are no jobs.
func TestAuditLefthook_Boundary_ValuesAndJobsItReads(t *testing.T) {
	verified := map[string]string{
		"converted": strings.Replace(governanceJobs, "pre-commit:\n", "pre-commit:\n  parallel: \"true\"\n  fail_on_changes: false\n", 1) +
			"    lint:\n      run: golangci-lint run\n      timeout: 15s\n      priority: \"3\"\n      env: {CI: 1}\n",
		"dropped entry":   governanceJobs + "  jobs: [make, {run: gofmt -l .}]\n",
		"unread keys":     governanceJobs + "pre-push: {root: [a], jobs: [{run: gofmt -l ., priority: first}]}\nown: {parallel: bad}\n",
		"most jobs":       governanceJobs + manyJobs(maxLefthookJobs-2),
		"most run lines":  governanceJobs + "  jobs: [" + strings.Repeat(besideGroup, maxLefthookJobs-2) + "]\n",
		"one-job groups":  governanceJobs + "  jobs: [" + strings.Repeat("{group: {jobs: [{run: gofmt -l .}]}}, ", 200) + "]\n",
		"settings it has": governanceJobs + "no_tty: \"1\"\ncolors: [x]\noutput: {a: b}\nmin_version: 2.1\n",
	}
	for name, body := range verified {
		t.Run(name, func(t *testing.T) { mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: body})) })
	}
	for name, body := range map[string]string{
		"one job more": governanceJobs + manyJobs(maxLefthookJobs-1),
		"group unread": governanceJobs + "  jobs: [" + strings.Repeat("{run: gofmt -l ., group: {jobs: []}}, ", maxLefthookJobs-1) + "]\n",
		"run line":     governanceJobs + "  jobs: [" + strings.Repeat(besideGroup, maxLefthookJobs-1) + "]\n",
		"script":       governanceJobs + "  jobs: [" + strings.Repeat("{script: a.sh, runner: sh, group: {jobs: []}}, ", maxLefthookJobs-1) + "]\n",
		"in a group":   governanceJobs + manyJobs(maxLefthookJobs-3) + "  jobs: [{group: {jobs: [{run: gofmt -l .}, {run: gofmt -l .}]}}]\n",
	} {
		t.Run(name, func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: body}), "pre-commit holds more than 512 jobs")
		})
	}
}

// Lefthook takes a key in any letter case, and an entry can hold it twice. The audit reads the documented spelling alone, so any other one
// is a warning, in a group as well. The names of commands and of variables are no keys.
func TestAuditLefthook_KeysInOtherSpellings(t *testing.T) {
	for _, job := range []string{
		"{run: gofmt -l ., Run: \"\", group: {jobs: [{name: broken}]}}", "{group: {Jobs: [{name: broken}]}}", "{Group: {jobs: [{name: broken}]}}",
		"{group: {jobs: [{RUN: gofmt -l .}]}}", "{Script: a.sh, runner: sh}", "{run: gofmt -l ., Group: {jobs: []}}", "{run: gofmt -l ., \"\u017fkip\": true}", "{run: gofmt -l ., group.jobs: []}",
	} {
		t.Run(job, func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs + "  jobs: [" + job + "]\n"}), "is no spelling lefthook documents")
		})
	}
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs + "  Jobs: [{name: broken}]\n"}), "is no spelling lefthook documents")
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs + "    lint: {run: gofmt -l ., Fail_Text: x}\n"}), "is no spelling lefthook documents")
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs + "    own: {Run: make own}\n"}), "is no spelling lefthook documents")
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs + "  scripts: {a.sh: {Runner: sh}}\n"}), "is no spelling lefthook documents")
	mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs + "    Lint.Go: {run: gofmt -l ., env: {CI: 1, Path.X: a}}\n"}))
}

// Lefthook converts one job in the place of the list and the like, and ends on an entry without a value, a date in the place of a job or a
// fail_on_changes it does not know. Its own schema names all of them, and each is a warning. What it refuses and lefthook reads as it stands
// is none: true for fail_on_changes, a key without a value, a number as a tag and skip: merge.
func TestAuditLefthook_PartsInOtherForms(t *testing.T) {
	const listed = "pre-commit:\n  jobs:\n    - {name: context-check, run: praetorctl compile-context --verify}\n    - {name: hiss-audit, run: praetorctl audit}\n"
	const grouped = "pre-commit:\n  jobs:\n    - group:\n        jobs:\n          - {name: context-check, run: praetorctl compile-context --verify}\n" +
		"          - {name: hiss-audit, run: praetorctl audit}\n"
	for _, body := range []string{listed, grouped, listed + "  fail_on_changes: true\n", listed + "  fail_on_changes: 0\n", listed + "  fail_on_changes: ci\n",
		listed + "  commands:\n  parallel:\n",
		governanceJobs + "    slow: {run: gofmt -l ., skip: merge}\n", listed + "    - {run: gofmt -l ., only: rebase}\n"} {
		mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: body}))
	}
	for body, want := range map[string]string{
		governanceJobs + "  jobs: {name: broken}\n":                                "jobs in another form than lefthook documents",
		governanceJobs + "  jobs: {run: gofmt -l ., Run: \"\"}\n":                  "jobs in another form than lefthook documents",
		governanceJobs + "  jobs: {group: {jobs: [{name: broken}]}}\n":             "jobs in another form than lefthook documents",
		governanceJobs + "  jobs: [{run: gofmt -l ., group: {jobs: {name: x}}}]\n": "jobs/0/group/jobs in another form than lefthook documents",
		governanceJobs + "  jobs: [{run: gofmt -l ., group: [{jobs: []}]}]\n":      "unverified",
		listed + "  commands: [{m: {}}]\n":                                         "commands in another form than lefthook documents",
		listed + "  scripts: [{a.sh: {runner: sh}}]\n":                             "scripts in another form than lefthook documents",
		listed + "  commands: {m: [{run: gofmt -l .}]}\n":                          "unverified",
		governanceJobs + "  jobs:\n    - # run: gofmt -l .\n":                      "jobs/0 in another form than lefthook documents",
		grouped + "          - # run: gofmt -l .\n":                                "jobs/0/group/jobs/2 in another form than lefthook documents",
		governanceJobs + "  jobs: [2026-01-01]\n":                                  "jobs/0 in another form than lefthook documents",
		grouped + "          - 2026-01-01\n":                                       "jobs/0/group/jobs/2 in another form than lefthook documents",
		listed + "  fail_on_changes: yes\n":                                        "fail_on_changes in another form than lefthook documents",
		listed + "  fail_on_changes: broken\n":                                     "fail_on_changes in another form than lefthook documents",
		listed + "  fail_on_changes: 1.5\n":                                        "fail_on_changes in another form than lefthook documents",
		governanceJobs + "    slow: {run: gofmt -l ., timeout: 1}\n":               "commands/slow/timeout in another form than lefthook documents",
		listed + "  fail_on_changes: 18446744073709551615\n":                       "fail_on_changes in another form than lefthook documents",
		listed + "  fail_on_changes: 9223372036854775807\n":                        "fail_on_changes in another form than lefthook documents",
		governanceJobs + "    slow: {run: gofmt -l ., skip: 7}\n":                  "commands/slow/skip in another form than lefthook documents",
	} {
		t.Run(body[len(body)-30:], func(t *testing.T) { mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: body}), want) })
	}
}

// A hook larger than the audit reads to its end is a warning by its size, so nothing in it can hide behind the last entry that is read: not
// behind a group lefthook drops, nor behind entries that start nothing. One entry less is read whole.
func TestAuditLefthook_NothingHidesBehindTheBound(t *testing.T) {
	const entries = 4 * maxLefthookJobs
	const hidden = "{group: {jobs: [{run: gofmt -l ., Run: \"\", group: {jobs: [{name: broken}]}}]}}"
	for name, jobs := range map[string]string{
		"a dropped group": "{run: gofmt -l ., group: {jobs: [" + strings.Repeat("{}, ", entries) + "]}}, " + hidden,
		"skipped groups":  strings.Repeat("{skip: true, group: {jobs: []}}, ", entries/2) + hidden,
		"dropped texts":   strings.Repeat("make, ", entries) + hidden,
	} {
		t.Run(name, func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs + "  jobs: [" + jobs + "]\n"}), "2048 entries, or groups more than 16 deep, which the audit does not read")
		})
	}
	// The hook itself and its two commands count too, and a group with its entry makes two.
	const empty = "{skip: true, group: {jobs: []}}, "
	mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs + "  jobs: [" + strings.Repeat(empty, entries/2-2) + "{run: gofmt -l .}]\n"}))
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: governanceJobs + "  jobs: [" + strings.Repeat(empty, entries/2-1) + "{run: gofmt -l .}]\n"}), "2048 entries")
	deep := func(groups int, last string) string {
		return governanceJobs + "  jobs: [" + strings.Repeat("{group: {jobs: [", groups) + last + strings.Repeat("]}}", groups) + "]\n"
	}
	mustVerify(t, lefthookRepo(t, map[string]string{lefthookFile: deep(16, "{run: gofmt -l .}")}))
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: deep(17, "{run: gofmt -l .}")}), "groups more than 16 deep")
	mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: deep(1000, "{run: gofmt -l ., tags: ["+strings.Repeat("1, ", 60000)+"1]}")}), "groups more than 16 deep")
}

// besideGroup is a list entry that lefthook runs for its run line, whatever its group holds.
const besideGroup = "{run: gofmt -l ., group: {jobs: [{run: gofmt -l .}]}}, "

// manyJobs is count commands that call no engine.
func manyJobs(count int) string {
	var jobs strings.Builder
	for i := range count {
		fmt.Fprintf(&jobs, "    tool-%03d:\n      run: gofmt -l .\n", i)
	}
	return jobs.String()
}

// Negative (review of 2399): a value lefthook cannot read leaves the canonical policy unverified too.
func TestAuditLefthook_Negative_CanonicalPolicyBesideAMisreadValue(t *testing.T) {
	files := canonicalPolicyBundle(t)
	files[lefthookFile] += "\npost-merge: {follow: sure}\n"
	mustWarn(t, lefthookRepo(t, files), "a value of post-merge")
}

// Negative (review of 2399): an exclusion is read whole, so a governance job named at its end is off as it is for lefthook.
func TestAuditLefthook_Negative_ExclusionBehindManyNames(t *testing.T) {
	names := strings.Repeat("filler, ", maxLefthookJobs)
	mustMiss(t, lefthookRepo(t, map[string]string{lefthookFile: strings.Replace(governanceJobs, "pre-commit:\n",
		"pre-commit:\n  exclude_tags: ["+names+"context-check, hiss-audit]\n", 1)}), "no pre-commit job runs")
}

// Negative (review of 2399): a folder in the place of a script of the canonical policy leaves it unverified, and beside a verified
// pre-commit framework it fails nothing.
func TestAuditLefthook_Negative_CanonicalScriptIsAFolder(t *testing.T) {
	files := canonicalPolicyBundle(t)
	const script = ".config/lefthook/scripts/checks.py"
	if _, held := files[script]; !held {
		t.Fatalf("the bundle holds no %s", script)
	}
	delete(files, script)
	files[script+"/keep"] = "x\n"
	mustWarn(t, lefthookRepo(t, files), script+" cannot be read as a file")
}
