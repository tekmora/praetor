// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// messageScriptRel is where adoption writes the script of the commit-msg job, below lefthook's default source folder.
const messageScriptRel = ".lefthook/commit-msg/praetor-message.sh"

// adoptForScript runs adoption over repo and returns its report.
func adoptForScript(t *testing.T, repo string, opts AdoptOptions) *AdoptReport {
	t.Helper()
	opts.LockSourceRoot, opts.Path = newAdoptLockSource(t), repo
	rep, err := Adopt(context.Background(), opts)
	if err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	return rep
}

// repoFilePath is rel below repo in the host's path style.
func repoFilePath(repo, rel string) string {
	return filepath.Join(repo, filepath.FromSlash(rel))
}

// assertExecutable checks that the file at path carries the mode lefthook would otherwise set itself, on a system that has one.
func assertExecutable(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o755 {
		t.Errorf("%s has mode %04o, want 0755", path, info.Mode().Perm())
	}
}

// Positive: the generated commit-msg job is a script job, and adoption writes the script, executable, so lefthook changes no mode.
// Boundary: a run that finds the text without the mode sets it again (Order: engine-adoption-commit-msg-render-20261229).
func TestAdopt_CommitMessageScript_Installed(t *testing.T) {
	repo := newTestRepo(t, "message-script")
	rep := adoptForScript(t, repo, AdoptOptions{})
	script := repoFilePath(repo, messageScriptRel)
	if !hasAction(rep, messageScriptRel, actionCreate) || !strings.Contains(mustRead(t, script), `forge check-message "$1"`) {
		t.Fatalf("the script was not installed: %+v", rep.ActionDetails)
	}
	assertExecutable(t, script)
	job := "commit-msg:\n  jobs:\n    - name: message-policy\n      script: praetor-message.sh\n      runner: sh\n\n"
	if config := mustRead(t, repoFilePath(repo, lefthookFile)); !strings.Contains(config, job) {
		t.Errorf("lefthook.yml lacks the script job:\n%s", config)
	}
	if err := os.Chmod(script, 0o600); err != nil {
		t.Fatal(err)
	}
	adoptForScript(t, repo, AdoptOptions{})
	assertExecutable(t, script)
}

// Negative: scripts of the repository's own beside it, its own lefthook.yml and an edited copy of the script stay byte for byte,
// --force included.
func TestAdopt_CommitMessageScript_OwnScriptsKept(t *testing.T) {
	repo := newTestRepo(t, "own-message-script")
	kept := map[string]string{
		".lefthook/commit-msg/check.sh": "#!/bin/sh\nexit 0\n",
		lefthookFile:                    "commit-msg:\n  scripts:\n    check.sh:\n      runner: sh\n",
	}
	for rel, text := range kept {
		mustWrite(t, repoFilePath(repo, rel), text)
	}
	adoptForScript(t, repo, AdoptOptions{Force: true})
	edited := mustRead(t, repoFilePath(repo, messageScriptRel)) + "# repository note\n"
	mustWrite(t, repoFilePath(repo, messageScriptRel), edited)
	kept[messageScriptRel] = edited
	adoptForScript(t, repo, AdoptOptions{Force: true})
	for rel, text := range kept {
		if got := mustRead(t, repoFilePath(repo, rel)); got != text {
			t.Errorf("%s was changed:\n%s", rel, got)
		}
	}
}

// Boundary: a dry run names the script it would write and writes nothing.
func TestAdopt_CommitMessageScript_DryRun(t *testing.T) {
	repo := newTestRepo(t, "dry-message-script")
	rep := adoptForScript(t, repo, AdoptOptions{DryRun: true})
	if !hasAction(rep, messageScriptRel, actionCreate) || fileExists(repoFilePath(repo, messageScriptRel)) {
		t.Errorf("dry run: %+v", rep.ActionDetails)
	}
}

// auditHooks is the hook configuration audit of repo.
func auditHooks(t *testing.T, repo string) error {
	t.Helper()
	_, err := AuditGitHookConfig(t.Context(), nil, repo)
	return err
}

// The current text of the script is recorded, so the release after a change still refreshes this one.
func TestPriorCommitMessageScriptDigests_Boundary_CurrentTextRecorded(t *testing.T) {
	digest, _, err := util.CanonicalTextDigest([]byte(commitMessageScript))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := priorCommitMessageScriptDigests[digest]; !ok {
		t.Fatalf("the current script (%s) is not recorded in priorCommitMessageScriptDigests", digest)
	}
}

// Boundary: an unedited earlier text is refreshed without --force, in its own line endings, and keeps its mode.
func TestAdopt_CommitMessageScript_EarlierTextRefreshed(t *testing.T) {
	repo := newTestRepo(t, "earlier-message-script")
	earlier := "#!/bin/sh\necho earlier script\n"
	digest, _, err := util.CanonicalTextDigest([]byte(earlier))
	if err != nil {
		t.Fatal(err)
	}
	priorCommitMessageScriptDigests[digest] = "test earlier text"
	t.Cleanup(func() { delete(priorCommitMessageScriptDigests, digest) })
	script := repoFilePath(repo, messageScriptRel)
	mustWrite(t, script, strings.ReplaceAll(earlier, "\n", "\r\n"))
	rep := adoptForScript(t, repo, AdoptOptions{})
	if !hasAction(rep, messageScriptRel, actionReconcile) || mustRead(t, script) != strings.ReplaceAll(commitMessageScript, "\n", "\r\n") {
		t.Fatalf("not refreshed in its own line endings: %+v", rep.ActionDetails)
	}
	assertExecutable(t, script)
}

// removeAll removes the file or folder at path.
func removeAll(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
}

// assertAudit checks the hook configuration audit of repo: it passes where want is "", else its refusal names want.
func assertAudit(t *testing.T, label, repo, want string) {
	t.Helper()
	err := auditHooks(t, repo)
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Errorf("%s: audit: %v, want %q", label, err, want)
	}
}

// The audit refuses a lefthook.yml whose commit-msg script lefthook would not find, since lefthook then refuses every commit.
// A copy in another folder lefthook reads passes, and a configuration without the job needs no script.
func TestAuditGitHookConfig_CommitMessageScript(t *testing.T) {
	repo := newTestRepo(t, "audit-message-script")
	adoptForScript(t, repo, AdoptOptions{})
	assertAudit(t, "adopted repository", repo, "")
	script, other := repoFilePath(repo, messageScriptRel), repoFilePath(repo, ".config/lefthook/commit-msg/praetor-message.sh")
	text := mustRead(t, script)
	removeAll(t, script)
	assertAudit(t, "missing script", repo, messageScriptRel)
	// Planted (bot on 2406): lefthook reads its configuration under other names too, and refuses the commit the same way.
	for _, name := range []string{"lefthook.yaml", ".config/lefthook.yml"} {
		moved := repoFilePath(repo, name)
		mustWrite(t, moved, mustRead(t, repoFilePath(repo, lefthookFile)))
		kept := mustRead(t, repoFilePath(repo, lefthookFile))
		removeAll(t, repoFilePath(repo, lefthookFile))
		assertAudit(t, "missing script beside "+name, repo, name+" runs the commit-msg script")
		mustWrite(t, repoFilePath(repo, lefthookFile), kept)
		removeAll(t, moved)
	}
	mustWrite(t, filepath.Join(script, "inside"), "")
	assertAudit(t, "a folder in the script's place", repo, messageScriptRel)
	removeAll(t, script)
	mustWrite(t, other, text)
	assertAudit(t, "a script in .config/lefthook, which lefthook reads", repo, "")
	removeAll(t, other)
	mustWrite(t, repoFilePath(repo, lefthookFile), "pre-commit:\n  commands:\n    lint:\n      run: echo lint\n")
	assertAudit(t, "a configuration without the job", repo, "")
}

// messageJobCase is a configuration file with the text around its commit-msg job, a second file beside it, and what the audit says, "" for nothing.
type messageJobCase struct{ file, text, want, other, more string }

// messageJobCases are the forms of a job in rendered, the configuration adoption writes, which sets the hook with the line hook, or in job alone.
func messageJobCases(rendered, hook, job string) map[string]messageJobCase {
	tagged := "commit-msg:\n  exclude_tags: [slow]\n  scripts:\n    praetor-message.sh: {runner: sh, tags: [slow]}\n"
	off := strings.Replace(rendered, hook, hook+"  skip: true\n", 1)
	again := "commit-msg:\n  skip: false\n"
	return map[string]messageJobCase{
		"on again in a local file":    {lefthookFile, off, messageScriptRel, "lefthook-local.yml", again},
		"on again in an extended one": {lefthookFile, strings.Replace(off, hook, "\nextends: [b.yml]"+hook, 1), messageScriptRel, "b.yml", again},
		"on again by only":            {lefthookFile, strings.Replace(rendered, hook, hook+"  only: false\n", 1), messageScriptRel, "lefthook-local.yml", "commit-msg:\n  only: true\n"},
		"on again by its tag":         {lefthookFile, tagged, messageScriptRel, "lefthook-local.yml", "commit-msg:\n  exclude_tags: [other]\n"},
		"a group on again":            {lefthookFile, "commit-msg:\n  skip: true\n  jobs:\n    - name: g\n      group:\n        jobs:\n          - script: praetor-message.sh\n            runner: sh\n", messageScriptRel, "lefthook-local.yml", again},
		"a group in a group":          {lefthookFile, "commit-msg:\n  jobs:\n    - group:\n        jobs:\n          - group:\n              jobs:\n                - {script: praetor-message.sh, runner: sh}\n", messageScriptRel, "", ""},
		"a name with a folder":        {lefthookFile, "commit-msg:\n  jobs:\n    - script: ./praetor-message.sh\n      runner: sh\n", messageScriptRel, "", ""},
		"a name over its folder":      {lefthookFile, "commit-msg:\n  jobs:\n    - script: ../commit-msg/praetor-message.sh\n      runner: sh\n", messageScriptRel, "", ""},
		"a key with a folder":         {lefthookFile, "commit-msg:\n  scripts:\n    \"./praetor-message.sh\":\n      runner: sh\n", messageScriptRel, "", ""},
		"a folder, on again":          {lefthookFile, "commit-msg:\n  skip: true\n  jobs:\n    - {script: ./praetor-message.sh, runner: sh}\n", messageScriptRel, "lefthook-local.yml", again},
		"another script of that name": {lefthookFile, "commit-msg:\n  jobs:\n    - script: sub/praetor-message.sh\n      runner: sh\n", "", "", ""},
		"the name in other places": {lefthookFile, "commit-msg:\n  exclude_tags: [praetor-message.sh]\n  jobs:\n    - name: praetor-message.sh\n      run: praetor-message.sh\n      tags: [praetor-message.sh]\n      env: {praetor-message.sh: praetor-message.sh}\n",
			"", "lefthook-local.yml", "commit-msg:\n  commands:\n    x:\n      run: 'true'\n"},
		"a group that is off":        {lefthookFile, "commit-msg:\n  skip: true\n  jobs:\n    - name: g\n      group:\n        jobs:\n          - script: praetor-message.sh\n            runner: sh\n", "", "", ""},
		"a job of a local file":      {lefthookFile, strings.Replace(rendered, hook, "\nunused:\n", 1), "lefthook-local.yml runs the commit-msg script", "lefthook-local.yml", job},
		"a job of an extended file":  {lefthookFile, strings.Replace(rendered, hook, "\nextends: [b.yml]\nunused:\n", 1), "b.yml runs the commit-msg script", "b.yml", job},
		"off beside another hook":    {lefthookFile, off, "", "lefthook-local.yml", "pre-push:\n  commands:\n    a: {run: echo}\n"},
		"in a group":                 {lefthookFile, "commit-msg:\n  jobs:\n    - group:\n        jobs:\n          - script: praetor-message.sh\n            runner: sh\n", messageScriptRel, "", ""},
		"own folder in JSON":         {"lefthook.json", `{"source_dir": "own", "min_version": "\ud83d\ude00", "commit-msg": {"scripts": {"praetor-message.sh": {"runner": "sh"}}}}`, "own/commit-msg/praetor-message.sh", "", ""},
		"on":                         {lefthookFile, rendered, messageScriptRel, "", ""},
		"own job":                    {lefthookFile, job, messageScriptRel, "", ""},
		"skip":                       {lefthookFile, strings.Replace(rendered, hook, hook+"  skip: true\n", 1), "", "", ""},
		"only":                       {lefthookFile, strings.Replace(rendered, hook, hook+"  only: false\n", 1), "", "", ""},
		"condition":                  {lefthookFile, strings.Replace(rendered, hook, hook+"  skip: [merge]\n", 1), messageScriptRel, "", ""},
		"excluded tag":               {lefthookFile, tagged, "", "", ""},
		"a script lefthook sources":  {lefthookFile, "rc: ~/.lefthookrc\n" + job, messageScriptRel, "", ""},
		"a setting nobody knows":     {lefthookFile, "x_owner: me\n" + job, messageScriptRel, "", ""},
		"own command in a local one": {lefthookFile, job, messageScriptRel, "lefthook-local.yml", "lefthook: ./lefthook\n"},
		"a remote":                   {lefthookFile, "remotes:\n  - git_url: https://example.invalid/a\n" + job, "", "", ""},
		"its folder in capitals":     {lefthookFile, "SOURCE_DIR: own\n" + job, "", "", ""},
		"a hook with a script:":      {lefthookFile, "commit-msg:\n  script: praetor-message.sh\n  group:\n    jobs:\n      - script: praetor-message.sh\n", "", "lefthook-local.yml", "commit-msg:\n  commands:\n    x:\n      run: 'true'\n"},
		"another spelling":           {lefthookFile, "SourceDir: own\n" + job, messageScriptRel, "", ""},
		"a remote in a local file":   {lefthookFile, job, messageScriptRel, "lefthook-local.yml", "remotes:\n  - git_url: https://example.invalid/a\n"},
		"a variable of that name":    {lefthookFile, "commit-msg:\n  jobs:\n    - run: 'true'\n      env: {script: praetor-message.sh}\n", "", "lefthook-local.yml", "commit-msg:\n  commands:\n    x:\n      run: 'true'\n"},
		"an entry of no text":        {lefthookFile, "extends: [5]\n" + job, "", "", ""},
		"JSON with a comment":        {"lefthook.jsonc", "{ // ours\n  \"commit-msg\": {\"scripts\": {\"praetor-message.sh\": {\"runner\": \"sh\"}}}}\n", messageScriptRel, "", ""},
		"own folder in a JSONC":      {"lefthook.jsonc", "{ // ours\n  \"source_dir\": \"own\",\n  \"commit-msg\": {\"scripts\": {\"praetor-message.sh\": {\"runner\": \"sh\"}}}}\n", "own/commit-msg/praetor-message.sh", "", ""},
	}
}

// The check of a repository whose script is missing, for what a configuration says around the job. Planted (bot on 2425): a hook that is
// switched off failed it, and a source_dir in a file the audit cannot read was taken for none.
func TestAuditGitHookConfig_CommitMessageJob(t *testing.T) {
	repo := newTestRepo(t, "audit-message-job")
	adoptForScript(t, repo, AdoptOptions{})
	removeAll(t, repoFilePath(repo, messageScriptRel))
	main := repoFilePath(repo, lefthookFile)
	rendered := mustRead(t, main)
	const hook, job = "\ncommit-msg:\n", "commit-msg:\n  scripts:\n    praetor-message.sh: {runner: sh}\n"
	if strings.Count(rendered, hook) != 1 {
		t.Fatalf("the configuration holds no %q", hook)
	}
	for name, tc := range messageJobCases(rendered, hook, job) {
		removeAll(t, main)
		mustWrite(t, repoFilePath(repo, tc.file), tc.text)
		if tc.other != "" {
			mustWrite(t, repoFilePath(repo, tc.other), tc.more)
		}
		_, err := AuditGitHookConfig(t.Context(), nil, repo)
		if missing := err != nil && strings.Contains(err.Error(), "runs the commit-msg script"); missing != (tc.want != "") || missing && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
		removeAll(t, repoFilePath(repo, tc.file))
		if tc.other != "" {
			removeAll(t, repoFilePath(repo, tc.other))
		}
	}
}

// Boundary: a file that the main and the local configuration both extend is read twice and is one file all the same, so a job that it alone sets and
// switches off needs no script.
func TestAuditGitHookConfig_OneFileReadTwice(t *testing.T) {
	repo := newTestRepo(t, "audit-message-twice")
	mustWrite(t, repoFilePath(repo, lefthookFile), "extends: [b.yml]\n")
	mustWrite(t, repoFilePath(repo, "lefthook-local.yml"), "extends: [b.yml, c.yml]\n")
	mustWrite(t, repoFilePath(repo, "b.yml"), "commit-msg:\n  skip: true\n  scripts:\n    praetor-message.sh: {runner: sh}\n")
	mustWrite(t, repoFilePath(repo, "c.yml"), "")
	if err := auditCommitMessageScript(t.Context(), repo); err != nil {
		t.Errorf("switched off: %v", err)
	}
	mustWrite(t, repoFilePath(repo, "c.yml"), "commit-msg: {skip: false}\n")
	if err := auditCommitMessageScript(t.Context(), repo); err == nil {
		t.Error("switched on again by a second file, and the missing script passed")
	}
}

// A source_dir of the repository's own takes .lefthook out of the folders lefthook reads: adoption names the conflict and the audit
// refuses until the script stands there too.
func TestCommitMessageScript_OwnSourceDir(t *testing.T) {
	for name, tc := range map[string]struct{ file, text string }{
		"yaml": {"lefthook-local.yml", "source_dir: tools/hooks\n"},
		"toml": {".config/lefthook-local.toml", "source_dir = \"tools/hooks\"\n"},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newTestRepo(t, "source-dir-"+name)
			mustWrite(t, repoFilePath(repo, tc.file), tc.text)
			assertSourceDirConflict(t, repo, tc.file, "tools/hooks/commit-msg/praetor-message.sh")
		})
	}
}

// assertSourceDirConflict adopts repo, whose file sets a source_dir, and checks that the conflict is named with want, the place the
// script is missing at, until it stands there.
func assertSourceDirConflict(t *testing.T, repo, file, want string) {
	t.Helper()
	warnings := strings.Join(adoptForScript(t, repo, AdoptOptions{}).Warnings, "\n")
	if !strings.Contains(warnings, file+" sets source_dir") || !strings.Contains(warnings, want) {
		t.Errorf("adoption does not name the conflict: %s", warnings)
	}
	assertAudit(t, "script not in the own folder", repo, want)
	mustWrite(t, repoFilePath(repo, want), mustRead(t, repoFilePath(repo, messageScriptRel)))
	assertAudit(t, "script in the own folder", repo, "")
	if warnings = strings.Join(adoptForScript(t, repo, AdoptOptions{}).Warnings, "\n"); strings.Contains(warnings, "sets source_dir") {
		t.Errorf("a script that stands there is still a conflict: %s", warnings)
	}
}

// A source_dir that an extended file brings in counts as lefthook reads it: over the file that extends it, over files of a pattern and
// through a second extends. The main file's own setting gives way to it, and a local setting wins over both.
func TestLefthookScriptFolders_Extends(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"local extends":       {map[string]string{"lefthook-local.yml": "extends: [shared/a.yml]\n", "shared/a.yml": "source_dir: tools/hooks\n"}, "tools/hooks shared/a.yml"},
		"extended over own":   {map[string]string{"lefthook.yml": "source_dir: own\nextends:\n  - a.yml\n", "a.yml": "source_dir: theirs\n"}, "theirs a.yml"},
		"pattern, last wins":  {map[string]string{"lefthook.yml": "extends: ['conf/*.yml']\n", "conf/a.yml": "source_dir: a\n", "conf/b.yml": "source_dir: b\n"}, "b conf/b.yml"},
		"through two files":   {map[string]string{"lefthook.yml": "extends: [a.yml]\n", "a.yml": "source_dir: a\nextends: [b.yml]\n", "b.yml": "source_dir: b\n"}, "b b.yml"},
		"local over extended": {map[string]string{"lefthook.yml": "extends: [a.yml]\n", "a.yml": "source_dir: a\n", "lefthook-local.yml": "source_dir: mine\n"}, "mine lefthook-local.yml"},
		"same list, own wins": {map[string]string{"lefthook.yml": "extends: [a.yml]\n", "a.yml": "source_dir: a\n", "lefthook-local.yml": "extends: [a.yml]\nsource_dir: mine\n"}, "mine lefthook-local.yml"},
		"nested before next":  {map[string]string{"lefthook.yml": "extends: [a.yml, c.yml]\n", "a.yml": "extends: [b.yml]\n", "b.yml": "source_dir: b\n", "c.yml": "source_dir: c\n"}, "c c.yml"},
		"a circle ends":       {map[string]string{"lefthook.yml": "extends: [a.yml]\n", "a.yml": "source_dir: a\nextends: [b.yml]\n", "b.yml": "extends: [a.yml]\n"}, "a a.yml"},
		"missing, not a list": {map[string]string{"lefthook.yml": "extends: [gone.yml, 5]\n", "lefthook-local.yml": "extends: a.yml\n"}, ".lefthook "},
	} {
		root := t.TempDir()
		for file, text := range tc.files {
			mustWrite(t, filepath.Join(root, filepath.FromSlash(file)), text)
		}
		if got := lefthookScriptFolders(root); got.source+" "+got.from != tc.want {
			t.Errorf("%s: %q set by %q, want %q", name, got.source, got.from, tc.want)
		}
	}
}

// An extended file outside the repository, by its absolute path or behind a link, counts from a relative root too, and so does the last
// one of many.
func TestLefthookScriptFolders_ExtendsOutside(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	personal := filepath.Join(other, "personal.yml")
	mustWrite(t, personal, "source_dir: theirs\n")
	mustWrite(t, filepath.Join(root, "lefthook-local.yml"), "extends: ['"+filepath.ToSlash(personal)+"']\n")
	t.Chdir(root)
	if got := lefthookScriptFolders("."); got.source != "theirs" {
		t.Errorf("absolute path: %+v", got)
	}
	for index := range 80 {
		mustWrite(t, filepath.Join(root, "many", fmt.Sprintf("%02d.yml", index)), fmt.Sprintf("source_dir: s%02d\n", index))
	}
	mustWrite(t, filepath.Join(root, "lefthook-local.yml"), "extends: ['many/*.yml']\n")
	if got := lefthookScriptFolders("."); got.source != "s79" {
		t.Errorf("the last of 80 files: %+v", got)
	}
	mustWrite(t, filepath.Join(root, "lefthook-local.yml"), "extends: [linked.yml]\n")
	if err := os.Symlink(personal, filepath.Join(root, "linked.yml")); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	if got := lefthookScriptFolders("."); got.source != "theirs" || got.from != "linked.yml" {
		t.Errorf("link: %+v", got)
	}
}

// Lefthook before 2.2.4 hands the script a path with blanks in parts: it judges the file they name together, also where the first part
// is a file of its own.
func TestCommitMessageScript_PathInParts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the script needs a POSIX shell")
	}
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "praetor-message.sh"), commitMessageScript)
	mustWrite(t, filepath.Join(root, ".config/lefthook/engine.sh"), "printf '<%s>' \"$@\"\n")
	mustWrite(t, filepath.Join(root, "my work", "MSG"), "x\n")
	mustWrite(t, filepath.Join(root, "part of", "MSG"), "x\n")
	mustWrite(t, filepath.Join(root, "part"), "x\n")
	for args, want := range map[string]string{"my work/MSG": "<my work/MSG>", "my\x00work/MSG": "<my work/MSG>", "gone": "<gone>", "gone\x00MSG": "<gone>", "part\x00of/MSG": "<part of/MSG>"} {
		out, err := util.RunCommand(t.Context(), root, "sh", append([]string{"praetor-message.sh"}, strings.Split(args, "\x00")...)...)
		if err != nil || out != "<forge><check-message>"+want {
			t.Errorf("%q: %q, %v, want %s", args, out, err, want)
		}
	}
}

// Boundary: the default folder written out is no conflict.
func TestCommitMessageScript_DefaultSourceDirWrittenOut(t *testing.T) {
	repo := newTestRepo(t, "source-dir-default")
	mustWrite(t, repoFilePath(repo, "lefthook-local.yml"), "source_dir: .lefthook/\n")
	if warnings := strings.Join(adoptForScript(t, repo, AdoptOptions{}).Warnings, "\n"); strings.Contains(warnings, "sets source_dir") {
		t.Errorf("the default folder is named a conflict: %s", warnings)
	}
	assertAudit(t, "default folder written out", repo, "")
}
