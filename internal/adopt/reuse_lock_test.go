// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/supplychain"
	"github.com/cordanaLLM/praetor/internal/util"
)

func retiredLock(t *testing.T, name string) string {
	t.Helper()
	return mustRead(t, filepath.Join("testdata", "retired-reuse-lock", name))
}

func priorGate(t *testing.T, name string) string {
	t.Helper()
	return mustRead(t, filepath.Join("testdata", "reuse-workflow", name))
}

// reuseRepoWithLock is a repository declaring REUSE that holds lock and, unless gate is empty,
// gate as its hosted workflow.
func reuseRepoWithLock(t *testing.T, name, gate, lock string) string {
	t.Helper()
	repo := newTestRepo(t, name)
	mustWrite(t, filepath.Join(repo, supplychain.ReuseFile), "version = 1\n")
	mustWrite(t, filepath.Join(repo, filepath.FromSlash(reuseRequirementsFile)), lock)
	if gate != "" {
		mustWrite(t, filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile)), gate)
	}
	return repo
}

func lockPath(repo string) string {
	return filepath.Join(repo, filepath.FromSlash(reuseRequirementsFile))
}

// Positive: every recorded lock digest is reproduced by a text under testdata, and every text
// there is recorded. Negative: an edited text is none of them.
func TestRetiredReuseLockDigests_Reproduced(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("testdata", "retired-reuse-lock"))
	if err != nil || len(entries) != len(retiredReuseLockDigests) {
		t.Fatalf("%d texts for %d digests: %v", len(entries), len(retiredReuseLockDigests), err)
	}
	for _, entry := range entries {
		text := retiredLock(t, entry.Name())
		if !isPriorRendering([]byte(text), retiredReuseLockDigests) {
			t.Errorf("%s is not recorded", entry.Name())
		}
		if isPriorRendering([]byte(text+"# edited\n"), retiredReuseLockDigests) {
			t.Errorf("an edited %s is recorded", entry.Name())
		}
	}
}

// Positive: an unedited earlier gate, for the default branch or another one, is refreshed to the
// pinned image and an unedited lock of any shipped text is removed, in LF and CRLF, without
// --force. Boundary: a second run changes neither and reports no removal.
func TestAdopt_RefreshesEarlierReuseGatesAndRemovesTheLock(t *testing.T) {
	hashPinned, grouped := priorGate(t, "reuse-hash-pinned.yml"), priorGate(t, "reuse-hash-pinned-review-group.yml")
	onMaster := strings.Replace(grouped, "branches: ['main']", "branches: ['master']", 1)
	for _, tc := range []struct{ name, gate, lock, branch string }{
		{"first hash-pinned gate, headerless lock", hashPinned, retiredLock(t, "headerless.txt"), "main"},
		{"last hash-pinned gate, header lock", grouped, retiredLock(t, "spdx.txt"), "main"},
		{"CRLF", crlfText(grouped), crlfText(retiredLock(t, "spdx.txt")), "main"},
		{"another default branch", onMaster, retiredLock(t, "spdx.txt"), "master"},
		{"action gate", priorGate(t, "reuse-action-v6-digest-pins.yml"), retiredLock(t, "spdx.txt"), "main"},
		{"no gate", "", retiredLock(t, "spdx.txt"), "main"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertGateRefreshedAndLockRemoved(t, reuseRepoWithLock(t, "retire-lock", tc.gate, tc.lock), tc.branch)
		})
	}
}

// assertGateRefreshedAndLockRemoved adopts repo twice. The first run renders the gate for branch
// and removes the lock without --force; the second finds nothing to remove.
func assertGateRefreshedAndLockRemoved(t *testing.T, repo, branch string) {
	t.Helper()
	if branch != forge.FallbackDefaultBranch {
		mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nrepository:\n  default_branch: "+branch+"\n")
	}
	source := newAdoptLockSource(t)
	rep := adoptWithSource(t, repo, source, false)
	got, _ := util.NormalizeLineEndings(mustRead(t, filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile))))
	if got != mustReuseWorkflow(t, branch) {
		t.Fatalf("the gate is not the current rendering for %s:\n%s", branch, got)
	}
	if fileExists(lockPath(repo)) || !hasAction(rep, reuseRequirementsFile, actionRemove) {
		t.Fatalf("the unedited lock was not removed: %+v", rep.ActionDetails)
	}
	if hasAction(rep, reuseWorkflowFile, actionReplace) {
		t.Errorf("want a refresh without --force: %+v", rep.ActionDetails)
	}
	again := adoptWithSource(t, repo, source, false)
	if fileExists(lockPath(repo)) || hasAction(again, reuseRequirementsFile, actionRemove) {
		t.Errorf("second run: %+v", again.ActionDetails)
	}
}

// assertLockKept fails unless adoption left the lock holding want and warned naming each of names.
func assertLockKept(t *testing.T, repo, want string, rep *AdoptReport, names ...string) {
	t.Helper()
	if got := mustRead(t, lockPath(repo)); got != want {
		t.Fatalf("the lock changed or went: %q", got)
	}
	if hasAction(rep, reuseRequirementsFile, actionRemove) {
		t.Errorf("a removal was reported: %+v", rep.ActionDetails)
	}
	for _, name := range append([]string{reuseRequirementsFile + " kept:"}, names...) {
		if !hasWarningContaining(rep, name) {
			t.Errorf("no warning names %q: %q", name, rep.Warnings)
		}
	}
}

// Negative: an edited lock is the repository's and stays, with a warning.
func TestAdopt_KeepsTheEditedLock(t *testing.T) {
	edited := retiredLock(t, "spdx.txt") + "# bumped by hand\n"
	repo := reuseRepoWithLock(t, "edited-lock", "", edited)
	assertLockKept(t, repo, edited, adoptWithSource(t, repo, newAdoptLockSource(t), false), "it is edited")
}

// lockReaders are files that install from the lock, or may, each by the spelling it uses.
func lockReaders() map[string]string {
	install := "pip install --require-hashes -r " + reuseRequirementsFile
	workflow := "name: own\non: push\njobs:\n  b:\n    runs-on: ubuntu-26.04\n    steps:\n"
	return map[string]string{
		".github/workflows/release.yml":            workflow + "      - run: " + install + "\n",
		".github/workflows/license-exceptions.yml": workflow + "      - run: " + install + "\n",
		".github/workflows/own.yml":                workflow + "      - working-directory: .config/reuse\n        run: pip install -r requirements.txt\n",
		"package.json":                             `{"name":"n","version":"1.0.0","private":true,"scripts":{"reuse":"` + install + ` && reuse lint"}}` + "\n",
		"scripts/reuse.sh":                         "cd .config/reuse && pip install --require-hashes -r requirements.txt\n",
		"Makefile.local":                           "reuse:\n\t" + install + "\n",
		"tests/test_locks.py":                      "LOCK = \"" + reuseRequirementsFile + "\"\n",
		"docs/build.md":                            "Run `" + install + "`.\n",
		".prettierignore":                          "/" + reuseRequirementsFile + "\n",
	}
}

// Negative: any file of the repository that names the lock or its directory keeps it, and the
// warning names the file. Boundary: once the file is gone a plain run removes the lock.
func TestAdopt_KeepsTheLockAnyFileStillNames(t *testing.T) {
	lock := retiredLock(t, "spdx.txt")
	source := newAdoptLockSource(t)
	for reader, text := range lockReaders() {
		t.Run(filepath.Base(reader), func(t *testing.T) {
			repo := reuseRepoWithLock(t, "read-lock", "", lock)
			mustWrite(t, filepath.Join(repo, filepath.FromSlash(reader)), text)
			assertLockKept(t, repo, lock, adoptWithSource(t, repo, source, false), reader)
			if err := os.Remove(filepath.Join(repo, filepath.FromSlash(reader))); err != nil {
				t.Fatal(err)
			}
			if adoptWithSource(t, repo, source, false); fileExists(lockPath(repo)) {
				t.Errorf("%s gone: the lock stayed", reader)
			}
		})
	}
}

// Positive: git grep finds a tracked file below an ignored folder too, and in doubt a file Git takes for binary or one that writes
// the path with backslashes counts: each keeps the lock, and the warning names it.
func TestAdopt_KeepsTheLockAHardToSearchFileNames(t *testing.T) {
	lock := retiredLock(t, "spdx.txt")
	source := newAdoptLockSource(t)
	install := "pip install --require-hashes -r " + reuseRequirementsFile + "\n"
	backslashed := strings.ReplaceAll(reuseRequirementsFile, "/", `\`)
	for name, tc := range map[string]struct{ reader, text, ignore, attributes string }{
		"tracked below an ignored folder": {reader: "build/ci.sh", text: install, ignore: "build/\n"},
		"backslash path":                  {reader: "scripts/lint.ps1", text: "pip install -r " + backslashed + "\n"},
		"escaped backslash path":          {reader: "tools/tasks.json", text: `{"run": "pip -r ` + strings.ReplaceAll(backslashed, `\`, `\\`) + `"}` + "\n"},
		"marked -diff":                    {reader: "ci/reuse.sh", text: install, attributes: "ci/reuse.sh -diff\n"},
		"marked binary":                   {reader: "ci/reuse.sh", text: install, attributes: "ci/reuse.sh binary\n"},
	} {
		t.Run(name, func(t *testing.T) {
			repo := reuseRepoWithLock(t, "hard-reader", "", lock)
			writeTracked(t, repo, tc.reader, tc.text)
			if tc.ignore != "" {
				mustWrite(t, filepath.Join(repo, ".gitignore"), tc.ignore)
			}
			if tc.attributes != "" {
				mustWrite(t, filepath.Join(repo, gitAttributesFile), tc.attributes)
			}
			assertLockKept(t, repo, lock, adoptWithSource(t, repo, source, false), tc.reader)
		})
	}
}

// Boundary: a file Git ignores and does not track is not searched, so the lock goes.
func TestAdopt_AnUntrackedIgnoredFileDoesNotKeepTheLock(t *testing.T) {
	repo := reuseRepoWithLock(t, "ignored-reader", "", retiredLock(t, "spdx.txt"))
	mustWrite(t, filepath.Join(repo, ".gitignore"), "build/\n")
	mustWrite(t, filepath.Join(repo, "build", "ci.sh"), "pip install -r "+reuseRequirementsFile+"\n")
	adoptWithSource(t, repo, newAdoptLockSource(t), false)
	if fileExists(lockPath(repo)) {
		t.Error("an untracked ignored file kept the lock")
	}
}

// writeTracked writes name in repo and adds it to the index, whatever an ignore rule says about it later.
func writeTracked(t *testing.T, repo, name, text string) {
	t.Helper()
	mustWrite(t, filepath.Join(repo, filepath.FromSlash(name)), text)
	if _, err := util.RunGit(t.Context(), repo, "add", "-f", name); err != nil {
		t.Fatalf("git add %s: %v", name, err)
	}
}

// Positive: a kept unedited lock stays on the list of files the update bot leaves alone, and a second run changes nothing.
// Negative: a removed lock, one only the gate this run renders anew still read, and an edited one are not on it.
func TestAdopt_TheKeptLockStaysOnTheDisableList(t *testing.T) {
	lock, source := retiredLock(t, "spdx.txt"), newAdoptLockSource(t)
	listed := `"` + reuseRequirementsFile + `"`
	repo := reuseRepoWithLock(t, "disabled-lock", priorGate(t, "reuse-hash-pinned-review-group.yml"), lock)
	bot := filepath.Join(repo, "renovate.json")
	mustWrite(t, bot, "{}\n")
	mustWrite(t, filepath.Join(repo, "build.sh"), "pip install -r "+reuseRequirementsFile+"\n")
	adoptWithSource(t, repo, source, false)
	first := mustRead(t, bot)
	if !fileExists(lockPath(repo)) || !strings.Contains(first, listed) {
		t.Fatalf("the kept lock is not on the disable list:\n%s", first)
	}
	if adoptWithSource(t, repo, source, false); mustRead(t, bot) != first {
		t.Errorf("the second run changed renovate.json:\n%s", mustRead(t, bot))
	}
	if err := os.Remove(filepath.Join(repo, "build.sh")); err != nil {
		t.Fatal(err)
	}
	adoptWithSource(t, repo, source, false)
	if fileExists(lockPath(repo)) || strings.Contains(mustRead(t, bot), listed) {
		t.Errorf("a removed lock stayed, or stayed listed:\n%s", mustRead(t, bot))
	}
	mustWrite(t, lockPath(repo), lock+"# bumped by hand\n")
	if adoptWithSource(t, repo, source, false); strings.Contains(mustRead(t, bot), listed) {
		t.Errorf("an edited lock is on the disable list:\n%s", mustRead(t, bot))
	}
}

// Negative: a symbolic link at the lock's path is the repository's. Adoption keeps it and says why, and audit passes it with the
// same reason instead of failing on what adoption leaves. Boundary: an ended context is an error.
func TestAuditRetiredReuseLock_AgreesWithAdoptOnALink(t *testing.T) {
	repo := reuseRepoWithLock(t, "linked-lock-audit", "", retiredLock(t, "spdx.txt"))
	if err := os.Remove(lockPath(repo)); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(repo, "lock.txt"), retiredLock(t, "spdx.txt"))
	linkTracked(t, repo, reuseRequirementsFile, "../../lock.txt")
	rep := adoptWithSource(t, repo, newAdoptLockSource(t), false)
	if !hasWarningContaining(rep, reuseRequirementsFile+" kept: it cannot be read safely") {
		t.Errorf("adopt: %q", rep.Warnings)
	}
	warning, err := AuditRetiredReuseLock(t.Context(), repo)
	if err != nil || !strings.Contains(warning, reuseRequirementsFile+" is kept: it cannot be read safely") {
		t.Errorf("audit: %q %v", warning, err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := unreadReuseLock(ended, context.Canceled); err == nil {
		t.Error("an ended context passed the lock")
	}
}

// Negative: a tracked link to the lock or to a directory above it reads it without naming it, and so may
// another file of that directory, tracked or not: each keeps it, and the warning names it.
func TestAdopt_KeepsTheLockBehindALink(t *testing.T) {
	lock := retiredLock(t, "spdx.txt")
	source := newAdoptLockSource(t)
	for name, target := range map[string]string{
		"ci/lock.txt": "../" + reuseRequirementsFile, "ci/reuse": "../.config/reuse", "config": ".config", "ci/root": "..", ".config/reuse/dev.txt": "",
	} {
		repo := reuseRepoWithLock(t, "linked-lock", "", lock)
		path := filepath.Join(repo, filepath.FromSlash(name))
		if target == "" {
			mustWrite(t, path, "-r requirements.txt\n")
		} else {
			linkTracked(t, repo, name, target)
		}
		assertLockKept(t, repo, lock, adoptWithSource(t, repo, source, false), name)
	}
}

// Negative: a tracked file that cannot be read may install from the lock, and git answers for it as if it held nothing.
func TestAdopt_KeepsTheLockWhereAFileCannotBeRead(t *testing.T) {
	lock := retiredLock(t, "spdx.txt")
	repo := reuseRepoWithLock(t, "unread-lock", "", lock)
	script := filepath.Join(repo, "ci", "install.sh")
	mustWrite(t, script, "pip install -r .config/reuse/requirements.txt\n")
	if _, err := util.RunGit(t.Context(), repo, "add", "ci/install.sh"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(script, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(script); err == nil {
		t.Skip("this user reads a file without read permission")
	}
	s := &adoptSession{repoPath: repo, report: &AdoptReport{}}
	if err := s.retireReuseLock(t.Context()); err != nil {
		t.Fatalf("retireReuseLock: %v", err)
	}
	if mustRead(t, lockPath(repo)) != lock || !slices.ContainsFunc(s.report.Warnings, func(w string) bool {
		return strings.Contains(w, "git grep did not read every file") && strings.Contains(w, "install.sh")
	}) {
		t.Errorf("unreadable reader: %q", s.report.Warnings)
	}
}

// linkTracked makes name in repo a symbolic link to target and adds it to the index.
func linkTracked(t *testing.T, repo, name, target string) {
	t.Helper()
	path := filepath.Join(repo, filepath.FromSlash(name))
	// mustWrite makes the folder the link sits in.
	mustWrite(t, filepath.Join(filepath.Dir(path), ".keep"), "")
	if err := os.Symlink(filepath.FromSlash(target), path); err != nil {
		t.Skipf("this host makes no symbolic link: %v", err)
	}
	if _, err := util.RunGit(t.Context(), repo, "add", name); err != nil {
		t.Fatalf("git add %s: %v", name, err)
	}
}

// Negative: a lock that cannot be read stays, and so does the one an edited gate installs from.
func TestAdopt_KeepsTheUnreadableLockAndTheEditedGatesLock(t *testing.T) {
	lock := retiredLock(t, "spdx.txt")
	source := newAdoptLockSource(t)
	// A directory where the lock was: not a text adoption can read, so it stays and adoption goes on.
	repo := reuseRepoWithLock(t, "unreadable-lock", "", lock)
	if err := os.Remove(lockPath(repo)); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(lockPath(repo), "keep"), "x\n")
	rep := adoptWithSource(t, repo, source, false)
	if !hasWarningContaining(rep, reuseRequirementsFile+" kept: it cannot be read safely") {
		t.Errorf("unreadable lock: %q", rep.Warnings)
	}

	gate := priorGate(t, "reuse-hash-pinned-review-group.yml") + "# ours\n"
	repo = reuseRepoWithLock(t, "edited-gate", gate, lock)
	assertLockKept(t, repo, lock, adoptWithSource(t, repo, source, false), reuseWorkflowFile)
	if got := mustRead(t, filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile))); got != gate {
		t.Errorf("the edited gate changed:\n%s", got)
	}
}

// Positive: a REUSE.toml annotation, an exception list and a Renovate rule naming the lock do not
// keep it; they are named so the entry can be dropped. The formatter entry adoption wrote itself
// is neither.
func TestAdopt_RemovesTheLockAndNamesWhatStillListsIt(t *testing.T) {
	lock := retiredLock(t, "spdx.txt")
	source := newAdoptLockSource(t)
	repo := reuseRepoWithLock(t, "listed-lock", "", lock)
	mustWrite(t, filepath.Join(repo, supplychain.ReuseFile), "version = 1\n\n[[annotations]]\npath = [\""+
		reuseRequirementsFile+"\"]\nSPDX-FileCopyrightText = \"x\"\nSPDX-License-Identifier = \"MIT\"\n")
	mustWrite(t, filepath.Join(repo, "exceptions.toml"), "path = \""+reuseRequirementsFile+"\"\n")
	mustWrite(t, filepath.Join(repo, "renovate.json"),
		`{"packageRules":[{"matchFileNames":["`+reuseRequirementsFile+`"],"enabled":true}]}`+"\n")
	mustWrite(t, filepath.Join(repo, prettierIgnoreFile),
		renderFormatterIgnoreBlock(managedFormatterHeader, []string{"/" + reuseRequirementsFile}))
	rep := adoptWithSource(t, repo, source, false)
	if fileExists(lockPath(repo)) {
		t.Fatalf("the listed lock stayed: %q", rep.Warnings)
	}
	// git grep lists paths in byte order.
	want := supplychain.ReuseFile + ", exceptions.toml, renovate.json still name(s) the removed " + reuseRequirementsFile
	if !hasWarningContaining(rep, want) {
		t.Errorf("no warning names the three declarations: %q", rep.Warnings)
	}
}

// Boundary: a plurano caller and a declined reuse-gate step lose the lock too.
func TestAdopt_RemovesTheLockOfACallerAndOfADeclinedGate(t *testing.T) {
	lock := retiredLock(t, "spdx.txt")
	source := newAdoptLockSource(t)
	caller := renderPluranoLicenceWorkflow(forge.FallbackDefaultBranch, pluranoHoristesLicenceWorkflowSHA)
	repo := reuseRepoWithLock(t, "caller-lock", caller, lock)
	writeOriginRemote(t, repo, "https://github.com/plurano/caller-lock.git")
	adoptWithSource(t, repo, source, false)
	if fileExists(lockPath(repo)) || mustRead(t, filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile))) != caller {
		t.Error("a caller keeps the lock or lost its pin")
	}

	repo = reuseRepoWithLock(t, "declined-lock", priorGate(t, "reuse-hash-pinned-review-group.yml"), lock)
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nadoption:\n  decline: ["+reuseGateStep+"]\n")
	adoptWithSource(t, repo, source, false)
	if fileExists(lockPath(repo)) || fileExists(filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile))) {
		t.Error("a declined step keeps the lock or its gate")
	}
}

// Positive: a dry run previews the removal and changes nothing, though the gate on disk still
// installs from the lock. Negative: without a repository to search, the lock is kept and the
// warning says it was not checked.
func TestRetireReuseLock_DryRunAndUnsearchable(t *testing.T) {
	lock, gate := retiredLock(t, "spdx.txt"), priorGate(t, "reuse-hash-pinned-review-group.yml")
	repo := reuseRepoWithLock(t, "dry-lock", gate, lock)
	// What adoption wrote itself: its formatter block and its Renovate rule, both naming the lock.
	mustWrite(t, filepath.Join(repo, prettierIgnoreFile),
		renderFormatterIgnoreBlock(managedFormatterHeader, []string{"/" + reuseRequirementsFile}))
	managed, err := renderRenovateRule([]string{reuseWorkflowFile, reuseRequirementsFile})
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(repo, "renovate.json"), `{"packageRules":[`+string(managed)+"]}\n")
	rep, err := Adopt(t.Context(), AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo, DryRun: true})
	if err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	if !hasAction(rep, reuseRequirementsFile, actionRemove) || mustRead(t, lockPath(repo)) != lock ||
		hasWarningContaining(rep, "renovate.json still name(s)") {
		t.Errorf("dry run: %+v %q", rep.ActionDetails, rep.Warnings)
	}
	if got := mustRead(t, filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile))); got != gate {
		t.Error("the dry run rewrote the gate")
	}

	plain := t.TempDir()
	mustWrite(t, lockPath(plain), lock)
	s := &adoptSession{repoPath: plain, report: &AdoptReport{}}
	if err := s.retireReuseLock(t.Context()); err != nil {
		t.Fatalf("retireReuseLock: %v", err)
	}
	if mustRead(t, lockPath(plain)) != lock || !slices.ContainsFunc(s.report.Warnings, func(w string) bool {
		return strings.Contains(w, "could not be checked")
	}) {
		t.Errorf("unsearchable repository: %q", s.report.Warnings)
	}
}

// Negative: audit fails on an unedited earlier gate that installs from the lock, on any default
// branch, and names praetorctl adopt. Positive: after that adopt it passes without a warning.
// Boundary: an edited gate passes, a lock left behind warns, an edited lock does not.
func TestAuditRetiredReuseLock_3D(t *testing.T) {
	lock, gate := retiredLock(t, "spdx.txt"), priorGate(t, "reuse-hash-pinned-review-group.yml")
	repo := reuseRepoWithLock(t, "audit-lock", gate, lock)
	for _, text := range []string{gate, crlfText(gate), priorGate(t, "reuse-hash-pinned.yml"),
		strings.Replace(gate, "branches: ['main']", "branches: ['master']", 1)} {
		mustWrite(t, filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile)), text)
		if _, err := AuditRetiredReuseLock(t.Context(), repo); err == nil || !strings.Contains(err.Error(), "praetorctl adopt") {
			t.Errorf("earlier gate: %v", err)
		}
	}
	mustWrite(t, filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile)), gate)
	adoptWithSource(t, repo, newAdoptLockSource(t), false)
	if warning, err := AuditRetiredReuseLock(t.Context(), repo); err != nil || warning != "" {
		t.Errorf("after adopt: %q %v", warning, err)
	}
	for _, tc := range []struct {
		name, gate, lock string
		warns            bool
	}{
		{"edited gate and edited lock", gate + "# ours\n", lock + "# ours\n", false},
		{"lock left behind", mustReuseWorkflow(t, forge.FallbackDefaultBranch), lock, true},
	} {
		mustWrite(t, filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile)), tc.gate)
		mustWrite(t, lockPath(repo), tc.lock)
		warning, err := AuditRetiredReuseLock(t.Context(), repo)
		if err != nil || (warning != "") != tc.warns {
			t.Errorf("%s: %q %v", tc.name, warning, err)
		}
	}
}

// Positive: the manifest's exception entries list the lock without reading it. Negative: a
// verification command of the manifest that installs from it does not count as one.
func TestNamesLockOnlyInExceptions(t *testing.T) {
	listed := "version: 1\nexceptions:\n  - path: " + reuseRequirementsFile + "\n"
	run := listed + "verification:\n  command: pip install -r " + reuseRequirementsFile + "\n"
	if !namesLockOnlyInExceptions([]byte(listed)) || namesLockOnlyInExceptions([]byte(run)) ||
		namesLockOnlyInExceptions([]byte(": not yaml")) {
		t.Error("manifest mentions are sorted wrong")
	}
}
