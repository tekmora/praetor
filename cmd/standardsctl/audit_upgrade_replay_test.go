// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// replayArchive is the repository the engine at replayPin adopted (renew.sh beside it).
	replayArchive = "testdata/upgrade-7512d898/repository.tar.gz"
	replayPin     = "7512d8982f4d9604057f4d72966d392a87388dda"
	// beforeArrivalPin is an engine commit from before the seeded row of the arrival register.
	beforeArrivalPin = "c295f14d8f2f67cfabfe7d178614c292b49681f5"
	replayWorkflow   = ".github/workflows/ci.yml"
	// replayPlant writes an unread record to GITHUB_ENV ahead of a test step without GOFLAGS.
	replayPlant = "      - name: Flags\n        run: echo \"$record\" >> \"$GITHUB_ENV\"\n      - name: Again\n        run: go test ./...\n"
	// maxReplayFiles bounds the entries of the fixture archive.
	maxReplayFiles = 2000
)

// replayRepo is the frozen adopter in a checkout of its own, on its default branch.
type replayRepo struct {
	root, source string
	env          []string
}

// replayEngine returns the engine checkout under test and its head. A shallow checkout that
// lacks a replayed commit skips with that reason; a full one that lacks it fails.
func replayEngine(t *testing.T, commits ...string) (source, head string) {
	t.Helper()
	source, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, commit := range commits {
		found, err := util.ResolveGitCommit(t.Context(), source, commit)
		if err != nil {
			t.Skipf("the engine sources are no git checkout here: %v", err)
		}
		if found != "" {
			continue
		}
		shallow, err := util.RunGitProbe(t.Context(), source, 64, "rev-parse", "--is-shallow-repository")
		if err != nil || strings.TrimSpace(string(shallow.Stdout)) != "true" {
			t.Fatalf("the engine checkout lacks %s: %v", commit, err)
		}
		t.Skipf("shallow engine checkout without %s; the replay needs full history", commit)
	}
	head, err = util.ResolveGitCommit(t.Context(), source, "HEAD")
	if err != nil || head == "" {
		t.Fatalf("engine head: %q, %v", head, err)
	}
	return source, head
}

// newReplayRepo unpacks the fixture with its workflow pinned at mainPin and commits it.
func newReplayRepo(t *testing.T, source, mainPin string) replayRepo {
	t.Helper()
	repo := replayRepo{root: t.TempDir(), source: source, env: testsupport.HermeticGitEnv(t)}
	unpackReplay(t, repo.root)
	renewFixtureDates(t, repo.root)
	repo.replace(t, replayWorkflow, replayPin, mainPin)
	repo.git(t, "init", "-q", "-b", "main")
	repo.git(t, "remote", "add", "origin", "https://github.com/example/adopter.git")
	repo.commit(t, "adopted")
	return repo
}

// git runs one git command in the fixture and fails the test on an error.
func (r replayRepo) git(t *testing.T, args ...string) {
	t.Helper()
	if out, err := runFixtureGit(t, r.root, r.env, args...); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// commit commits the whole fixture tree.
func (r replayRepo) commit(t *testing.T, message string) {
	t.Helper()
	r.git(t, "add", "-A")
	r.git(t, "commit", "-q", "--allow-empty", "-m", message)
}

// replace changes the first old in the file rel, which must hold it.
func (r replayRepo) replace(t *testing.T, rel, old, changed string) {
	t.Helper()
	text := readFixtureFile(t, r.root, rel)
	if !strings.Contains(text, old) {
		t.Fatalf("%s holds no %q:\n%s", rel, old, text)
	}
	writeFixtureFile(t, r.root, rel, strings.Replace(text, old, changed, 1))
}

// movePin is what the dependency bot does: the workflow pin alone moves, on an update branch,
// with whatever plant the case adds to the workflow.
func (r replayRepo) movePin(t *testing.T, from, to, plant string) {
	t.Helper()
	r.git(t, "checkout", "-q", "-b", "update")
	r.replace(t, replayWorkflow, from, to)
	writeFixtureFile(t, r.root, replayWorkflow, readFixtureFile(t, r.root, replayWorkflow)+plant)
	r.commit(t, "move the engine pin")
}

// adopt runs the adoption of this engine over the fixture and stages its writes.
func (r replayRepo) adopt(t *testing.T) {
	t.Helper()
	if code, out := praetorctl(t, "adopt", "--path", r.root, "--lock-source-root", r.source); code != 0 {
		t.Fatalf("adopt: exit %d\n%s", code, out)
	}
	r.git(t, "add", "-A")
}

// audit runs the offline audit of this engine over the fixture.
func (r replayRepo) audit(t *testing.T) (string, error) {
	t.Helper()
	return captureStdout(t, func() error {
		return dispatchCommand("audit", []string{"--config=" + filepath.Join(r.root, ".standards.yaml"), "--offline"})
	})
}

// unpackReplay unpacks the fixture archive below root, through the one bounded tar extractor.
func unpackReplay(t *testing.T, root string) {
	t.Helper()
	file, err := os.Open(filepath.FromSlash(replayArchive))
	if err != nil {
		t.Fatal(err)
	}
	extractErr := util.ExtractTarGz(t.Context(), file, root, maxReplayFiles)
	if err := errors.Join(extractErr, file.Close()); err != nil {
		t.Fatalf("unpack %s: %v", replayArchive, err)
	}
}

// renewFixtureDates gives the fixture's own dated entries 90 days from today, so the replay judges
// the update and never the calendar.
func renewFixtureDates(t *testing.T, root string) {
	t.Helper()
	manifest := readFixtureFile(t, root, ".standards.yaml")
	later := time.Now().AddDate(0, 0, 90).Format(config.ExceptionDateLayout)
	renewed := regexp.MustCompile(`expires: "?\d{4}-\d{2}-\d{2}"?`).ReplaceAllString(manifest, `expires: "`+later+`"`)
	writeFixtureFile(t, root, ".standards.yaml", renewed)
}

// Positive: a repository as the engine at replayPin adopted it takes the update to this engine
// with the adoption run alone and passes the audit. A rule added after replayPin with neither a
// repair by adoption nor a row of the arrival register turns this red.
func TestAuditUpgradeReplay_Positive_PinUpdatePassesWithoutHandEdit(t *testing.T) {
	source, head := replayEngine(t, replayPin)
	repo := newReplayRepo(t, source, replayPin)
	repo.movePin(t, replayPin, head, "")
	repo.adopt(t)
	out, err := repo.audit(t)
	if err != nil || strings.Contains(out, "[FAIL]") {
		t.Fatalf("the audit after the update: %v\n%s", err, out)
	}
	mustContain(t, out, "[PASS] test-timeout")
	if manifest := readFixtureFile(t, repo.root, ".standards.yaml"); strings.Contains(manifest, "arrived:") {
		t.Fatalf("an update across no new rule wrote an arrival entry:\n%s", manifest)
	}

	// Negative: the previous pin held the rule, so the same plant gets no window.
	writeFixtureFile(t, repo.root, replayWorkflow, readFixtureFile(t, repo.root, replayWorkflow)+replayPlant)
	repo.adopt(t)
	if manifest := readFixtureFile(t, repo.root, ".standards.yaml"); strings.Contains(manifest, "arrived:") {
		t.Fatalf("a rule the previous pin held got a window:\n%s", manifest)
	}
	out, err = repo.audit(t)
	if err == nil {
		t.Fatalf("the audit passed a planted unverifiable invocation:\n%s", out)
	}
	mustErrContain(t, err, "unverifiable test invocation")
}

// Negative: the engine before the arrived rule already refused a long timeout, so the update never
// dates one, however many Make variables stand between it and the recipe: red before adoption and
// after it.
func TestAuditUpgradeReplay_Negative_LongTimeoutStaysRed(t *testing.T) {
	source, head := replayEngine(t, replayPin, beforeArrivalPin)
	for _, plant := range []struct{ file, text, want string }{
		{replayWorkflow, "      - name: Long\n        run: go test -timeout=2h ./...\n        env:\n          GOFLAGS: \"\"\n",
			"sets 2h, above the 30m bound"},
		{"Makefile", "\nPLANT_A := go test -timeout 2h\nPLANT_B := $(PLANT_A) -v\nplant:\n\t$(PLANT_B) ./...\n",
			"unverifiable test invocation"},
	} {
		repo := newReplayRepo(t, source, beforeArrivalPin)
		repo.movePin(t, beforeArrivalPin, head, "")
		writeFixtureFile(t, repo.root, plant.file, readFixtureFile(t, repo.root, plant.file)+plant.text)
		for _, step := range []string{"before adoption", "after adoption"} {
			out, err := repo.audit(t)
			if err == nil {
				t.Fatalf("%s, %s: the audit passed a 2h timeout:\n%s", plant.file, step, out)
			}
			mustErrContain(t, err, plant.want)
			repo.adopt(t)
		}
		if manifest := readFixtureFile(t, repo.root, ".standards.yaml"); strings.Contains(manifest, "arrived:") {
			t.Fatalf("%s: adoption dated a long timeout:\n%s", plant.file, manifest)
		}
	}
}

// The states of a rule that arrives with the update: the pin moved without adoption fails naming
// the command; adoption dates the file and the audit warns; past the date it fails; a second
// adoption never moves the date; a fixed file passes and the next adoption removes the entry.
func TestAuditUpgradeReplay_ArrivedRule(t *testing.T) {
	source, head := replayEngine(t, replayPin, beforeArrivalPin)
	repo := newReplayRepo(t, source, beforeArrivalPin)
	repo.movePin(t, beforeArrivalPin, head, replayPlant)

	out, err := repo.audit(t)
	if err == nil {
		t.Fatalf("the audit passed before adoption:\n%s", out)
	}
	mustErrContain(t, err, "unverifiable test invocation")
	mustErrContain(t, err, "the engine pin moved from "+beforeArrivalPin[:12]+" to "+head[:12])
	mustErrContain(t, err, "'praetorctl adopt --lock-source-root=<engine checkout at "+head[:12]+">'")

	repo.adopt(t)
	manifest := readFixtureFile(t, repo.root, ".standards.yaml")
	out, err = repo.audit(t)
	if err != nil {
		t.Fatalf("the audit inside the window: %v\n%s\n%s", err, out, manifest)
	}
	warning := regexp.MustCompile(`(?m)^\[WARN\] test-timeout: \.github/workflows/ci\.yml:\d+ unverifiable test invocation: .* before \d{4}-\d{2}-\d{2}, after which this fails$`)
	if !warning.MatchString(out) {
		t.Fatalf("no dated warning:\n%s", out)
	}
	replayLaterPinUpdate(t, repo, head, warning.FindString(out))
	replayChangedFile(t, repo, manifest)
	replayExpiryAndRemoval(t, repo, manifest)
}

// replayLaterPinUpdate moves the pin of the dated file once more: the window and its date hold.
func replayLaterPinUpdate(t *testing.T, repo replayRepo, head, warning string) {
	t.Helper()
	repo.replace(t, replayWorkflow, head, replayPin)
	out, err := repo.audit(t)
	if err != nil || !strings.Contains(out, warning) {
		t.Fatalf("the audit after a later pin update: %v; want %q\n%s", err, warning, out)
	}
	repo.replace(t, replayWorkflow, replayPin, head)
}

// replayChangedFile changes the dated file inside the window: the window is void, adoption renews
// nothing, and the unchanged file is dated again as before.
func replayChangedFile(t *testing.T, repo replayRepo, manifest string) {
	t.Helper()
	workflow := readFixtureFile(t, repo.root, replayWorkflow)
	writeFixtureFile(t, repo.root, replayWorkflow, workflow+"# changed inside the window\n")
	out, err := repo.audit(t)
	if err == nil {
		t.Fatalf("the audit passed a changed file:\n%s", out)
	}
	mustErrContain(t, err, "is void: the file changed since the update")
	repo.adopt(t)
	if got := readFixtureFile(t, repo.root, ".standards.yaml"); got != manifest {
		t.Fatalf("adoption renewed the entry of a changed file:\n%s", got)
	}
	writeFixtureFile(t, repo.root, replayWorkflow, workflow)
	if out, err := repo.audit(t); err != nil {
		t.Fatalf("the audit of the unchanged file: %v\n%s", err, out)
	}
}

// replayExpiryAndRemoval ages the entry adoption wrote, then fixes the file.
func replayExpiryAndRemoval(t *testing.T, repo replayRepo, manifest string) {
	t.Helper()
	arrival := regexp.MustCompile(`arrived: "?test-timeout-verifiable"?`)
	aged := ageArrivalEntry(t, manifest, arrival)
	writeFixtureFile(t, repo.root, ".standards.yaml", aged)
	out, err := repo.audit(t)
	if err == nil {
		t.Fatalf("the audit passed after the window:\n%s", out)
	}
	mustErrContain(t, err, "expired 2000-01-11")

	repo.adopt(t)
	if got := readFixtureFile(t, repo.root, ".standards.yaml"); got != aged {
		t.Fatalf("a second adoption rewrote the entry:\n%s", got)
	}

	writeFixtureFile(t, repo.root, ".standards.yaml", manifest)
	repo.replace(t, replayWorkflow, "run: go test ./...\n", "run: go test ./...\n        env:\n          GOFLAGS: \"\"\n")
	out, err = repo.audit(t)
	if err != nil || !strings.Contains(out, "excuses nothing any more") {
		t.Fatalf("the audit of the fixed file: %v\n%s", err, out)
	}
	repo.adopt(t)
	if got := readFixtureFile(t, repo.root, ".standards.yaml"); arrival.MatchString(got) {
		t.Fatalf("the fixed file kept its entry:\n%s", got)
	}
}

// ageArrivalEntry moves the window of the arrival entry, and of no other entry, into the past.
func ageArrivalEntry(t *testing.T, manifest string, arrival *regexp.Regexp) string {
	t.Helper()
	at := arrival.FindStringIndex(manifest)
	if at == nil {
		t.Fatalf("adoption wrote no arrival entry:\n%s", manifest)
	}
	start := strings.LastIndex(manifest[:at[0]], "- rule:")
	if start < 0 {
		t.Fatalf("no entry holds the arrival:\n%s", manifest)
	}
	dates := regexp.MustCompile(`(entered|expires): "?\d{4}-\d{2}-\d{2}"?`)
	entry := dates.ReplaceAllStringFunc(manifest[start:at[1]], func(line string) string {
		if strings.HasPrefix(line, "entered") {
			return `entered: "2000-01-01"`
		}
		return `expires: "2000-01-11"`
	})
	return manifest[:start] + entry + manifest[at[1]:]
}

// --from-engine reaches the adoption, which refuses it without the checkout it is compared in.
func TestAdoptFromEngineFlagNeedsSource(t *testing.T) {
	code, out := praetorctl(t, "adopt", "--path", t.TempDir(), "--from-engine=c295f14d8")
	if code == 0 || !strings.Contains(out, "--from-engine needs --lock-source-root") {
		t.Fatalf("adopt --from-engine without a source: exit %d\n%s", code, out)
	}
}

// A failing file no entry can name gets none: adoption succeeds and says to rename it, and the
// manifest it wrote for the other file still loads.
func TestAuditUpgradeReplay_Boundary_UnnameableWorkflowGetsNoEntry(t *testing.T) {
	source, head := replayEngine(t, replayPin, beforeArrivalPin)
	repo := newReplayRepo(t, source, beforeArrivalPin)
	repo.movePin(t, beforeArrivalPin, head, replayPlant)
	const bot = ".github/workflows/[bot] ci.yml"
	writeFixtureFile(t, repo.root, bot, "---\nname: Bot\non:\n  workflow_dispatch:\npermissions:\n  contents: read\n"+
		"jobs:\n  bot:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n    steps:\n"+replayPlant)
	repo.commit(t, "a workflow with a bracket in its name")

	code, out := praetorctl(t, "adopt", "--path", repo.root, "--lock-source-root", source)
	if code != 0 || !strings.Contains(out, "rename it and rerun adopt") {
		t.Fatalf("adopt: exit %d; want success and the rename note\n%s", code, out)
	}
	repo.git(t, "add", "-A")
	out, err := repo.audit(t)
	if err == nil || strings.Contains(err.Error(), "validate manifest") || !strings.Contains(err.Error(), "[FAIL] test-timeout: "+bot) ||
		!strings.Contains(err.Error(), "[WARN] test-timeout: "+replayWorkflow) {
		t.Fatalf("audit: %v; want %s failing beside the dated %s\n%s", err, bot, replayWorkflow, out)
	}
}
