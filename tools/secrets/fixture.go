// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package secrets

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

type recipeConfig struct {
	GitleaksConfig string            `json:"gitleaks_config"`
	Files          map[string]string `json:"files"`
	Messages       map[string]string `json:"messages"`
}

func loadRecipeConfig() (recipeConfig, error) {
	// Look up testdata relative to current working directory or package root
	for _, p := range []string{
		filepath.Join("tools", "secrets", "testdata", "recipe.json"),
		filepath.Join("..", "..", "tools", "secrets", "testdata", "recipe.json"),
		filepath.Join("testdata", "recipe.json"),
	} {
		data, err := util.ReadFileLimited(p, maxRulesSourceBytes)
		if err == nil {
			var cfg recipeConfig
			if jsonErr := json.Unmarshal(data, &cfg); jsonErr == nil {
				return cfg, nil
			}
		}
	}
	return recipeConfig{}, fmt.Errorf("recipe.json not found")
}

// PlantedSecret generates a secret token at run time (never committed to repository history).
func PlantedSecret() string {
	hash := sha256.Sum256([]byte("planted-secrets-history-fixture-token"))
	return base64.URLEncoding.EncodeToString(hash[:])[:40]
}

func runGitCommand(t testing.TB, dir string, args ...string) string {
	t.Helper()
	out, err := util.RunGit(t.Context(), dir, args...)
	if err != nil {
		t.Fatalf("git %v failed: %v: %s", args, err, out)
	}
	return out
}

func initBaseRepo(t testing.TB) (string, recipeConfig) {
	t.Helper()
	recipe, err := loadRecipeConfig()
	if err != nil {
		t.Fatalf("load recipe: %v", err)
	}
	dir := t.TempDir()
	runGitCommand(t, dir, "-c", "init.defaultBranch=main", "init", "--quiet")
	runGitCommand(t, dir, "config", "user.name", "Tester")
	runGitCommand(t, dir, "config", "user.email", "tester@example.com")
	runGitCommand(t, dir, "config", "commit.gpgsign", "false")
	cfgPath := filepath.Join(dir, ".gitleaks.toml")
	if writeErr := os.WriteFile(cfgPath, []byte(recipe.GitleaksConfig), 0o600); writeErr != nil {
		t.Fatalf("write .gitleaks.toml: %v", writeErr)
	}
	return dir, recipe
}

// BuildMergeLeakRepo creates a repository where a secret exists only in a merge commit.
func BuildMergeLeakRepo(t testing.TB) (string, string) {
	t.Helper()
	dir, recipe := initBaseRepo(t)
	fileName := recipe.Files["creds_py"]
	credsPath := filepath.Join(dir, fileName)

	if err := os.WriteFile(credsPath, []byte("base = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitCommand(t, dir, "add", ".")
	runGitCommand(t, dir, "commit", "--quiet", "-m", "init")

	runGitCommand(t, dir, "checkout", "--quiet", "-b", "side")
	if err := os.WriteFile(filepath.Join(dir, "side.txt"), []byte("side = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitCommand(t, dir, "add", "side.txt")
	runGitCommand(t, dir, "commit", "--quiet", "-m", "side change")

	runGitCommand(t, dir, "checkout", "--quiet", "main")
	if err := os.WriteFile(filepath.Join(dir, "main.txt"), []byte("main = 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitCommand(t, dir, "add", "main.txt")
	runGitCommand(t, dir, "commit", "--quiet", "-m", "main change")

	runGitCommand(t, dir, "merge", "--no-ff", "--no-commit", "side")
	planted := fmt.Sprintf("api_key = %q\n", PlantedSecret())
	if err := os.WriteFile(credsPath, []byte(planted), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitCommand(t, dir, "add", fileName)
	runGitCommand(t, dir, "commit", "--quiet", "-m", recipe.Messages["merge_commit"])
	mergeHash := stringsTrim(runGitCommand(t, dir, "rev-parse", "HEAD"))

	if err := os.WriteFile(credsPath, []byte("clean = 4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitCommand(t, dir, "commit", "--quiet", "-am", recipe.Messages["clean_commit"])
	return dir, mergeHash
}

// BuildOrdinaryLeakRepo creates a repository containing a commit with a secret.
func BuildOrdinaryLeakRepo(t testing.TB) (string, string) {
	t.Helper()
	dir, recipe := initBaseRepo(t)
	fileName := recipe.Files["creds_py"]

	planted := fmt.Sprintf("api_key = %q\n", PlantedSecret())
	credsPath := filepath.Join(dir, fileName)
	if err := os.WriteFile(credsPath, []byte(planted), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitCommand(t, dir, "add", ".")
	runGitCommand(t, dir, "commit", "--quiet", "-m", recipe.Messages["ordinary_commit"])
	commitHash := stringsTrim(runGitCommand(t, dir, "rev-parse", "HEAD"))
	return dir, commitHash
}

// BuildRepoWithFile creates a repository whose one commit holds gitleaksConfig as .gitleaks.toml and content at relPath, so a
// test can replay the repository's own scan configuration against a planted file (order
// engine-red-main-secret-scan-pin-sha-20261026).
func BuildRepoWithFile(t testing.TB, gitleaksConfig []byte, relPath, content string) string {
	t.Helper()
	dir, _ := initBaseRepo(t)
	if err := os.WriteFile(filepath.Join(dir, ".gitleaks.toml"), gitleaksConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, dir, relPath, content)
	runGitCommand(t, dir, "add", ".")
	runGitCommand(t, dir, "commit", "--quiet", "-m", "init")
	return dir
}

// BuildDetachedHeadLeakRepo creates a repository with a clean main branch and a planted secret in a
// commit only the detached HEAD reaches.
func BuildDetachedHeadLeakRepo(t testing.TB) (string, string) {
	t.Helper()
	dir, leakHash := BuildForeignRemoteLeakRepo(t)
	DeleteRef(t, dir, "refs/remotes/upstream/leak")
	runGitCommand(t, dir, "checkout", "--quiet", "--detach", leakHash)
	return dir, leakHash
}

// The verdicts a HeadCase expects of the history scan.
const (
	HeadFound      = "found"      // the planted secret is a finding that names its commit
	HeadPass       = "pass"       // the scan passes
	HeadIncomplete = "incomplete" // HEAD cannot be resolved: no verdict, never a pass
)

// HeadCase is one repository shape that both readers of the history scan, secretscan.Check and the
// hosted gate, must judge alike (#1749). Build returns the repository and the planted commit.
type HeadCase struct {
	Name  string
	Want  string
	Build func(testing.TB) (string, string)
}

// HeadCases is the table both readers are tested with.
func HeadCases() []HeadCase {
	tag, branch := "refs/tags/HEAD", "refs/heads/HEAD"
	return []HeadCase{
		{"tracked file named HEAD", HeadFound, leakThen(addFile("HEAD"))},
		{"tracked folder named HEAD", HeadFound, leakThen(addFile("HEAD/keep"))},
		{"tag named HEAD, secret on main", HeadFound, leakThen(addRef(tag))},
		{"branch named HEAD, secret on main", HeadFound, leakThen(addRef(branch))},
		{"tag named HEAD, secret on detached HEAD", HeadFound, detachedThen(tag)},
		{"branch named HEAD, secret on detached HEAD", HeadFound, detachedThen(branch)},
		{"file named as the commit id of HEAD", HeadFound, leakThen(addFileNamedAsHead)},
		{"detached HEAD", HeadFound, BuildDetachedHeadLeakRepo},
		{"merge alone on detached HEAD", HeadFound, buildDetachedMergeLeakRepo},
		{"detached on a commit of another remote", HeadFound, buildDetachedForeignRepo},
		{"commit of another remote, HEAD on main", HeadPass, BuildForeignRemoteLeakRepo},
		{"orphan HEAD, secret on a branch", HeadFound, leakThen(orphanHead)},
		{"no remote", HeadFound, BuildOrdinaryLeakRepo},
		{"shallow clone that only HEAD reaches", HeadFound, buildShallowLeakRepo},
		{"ref to a missing object beside a secret", HeadFound, leakThen(breakFile("refs/heads/broken", missingObject))},
		{"empty repository", HeadPass, buildEmptyRepo},
		{"detached at a missing object", HeadIncomplete, leakThen(breakFile("HEAD", missingObject))},
		{"branch of HEAD at a missing object", HeadIncomplete, leakThen(breakFile("refs/heads/main", missingObject))},
		{"branch of HEAD unreadable", HeadIncomplete, leakThen(breakFile("refs/heads/main", "garbage"))},
		{"no repository", HeadIncomplete, leakThen(removeGitDir)},
	}
}

// missingObject is an object name no fixture repository holds.
const missingObject = "1111111111111111111111111111111111111111"

// leakThen commits a secret on main and then lets shape change the repository around it.
func leakThen(shape func(testing.TB, string)) func(testing.TB) (string, string) {
	return func(t testing.TB) (string, string) {
		t.Helper()
		dir, leak := BuildOrdinaryLeakRepo(t)
		shape(t, dir)
		return dir, leak
	}
}

// writeFixtureFile writes content to the slash-separated path rel below dir.
func writeFixtureFile(t testing.TB, dir, rel, content string) {
	t.Helper()
	target := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// addFile commits a file at rel, so that its first path element competes with a revision name.
func addFile(rel string) func(testing.TB, string) {
	return func(t testing.TB, dir string) {
		t.Helper()
		writeFixtureFile(t, dir, rel, "clean\n")
		runGitCommand(t, dir, "add", rel)
		runGitCommand(t, dir, "commit", "--quiet", "-m", "add "+rel)
	}
}

// addFileNamedAsHead leaves an untracked file that carries the commit id of HEAD as its name.
func addFileNamedAsHead(t testing.TB, dir string) {
	t.Helper()
	writeFixtureFile(t, dir, stringsTrim(runGitCommand(t, dir, "rev-parse", "HEAD")), "clean\n")
}

// addRef creates a ref that porcelain git refuses to name HEAD and update-ref accepts, with newer
// files above the secret.
func addRef(ref string) func(testing.TB, string) {
	return func(t testing.TB, dir string) {
		t.Helper()
		burySecret(t, dir)
		UpdateRef(t, dir, ref, "refs/heads/main")
	}
}

// burySecret commits 32 files on top of HEAD. gitleaks abandons the walk when git warns, at a moment
// that varies: with the planted commit last in the walk it does not reach the secret by luck.
func burySecret(t testing.TB, dir string) {
	t.Helper()
	for i := 0; i < 32; i++ {
		writeFixtureFile(t, dir, fmt.Sprintf("newer/%02d", i), "clean\n")
	}
	runGitCommand(t, dir, "add", "newer")
	runGitCommand(t, dir, "commit", "--quiet", "-m", "newer files")
}

// detachedThen leaves the secret on the detached HEAD alone and points ref at the clean main.
func detachedThen(ref string) func(testing.TB) (string, string) {
	return func(t testing.TB) (string, string) {
		t.Helper()
		dir, leak := BuildDetachedHeadLeakRepo(t)
		addRef(ref)(t, dir)
		return dir, leak
	}
}

// orphanHead puts HEAD on a branch that has no commit yet.
func orphanHead(t testing.TB, dir string) {
	t.Helper()
	runGitCommand(t, dir, "checkout", "--quiet", "--orphan", "unborn")
}

// breakFile writes content into the git directory, past the checks update-ref makes.
func breakFile(rel, content string) func(testing.TB, string) {
	return func(t testing.TB, dir string) {
		t.Helper()
		writeFixtureFile(t, dir, ".git/"+rel, content+"\n")
	}
}

// removeGitDir leaves a directory that is no repository.
func removeGitDir(t testing.TB, dir string) {
	t.Helper()
	// Renamed, not removed: git writes read-only objects, which Windows refuses to delete here.
	if err := os.Rename(filepath.Join(dir, ".git"), filepath.Join(dir, "not-git")); err != nil {
		t.Fatal(err)
	}
}

// buildDetachedMergeLeakRepo moves main behind the merge of BuildMergeLeakRepo, which only the
// detached HEAD then reaches.
func buildDetachedMergeLeakRepo(t testing.TB) (string, string) {
	t.Helper()
	dir, merge := BuildMergeLeakRepo(t)
	runGitCommand(t, dir, "checkout", "--quiet", "--detach")
	runGitCommand(t, dir, "branch", "--force", "main", merge+"^1")
	return dir, merge
}

// buildDetachedForeignRepo detaches HEAD on the commit that another remote's ref holds.
func buildDetachedForeignRepo(t testing.TB) (string, string) {
	t.Helper()
	dir, leak := BuildForeignRemoteLeakRepo(t)
	runGitCommand(t, dir, "checkout", "--quiet", "--detach", leak)
	return dir, leak
}

// buildShallowLeakRepo clones one commit deep, detaches and deletes every ref, as a CI checkout of
// one commit leaves it.
func buildShallowLeakRepo(t testing.TB) (string, string) {
	t.Helper()
	source, leak := BuildOrdinaryLeakRepo(t)
	dir := filepath.Join(t.TempDir(), "shallow")
	runGitCommand(t, source, "clone", "--quiet", "--no-local", "--depth=1", source, dir)
	runGitCommand(t, dir, "checkout", "--quiet", "--detach")
	for _, ref := range []string{"refs/heads/main", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"} {
		runGitCommand(t, dir, "update-ref", "--no-deref", "-d", ref)
	}
	return dir, leak
}

// buildEmptyRepo has the scan configuration and no commit.
func buildEmptyRepo(t testing.TB) (string, string) {
	t.Helper()
	dir, _ := initBaseRepo(t)
	return dir, ""
}

// BuildForeignRemoteLeakRepo creates a repository with a clean main branch and a
// planted secret commit reachable only from refs/remotes/upstream/leak.
func BuildForeignRemoteLeakRepo(t testing.TB) (string, string) {
	t.Helper()
	dir, recipe := initBaseRepo(t)
	fileName := recipe.Files["creds_py"]

	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitCommand(t, dir, "add", ".")
	runGitCommand(t, dir, "commit", "--quiet", "-m", "init clean")

	runGitCommand(t, dir, "checkout", "--quiet", "-b", "temp_leak")
	planted := fmt.Sprintf("api_key = %q\n", PlantedSecret())
	credsPath := filepath.Join(dir, fileName)
	if err := os.WriteFile(credsPath, []byte(planted), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitCommand(t, dir, "add", fileName)
	runGitCommand(t, dir, "commit", "--quiet", "-m", recipe.Messages["ordinary_commit"])
	leakHash := stringsTrim(runGitCommand(t, dir, "rev-parse", "HEAD"))

	runGitCommand(t, dir, "checkout", "--quiet", "main")
	runGitCommand(t, dir, "branch", "-D", "temp_leak")
	runGitCommand(t, dir, "update-ref", "refs/remotes/upstream/leak", leakHash)
	return dir, leakHash
}

// UpdateRef updates or creates a git ref in dir.
func UpdateRef(t testing.TB, dir, ref, commit string) {
	t.Helper()
	runGitCommand(t, dir, "update-ref", ref, commit)
}

// DeleteRef deletes a git ref in dir.
func DeleteRef(t testing.TB, dir, ref string) {
	t.Helper()
	runGitCommand(t, dir, "update-ref", "-d", ref)
}

// BuildCleanRepo creates a clean repository with zero secrets.
func BuildCleanRepo(t testing.TB) string {
	t.Helper()
	dir, _ := initBaseRepo(t)
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitCommand(t, dir, "add", ".")
	runGitCommand(t, dir, "commit", "--quiet", "-m", "init")
	return dir
}

func stringsTrim(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
