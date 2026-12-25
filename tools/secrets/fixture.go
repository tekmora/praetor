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

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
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

// initBaseRepo creates a temporary Git repository with isolated configuration and the fixture's Gitleaks rules.
func initBaseRepo(t testing.TB) (string, recipeConfig) {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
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
	target := filepath.FromSlash(relPath)
	if err := util.MkdirConfined(dir, filepath.Dir(target), util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	if err := util.WriteFileConfined(dir, target, []byte(content), util.SecureFilePerm); err != nil {
		t.Fatal(err)
	}
	runGitCommand(t, dir, "add", ".")
	runGitCommand(t, dir, "commit", "--quiet", "-m", "init")
	return dir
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

// BuildDetachedHeadLeakRepo creates a repository with a leak reachable only from detached HEAD.
func BuildDetachedHeadLeakRepo(t testing.TB) (string, string) {
	t.Helper()
	dir, leakHash := BuildForeignRemoteLeakRepo(t)
	DeleteRef(t, dir, "refs/remotes/upstream/leak")
	runGitCommand(t, dir, "checkout", "--quiet", "--detach", leakHash)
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

// BuildIncompleteHistory leaves every commit reachable but makes a historical blob unavailable.
func BuildIncompleteHistory(t testing.TB, blobless bool) (string, string) {
	t.Helper()
	dir, commit := BuildMergeLeakRepo(t)
	if blobless {
		runGitCommand(t, dir, "config", "uploadpack.allowFilter", "true")
		clone := t.TempDir()
		runGitCommand(t, dir, "clone", "--no-local", "--no-checkout", "--filter=blob:none", dir, clone)
		runGitCommand(t, clone, "checkout", "HEAD", "--", ".gitleaks.toml")
		runGitCommand(t, clone, "remote", "set-url", "origin", filepath.Join(clone, "missing"))
		return clone, commit
	}
	blob := stringsTrim(runGitCommand(t, dir, "rev-parse", commit+":creds.py"))
	path := filepath.Join(dir, ".git", "objects", blob[:2], blob[2:])
	if err := os.Rename(path, path+".missing"); err != nil {
		t.Fatal(err)
	}
	return dir, commit
}

// InstallPartialScanner simulates a successful gitleaks process reporting a failed git log only on stderr.
func InstallPartialScanner(t testing.TB) {
	t.Helper()
	dir := t.TempDir()
	testsupport.BuildExecutable(t, dir, "gitleaks", `package main
import ("fmt"; "os")
func main() {
	for i := 1; i+1 < len(os.Args); i++ {
		if os.Args[i] == "--report-path" {
			if err := os.WriteFile(os.Args[i+1], []byte("[]"), 0600); err != nil { os.Exit(2) }
			fmt.Fprintln(os.Stderr, "ERR stderr is not empty")
			return
		}
	}
	os.Exit(2)
}`)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// ScannerExit supplies the process status of a stub scanner without parsing error strings.
type ScannerExit int

// ExitCode matches the status accessor on exec.ExitError.
func (e ScannerExit) ExitCode() int { return int(e) }

// Error renders the process status for diagnostics.
func (e ScannerExit) Error() string { return fmt.Sprintf("exit status %d", e) }

// BuildHistoryScanner builds a scanner fixture which reads the real log before reporting the control.
func BuildHistoryScanner(t testing.TB, dir, report string) string {
	t.Helper()
	return testsupport.BuildExecutable(t, dir, "gitleaks", fmt.Sprintf(`package main
import ("os";"os/exec";"strings";"encoding/json";"bytes")
func main(){
 if os.Getenv("LC_ALL")!="C"{os.Exit(2)}
 var rows []map[string]any
 if json.Unmarshal([]byte(%q),&rows)!=nil{os.Exit(2)}
 for i,arg:=range os.Args{
  if flags,ok:=strings.CutPrefix(arg,"--log-opts=");ok{
   words:=strings.Fields(flags)
   data,err:=exec.Command("git",append([]string{"log","-p","-U0"},words...)...).Output()
   if err!=nil||len(words)<2||!bytes.Contains(data,[]byte(%q)){os.Exit(2)}
   rows=append(rows,map[string]any{"Commit":words[len(words)-2],"File":%q,"RuleID":"generic-api-key","StartLine":1})
  }
  if arg=="--report-path"&&i+1<len(os.Args){
   data,err:=json.Marshal(rows)
   if err!=nil||os.WriteFile(os.Args[i+1],data,0600)!=nil{os.Exit(2)}
   return
  }
 }
 os.Exit(2)
}`, report, rules.CanaryLine(), rules.CanaryFile))
}
