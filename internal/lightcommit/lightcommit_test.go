// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lightcommit

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// TestReadStep takes the two calls whose hooks are read and names the first word that is on no list.
func TestReadStep(t *testing.T) {
	for _, tc := range []struct{ command, why string }{
		{"git commit -q -s -F msg", ""},
		{"git -C sub commit --amend --no-edit", ""},
		{"git commit --message=x", ""},
		{"lefthook run pre-commit --no-tty --no-auto-install --file a.md --file b.md", ""},
		{"lefthook run pre-commit", ""},
		{"git commit", "would open an editor"},
		{"git commit -a -m x", `"-a" is not on the list`},
		{"git commit -m x a.go", `"a.go" is not on the list`},
		{"git commit -qm x", `"-qm" is not on the list`},
		{"git commit --no-verify -m x", `"--no-verify" is not on the list`},
		{"git commit -m", `"-m" is not on the list`},
		{"git -c core.hooksPath=x commit -m x", `"-c" is not on the list`},
		{"git push", "no git commit"},
		{"git", "no git commit"},
		{"lefthook run pre-push", "no git commit and no pre-commit run"},
		{"lefthook run pre-commit --all-files", `"--all-files" is not on the list`},
		{"lefthook run pre-commit --force", `"--force" is not on the list`},
		{"make test", "no git commit"},
		{"/tmp/git commit -m x", "no git commit"},
		{"", "no git commit"},
	} {
		called, why := readStep(strings.Fields(tc.command))
		if (why == "") != (tc.why == "") || !strings.Contains(why, tc.why) {
			t.Errorf("%q: %q, want %q", tc.command, why, tc.why)
		}
		if why == "" && called.dir == "" {
			t.Errorf("%q: %+v", tc.command, called)
		}
	}
	called, _ := readStep(strings.Fields("lefthook run pre-commit --file a.md --file=b.md,c.go"))
	if strings.Join(called.files, " ") != "a.md b.md c.go" {
		t.Errorf("files of lefthook: %+v", called)
	}
	if _, why := readStep(make([]string, maxWords+1)); !strings.Contains(why, "too many words") {
		t.Errorf("a long command: %q", why)
	}
}

// TestEnvironmentReason refuses a variable that changes what Git or Lefthook runs.
func TestEnvironmentReason(t *testing.T) {
	if why := environmentReason([]string{"PATH=/bin", "GIT_EDITOR=true", "GIT_AUTHOR_NAME=x"}); why != "" {
		t.Error(why)
	}
	for _, entry := range []string{"LEFTHOOK_CONFIG=x", "LEFTHOOK=0", "GIT_DIR=x", "GIT_CONFIG_COUNT=1", "GIT_INDEX_FILE=x", "BASH_ENV=x",
		"BASH_FUNC_git%%=() { make test; }", "PYTHONPATH=x", "PYTHONHOME=x", "PYTHONUSERBASE=x", "LD_PRELOAD=x.so", "PRAETOR_JSCPD_BIN=x"} {
		if why := environmentReason([]string{entry}); !strings.Contains(why, strings.SplitN(entry, "=", 2)[0]) {
			t.Errorf("%s: %q", entry, why)
		}
	}
}

// TestHookJob_Idle follows Lefthook 2.2.2, which passes over a job whose glob names no changed file.
func TestHookJob_Idle(t *testing.T) {
	for _, tc := range []struct {
		name string
		job  hookJob
		file string
		want bool
	}{
		{"another file", hookJob{Glob: globs{"*.go"}, Run: "go vet"}, "docs/a.md", true},
		{"its file in a folder", hookJob{Glob: globs{"*.go"}}, "a/b.go", false},
		{"other case", hookJob{Glob: globs{"*.go"}}, "a/B.GO", false},
		{"second pattern", hookJob{Glob: globs{"*.go", "*.md"}}, "a.md", false},
		{"no glob", hookJob{Run: "make"}, "a.md", false},
		{"a pattern with a folder", hookJob{Glob: globs{"src/*.go"}}, "a.md", false},
		{"braces", hookJob{Glob: globs{"*.{go,mod}"}}, "a.md", false},
		{"the changed files", hookJob{Glob: globs{"*.go"}, Run: "x {staged_files}"}, "a.md", true},
		{"all files", hookJob{Glob: globs{"*.go"}, Run: "x {all_files}"}, "a.md", false},
		{"a list of its own", hookJob{Glob: globs{"*.go"}, Run: "x {files}"}, "a.md", false},
	} {
		if got := tc.job.idle([]string{tc.file}); got != tc.want {
			t.Errorf("%s: idle %v", tc.name, got)
		}
	}
	if !(hookJob{Glob: globs{"*.go"}}).idle(nil) {
		t.Error("a commit without files starts no job with a glob")
	}
}

// emittedLauncher is the engine launcher as adoption writes it.
func emittedLauncher(t *testing.T) []byte {
	t.Helper()
	return []byte(emittedFile(t, ".config/lefthook/engine.sh"))
}

// fakeLefthook prints the planted dump and installs hook files of one line each, as far as this package asks a Lefthook for them.
const fakeLefthook = `#!/bin/sh
case $1 in
dump) cat "$PLANTED_DUMP" ;;
install) for h in pre-commit prepare-commit-msg commit-msg post-commit post-rewrite; do
  printf '#!/bin/sh\nlefthook run %s\n' $h > .git/hooks/$h; chmod +x .git/hooks/$h; done ;;
run) ;;
*) exit 3 ;;
esac
`

// lightDump is a configuration whose only heavy job waits for a Go file.
const lightDump = `{"min_version":"2.1.14","agent-stop":{"commands":{"x":{"run":"gofmt -w {staged_files}"}}},
"pre-commit":{"parallel":true,"commands":{"govet":{"run":"sh .config/lefthook/engine.sh go vet","glob":["*.go"]},
"audit":{"run":"sh .config/lefthook/engine.sh audit --offline"}}},
"post-commit":{"jobs":[{"name":"sync","run":"sh .config/lefthook/engine.sh state sync ."}]},
"pre-push":{"commands":{"gate":{"run":"make verify-all"}}}}`

// plantRepository makes a repository with a staged document, the hook files of the fake Lefthook and an engine on PATH, and returns its folder.
func plantRepository(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the planted commands are shell scripts")
	}
	// Judge inspects the process environment. Keep Git settings inherited from a parent job out of this fixture.
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "GIT_") {
			t.Setenv(name, "")
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	root, bin := t.TempDir(), t.TempDir()
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- owner search for fixture
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(text), 0o600), os.Chmod(path, mode)); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin, "lefthook"), fakeLefthook, 0o700)
	write(filepath.Join(bin, "praetorctl"), "#!/bin/sh\nexit 0\n", 0o700)
	write(filepath.Join(bin, "dump.json"), lightDump, 0o600)
	write(filepath.Join(root, ".config", "lefthook", "engine.sh"), string(emittedLauncher(t)), 0o600)
	write(filepath.Join(root, "docs", "a.md"), "text\n", 0o600)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PLANTED_DUMP", filepath.Join(bin, "dump.json"))
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("GIT_EDITOR", "true")
	for _, args := range [][]string{{"git", "init", "--quiet"}, {"git", "add", "docs"}, {"lefthook", "install"}} {
		if _, err := util.RunCommandBytes(t.Context(), root, args[0], 1<<20, args[1:]...); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// plant writes one file of the repository at root.
func plant(t *testing.T, root, name, text string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- owner search for fixture
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(text), 0o600)); err != nil {
		t.Fatal(err)
	}
}

// plantHook writes one executable hook that starts a build.
func plantHook(t *testing.T, root, name string) {
	t.Helper()
	plant(t, root, name, "#!/bin/sh\nmake test\n")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- owner execute
	if err := os.Chmod(filepath.Join(root, filepath.FromSlash(name)), 0o700); err != nil {
		t.Fatal(err)
	}
}

// gitIn runs git in root.
func gitIn(t *testing.T, root string, args ...string) {
	t.Helper()
	if _, err := util.RunCommandBytes(t.Context(), root, "git", 1<<20, args...); err != nil {
		t.Fatal(err)
	}
}

// judgeCase plants one change in the repository of plantRepository; why is a part of the reason it gives, or several split by |.
type judgeCase struct {
	name  string
	plant func(t *testing.T, root string)
	why   string
}

// judgeCases are the document whose hooks are on the list and, for each change, the reason that makes a builder of it.
func judgeCases() []judgeCase {
	return []judgeCase{
		{"a document", func(*testing.T, string) {}, ""},
		{"a Go file starts go vet", func(t *testing.T, root string) {
			plant(t, root, "a.go", "package a\n")
			gitIn(t, root, "add", "a.go")
		}, `job "govet" is not on the list`},
		{"an unknown command", func(t *testing.T, _ string) {
			plantDump(t, "audit --offline", "audit --offline && make test")
		}, `job "audit" is not on the list`},
		{"an unknown command after the commit", func(t *testing.T, _ string) {
			plantDump(t, "state sync .", "test")
		}, `hook post-commit: the command of job "sync"`},
		{"an unknown key of a job", func(t *testing.T, _ string) {
			plantDump(t, `{"name":"sync",`, `{"name":"sync","env":{"A":"b"},`)
		}, `unknown field "env"`},
		{"a script", func(t *testing.T, _ string) { plantDump(t, `"parallel":true,`, `"scripts":{"a.sh":{"runner":"sh"}},`) }, `script`},
		{"hooks fetched from elsewhere", func(t *testing.T, _ string) {
			plantDump(t, `"min_version":"2.1.14"`, `"remotes":[{"git_url":"x"}]`)
		}, `the setting "remotes"`},
		{"a setting that runs something", func(t *testing.T, _ string) { plantDump(t, `"min_version":"2.1.14"`, `"rc":"~/.rc"`) }, `the setting "rc"`},
		{"templates", func(t *testing.T, _ string) { plantDump(t, `"min_version":"2.1.14"`, `"templates":{"commands":"x"}`) }, `the setting "templates"`},
		{"a dump that is no JSON", func(t *testing.T, _ string) { plantDump(t, lightDump, "min_version: 2") }, "no JSON object"},
		{"another hook file", func(t *testing.T, root string) {
			plant(t, root, ".git/hooks/pre-commit", "#!/bin/sh\nmake test\n")
		}, "hook pre-commit is not the file"},
		{"a hook that Lefthook does not know here", func(t *testing.T, root string) {
			plantHook(t, root, ".git/hooks/reference-transaction")
		}, "hook reference-transaction is not the file"},
		{"a hook folder elsewhere", func(t *testing.T, root string) {
			plantHook(t, root, "own/pre-commit")
			gitIn(t, root, "config", "core.hooksPath", "own")
		}, "hook pre-commit is not the file"},
		{"a hook in the configuration", func(t *testing.T, root string) {
			gitIn(t, root, "config", "hook.x.command", "make test")
		}, "configuration holds a hook"},
	}
}

// launcherCases covers the pin and the text the hook sees.
func launcherCases() []judgeCase {
	return []judgeCase{
		{"another launcher", func(t *testing.T, root string) {
			plant(t, root, ".config/lefthook/engine.sh", string(emittedLauncher(t))+"make test\n")
		}, "a text that no release wrote"},
		{"a workflow changed and not staged", func(t *testing.T, root string) {
			plant(t, root, ".github/workflows/release.yml", "on: push\n")
			gitIn(t, root, "add", ".github")
			gitIn(t, root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "a workflow")
			plant(t, root, ".github/workflows/release.yml", "on: [push]\n")
			plant(t, root, "docs/b.md", "text\n")
			gitIn(t, root, "add", "docs")
		}, ""},
		{"a launcher staged in another text", func(t *testing.T, root string) {
			plant(t, root, ".config/lefthook/engine.sh", string(emittedLauncher(t))+"make test\n")
			gitIn(t, root, "add", ".config")
			plant(t, root, ".config/lefthook/engine.sh", string(emittedLauncher(t)))
		}, "is staged in part: .config/lefthook/engine.sh"},
		{"a pin staged in another text", func(t *testing.T, root string) {
			plant(t, root, ".github/workflows/ci.yml", "env:\n  PRAETOR_REF: 0123456789012345678901234567890123456789\n")
			gitIn(t, root, "add", ".github")
			plant(t, root, ".github/workflows/ci.yml", "on: push\n")
		}, "is staged in part: .github/workflows/ci.yml"},
		{"a configuration that Git cannot read", func(t *testing.T, root string) {
			plant(t, root, ".git/config", "[")
		}, "lefthook dump failed|Git configuration cannot be read"},
		{"a variable that moves the hooks", func(t *testing.T, _ string) { t.Setenv("LEFTHOOK_CONFIG", "x.yml") }, "the variable LEFTHOOK_CONFIG is set"},
		{"no launcher", func(t *testing.T, root string) {
			if err := os.Remove(filepath.Join(root, ".config/lefthook/engine.sh")); err != nil {
				t.Fatal(err)
			}
		}, "launcher cannot be read"},
		{"a pinned engine that is not installed", func(t *testing.T, root string) {
			plant(t, root, ".github/workflows/ci.yml", "env:\n  PRAETOR_REF: 0123456789012345678901234567890123456789\n")
		}, "not installed yet"},
	}
}

// TestJudge accepts a commit of a document whose hooks are on the list, and makes a builder of it for each change by which something else would run.
func TestJudge(t *testing.T) {
	for _, tc := range append(judgeCases(), launcherCases()...) {
		t.Run(tc.name, func(t *testing.T) {
			root := plantRepository(t)
			tc.plant(t, root)
			why := Judge(t.Context(), []string{"git", "-C", root, "commit", "-q", "-m", "x"})
			wanted := func(part string) bool { return strings.Contains(why, part) }
			if (why == "") != (tc.why == "") || !slices.ContainsFunc(strings.Split(tc.why, "|"), wanted) {
				t.Errorf("%q, want %q", why, tc.why)
			}
		})
	}
}

// TestJudge_StagedFilesCount reads the staged files beside those a command names, and from a folder below the top of the checkout as well:
// Lefthook falls back to the staged ones, and diff.relative would hide those outside the folder.
func TestJudge_StagedFilesCount(t *testing.T) {
	root := plantRepository(t)
	t.Chdir(filepath.Join(root, "docs"))
	named := []string{"lefthook", "run", "pre-commit", "--file", "docs/a.md"}
	if why := Judge(t.Context(), named); why != "" {
		t.Errorf("a document alone: %s", why)
	}
	gitIn(t, root, "config", "diff.relative", "true")
	plant(t, root, "a.go", "package a\n")
	gitIn(t, root, "add", "a.go")
	for _, argv := range [][]string{named, {"git", "commit", "-m", "x"}} {
		if why := Judge(t.Context(), argv); !strings.Contains(why, `job "govet" is not on the list`) {
			t.Errorf("%v: %q", argv, why)
		}
	}
}

// plantDump replaces old in the planted dump by text.
func plantDump(t *testing.T, old, text string) {
	t.Helper()
	file := os.Getenv("PLANTED_DUMP")
	data, err := os.ReadFile(file)
	if err != nil || strings.Count(string(data), old) != 1 {
		t.Fatalf("%q in the dump: %v", old, err)
	}
	if err := os.WriteFile(file, []byte(strings.Replace(string(data), old, text, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestJudge_RealLefthook reads a configuration and hook files that the Lefthook of this host made.
func TestJudge_RealLefthook(t *testing.T) {
	real, err := exec.LookPath("lefthook")
	if err != nil {
		t.Skip("lefthook is not on PATH")
	}
	root := plantRepository(t)
	t.Setenv("PATH", filepath.Dir(real)+string(os.PathListSeparator)+os.Getenv("PATH"))
	plant(t, root, messageFile, emittedFile(t, messageFile))
	const extra = "\nreference-transaction:\n  jobs:\n    - run: gofmt -w {staged_files}\n"
	plant(t, root, "lefthook.yml", emittedFile(t, "lefthook.yml")+extra)
	if err := os.RemoveAll(filepath.Join(root, ".git", "hooks")); err != nil { // those of the fake one
		t.Fatal(err)
	}
	if _, err := util.RunCommandBytes(t.Context(), root, "lefthook", 1<<20, "install", "--force"); err != nil {
		t.Fatal(err)
	}
	commit := []string{"git", "-C", root, "commit", "-m", "x"}
	if why := Judge(t.Context(), commit); why != "" {
		t.Errorf("a commit of a document: %s", why)
	}
	gitIn(t, root, "mv", "docs/a.md", "docs/a.go")
	if why := Judge(t.Context(), commit); !strings.Contains(why, `job "govet" is not on the list`) {
		t.Errorf("a commit of a Go file: %q", why)
	}
}

// TestIsHookSection tells a hook from a setting by what it holds.
func TestIsHookSection(t *testing.T) {
	for text, want := range map[string]bool{
		`{"commands":{}}`: true, `{"jobs":[]}`: true, `{"commands":"x"}`: false, `{"parallel":true}`: false, `"x"`: false, `null`: false,
	} {
		if got := isHookSection(json.RawMessage(text)); got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
}

// TestJudge_AllHooks checks sections before Lefthook can install them and hooks a checkout can start.
func TestJudge_AllHooks(t *testing.T) {
	for _, hook := range []string{"reference-transaction", "post-index-change", "pre-auto-gc", "post-checkout", "agent-stop"} {
		t.Run(hook, func(t *testing.T) {
			root := plantRepository(t)
			plantDump(t, `"agent-stop":{"commands":{"x":{"run":"gofmt -w {staged_files}"}}}`,
				`"`+hook+`":{"commands":{"x":{"glob":"*.go","run":"make test"}}}`)
			checkBothSteps(t, root, "hook "+hook+": the command")
		})
	}
	for _, hook := range []string{"post-checkout", "pre-rebase", "pre-commit.old", "pre-push", "commit-msg.sample"} {
		t.Run("executable "+hook, func(t *testing.T) {
			root := plantRepository(t)
			plantHook(t, root, ".git/hooks/"+hook)
			want := "hook " + hook + " is not the file"
			if hook == "pre-push" || hook == "commit-msg.sample" {
				want = ""
			}
			checkBothSteps(t, root, want)
		})
	}
}

// checkBothSteps applies the same checks to a commit and a hook started by hand.
func checkBothSteps(t *testing.T, root, want string) {
	t.Helper()
	t.Chdir(root)
	for _, argv := range [][]string{{"git", "commit", "-m", "x"}, {"lefthook", "run", "pre-commit"}} {
		why := Judge(t.Context(), argv)
		if (why == "") != (want == "") || !strings.Contains(why, want) {
			t.Errorf("%v: %q, want %q", argv, why, want)
		}
	}
}

const messageFile = ".lefthook/commit-msg/praetor-message.sh"

// emittedFile reads the adoption fixture before the test changes folders.
func emittedFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "adopt", "testdata", "emitted", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestJudge_MessageScript checks both script spellings and every copy Lefthook can run.
func TestJudge_MessageScript(t *testing.T) {
	message := emittedFile(t, messageFile)
	const job = `"script":"praetor-message.sh","runner":"sh"`
	const scripts = `"scripts":{"praetor-message.sh":{"runner":"bash"}}`
	for _, tc := range []struct{ name, section, want string }{
		{"emitted", `"jobs":[{` + job + `}]`, ""},
		{"map", scripts, ""},
		{"edited", scripts, "script"},
		{"second copy", scripts, "script"},
		{"missing", scripts, "script"},
		{"partly staged", scripts, "staged in part"},
		{"other runner", strings.Replace(scripts, "bash", "python", 1), "script"},
		{"other script", strings.Replace(scripts, "praetor-message", "custom", 1), "script"},
		{"both", `"jobs":[{` + job + `,"run":"gofmt -w {staged_files}"}]`, "script"},
		{"other arguments", `"jobs":[{` + job + `,"args":"x"}]`, "unknown field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := plantRepository(t)
			plantDump(t, lightDump, `{"commit-msg":{`+tc.section+`}}`)
			if tc.name != "missing" {
				plant(t, root, messageFile, message)
			}
			switch tc.name {
			case "edited":
				plant(t, root, messageFile, message+"make test\n")
			case "second copy":
				plant(t, root, ".config/lefthook-local/commit-msg/praetor-message.sh", "make test\n")
			case "partly staged":
				plant(t, root, messageFile, "make test\n")
				gitIn(t, root, "add", messageFile)
				plant(t, root, messageFile, message)
			}
			checkBothSteps(t, root, tc.want)
		})
	}
}

// TestJudge_PrivatePin replaces Go before asking the launcher about a cold cache. The stub never contacts a server.
func TestJudge_PrivatePin(t *testing.T) {
	root := plantRepository(t)
	bin := filepath.Dir(os.Getenv("PLANTED_DUMP"))
	t.Setenv("GOPRIVATE", "github.com/cordanaLLM/*")
	t.Setenv("GONOPROXY", "*")
	t.Setenv("GOVCS", "*:all")
	t.Setenv("GOENV", filepath.Join(bin, "settings"))
	plant(t, root, ".github/workflows/ci.yml", "env:\n  PRAETOR_REF: 0123456789012345678901234567890123456789\n")
	plantHook(t, bin, "go")
	plant(t, bin, "go", `#!/bin/sh
printf '%s\n' "$GOPRIVATE $GONOPROXY $GOVCS $GOPROXY $GOENV" > "$PLANTED_DUMP.go"
exit 1
`)
	checkBothSteps(t, root, "not installed yet")
	data, err := os.ReadFile(filepath.Join(bin, "dump.json.go"))
	if err != nil || string(data) != "github.com/cordanaLLM/* none *:off off off\n" {
		t.Errorf("Go lookup environment %q: %v", data, err)
	}
}

// TestJudge_Adopted checks the entire emitted configuration against a staged document, without requiring Lefthook on PATH.
func TestJudge_Adopted(t *testing.T) {
	root := plantRepository(t)
	var configMap map[string]any
	path := filepath.Join("..", "adopt", "testdata", "emitted", "lefthook.yml")
	if err := config.ReadYAMLDocument(t.Context(), path, &configMap, util.YAMLDocumentOptions{}); err != nil {
		t.Fatal(err)
	}
	dump, err := json.Marshal(configMap)
	if err != nil {
		t.Fatal(err)
	}
	plantDump(t, lightDump, string(dump))
	plant(t, root, messageFile, emittedFile(t, messageFile))
	checkBothSteps(t, root, "")
	plant(t, root, messageFile, "make test\n")
	checkBothSteps(t, root, "script")
}

// TestJudge_SourceFolders checks a replacement folder, an additional local copy and a folder outside the checkout.
func TestJudge_SourceFolders(t *testing.T) {
	message := emittedFile(t, messageFile)
	const job = `"commit-msg":{"scripts":{"praetor-message.sh":{"runner":"sh"}}}`
	for _, tc := range []struct{ name, dir, want string }{
		{"custom", "tools/hooks", ""},
		{"edited local", "tools/hooks", "script"},
		{"outside", "../hooks", "invalid script folder"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := plantRepository(t)
			plantDump(t, lightDump, `{"source_dir":"`+tc.dir+`","source_dir_local":"mine",`+job+`}`)
			plant(t, root, "tools/hooks/commit-msg/praetor-message.sh", message)
			if tc.name == "edited local" {
				plant(t, root, "mine/commit-msg/praetor-message.sh", "make test\n")
			}
			checkBothSteps(t, root, tc.want)
		})
	}
}

// TestJudge_Links makes a builder of a commit whose workflow or launcher is behind a link: Git names the link as unchanged while Lefthook
// restores the staged text of the file behind it.
func TestJudge_Links(t *testing.T) {
	for _, tc := range []struct{ name, link, target, file string }{
		{"folder of the workflows", ".github/workflows", "../ci", "ci/zz.yml"},
		{"one workflow", ".github/workflows/ci.yml", "../../ci/zz.yml", "ci/zz.yml"},
		{"folder above", ".github", "ci", "ci/workflows/zz.yml"},
		{"launcher", ".config/lefthook/engine.sh", "../../tools/engine.sh", "tools/engine.sh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			launcher := string(emittedLauncher(t))
			root := plantRepository(t)
			plant(t, root, tc.file, launcher)
			link := filepath.Join(root, filepath.FromSlash(tc.link))
			if err := os.RemoveAll(link); err != nil {
				t.Fatal(err)
			}
			plant(t, root, tc.link, "") // makes the folder of the link too
			if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target, link); err != nil {
				t.Skipf("no links here: %v", err)
			}
			checkBothSteps(t, root, "is behind a link: ")
		})
	}
}

// TestCandidate names each commit step, also one in a scope or with options of git in front, and no other step.
func TestCandidate(t *testing.T) {
	for line, want := range map[string]bool{
		"git commit -m x": true, "git -c core.quotepath=off commit": true, "git --git-dir x --no-pager commit": true, "lefthook run pre-commit": true,
		"systemd-run --user --scope --slice=x.slice -- git commit": true, "systemd-run --scope --slice=x.slice git commit": true,
		"git push origin commit": false, "git -c commit": false, "go test ./...": false, "systemd-run --scope go test commit": false, "": false,
	} {
		argv := strings.Fields(line)
		if got := Candidate(argv); got != want {
			t.Errorf("%q: %v", line, got)
		}
		if why := Judge(t.Context(), argv); strings.HasPrefix(line, "systemd-run") && why != "its scope has options that are not on the list" {
			t.Errorf("%q: %q", line, why)
		}
	}
}
