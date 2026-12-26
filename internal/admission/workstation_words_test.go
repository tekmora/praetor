// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestSplitWrappers_3D cuts listed wrappers off, keeps unlisted forms and stops at four.
func TestSplitWrappers_3D(t *testing.T) {
	for _, tc := range []struct {
		step, command string
		wrappers      int
		read          bool
	}{
		{"go test", "go test", 0, true},
		{"nice -19 go test", "go test", 1, true},
		{"nice -n 0 ionice -c 2 -n 7 timeout 1d env GOGC=1 go test", "go test", 4, true},
		{"timeout 0 make test", "make test", 1, true},
		{"nice -20 go test", "", 0, false},
		{"nice -n 20 go test", "", 0, false},
		{"ionice -c 2 -n 8 go test", "", 0, false},
		{"timeout 1.5.0 go test", "", 0, false},
		{"timeout inf go test", "", 0, false},
		{"env 1A=1 go test", "", 0, false},
		{"nice nice nice nice nice go test", "", 0, false},
		{"timeout 5", "", 0, false},
		{"", "", 0, false},
	} {
		wrappers, command, why := splitWrappers(strings.Fields(tc.step))
		if (why == "") != tc.read || len(wrappers) != tc.wrappers || strings.Join(command, " ") != tc.command {
			t.Errorf("%q: %q %q %q", tc.step, wrappers, command, why)
		}
	}
}

// TestReadWords_Reasons reads listed words and gives each unlisted form its reason.
func TestReadWords_Reasons(t *testing.T) {
	for step, want := range map[string]string{
		"nice -n 19 env GOGC=1 GOFLAGS=-p=2 go test": "", "ionice -c 3 -n 0 timeout 2h make -j4 test": "",
		"env PATH=/x go test":                  "env sets PATH, which does not go along to an executor",
		"env GOFLAGS=-tags=x go test":          "env sets GOFLAGS, which does not go along to an executor",
		"env --unset=GOFLAGS go test":          envForm,
		"env go test":                          envForm,
		"nice -20 go test":                     niceForm,
		"ionice -c 1 -n 0 go test":             ioniceForm,
		"timeout -k 5 300 go test":             timeoutForm,
		"nice nice nice nice nice go test":     "more than 4 wrappers stand in front of the command",
		"go -C dir build":                      "go -C is read only as go -C DIR test, vet or list",
		"make -C":                              noFolder,
		"make --directory= test":               noFolder,
		"go test /x":                           leavesCheckout,
		"go test -c":                           unlistedWords,
		"go build":                             "no rule lists its command",
		"go test" + strings.Repeat(" -v", 254): "",
		"go test" + strings.Repeat(" -v", 255): "it has more than 256 words",
	} {
		if _, why := readWords(strings.Fields(step)); why != want {
			t.Errorf("%q: %q, want %q", step, why, want)
		}
	}
}

// TestReadWords_Folder keeps the folder of -C apart from the paths, which are seen from it.
func TestReadWords_Folder(t *testing.T) {
	for step, want := range map[string]struct{ dir, paths string }{
		"go -C a/b vet ./c ./...":   {"a/b", "./c ."},
		"go -C a list":              {"a", "."},
		"make -C a test":            {"a", ""},
		"make --directory a test":   {"a", ""},
		"make --directory=a/ test":  {"a/", ""},
		"timeout 5 go test ./c/...": {"", "./c"},
	} {
		words, why := readWords(strings.Fields(step))
		if why != "" || words.dir != want.dir || strings.Join(words.paths, " ") != want.paths {
			t.Errorf("%q: %q %q %q", step, words.dir, words.paths, why)
		}
	}
}

// TestStepName_BehindWords names the command that wrappers and a folder in front run.
func TestStepName_BehindWords(t *testing.T) {
	for step, want := range map[string]string{
		"go -C dir test ./...":                  "go test",
		"make --directory=dir test":             "make",
		"nice -n 5 env GOGC=1 go -C d vet":      "go vet",
		"timeout 5 /usr/bin/go test":            "go",
		"nice -x go test":                       "nice",
		"env SECRET=1 go test":                  "env",
		"go -C dir build":                       "go",
		"timeout 5 A=1 go test":                 "assignment",
		"timeout 5 -x":                          "command",
		"ionice -c 3 -n 7 golangci-lint run ./": "golangci-lint run",
	} {
		if got := StepName(strings.Fields(step)); got != want {
			t.Errorf("%q: %q, want %q", step, got, want)
		}
	}
}

// TestExecutorStep_AbsentWrapper runs the words of an executor with and without the programs of the wrappers: a
// wrapper is used where its program is there, and left out where it is not.
func TestExecutorStep_AbsentWrapper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an executor runs a POSIX shell")
	}
	bin := t.TempDir()
	var shell string
	for _, name := range []string{"sh", "printf"} {
		real, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("no %s on PATH: %v", name, err)
		}
		if err := os.Symlink(real, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
		if name == "sh" {
			shell = real
		}
	}
	words := executorStep(strings.Fields("ionice -c 2 -n 4 timeout 5 nice -n 3 printf %s ran"))
	stub := func(name, shift string) {
		body := "#!" + shell + "\nprintf '" + name + " '\nshift " + shift + "\nexec \"$@\"\n"
		// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// timeout is not left out: an executor without it runs no step.
	var out bytes.Buffer
	if err := runWords(t, bin, words, &out); err == nil || strings.Contains(out.String(), "ran") {
		t.Errorf("no timeout on PATH: %v %q", err, out.String())
	}
	stub("timeout", "1")
	const dropped = "executor: no %s here, so the step runs without it\n"
	want := fmt.Sprintf(dropped, "ionice") + "timeout " + fmt.Sprintf(dropped, "nice") + "ran"
	if got := runExecutorWords(t, bin, words); got != want {
		t.Errorf("no ionice and no nice on PATH: %q, want %q", got, want)
	}
	stub("ionice", "4")
	stub("nice", "2")
	if got := runExecutorWords(t, bin, words); got != "ionice timeout nice ran" {
		t.Errorf("each wrapper on PATH: %q", got)
	}
}

// runExecutorWords runs words, which start with sh, with bin as the only folder of PATH.
func runExecutorWords(t *testing.T, bin string, words []string) string {
	t.Helper()
	var out bytes.Buffer
	if err := runWords(t, bin, words, &out); err != nil {
		t.Errorf("%q: %v, %q", words, err, out.String())
	}
	return out.String()
}

// runWords is runExecutorWords with the output in out and the error returned.
func runWords(t *testing.T, bin string, words []string, out *bytes.Buffer) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	env := util.FilterEnvironment(os.Environ(), func(name string) bool { return name == "PATH" })
	ctx, err := util.WithCommandEnvironment(ctx, append(env, "PATH="+bin))
	if err != nil {
		t.Fatal(err)
	}
	return util.RunCommandPassthrough(ctx, "", words[0], nil, out, out, words[1:]...)
}

// TestExecutorStep_Words keeps the words of a step: env stands as written, and a Node step gets the packages of its
// own manager in front of its wrappers.
func TestExecutorStep_Words(t *testing.T) {
	step := strings.Fields("env GOGC=1 go test")
	if got := executorStep(step); !slices.Equal(got, step) {
		t.Errorf("env: %q", got)
	}
	for _, manager := range []string{"npm", "pnpm"} {
		got := executorStep([]string{"env", "GOGC=1", manager, "test"})
		if want := []string{"sh", "-c", nodePackages, "praetor-admit-packages", manager, "env", "GOGC=1", manager, "test"}; !slices.Equal(got, want) {
			t.Errorf("node: %q", got)
		}
	}
	unread := strings.Fields("nice -x npm test")
	if got := executorStep(unread); !slices.Equal(got, unread) {
		t.Errorf("unread: %q", got)
	}
}

// TestHarmlessValue takes the values of the kind of each name and no value that can carry a user, a password or a query.
func TestHarmlessValue(t *testing.T) {
	for _, tc := range []struct {
		name  string
		takes []string
		keeps []string
	}{
		{"GOCACHE", []string{"", "/var/tmp/go build", "rel/dir_1+2", "/a:/b"}, []string{"https://u:p@h/x", "/a@b", "/a?x=1", "$(x)", "a;b", "C:\\x"}},
		{"GOGC", []string{"", "off", "50", "4GiB", "-1", strings.Repeat("9", 24)}, []string{strings.Repeat("9", 25), "u@h", "a b", "/x"}},
		{"GOPROXY", []string{"", "off", "direct", "https://proxy.example/go,direct", "http://[::1]:8080|off", "proxy:3128", "socks5h://h:1"},
			[]string{"https://u@h", "https://u:p@h", "u:p@h", "https://h/go?t=1", "https://h#f", "https://h,https://u@h", "file:///x", "h:p"}},
		{"npm_config_https_proxy", []string{"http://proxy:3128"}, []string{"http://u:p@proxy:3128"}},
		{"NPM_CONFIG_PROXY", []string{"http://proxy:3128/"}, []string{"http://u@proxy:3128/"}},
		{"CARGO_HTTP_PROXY", []string{"proxy:3128"}, []string{"u:p@proxy:3128"}},
		{"GOPRIVATE", []string{"*.example.com,github.com/org/*", ""}, []string{"u@h", "https://u@h", "a b"}},
		{"npm_config_noproxy", []string{"localhost,127.0.0.0/8,::1,h:80"}, []string{"u:p@h"}},
		{"HOME", nil, []string{""}},
	} {
		for _, value := range tc.takes {
			if !harmlessValue(tc.name, value) {
				t.Errorf("%s=%q is kept", tc.name, value)
			}
		}
		for _, value := range tc.keeps {
			if harmlessValue(tc.name, value) {
				t.Errorf("%s=%q goes along", tc.name, value)
			}
		}
	}
}

// TestEnvValues_Names gives every name of the lists one kind, and no name of them says it holds a credential.
func TestEnvValues_Names(t *testing.T) {
	var kinds int
	for _, kind := range envValues {
		kinds += len(kind.names)
		for _, name := range kind.names {
			if secretName.MatchString(name) || !named(placeNames, strings.ReplaceAll(name, "*", "X")) {
				t.Errorf("%s: a credential by its name, or not on the list", name)
			}
		}
	}
	if kinds != len(placeNames) {
		t.Errorf("%d names in kinds, %d on the list", kinds, len(placeNames))
	}
}

// TestDiffers_Uncounted says that the files cannot be counted where either count is missing.
func TestDiffers_Uncounted(t *testing.T) {
	const want = "the unstaged and untracked files cannot be counted"
	if got := differs(t.Context(), "0", "unknown"); got != want {
		t.Errorf("untracked unknown: %q", got)
	}
	if got := differs(t.Context(), "1", "2"); got != "1 unstaged and 2 untracked files differ from the staged tree" {
		t.Errorf("counted: %q", got)
	}
}

// TestRemoteCommand_QuotesEveryWord builds the longest step with four wrappers: no word of it reaches the shell of
// the executor unquoted.
func TestRemoteCommand_QuotesEveryWord(t *testing.T) {
	argv := strings.Fields("nice -n 5 ionice -c 2 -n 4 timeout 5 nice -n 5 npm run")
	front := len(argv)
	for len(argv) < maxRemoteArgs {
		argv = append(argv, "a;b")
	}
	command := remoteCommand(Executor{Name: "fixture"}, Step{Argv: argv, Landing: true}, gitSnapshot{}, time.Minute, 1, 1)
	quoted, all := strings.Count(command, "'a;b'"), strings.Count(command, "a;b")
	if want := maxRemoteArgs - front; quoted != want || all != want {
		t.Errorf("%d of %d words quoted, want %d", quoted, all, want)
	}
}
