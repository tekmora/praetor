// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/util"
)

// workstationFixture stages a package and a default makefile at the checkout root.
func workstationFixture(t *testing.T) admitFixture {
	t.Helper()
	f := newAdmitFixture(t)
	// The settings of whoever runs the test would keep the steps of a fixture here.
	userSetting(t, "HOME", t.TempDir())
	userSetting(t, "XDG_CONFIG_HOME", os.Getenv("XDG_CONFIG_HOME"))
	t.Chdir("..")
	writeFixtureFile(t, ".", "Makefile", "test:\n")
	writeFixtureFile(t, ".", "pkg/main.go", "package pkg\n")
	writeFixtureFile(t, ".", "nested/Makefile", "test:\n")
	writeFixtureFile(t, ".", "nested/inner/main.go", "package inner\n")
	writeFixtureFile(t, ".", "package.json", `{"scripts":{"test":"vitest run","check":"svelte-check","lint":"eslint .","format:check":"prettier --check ."}}`)
	for _, name := range []string{"package-lock.json", "pnpm-lock.yaml", "tools/test_one.py", "tools/one_test.py", "tools/one.py"} {
		writeFixtureFile(t, ".", name, "")
	}
	admitFixtureGit(t, ".", "add", "--all", ":/")
	t.Setenv(admitExecutorsEnv, "missing-inventory.json")
	return f
}

// clearToolVariables takes away what the environment of the test could set up for a tool: a runner of the
// forge exports CI and one GOROOT_ per version of Go, and go test sets GOCOVERDIR when it measures the
// coverage. Each of them would keep every step here.
func clearToolVariables(t *testing.T) {
	t.Helper()
	keep := regexp.MustCompile(`^(PATH|HOME|TMPDIR|USER|XDG_RUNTIME_DIR|SYSTEMROOT|GO(CACHE|MODCACHE|PATH|ROOT|TMPDIR))$|^(PRAETOR|ADMIT)_`)
	for _, entry := range os.Environ() {
		name, value, _ := strings.Cut(entry, "=")
		if name == "" || keep.MatchString(name) {
			continue
		}
		t.Setenv(name, value) // puts it back after the test
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
}

// assertWorkstationRoute stops both paths before execution, even for an unexpected route.
func assertWorkstationRoute(t *testing.T, step, localName string) {
	t.Helper()
	assertWorkstationReason(t, step, localName, "")
}

// stayLine is the line of a step that stays: it names the step and why.
var stayLine = regexp.MustCompile(`may need the workstation: [^;\n]*; [^\n]+; pass --remote to send it\n`)

// assertWorkstationReason is assertWorkstationRoute for a step whose line has to give the reason why.
func assertWorkstationReason(t *testing.T, step, localName, why string) {
	t.Helper()
	assertWorkstationArgv(t, strings.Fields(step), localName, why)
}

// assertWorkstationArgv is assertWorkstationReason for words that can hold spaces. An empty why takes any reason.
func assertWorkstationArgv(t *testing.T, argv []string, localName, why string) {
	t.Helper()
	out, log, code := runAdmitCaptured(t, append([]string{"--max-local-builders=0", "--"}, argv...)...)
	want := "missing-inventory.json"
	if localName != "" {
		want = "may need the workstation: " + localName + "; "
		if why != "" {
			want += why + "; pass --remote to send it\n"
		}
	}
	if code != 1 || out != "" || !strings.Contains(log, want) || localName != "" && !stayLine.MatchString(log) || strings.Contains(log, "canary") {
		t.Errorf("%q: want %q, got %d %q %q", argv, want, code, out, log)
	}
}

// wordForm is a step that leaves, and its unlisted neighbour with the name the line gives it.
type wordForm struct{ accepted, local, name string }

// prefixForms pairs each form with a folder or a wrapper in front with an unlisted neighbour.
var prefixForms = []wordForm{
	{"go -C nested test ./inner/", "go -C nested build ./inner/", "go"},
	{"go -C nested vet ./...", "go -C nested vet ./tools", "go vet"}, // patterns are seen from the folder
	{"go -C ./nested/ list -deps ./inner", "go -C=nested list", "go"},
	{"make -C nested test", "make -Cnested test", "make"},
	{"make --directory=nested test", "make --directory=pkg test", "make"}, // pkg has no makefile
	{"make --directory nested test", "make -C nested verify-all", "make"},
	{"env GOCACHE=/nowhere go test ./pkg", "env GOOS=canary go test ./pkg", "env"},
	{"env GOFLAGS=-p=4 MAKEFLAGS=-j2 make test", "env MAKEFLAGS=-k make test", "env"},
	{"env FC_DEBUG=1 npm_config_cache=/nowhere npm test", "env npm_config_userconfig=/canary npm test", "env"},
	{"nice go test ./pkg", "nice --adjustment=5 go test ./pkg", "nice"},
	{"nice -n 19 go vet", "nice -n -1 go vet", "nice"},
	{"nice -5 cargo test", "nice -20 cargo test", "nice"},
	{"ionice -c 3 -n 7 make test", "ionice -c 1 -n 7 make test", "ionice"},
	{"ionice -c 2 -n 0 make test", "ionice -c 3 make test", "ionice"},
	{"timeout 300 python3 -m unittest", "timeout -k 5 300 python3 -m unittest", "timeout"},
	{"timeout 1.5h npm test", "timeout 1h30m npm test", "timeout"},
	{"systemd-run --user --scope -p MemoryHigh=8G nice -n 5 ionice -c 2 -n 4 timeout 10m env GOGC=50 go -C nested test ./inner",
		"nice -n 5 systemd-run --user --scope -p MemoryHigh=8G go test", "systemd-run"},
	{"timeout 5 env GOGC=50 nice ionice -c 3 -n 7 go test", "nice nice nice nice nice go test", "nice"}, // four wrappers, then five
	{"nice gofmt -l pkg/main.go", "nice bash canary", "bash"},
	{"timeout 5 go test", "timeout 5 /usr/bin/go test", "go"},
	{"env GOGC=50 golangci-lint run", "env GOGC=50 sh -c canary", "sh"},
}

// TestAdmitWorkstationWords pairs each automatic command with an unlisted neighbour.
func TestAdmitWorkstationWords(t *testing.T) {
	workstationFixture(t)
	for _, tc := range append([]wordForm{
		{"go test -race -count=1 --run=X -skip Y -short -timeout 1m -v -p 2 -parallel 2 -tags a -failfast -json -shuffle on -bench X -benchtime 1s -benchmem ./...", "go test -coverprofile=c.out ./...", "go test"},
		{"go test ./... -run X", "go test -args x", "go test"},
		{"go vet -tags=a ./pkg", "go vet -fix ./...", "go vet"}, {"go vet ./...", "go vet -json ./...", "go vet"},
		{"go list -deps -tags a ./...", "go list -m", "go list"}, {"go list ./...", "go list -json ./...", "go list"}, {"go list", "go list -f {{.Dir}}", "go list"},
		{"go test ./pkg/", "go build ./...", "go"},
		{"gofmt -l ./pkg/ ./", "go build ./pkg/...", "go"},
		{"golangci-lint run ./...", "golangci-lint run --fix", "golangci-lint run"},
		{"gofmt -l pkg/main.go", "gofmt -w .", "gofmt"},
		{"cargo check", "cargo check --config x", "cargo check"},
		{"cargo clippy", "cargo clippy --fix", "cargo clippy"},
		{"cargo test", "cargo test -- x", "cargo test"},
		{"npm test", "npm test -- x", "npm test"},
		{"pnpm test", "pnpm test --filter x", "pnpm test"},
		{"npm run check", "npm run build", "npm run"},
		{"npm run lint", "npm run check -- --fix", "npm run"},
		{"pnpm run format:check", "pnpm run build", "pnpm run"},
		{"python3 -B -m unittest discover -s tools -t . -p test_*.py -v -k one", "python3 -m unittest discover -s missing", "python3"},
		{"python3 -m unittest tools.test_one tools/test_one.py", "python3 -m unittest --locals", "python3"},
		{"python3 -m unittest discover tools/", "python3 -m unittest discover tools missing", "python3"},
		{"python3 -m unittest discover -s ./ -t .", "python3 -m unittest discover -s tools -t /", "python3"},
		{"python3 -B tools/test_one.py", "python3 -B tools/one.py", "python3"},
		{"python3 tools/one_test.py", "python3 tools/one_test.py --write", "python3"},
		{"make -j4 test lint", "make -C dir test", "make"}, // no folder dir
		{"systemd-run --user --scope --quiet --expand-environment=no -p MemoryHigh=8G -p MemoryMax=32G go test ./...",
			"systemd-run --user --scope -p MemoryHigh=8G go test -c", "go test"},
		{"systemd-run --scope --user -q --collect --property=CPUWeight=99 --unit=u-1 --nice=5 -pMemorySwapMax=infinity -- make test",
			"systemd-run --user --scope make verify-all", "make"},
		{"make -s -k -j vet check unit fmt-check", "make --directory=dir test", "make"},
	}, prefixForms...) {
		assertWorkstationRoute(t, tc.accepted, "")
		assertWorkstationRoute(t, tc.local, tc.name)
	}
}

// TestAdmitWorkstationUnknown checks wrappers, paths, assignments and diagnostic boundaries.
func TestAdmitWorkstationUnknown(t *testing.T) {
	workstationFixture(t)
	for _, tc := range []struct{ step, name string }{
		{"go test -c", "go test"}, {"go test -run", "go test"}, {"go test ./... -args canary", "go test"},
		{"go -C dir vet", "go vet"}, {"GOFLAGS=x go test", "assignment"}, {"env go test", "env"}, {"env --", "env"},
		{"make test X=1", "make"}, {"make -Cdir test", "make"}, {"make -j", "make"}, {"make", "make"},
		{"./script.sh", "script.sh"}, {"gosec ./...", "gosec"}, {"govulncheck ./...", "govulncheck"}, {"staticcheck ./...", "staticcheck"}, {"/usr/bin/go test ./...", "go"}, {"unknown canary", "unknown"},
		{"go test ./../canary", "go test"}, {"go test /canary", "go test"}, {"go test ./missing", "go test"},
		{"gofmt -l ../canary", "gofmt"}, {"go canary", "go"}, {"make canary=canary", "make"},
		{"canary=/canary/x go test", "assignment"}, {"/canary/go test", "go"}, {"go test -canary=x", "go test"},
		{"go test -run canary -c", "go test"}, {"go test -coverprofile=canary", "go test"}, {"git push", "git"},
		{"python3", "python3"}, {"python3 -B", "python3"}, {"python3 -m pytest", "python3"}, {"python3 -c canary", "python3"}, {"python3 -I tools/test_one.py", "python3"},
		{"python3 -m unittest -s", "python3"}, {"python3 -m unittest discover -s /canary", "python3"}, {"python3 ../canary/test_one.py", "python3"},
		{"gofmt -l /", "gofmt"}, {"gofmt -l ./", ""}, {"gofmt -l pkg//", "gofmt"}, {"gofmt -l -canary.go", "gofmt"}, {"gofmt -l .//pkg", "gofmt"},
		{"golangci-lint run ./..", "golangci-lint run"}, {"go test ./", ""}, {"go test -run=", "go test"}, {"go test -run -canary", "go test"},
		{"python3 -m unittest discover /", "python3"}, {"python3 -m unittest -s / tools.test_one", "python3"}, {"python3 -m unittest discover tools.test_one", "python3"},
		{"python3 /canary/test_one.py", "python3"}, {"python3 tools/test_missing.py", "python3"}, {"python3 tools", "python3"}, {"python3 tools/one.py selftest", "python3"},
		{"/usr/bin/python3 tools/test_one.py", "python3"}, {"python tools/test_one.py", "python"}, {"pytest", "pytest"}, {"uv run pytest", "uv"},
		{"systemd-run --user go test", "systemd-run"}, {"systemd-run --scope go test", "systemd-run"}, {"systemd-run --user --scope", "systemd-run"},
		{"systemd-run --user --scope --", "systemd-run"}, {"systemd-run --user --scope -E A=b go test", "systemd-run"}, {"systemd-run --user --scope -p Environment=A=b go test", "systemd-run"},
		{"systemd-run --user --scope --working-directory=/canary go test", "systemd-run"}, {"systemd-run --user --scope --uid=0 go test", "systemd-run"},
		{"systemd-run --user --scope -p MemoryHigh=8G A=b go test", "systemd-run"}, {"systemd-run --user --scope --expand-environment=yes go test", "systemd-run"},
		{"systemd-run --user --scope systemd-run --user --scope go test", "systemd-run"}, {"systemd-run --user --scope -- -p go test", "systemd-run"},
		{"systemd-run --user --scope bash canary", "bash"}, {"systemd-run --user --scope git push", "git"},
		{"systemd-run --user --scope go test -run ${canary}", "systemd-run"}, {"systemd-run --user --scope --expand-environment=no go test -run ${canary}", ""},
		{"systemd-run --user --scope go test -run ^X$", "systemd-run"}, {"systemd-run --user --scope -p MemoryHigh=8G;x go test", "systemd-run"},
		{"npm run", "npm run"}, {"npm run canary", "npm run"}, {"pnpm check", "pnpm"}, {"npm ci", "npm"}, {"yarn test", "yarn"}, {"npx tsc", "npx"},
		{"new\x1bword canary", `new\x1bword`}, {"go test --run=canary -c", "go test"},
	} {
		assertWorkstationRoute(t, tc.step, tc.name)
	}
	t.Setenv(admitExecutorsEnv, "")
	assertWorkstationRoute(t, "unknown canary", "unknown")
}

// TestAdmitWorkstationVariables keeps a step here when a variable sets up a tool, whatever the program of
// the step: a package script can start go. The line names it. One that names a place or bounds how much runs keeps nothing here.
func TestAdmitWorkstationVariables(t *testing.T) {
	workstationFixture(t)
	for _, tc := range []struct{ name, value, step, local string }{
		{"GOFLAGS", "-tags=canary", "go test ./pkg", "go test"}, {"GOFLAGS", "-p=4", "go test ./pkg", ""}, {"GOFLAGS", "-p=4 -tags=canary", "go vet", "go vet"},
		{"GOOS", "canary", "golangci-lint run", "golangci-lint run"}, {"CGO_ENABLED", "0", "go test", "go test"}, {"GOOS", "canary", "cargo test", "cargo test"}, {"GOOS", "", "go test", "go test"},
		{"GOFLAGS", "-tags=canary", "npm test", "npm test"}, {"GOFLAGS", "-tags=canary", "python3 tools/test_one.py", "python3"}, {"CC", "", "make test", "make"}, {"PYTHON", "", "make test", "make"},
		{"CFLAGS", "-DCANARY", "make test", "make"}, {"LDLIBS", "-lcanary", "make test", "make"}, {"CC_x86_64_unknown_linux_gnu", "canary", "cargo test", "cargo test"},
		{"PKG_CONFIG_PATH", "/canary", "go test", "go test"}, {"CPLUS_INCLUDE_PATH", "/canary", "go test", "go test"}, {"CI", "true", "npm test", "npm test"}, {"CIRCLE", "x", "npm test", ""},
		{"RUSTFLAGS", "", "cargo test", "cargo test"}, {"RUSTFLAGS", "", "make test", "make"}, {"npm_config_engine_strict", "", "npm test", "npm test"}, {"MAKEFLAGS", "", "make test", ""},
		{"NODE_PATH", "/canary", "npm test", "npm test"}, {"npm_config_https_proxy", "canary", "npm test", ""}, {"CARGO_HTTP_PROXY", "canary", "cargo test", ""},
		{"GOTMPDIR", "/canary", "go test", ""}, {"GOMAXPROCS", "2", "make test", ""}, {"GOEXPERIMENT", "canary", "make test", "make"}, {"CC", "canary", "go test", "go test"},
		{"RUSTFLAGS", "canary", "cargo check", "cargo check"}, {"RUST_BACKTRACE", "1", "cargo check", ""}, {"CARGO_BUILD_TARGET", "canary", "cargo test", "cargo test"},
		{"PYTHONPATH", "canary", "python3 tools/test_one.py", "python3"}, {"PYTHONUNBUFFERED", "1", "python3 tools/test_one.py", ""},
		{"NODE_ENV", "canary", "npm test", "npm test"}, {"npm_config_engine_strict", "x", "pnpm test", "pnpm test"}, {"npm_config_cache", "/canary", "npm test", ""},
		{"MAKEFLAGS", "-- X=canary", "make lint", "make"}, {"MAKEFLAGS", "-j6", "make lint", ""}, {"MAKEFLAGS", "-j6 -- X=canary", "make lint", "make"}, {"MAKEFLAGS", "-- X=canary", "go test", "go test"}, {"PRAETOR_CANARY", "x", "go test", ""}, {"GO_CANARY", "x", "go test", ""},
		{"FC_FONTATIONS", "1", "go vet ./...", ""}, {"FC_x86_64", "gfortran", "go vet ./...", "go vet"},
	} {
		t.Run(tc.name+"="+tc.value+" "+tc.step, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			assertWorkstationReason(t, tc.step, tc.local, "the variable "+tc.name+" is set here, which an executor does not get")
		})
	}
}

// TestAdmitWorkstationRandom inserts deterministic unknown words before and after a pattern.
func TestAdmitWorkstationRandom(t *testing.T) {
	workstationFixture(t)
	for i := range 24 {
		word := fmt.Sprintf("canary%x", sha256.Sum256([]byte{21, 35, byte(i)}))
		assertWorkstationRoute(t, "go test -"+word+" ./...", "go test")
		assertWorkstationRoute(t, "go test ./... "+word, "go test")
		assertWorkstationRoute(t, "make test -j4"+word, "make")
	}
}

// TestAdmitWorkstationRandomAround puts a word no list holds at every place of an accepted form: an option, an
// operand or an assignment. Such a step never leaves.
func TestAdmitWorkstationRandomAround(t *testing.T) {
	workstationFixture(t)
	for i, form := range []string{
		"go test ./pkg", "go -C nested test ./inner/", "make --directory=nested test", "make -C nested test -j4",
		"env GOCACHE=/nowhere GOFLAGS=-p=2 go vet ./pkg", "nice -n 5 ionice -c 2 -n 4 timeout 10m gofmt -l pkg/main.go",
		"systemd-run --user --scope -p MemoryHigh=8G nice -5 go list ./pkg",
	} {
		assertWorkstationRoute(t, form, "")
		assertNeverLeaves(t, i, strings.Fields(form))
	}
}

// assertNeverLeaves inserts three shapes of a word made from form and place at each place of words.
func assertNeverLeaves(t *testing.T, form int, words []string) {
	t.Helper()
	for place := range len(words) + 1 {
		word := fmt.Sprintf("canary%x", sha256.Sum256([]byte{byte(form), byte(place)}))[:16]
		for _, shape := range []string{"-" + word, word + "~", word + "~=1"} {
			argv := slices.Insert(slices.Clone(words), place, shape)
			out, log, code := runAdmitCaptured(t, append([]string{"--max-local-builders=0", "--"}, argv...)...)
			if code != 1 || out != "" || !stayLine.MatchString(log) || strings.Contains(log, "missing-inventory.json") {
				t.Errorf("%q left or gave no reason: %d %q %q", argv, code, out, log)
			}
		}
	}
}

// TestAdmitWorkstationInputs checks the working directory, package scope and Make search order.
func TestAdmitWorkstationInputs(t *testing.T) {
	workstationFixture(t)
	writeFixtureFile(t, ".", "pkg.../main.go", "package pkg\n")
	admitFixtureGit(t, ".", "add", "pkg...")
	assertWorkstationRoute(t, "go test ./pkg...", "go test")
	assertWorkstationRoute(t, "go test ./", "")
	writeFixtureFile(t, ".", "makefile", "local\n")
	assertWorkstationRoute(t, "make test", "make")
	admitFixtureGit(t, ".", "add", "makefile")
	assertWorkstationRoute(t, "make test", "")
	writeFixtureFile(t, ".", "GNUmakefile", "local\n")
	assertWorkstationRoute(t, "make test", "make")
	writeFixtureFile(t, ".", "pkg/canary.go", "package pkg\n")
	assertWorkstationRoute(t, "go test ./pkg/...", "go test")
	assertWorkstationRoute(t, "go test ./...", "go test")
	assertWorkstationRoute(t, "go vet ./pkg", "go vet")
	assertWorkstationRoute(t, "gofmt -l pkg/canary.go", "gofmt")
	admitFixtureGit(t, ".", "add", "GNUmakefile")
	t.Chdir("pkg")
	assertWorkstationRoute(t, "go test", "go test")
	admitFixtureGit(t, ".", "add", "canary.go")
	assertWorkstationRoute(t, "go test ./...", "")
	writeFixtureFile(t, ".", "canary.go", "package pkg\n\nvar edited int\n")
	assertWorkstationRoute(t, "go test ./...", "go test")
	admitFixtureGit(t, ".", "add", "canary.go")
	assertWorkstationRoute(t, "go test ./...", "")
	writeFixtureFile(t, ".", "local/file", "local\n")
	t.Chdir("local")
	assertWorkstationRoute(t, "cargo check", "cargo check")
}

// everyProgram holds one automatic step per program of the list.
var everyProgram = []struct{ step, name string }{
	{"go test ./pkg", "go test"}, {"go vet ./pkg", "go vet"}, {"go list ./pkg", "go list"}, {"golangci-lint run ./pkg", "golangci-lint run"},
	{"gofmt -l pkg/main.go", "gofmt"}, {"cargo test", "cargo test"}, {"make test", "make"}, {"npm run check", "npm run"},
	{"pnpm test", "pnpm test"}, {"python3 tools/test_one.py", "python3"}, {"python3 -m unittest", "python3"},
}

// assertEveryProgram expects each program on the executor, or each one here.
func assertEveryProgram(t *testing.T, here bool) {
	t.Helper()
	for _, tc := range everyProgram {
		name := ""
		if here {
			name = tc.name
		}
		assertWorkstationRoute(t, tc.step, name)
	}
}

// TestAdmitWorkstationExactTree keeps every program here while the checkout differs from the staged
// tree in any file at all: an input is not visible in the words of a step.
func TestAdmitWorkstationExactTree(t *testing.T) {
	workstationFixture(t)
	assertEveryProgram(t, false)
	for _, name := range []string{"pkg/testdata/case.txt", "local.mk", "tests/regression.rs", "elsewhere/deep/x"} {
		writeFixtureFile(t, ".", name, "planted\n")
		assertEveryProgram(t, true)
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
		assertEveryProgram(t, false)
	}
	writeFixtureFile(t, ".", "tools/one.py", "edited\n")
	assertEveryProgram(t, true)
	admitFixtureGit(t, ".", "add", "tools/one.py")
	assertEveryProgram(t, false)
	writeFixtureFile(t, ".", ".gitignore", "ignored/\n")
	admitFixtureGit(t, ".", "add", ".gitignore")
	writeFixtureFile(t, ".", "ignored/x", "")
	assertEveryProgram(t, false)
}

// TestAdmitWorkstationSubmodule keeps every program here in a checkout with a submodule, seen from the
// root and from another folder: the executor gets the name of its commit and none of its files.
func TestAdmitWorkstationSubmodule(t *testing.T) {
	f := workstationFixture(t)
	admitFixtureGit(t, ".", "update-index", "--add", "--cacheinfo", "160000,"+f.head+",vendored/sub")
	mkdirAll(t, "vendored/sub")
	assertEveryProgram(t, true)
	t.Chdir("tools")
	assertWorkstationRoute(t, "python3 test_one.py", "python3")
	admitFixtureGit(t, ".", "update-index", "--force-remove", ":/vendored/sub")
}

// TestAdmitWorkstationFolders checks steps that start below the root and the files a Node step needs.
func TestAdmitWorkstationFolders(t *testing.T) {
	workstationFixture(t)
	for _, name := range []string{"package-lock.json", "package.json"} {
		admitFixtureGit(t, ".", "rm", "--quiet", "--force", name)
		assertWorkstationRoute(t, "npm run check", "npm run")
	}
	assertWorkstationRoute(t, "pnpm run check", "pnpm run")
	t.Chdir("tools")
	assertWorkstationRoute(t, "python3 test_one.py", "")
	assertWorkstationRoute(t, "python3 -m unittest", "")
	assertWorkstationRoute(t, "make test", "make")
	assertWorkstationRoute(t, "pnpm test", "pnpm test")
	t.Chdir(mkdirAll(t, "empty"))
	assertWorkstationRoute(t, "python3 -m unittest", "python3")
	assertWorkstationRoute(t, "cargo test", "cargo test")
}

// TestAdmitWorkstationLinks refuses operands that are, or lead through, a symbolic link, and a makefile
// that is one.
func TestAdmitWorkstationLinks(t *testing.T) {
	workstationFixture(t)
	for link, target := range map[string]string{"linkdir": "tools", "tools/test_link.py": "test_one.py", "GNUmakefile": "Makefile"} {
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symbolic links unavailable: %v", err)
		}
	}
	admitFixtureGit(t, ".", "add", "--all", ":/")
	for step, name := range map[string]string{
		"python3 -m unittest discover linkdir": "python3", "python3 -m unittest -s linkdir": "python3", "python3 linkdir/test_one.py": "python3",
		"python3 tools/test_link.py": "python3", "gofmt -l linkdir": "gofmt", "make test": "make", "python3 tools/test_one.py": "",
	} {
		assertWorkstationRoute(t, step, name)
	}
}

// writingFixture plants cargo as a program that runs body in the checkout, with one ignored folder.
func writingFixture(t *testing.T, body string) admitFixture {
	t.Helper()
	f := workstationFixture(t)
	f.inventory(t, "best")
	writeFixtureFile(t, ".", ".gitignore", "target/\n")
	admitFixtureGit(t, ".", "add", ".gitignore")
	writeAdmitExecutable(t, f.bin, "cargo", "#!/bin/sh\n"+body+"\n")
	return f
}

// TestAdmitWorkstationWrites fails a step that was sent without being asked and wrote into the checkout,
// since the file would be lost behind a success. A step sent with --remote keeps its status and is told.
func TestAdmitWorkstationWrites(t *testing.T) {
	for _, tc := range []struct {
		name, body       string
		automatic, asked int
		told             bool
	}{
		{"nothing", "true", 0, 0, false},
		{"ignored output", "mkdir target; echo x > target/x", 0, 0, false},
		{"tracked file", "echo 'package other' > pkg/main.go", 1, 0, true},
		{"new file", "echo x > report.json", 1, 0, true},
		{"new file, staged", "echo x > report.json; git add report.json", 1, 0, true},
		{"removed file", "rm tools/one.py", 1, 0, true},
		{"from a subfolder", "cd pkg; echo x > golden", 1, 0, true},
		{"own failure stays", "echo x > report.json; exit 7", 7, 7, true},
		{"unreadable afterwards", "rm -rf .git", 1, 0, true},
		{"behind skip-worktree", "git update-index --skip-worktree pkg/main.go; echo x > pkg/main.go", 1, 0, true},
		{"behind assume-unchanged", "git update-index --assume-unchanged pkg/main.go; echo x > pkg/main.go", 1, 0, true},
		{"removed behind skip-worktree", "git update-index --skip-worktree tools/one.py; rm tools/one.py", 1, 0, true},
		{"excluded by the clone", "mkdir -p .git/info; echo report.json >> .git/info/exclude; echo x > report.json", 1, 0, true},
		{"mode behind core.fileMode", "git config core.fileMode false; chmod +x pkg/main.go", 1, 0, true},
		{"ignored output behind a flag", "git update-index --skip-worktree pkg/main.go; mkdir target; echo x > target/x", 0, 0, false},
		{"index of the clone removed", "rm .git/index", 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := writingFixture(t, tc.body)
			for _, mode := range []string{"automatic", "--remote"} {
				want := tc.automatic
				if mode == "--remote" {
					want = tc.asked
				}
				_, log, code := runAdmitCaptured(t, append(workstationArgs(t, mode), "cargo", "test")...)
				if code != want || !strings.Contains(log, "on best") || strings.Contains(log, "wrote into the checkout") != tc.told {
					t.Errorf("%s: exit %d, want %d, log %q", mode, code, want, log)
				}
			}
			f.assertClean(t)
		})
	}
}

// scopeRecorder is a systemd-run that writes its options down and runs the step behind them.
const scopeRecorder = `#!/bin/sh
echo "$*" >> "$ADMIT_STUB_SCOPES/calls"
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
    case "$1" in
        --) shift; exec "$@" ;;
        true) exit 0 ;;
    esac
    shift
done
exit 9
`

// TestAdmitWorkstationChangedWhileWaiting edits the checkout during the probe of the executor. An edit
// that is not staged brings the step back here, in the memory scope it came with. One that is staged
// goes to the executor, which then judges it.
func TestAdmitWorkstationChangedWhileWaiting(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local execution requires Linux")
	}
	step := strings.Fields("systemd-run --user --scope --expand-environment=no -p MemoryHigh=1G -- cargo test")
	for _, tc := range []struct{ name, then, host string }{{"pkg/main.go", "", "local"}, {"new.txt", "", "local"}, {"pkg/main.go", "git add pkg/main.go", "best"}} {
		f := writingFixture(t, "cat "+tc.name)
		plantEdit(t, f, tc.name, tc.then)
		calls := filepath.Join(os.Getenv("ADMIT_STUB_SCOPES"), "calls")
		out, log, code := runAdmitCaptured(t, append(workstationArgs(t, "automatic"), step...)...)
		if code != 0 || out != "edited\n" || !strings.Contains(log, "admitted cargo test on "+tc.host) {
			t.Errorf("%s: %d %q %q", tc.name, code, out, log)
		}
		if strings.Contains(log, "running on local after the checkout changed while the step waited") != (tc.host == "local") {
			t.Errorf("%s, then %q: %q", tc.name, tc.then, log)
		}
		if tc.host == "best" {
			continue
		}
		if got, err := os.ReadFile(calls); err != nil || !strings.Contains(string(got), "-p MemoryHigh=1G -- cargo test") { // #nosec G304 -- a file of this test
			t.Errorf("%s: the scope of the step is gone: %q, %v", tc.name, got, err)
		}
	}
}

// TestAdmitWorkstationChangedAfterTheBundle stages an edit right after Git wrote the bundle. The checkout is clean again
// then, but it is not the tree the executor would get, so the step runs here.
func TestAdmitWorkstationChangedAfterTheBundle(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local execution requires Linux")
	}
	f := writingFixture(t, "cat pkg/main.go")
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	done := filepath.Join(t.TempDir(), "done")
	writeAdmitExecutable(t, f.bin, "git", fmt.Sprintf(`#!/bin/sh
"%[1]s" "$@"
rc=$?
case " $* " in
    *" bundle create "*) if [ ! -e "%[2]s" ]; then : > "%[2]s"; echo edited > pkg/main.go; "%[1]s" add pkg/main.go; fi ;;
esac
exit "$rc"
`, real, done))
	out, log, code := runAdmitCaptured(t, append(workstationArgs(t, "automatic"), "cargo", "test")...)
	if _, err := os.Stat(done); err != nil {
		t.Fatalf("nothing was planted: %v, %q", err, log)
	}
	if code != 0 || out != "edited\n" || !strings.Contains(log, "running on local after the checkout changed while the step waited") {
		t.Errorf("%d %q %q", code, out, log)
	}
}

// plantEdit makes the first ssh call write "edited" into name and run then in the checkout.
func plantEdit(t *testing.T, f admitFixture, name, then string) {
	t.Helper()
	real, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(real) // #nosec G304 -- the stub of the fixture
	if err != nil {
		t.Fatal(err)
	}
	writeAdmitExecutable(t, f.bin, "ssh-stub", string(body))
	writeAdmitExecutable(t, f.bin, "ssh", "#!/bin/sh\n(cd '"+root+"' && echo edited > '"+name+"' && "+cmp.Or(then, ":")+")\nexec "+f.bin+"/ssh-stub \"$@\"\n")
	writeAdmitExecutable(t, f.bin, "systemd-run", scopeRecorder)
}

// TestAdmitWorkstationPackages runs Node steps in the unpacked workspace: the locked packages are
// installed first, a failed install is named and the step then does not start.
func TestAdmitWorkstationPackages(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	t.Chdir("..")
	for _, name := range []string{"package.json", "package-lock.json", "pnpm-lock.yaml"} {
		writeFixtureFile(t, ".", name, `{"scripts":{"check":"tsc"}}`)
	}
	admitFixtureGit(t, ".", "add", "--all", ":/")
	const program = "#!/bin/sh\necho \"${0##*/} $*\"\ncase $1 in ci|install) [ ! -e \"${0%/*}/planted\" ] || exit 7 ;; esac\n"
	writeAdmitExecutable(t, f.bin, "npm", program)
	writeAdmitExecutable(t, f.bin, "pnpm", program)
	planted := filepath.Join(f.bin, "planted")
	for _, tc := range []struct {
		step, install string
		planted       bool
	}{
		{"npm run check", "npm ci --ignore-scripts --no-audit --no-fund\n", false}, {"npm run check", "npm ci", true},
		{"pnpm test", "pnpm install --frozen-lockfile --ignore-scripts\n", false}, {"pnpm test", "pnpm install", true},
		{"npm view x", "", true}, {"pnpm exec x", "", true},
		{"systemd-run --user --scope -p MemoryHigh=8G -- npm test", "npm ci --ignore-scripts --no-audit --no-fund\n", false},
	} {
		if err := os.RemoveAll(planted); err != nil {
			t.Fatal(err)
		}
		if tc.planted {
			writeFixtureFile(t, f.bin, "planted", "")
		}
		assertPackageStep(t, tc.step, tc.install, tc.planted && tc.install != "")
	}
	f.assertClean(t)
}

// TestAdmitWorkstationPackages_LandingStep: a Node step of a push gets the packages of its own lockfile,
// and the install and the step both know that they land.
func TestAdmitWorkstationPackages_LandingStep(t *testing.T) {
	f := newAdmitFixture(t)
	t.Setenv(admission.LandingEnv, "") // a push hands it to the tests of its gate
	f.inventory(t, "best")
	t.Chdir("..")
	for _, name := range []string{"package.json", "package-lock.json", "pnpm-lock.yaml"} {
		writeFixtureFile(t, ".", name, `{"scripts":{"check":"tsc"}}`)
	}
	admitFixtureGit(t, ".", "add", "--all", ":/")
	for name, install := range map[string]string{"npm": "npm ci --ignore-scripts --no-audit --no-fund", "pnpm": "pnpm install --frozen-lockfile --ignore-scripts"} {
		writeAdmitExecutable(t, f.bin, name, "#!/bin/sh\necho \"${0##*/} $* landing=${PRAETOR_ADMIT_LANDING:-no}\"\n")
		out, log, code := runAdmitCaptured(t, append([]string{"--landing"}, append(workstationArgs(t, "--remote"), name, "run", "check")...)...)
		if code != 0 || out != name+" run check landing=1\n" || !strings.Contains(log, install+" landing=1\n") {
			t.Errorf("%s: %d %q %q", name, code, out, log)
		}
	}
	f.assertClean(t)
}

// assertPackageStep runs one Node step remotely. An empty install means that nothing gets installed for it.
func assertPackageStep(t *testing.T, step, install string, refused bool) {
	t.Helper()
	out, log, code := runAdmitCaptured(t, append(workstationArgs(t, "--remote"), strings.Fields(step)...)...)
	_, bare, wrapped := strings.Cut(step, " -- ")
	if !wrapped {
		bare = step
	}
	wantOut, wantCode := bare+"\n", 0
	if refused {
		wantOut, wantCode = "", 1
	}
	if code != wantCode || out != wantOut || !strings.Contains(log, install) || strings.Contains(log, "ignore-scripts") != (install != "") {
		t.Errorf("%s: %d %q %q", step, code, out, log)
	}
	if strings.Contains(log, "installing the Node packages failed; the step did not start") != refused {
		t.Errorf("%s: refused %v, log %q", step, refused, log)
	}
}

// TestAdmitWorkstationRemote counts omitted files across the checkout without checking arguments.
func TestAdmitWorkstationRemote(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	writeFixtureFile(t, "..", "canary\nfile", "local\n")
	out, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", `test "$1" = /canary && echo "$ADMIT_STUB_HOST"`, "step", "/canary", "untracked")
	if code != 0 || out != "best\n" || !strings.Contains(log, "HEAD and the staged index; 1 unstaged and 2 untracked files not sent") || strings.Contains(log, "canary") {
		t.Fatalf("remote snapshot: %d %q %q", code, out, log)
	}
	for _, flag := range []string{"--local", "--fallback=local"} {
		if _, _, status := runAdmitCaptured(t, "--remote", flag, "--", "true"); status != 2 {
			t.Errorf("conflicting %s: exit %d", flag, status)
		}
	}
	f.assertClean(t)
}

// workstationArgs removes host pressure thresholds for fixture steps running through the stub.
func workstationArgs(t *testing.T, mode string) []string {
	t.Helper()
	if mode == "--local" && runtime.GOOS != "linux" {
		t.Skip("local execution requires Linux")
	}
	args := []string{"--max-load=0", "--min-available-gib=0", "--min-swap-free-gib=0"}
	if mode != "automatic" {
		args = append(args, mode)
	}
	return append(args, "--")
}

// The checkout on an executor has the file modes of a workstation, inside a folder nobody else reads. A
// test that compares a mode failed there on 2026-12-24, because the step had the mask of the bundle.
func TestAdmitWorkstationMask(t *testing.T) {
	f := workstationFixture(t)
	f.inventory(t, "best")
	step := `umask; ls -l pkg/main.go | cut -c1-10; ls -ld "$(git rev-parse --show-toplevel)" | cut -c1-10`
	out, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", step)
	if want := "0022\n-rw-r--r--\ndrwx------\n"; code != 0 || out != want {
		t.Errorf("exit %d, output %q, want %q, log %q", code, out, want, log)
	}
	f.assertClean(t)
}

// TestAdmitWorkstationArgv checks that selecting a host never rewrites the step.
func TestAdmitWorkstationArgv(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local execution requires Linux")
	}
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	argv := []string{"VAR=canary", "", "two words", "$HOME", "./pkg/"}
	writeAdmitExecutable(t, f.bin, argv[0], "#!/bin/sh\nprintf '%s\\0' \"${0##*/}\" \"$@\"\n")
	for _, mode := range []string{"automatic", "--local", "--remote"} {
		want := "on local"
		if mode == "--remote" {
			want = "on best"
		}
		out, log, code := runAdmitCaptured(t, append(workstationArgs(t, mode), argv...)...)
		if code != 0 || out != strings.Join(argv, "\x00")+"\x00" || !strings.Contains(log, want) || strings.Contains(log, "canary") {
			t.Errorf("%q execution: %d %q %q", mode, code, out, log)
		}
	}
	f.assertClean(t)
}

// TestAdmitWorkstationGitPrograms plants markers after staging, when the tree cache is stale.
func TestAdmitWorkstationGitPrograms(t *testing.T) {
	for _, mode := range []string{"automatic", "--remote", "--local"} {
		t.Run(mode, func(t *testing.T) {
			f := newAdmitFixture(t)
			f.inventory(t, "best")
			t.Chdir("..")
			admitFixtureGit(t, ".", "add", "--all", ":/")
			marks := t.TempDir() // a hook of the private index would write into its own folder, so the marks have a fixed place
			writeAdmitExecutable(t, f.bin, "go", "#!/bin/sh\nprintf '%s\\n' \"$@\"\n")
			writeAdmitExecutable(t, ".", ".git/hooks/post-index-change", "#!/bin/sh\n: > '"+marks+"/hook-ran'\n")
			writeAdmitExecutable(t, ".", ".git/monitor", "#!/bin/sh\n: > '"+marks+"/monitor-ran'\nexit 1\n")
			admitFixtureGit(t, ".", "config", "core.fsmonitor", ".git/monitor")
			out, log, code := runAdmitCaptured(t, append(workstationArgs(t, mode), "go", "test", "./sub dir/")...)
			if code != 0 || out != "test\n./sub dir/\n" || strings.Contains(log, "on best") != (mode != "--local") {
				t.Errorf("step: %d %q %q", code, out, log)
			}
			for _, name := range []string{"hook-ran", "monitor-ran"} {
				if _, err := os.Stat(filepath.Join(marks, name)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("unexpected %s: %v", name, err)
				}
			}
		})
	}
}

// TestAdmitWorkstationHidden checks both routes from outside the hidden file's directory.
func TestAdmitWorkstationHidden(t *testing.T) {
	for _, flag := range []string{"--assume-unchanged", "--skip-worktree"} {
		t.Run(flag, func(t *testing.T) {
			f := workstationFixture(t)
			admitFixtureGit(t, ".", "update-index", flag, "pkg/main.go")
			writeFixtureFile(t, ".", "pkg/main.go", "package changed\n")
			t.Chdir("sub dir")
			assertWorkstationRoute(t, "go test ./...", "go test")
			f.inventory(t, "best")
			_, summary, code := runAdmitCaptured(t, "--remote", "--", "true")
			if code != 0 || !strings.Contains(summary, "unknown unstaged") {
				t.Errorf("%s: %s", flag, summary)
			}
		})
	}
}

// TestAdmitWorkstationDependencies covers inputs outside both the package and the current directory.
func TestAdmitWorkstationDependencies(t *testing.T) {
	workstationFixture(t)
	writeFixtureFile(t, ".", "elsewhere/input.go", "package elsewhere\n")
	assertWorkstationRoute(t, "make test", "make")
	assertWorkstationRoute(t, "go test ./pkg", "go test")
	assertWorkstationRoute(t, "gofmt -l ./pkg/", "gofmt")
	t.Chdir("pkg")
	assertWorkstationRoute(t, "go vet ./", "go vet")
	writeFixtureFile(t, "..", ".gitignore", "elsewhere/\n")
	admitFixtureGit(t, "..", "add", ".gitignore")
	assertWorkstationRoute(t, "go vet ./", "")
	t.Chdir("..")
	assertWorkstationRoute(t, "make test", "")
}

// TestAdmitWorkstationConcurrent holds the linked checkout's index lock across eight real bundles.
func TestAdmitWorkstationConcurrent(t *testing.T) {
	f := newAdmitFixture(t)
	linked := t.TempDir()
	admitFixtureGit(t, ".", "worktree", "add", "--detach", linked, "HEAD")
	t.Chdir(linked)
	admitFixtureGit(t, ".", "read-tree", "--reset", "-u", f.tree)
	index := admitFixtureGit(t, ".", "rev-parse", "--git-path", "index")
	lock := writeFixtureFile(t, filepath.Dir(index), filepath.Base(index)+".lock", "held")
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	if send, why := admission.AutomaticRemote(t.Context(), []string{"go", "test", "./..."}); !send {
		t.Errorf("live index lock prevented automatic routing: %q", why)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			host := fmt.Sprintf("host%d", i)
			executor := admission.Executor{Name: host, SSHHost: host, SSHUser: "fixture", WorkspaceRoot: f.root, MemoryGiB: 64, Class: "cpu-offload"}
			var out, log strings.Builder
			step := admission.Step{Argv: []string{"git", "write-tree"}, Stdout: &out, Stderr: &log,
				Limits: admission.Limits{MemoryHigh: "16G", MemoryMax: "24G", MemorySwapMax: "4G"}}
			code, err := admission.RunRemote(rootContext(), executor, step, time.Minute, 1, 0)
			if err != nil || code != 0 || out.String() != f.tree+"\n" {
				t.Errorf("%s: %d %v tree %q log %q", host, code, err, out.String(), log.String())
			}
		})
	}
	wg.Wait()
	if readFixtureFile(t, filepath.Dir(lock), filepath.Base(lock)) != "held" {
		t.Error("live lock changed")
	}
	assertSnapshotClean(t, tmp)
	f.assertClean(t)
}

// assertSnapshotClean checks the private directory's parent on success and refusal.
func assertSnapshotClean(t *testing.T, tmp string) {
	t.Helper()
	if files, err := os.ReadDir(tmp); err != nil || len(files) != 0 {
		t.Errorf("snapshot leftovers: %v %v", files, err)
	}
}

// TestAdmitWorkstationReplacedIndex swaps in a byte-identical index after the first stat.
func TestAdmitWorkstationReplacedIndex(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("requires git")
	}
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	t.Chdir("..")
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	writeFixtureFile(t, ".git", "replacement", readFixtureFile(t, ".git", "index"))
	writeAdmitExecutable(t, f.bin, "git", `#!/bin/sh
set -eu
case " $* " in
    *" --shared-index-path "*|*" write-tree "*)
        if [ -f .git/replacement ]; then mv .git/replacement .git/index; fi ;;
esac
exec `+util.QuotePOSIXShellArg(git)+` "$@"
`)
	_, log, code := runAdmitCaptured(t, "--remote", "--", "true")
	if code == 0 || !strings.Contains(log, "index changed") {
		t.Errorf("replacement: %d %q", code, log)
	}
	assertSnapshotClean(t, tmp)
}

// TestAdmitWorkstationIndexForms covers missing, split, sparse, oversized and unmerged indexes.
func TestAdmitWorkstationIndexForms(t *testing.T) {
	for _, kind := range []string{"missing", "split", "sparse", "oversized", "unmerged"} {
		t.Run(kind, func(t *testing.T) {
			f := newAdmitFixture(t)
			f.inventory(t, "best")
			t.Chdir("..")
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			want, refusal := prepareSnapshotIndex(t, f, kind)
			out, log, code := runAdmitCaptured(t, "--remote", "--", "git", "write-tree")
			if refusal == "" {
				if code != 0 || out != want+"\n" {
					t.Errorf("want %q: %d %q %q", want, code, out, log)
				}
			} else if code == 0 || !strings.Contains(log, refusal) {
				t.Errorf("want %q: %d %q", refusal, code, log)
			}
			assertSnapshotClean(t, tmp)
		})
	}
}

// prepareSnapshotIndex plants one index form and returns the expected tree or refusal.
func prepareSnapshotIndex(t *testing.T, f admitFixture, kind string) (string, string) {
	t.Helper()
	want, refusal := f.tree, ""
	switch kind {
	case "missing":
		admitFixtureGit(t, ".", "read-tree", "--empty")
		want = admitFixtureGit(t, ".", "write-tree")
		if err := os.Remove(".git/index"); err != nil {
			t.Fatal(err)
		}
	case "split":
		admitFixtureGit(t, ".", "update-index", "--split-index")
		refusal = "split index"
	case "sparse":
		admitFixtureGit(t, ".", "read-tree", "--reset", "-u", f.tree)
		admitFixtureGit(t, ".", "sparse-checkout", "set", "--cone", "--sparse-index", "other")
	case "oversized":
		if err := os.Truncate(".git/index", util.MaxCommandOutputBytes+1); err != nil {
			t.Fatal(err)
		}
		refusal = "index exceeds"
	case "unmerged":
		admitFixtureGit(t, ".", "read-tree", "--empty")
		empty := admitFixtureGit(t, ".", "write-tree")
		admitFixtureGit(t, ".", "read-tree", "-i", "-m", empty, f.head, f.tree)
		refusal = "unmerged"
	}
	return want, refusal
}

// TestAdmitWorkstationGlobalFilter defines the driver in the user's own configuration, as git lfs install does: the file of
// the checkout is not the one the executor would get.
func TestAdmitWorkstationGlobalFilter(t *testing.T) {
	f := workstationFixture(t)
	writeFixtureFile(t, ".", ".gitattributes", "*.go filter=canary\n")
	admitFixtureGit(t, ".", "add", ".gitattributes")
	assertWorkstationRoute(t, "go test ./pkg", "")
	config := filepath.Join(t.TempDir(), "gitconfig")
	user, err := util.WithCommandEnvironmentEntry(rootCtx, "GIT_CONFIG_GLOBAL", config)
	if err != nil {
		t.Fatal(err)
	}
	rootCtx = user // the fixture puts it back
	for _, driver := range []string{"clean", "process"} {
		if err := os.WriteFile(config, []byte("[filter \"canary\"]\n\t"+driver+" = : > filter-ran; cat\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		assertKept(t, "go test ./pkg", "go test", filterReason)
	}
	f.inventory(t, "best")
	if _, log, code := runAdmitCaptured(t, "--remote", "--", "true"); code != 0 || !strings.Contains(log, "unknown unstaged") {
		t.Errorf("an explicit remote run: %d %q", code, log)
	}
	if _, err := os.Stat("filter-ran"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("filter marker: %v", err)
	}
}

// TestAdmitWorkstationFilter selects a clean driver on the tracked file before either inspection.
func TestAdmitWorkstationFilter(t *testing.T) {
	f := workstationFixture(t)
	writeFixtureFile(t, ".", ".gitattributes", "*.go filter=canary\n")
	admitFixtureGit(t, ".", "add", ".gitattributes")
	admitFixtureGit(t, ".", "config", "filter.canary.clean", ": > filter-ran; cat")
	assertKept(t, "go test ./pkg", "go test", filterReason)
	f.inventory(t, "best")
	_, log, code := runAdmitCaptured(t, "--remote", "--", "true")
	if code != 0 || strings.Contains(log, "canary") || !strings.Contains(log, "unknown unstaged") {
		t.Errorf("an explicit remote run in a repository with a selected filter: %d %q", code, log)
	}
	if _, err := os.Stat("filter-ran"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("filter marker: %v", err)
	}
}
