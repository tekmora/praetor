// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package facilitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const dispatchImport = "github.com/cordanaLLM/praetor/internal/"

var dispatchCases = map[string][]string{
	"repairrun": {"TestRunRealBubblewrapRepairAndReadback", "TestRunRejectsInitExitZeroAsVerification"},
	"sandbox":   {"TestSandboxRealNetworkRefusal", "TestSandboxPublishReachesContainerPorts"},
}

// dispatchWrite writes data to path with the given mode, fails the test on error, and
// returns the path.
func dispatchWrite(t *testing.T, path, data string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// dispatchStream writes a go test JSON event stream of passing tests for the given package
// into dir under name.
func dispatchStream(t *testing.T, dir, name, pkg string, tests ...string) {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	emit := func(action, test, output string) {
		e := map[string]any{"Time": time.Unix(1, 0).UTC(), "Action": action, "Package": dispatchImport + pkg}
		if test != "" {
			e["Test"] = test
		}
		if output != "" {
			e["Output"] = output
		}
		if action == "pass" {
			e["Elapsed"] = 0.001
		}
		if err := enc.Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	emit("start", "", "")
	for _, test := range tests {
		emit("run", test, "")
		emit("output", test, "=== RUN   "+test+"\n")
		emit("output", test, "--- PASS: "+test+" (0.00s)\n")
		emit("pass", test, "")
	}
	emit("output", "", "PASS\n")
	emit("pass", "", "")
	dispatchWrite(t, filepath.Join(dir, name), b.String(), 0600)
}

// TestRunDispatchPositive checks that RunIfSelected handles a selection using fake go and
// runner executables without error and then verifies the recorded calls.
func TestRunDispatchPositive(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DISPATCH_DIR", dir)
	t.Setenv("GOFLAGS", "")
	t.Setenv("PRAETOR_NATIVE_FIXTURE_GATE", "full")
	t.Setenv("PRAETOR_GO_TEST_FACILITY_RUNNER", "must be removed")
	dispatchStream(t, dir, "gating.control", "gating", "TestGoRaceRealNamespacePlanted")
	wrap := filepath.Join(dir, "namespace wrapper with spaces")
	dispatchWrite(t, wrap, "#!/bin/sh\nexit 97\n", 0700)
	for pkg, tests := range dispatchCases {
		dispatchStream(t, dir, pkg+".fresh", pkg, tests...)
	}
	goExe := dispatchWrite(t, filepath.Join(dir, "fake go"), dispatchGo, 0700)
	runner := dispatchWrite(t, filepath.Join(dir, "trusted runner"), dispatchRunner, 0700)
	var stdout, stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if handled, err := RunIfSelected(ctx, runner, goExe, wrap, true, []string{"-v", "-race", "-timeout", "30m", "./internal/..."}, &stdout, &stderr); err != nil || !handled {
		t.Fatalf("Run: %v\nstdout: %s\nstderr: %s", err, &stdout, &stderr)
	}
	dispatchCheck(t, dir, wrap)
}

// dispatchRead returns the contents of the named file in dir as a string and fails the test
// on a read error.
func dispatchRead(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// dispatchWantCall builds the expected ordinary invocation record for a package, including
// the skip pattern for packages that have fixture tests.
func dispatchWantCall(pkg, wrap string) string {
	want := "ordinary\t-exec=" + wrap
	if names := dispatchCases[pkg]; len(names) != 0 {
		want += "\t-skip=^(" + strings.Join(names, "|") + ")$"
	}
	return want
}

// dispatchCheckPackage asserts a package's recorded calls contain exactly one ordinary
// invocation matching the expected one and the expected number of compile calls.
func dispatchCheckPackage(t *testing.T, pkg, calls, wrap string) {
	t.Helper()
	want := dispatchWantCall(pkg, wrap)
	ordinary, compiled := 0, 0
	for _, call := range strings.Split(strings.TrimSuffix(calls, "\n"), "\n") {
		if call == "compile" {
			compiled++
			continue
		}
		ordinary++
		if call != want {
			t.Errorf("%s invocation = %q, want %q", pkg, call, want)
		}
	}
	wantCompile := 0
	if len(dispatchCases[pkg]) != 0 {
		wantCompile = 1
	}
	if ordinary != 1 || compiled != wantCompile {
		t.Errorf("%s: ordinary=%d compile=%d", pkg, ordinary, compiled)
	}
}

// dispatchCheck asserts the runner was invoked exactly once and that the recorded calls for
// repairrun, sandbox and unrelated packages are as expected.
func dispatchCheck(t *testing.T, dir, wrap string) {
	t.Helper()
	if got := dispatchRead(t, dir, "runner.calls"); got != "run\n" {
		t.Fatalf("runner calls: %q", got)
	}
	for _, pkg := range []string{"repairrun", "sandbox", "unrelated"} {
		dispatchCheckPackage(t, pkg, dispatchRead(t, dir, pkg+".calls"), wrap)
	}
}

const dispatchGo = `#!/bin/sh
set -eu
test -z "${PRAETOR_NATIVE_FIXTURE_GATE+x}"
test -z "${PRAETOR_GO_TEST_FACILITY_RUNNER+x}"
base=github.com/cordanaLLM/praetor/internal
case "$1" in
  env) [ "$#" -eq 2 ] && [ "$2" = GOFLAGS ] || exit 90; printf '\n'; exit;;
  list) printf '%s\n' "$base/repairrun" "$base/sandbox" "$base/unrelated"; exit;;
  test) shift;;
  *) exit 91;;
esac
pkg= execarg= skip= out= compile= race= json=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -c) compile=yes;; -race) race=yes;; -json) json=yes;;
    -o) shift; out=$1;;
    -exec|-skip) flag=$1; shift; setarg="$flag=$1";
      case "$flag" in -exec) [ -z "$execarg" ]; execarg=$setarg;; *) [ -z "$skip" ]; skip=$setarg;; esac;;
    -exec=*) [ -z "$execarg" ]; execarg=$1;;
    -skip=*) [ -z "$skip" ]; skip=$1;;
    "$base/"*) [ -z "$pkg" ]; pkg=${1##*/};;
  esac
  shift
done
if [ "$pkg" = gating ]; then
  [ "$json" = yes ] && [ -n "$execarg" ] && [ "$race" = yes ] || exit 95
  cat "$DISPATCH_DIR/gating.control"
  exit
fi
case "$pkg" in repairrun|sandbox|unrelated) ;; *) exit 92;; esac
if [ "$compile" = yes ]; then
  [ "$race" = yes ] && [ -n "$out" ] && [ ! -e "$out" ] || exit 93
  printf '%s\n' "$base/$pkg" > "$out"
  printf 'compile\n' >> "$DISPATCH_DIR/$pkg.calls"
else
  [ -z "$json" ] && [ -n "$execarg" ] && [ "$race" = yes ] || exit 94
  { printf 'ordinary\t%s' "$execarg"; if [ -n "$skip" ]; then printf '\t%s' "$skip"; fi; printf '\n'; } >> "$DISPATCH_DIR/$pkg.calls"
fi
`

const dispatchRunner = `#!/bin/sh
set -eu
test -z "${PRAETOR_NATIVE_FIXTURE_GATE+x}"
test -z "${PRAETOR_GO_TEST_FACILITY_RUNNER+x}"
printf 'run\n' >> "$DISPATCH_DIR/runner.calls"
[ "$#" -eq 2 ]
input=$1 output=$2
set -- "$input"/* "$input"/.[!.]* "$input"/..?*
[ "$#" -eq 4 ] && [ "$1" = "$input/repairrun.test" ] && [ "$2" = "$input/sandbox.test" ]
[ ! -e "$3" ] && [ ! -e "$4" ]
for pkg in repairrun sandbox; do
  [ -f "$input/$pkg.test" ] && [ "$(cat "$input/$pkg.test")" = "github.com/cordanaLLM/praetor/internal/$pkg" ]
  [ ! -e "$output/$pkg.events" ] && [ ! -e "$output/$pkg.exit" ]
  cp "$DISPATCH_DIR/$pkg.fresh" "$output/$pkg.events"
  printf '0\n' > "$output/$pkg.exit"
done
`
