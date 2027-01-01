// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/caveman"
)

// hostPIDPolicy returns the test policy of a hook that runs in the initial PID namespace of the host.
func hostPIDPolicy(t *testing.T) *Policy {
	t.Helper()
	return policy(t).WithOwnPIDNamespace(func() bool { return false })
}

// TestMutrunOutsidePIDNamespaceRefused proves that outside a PID namespace a mutrun file is refused when it is called as the
// script or module of Python, as the script of a shell and by `uv run`, also behind the wrappers of the admission check.
func TestMutrunOutsidePIDNamespaceRefused(t *testing.T) {
	p := hostPIDPolicy(t)
	refused := []string{
		"python mutrun.py spec.json",
		"python3 mutrun.py spec.json",
		"python3 -B -u /tmp/mutrun_1.py",
		"python3 -Bs ./scripts/mutrun-two.py",
		"python3 -m mutrun",
		"python3 -B -m tools.mutrun_runner",
		"bash mutrun.sh",
		"bash -eux ./mutrun_box.sh",
		"sh ./mutrun_box.sh",
		"uv run ./mutrun.py",
		"env JUDGE_TMP=/tmp timeout 60 nice -n 10 python3 mutrun.py",
		"JUDGE_TMP=/tmp python3 mutrun.py",
		"praetorctl admit --label test -- python3 mutrun.py",
		`echo ok && python3 "$TMPDIR/mutrun.py"`,
		"if python3 mutrun.py; then echo ok; fi",
	}
	for i := 0; i < len(refused); i++ {
		assertMutrunCommandDenied(t, p, refused[i])
	}
}

// assertMutrunCommandDenied checks that cmd is denied and that the reason names `praetorctl mutant run` and passes the caveman runtime
// check.
func assertMutrunCommandDenied(t *testing.T, p *Policy, cmd string) {
	t.Helper()
	verdict := p.Command(cmd)
	if verdict.Outcome != Deny {
		t.Errorf("command %q allowed outside PID namespace: %+v", cmd, verdict)
		return
	}
	if !strings.Contains(verdict.Reason, "praetorctl mutant run") {
		t.Errorf("refusal for %q missing praetorctl mutant run: %q", cmd, verdict.Reason)
	}
	if rep := caveman.CheckRuntime(verdict.Reason, caveman.Options{Kind: caveman.KindMessage}); !rep.Passed() {
		t.Errorf("refusal %q fails caveman runtime check: %+v", verdict.Reason, rep.Findings)
	}
}

// TestMutrunHarmlessCommandsPass proves that reading, searching, editing, checking and committing a mutrun file stays allowed, in the forms
// that a wider reading of the command refused at some time, and so does a run in a box.
func TestMutrunHarmlessCommandsPass(t *testing.T) {
	p := hostPIDPolicy(t)
	allowed := []string{
		"cat mutrun.py", "head -n 20 scripts/mutrun.py", "grep -n subprocess mutrun.py", "rg mutrun tmp/", "sed -i 's/old/new/' mutrun.py",
		"vim mutrun.py", "git diff -- mutrun.py", "git add mutrun.py", `git commit -m "drop parallel mutrun copies"`, "find . -name 'mutrun*' -exec rm {} \\;",
		`gh pr create --title "stop private mutrun copies" --body "no more go run mutrun"`, "command -v mutrun.py", "ls mutrun/",
		"case \"$f\" in\n  *.md) ;;\n  mutrun*) head \"$f\" ;;\nesac", `case "$f" in (mutrun.py) git log -- "$f";; esac`,
		`kits=( mutrun.py box.sh ); git add "${kits[@]}"`, `files=(mutrun.py mutrun2.py); wc -l "${files[@]}"`,
		"python3 -s tools/count.py < mutrun.log", "python3 -s -m json.tool < mutrun.json", "python3 other.py mutrun.json", "python3 -c 'import mutrun'",
		"python3 -m tools.mutrun_lib.show", "cat mutrun.py; python3 - <<'EOF'\nprint(1)\nEOF", "uv run pytest tests/test_mutrun.py", "uv pip list",
		`node -p "require('./mutrun.json').cases.length"`, "node --check mutrun.js", "bash -n mutrun.sh", "bash --version < mutrun.sh", "bash other.sh mutrun.py",
		"bash -c 'grep -n foo mutrun.py'", "find . ! -name 'mutrun*' -name '*.sh' -exec bash {} \\;", "cat mutrun.log | bash -c 'wc -l'",
		"praetorctl mutant run --spec mutrun.json --repo .",
		// Names of variables and functions, which stand where a command does.
		`mutrun_files=(); for f in */mutrun.py; do mutrun_files+=("$f"); done; wc -l "${mutrun_files[@]}"`,
		`for f in */mutrun.py; do ((mutrun_total++)); done; echo "$mutrun_total"`,
		`declare -A mutrun_sha; for f in */mutrun.py; do mutrun_sha["$f"]=$(sha256sum "$f"); done`,
		"if (( mutrun_n > 0 )); then cat mutrun.py; fi", "while (( mutrun_n < 8 )); do cat mutrun.py; break; done",
		"mutrun_log+=$(git log --oneline -- mutrun.py)", `mutrun_list+=" $f"`, "mutrun_count[$f]=1",
		`for ((mutrun_i=0; mutrun_i<3; mutrun_i++)); do head -n1 "$mutrun_i.log"; done`, `mutrun_show() { cat "$1"; }; echo`,
		`mutrun_show() { cat "$1"; }; mutrun_show mutrun.py`,
		// Sums and pieces of patterns, which the reader cuts at their parentheses.
		`case $f in a) cat x ;| mutrun.sh) cat "$f";; esac`, "(( total/mutrun_n )) || cat mutrun.py", "(( $total/mutrun_n )) || cat mutrun.py",
		"(( killed/mutrun_total > 0 )) && cat mutrun.py", "if ((ok/mutrun_n)); then cat mutrun.py; fi", "git add tools/@(a|b)/mutrun.py",
		"git log --oneline -- (SnatchArr|Tribunus)/mutrun.py", "wc -l (SnatchArr|Tribunus)/mutrun.py",
		"git add tools/@(a|b)/tests/mutrun.py", "wc -l (SnatchArr|Tribunus)*/mutrun.py", "for f (tools/mutrun.py box.sh) wc -l $f",
		"(( 100*(ok+1)/total/mutrun_n )) || cat mutrun.py", "$EDITOR tools/mutrun.py", "${PAGER:-less} /tmp/evidence/mutrun.py",
		"$(command -v bat) ./mutrun.py", "LC_ALL=C $PAGER ./mutrun.py",
		"bwrap --ro-bind / / --dev /dev --proc /proc --unshare-pid --new-session -- python3 mutrun.py spec.json",
	}
	for i := 0; i < len(allowed); i++ {
		if verdict := p.Command(allowed[i]); verdict.Outcome != Allow {
			t.Errorf("harmless command %q denied: %+v", allowed[i], verdict)
		}
	}
}

// TestMutrunFormsOutsideTheReminder pins the limit that the guide states: the hook does not follow these ways to start the file.
func TestMutrunFormsOutsideTheReminder(t *testing.T) {
	p := hostPIDPolicy(t)
	for _, command := range []string{
		"sh -c 'python3 mutrun.py'", "source mutrun.sh", "python3 < mutrun.py", "python3 -X utf8 mutrun.py", "node mutrun.js", "go run mutrun.go",
		"find . -name 'mutrun*.py' -exec python3 {} \\;", "bwrap --ro-bind / / python3 mutrun.py", "python3 judge-mutants.py", "mutrun spec.json", "mutrun.sh spec.json",
		`"$TMPDIR/mutrun.py" spec.json`,
		"./mutrun.py spec.json",
		"/tmp/evidence/mutrun.sh",
		"scripts/mutrun_judge.py",
		"tools/mutrun_box.sh spec.json",
		"/home/jürgen/mutrun.py spec.json",
		"/home/u/x@v1,2/mutrun@3.py spec.json",
		`"/tmp/my evidence/mutrun.py" spec.json`,
		`timeout 60 "/home/u/Meine Ablage/mutrun.sh"`,
		"~/bin/mutrun spec.json",
		"nohup ./mutrun.py &",
	} {
		if verdict := p.Command(command); verdict.Outcome != Allow {
			t.Errorf("%q is refused now; say so in docs/guides/mutant-runner.md: %+v", command, verdict)
		}
	}
}

// TestMutrunOwnPIDNamespaceAndBoundaries3D proves that a hook in its own PID namespace allows mutrun, that names which only resemble it
// pass and that the namespace link is read strictly.
func TestMutrunOwnPIDNamespaceAndBoundaries3D(t *testing.T) {
	t.Run("positive hook process already in own PID namespace allows mutrun", assertMutrunOwnPIDNamespaceAllows)
	t.Run("boundary base name prefixes and nil policy receiver", assertMutrunNonPrefixAndNilPolicy)
	t.Run("PID namespace link parser 3D", assertOwnPIDNamespaceLinkParser)
}

// TestMutrunDefaultNamespaceCheck: without a function in the policy the hook looks at the system itself. Only Linux has a namespace to be
// in and a box to point to, so every other system lets the call pass.
func TestMutrunDefaultNamespaceCheck(t *testing.T) {
	inside := runtime.GOOS != "linux" || isOwnPIDNamespaceLink(func() (string, error) { return os.Readlink("/proc/self/ns/pid") })
	if got := policy(t).Command("python3 mutrun.py").Outcome == Allow; got != inside {
		t.Errorf("default check on %s allows the call: %v, want %v", runtime.GOOS, got, inside)
	}
}

// assertMutrunOwnPIDNamespaceAllows checks that a hook in its own PID namespace allows direct, Python, uv and shell runs of mutrun.
func assertMutrunOwnPIDNamespaceAllows(t *testing.T) {
	boxed := policy(t).WithOwnPIDNamespace(func() bool { return true })
	for _, cmd := range []string{"./mutrun.py", "python3 mutrun.py", "uv run mutrun.py", "bash mutrun.sh"} {
		if verdict := boxed.Command(cmd); verdict.Outcome != Allow {
			t.Fatalf("boxed hook denied %q: %+v", cmd, verdict)
		}
	}
}

// assertMutrunNonPrefixAndNilPolicy checks that names which only contain or resemble mutrun pass, and that setting the namespace check on a
// nil policy returns nil.
func assertMutrunNonPrefixAndNilPolicy(t *testing.T) {
	p := hostPIDPolicy(t)
	for _, nonPrefix := range []string{"python3 not_mutrun.py", "python3 mymutrun.py", "python3 mutru.py", "ls mutrun/"} {
		if verdict := p.Command(nonPrefix); verdict.Outcome != Allow {
			t.Fatalf("non-prefix command %q denied: %+v", nonPrefix, verdict)
		}
	}
	var nilPolicy *Policy
	if nilPolicy.WithOwnPIDNamespace(func() bool { return true }) != nil {
		t.Fatal("nil Policy.WithOwnPIDNamespace returned non-nil")
	}
}

// assertOwnPIDNamespaceLinkParser checks that a child namespace inode counts as own, and that the host inode, ill-formed links, a read
// error and a nil reader do not.
func assertOwnPIDNamespaceLinkParser(t *testing.T) {
	if !isOwnPIDNamespaceLink(func() (string, error) { return "pid:[4026531840]", nil }) {
		t.Fatal("child PID namespace inode rejected")
	}
	for _, hostOrInvalid := range []string{"pid:[4026531836]", "pid:[0]", "pid:[]", "mnt:[4026531840]", ""} {
		if isOwnPIDNamespaceLink(func() (string, error) { return hostOrInvalid, nil }) {
			t.Fatalf("accepted %q as own PID namespace", hostOrInvalid)
		}
	}
	if isOwnPIDNamespaceLink(func() (string, error) { return "", errors.New("no proc") }) || isOwnPIDNamespaceLink(nil) {
		t.Fatal("accepted readlink failure or nil reader as own PID namespace")
	}
}

// TestMutrunPerClientPreToolHook proves that the pre-tool hook of claude, gemini, codex and agy refuses an unboxed mutrun and allows a
// boxed one.
func TestMutrunPerClientPreToolHook(t *testing.T) {
	root := repository(t, true)
	for _, client := range []string{"claude", "gemini", "codex", "agy"} {
		assertClientMutrunPreToolHook(t, root, client)
	}
}

// assertClientMutrunPreToolHook sends both payloads through the pre-tool hook of one client and checks the answer in the form that client
// reads.
func assertClientMutrunPreToolHook(t *testing.T, root, client string) {
	t.Helper()
	p := hostPIDPolicy(t)
	denyResp := Run(context.Background(), Invocation{
		Client: client, Event: "pre-tool",
		Stdin:  bytes.NewReader(privilegePayload(t, client, root, "python3 mutrun.py spec.json")),
		Getenv: noEnvironment, WorkDir: root, Policy: p,
	})
	denied := denyResp.ExitCode == 2
	if client == "agy" {
		denied = bytes.Contains(denyResp.Stdout, []byte(`"decision":"deny"`))
	}
	if !denied || !bytes.Contains(append(denyResp.Stdout, denyResp.Stderr...), []byte("praetorctl mutant run")) {
		t.Fatalf("%s did not refuse unboxed mutrun.py: %+v", client, denyResp)
	}

	allowResp := Run(context.Background(), Invocation{
		Client: client, Event: "pre-tool",
		Stdin:  bytes.NewReader(privilegePayload(t, client, root, "bwrap --ro-bind / / --unshare-pid --new-session -- python3 mutrun.py spec.json")),
		Getenv: noEnvironment, WorkDir: root, Policy: p,
	})
	allowed := allowResp.ExitCode == 0
	if client == "agy" {
		allowed = allowed && !bytes.Contains(allowResp.Stdout, []byte(`"decision":"deny"`))
	}
	if !allowed {
		t.Fatalf("%s refused boxed mutrun.py: %+v", client, allowResp)
	}
}
