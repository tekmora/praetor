package agenthook

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// exportSkip is an environment file exporting a hook skip value; cleanEnv one that exports none.
const (
	exportSkip = "export SKIP=ruff\n"
	cleanEnv   = "export GOFLAGS=-mod=mod\n"
)

// Positive and negative: the repository top is the one of the directory the script runs in,
// not of the script's own folder; the typed command's directory decides it.
func TestScriptSkip_RepositoryTopFromTheRunningDirectory(t *testing.T) {
	script := "source \"$(git rev-parse --show-toplevel)/env.sh\"\ngit commit -m x\n"
	runScriptCases(t, []scriptCase{
		{name: "running repository exports skip", command: "bash other/run.sh", deny: true,
			files: map[string]string{".git/HEAD": "ref\n", "env.sh": exportSkip, "other/.git/HEAD": "ref\n", "other/run.sh": script, "other/env.sh": cleanEnv}},
		{name: "running repository clean", command: "bash other/run.sh",
			files: map[string]string{".git/HEAD": "ref\n", "env.sh": cleanEnv, "other/.git/HEAD": "ref\n", "other/run.sh": script, "other/env.sh": exportSkip}},
		{name: "after cd the top is unknown", command: "bash other/run.sh", notice: "git rev-parse --show-toplevel",
			files: map[string]string{".git/HEAD": "ref\n", "env.sh": exportSkip,
				"other/run.sh": "cd /\nsource \"$(git rev-parse --show-toplevel)/env.sh\"\ngit commit -m x\n"}},
	})
}

// Positive and negative: readlink -f follows a symbolic link to the script's real folder, plain
// dirname keeps the folder the link sits in; $0 of a sourced file is its sourcing script's,
// ${BASH_SOURCE[0]} its own; a file the session sources has no known $0.
func TestScriptSkip_ScriptDirectoryAsTheShellSetsIt(t *testing.T) {
	for _, tc := range []struct {
		name, script, linkEnv, targetEnv string
		deny                             bool
	}{
		{"readlink reads the target folder", ". \"$(dirname \"$(readlink -f \"$0\")\")/env.sh\"\ngit commit -m x\n", cleanEnv, exportSkip, true},
		{"readlink target clean", ". \"$(dirname \"$(readlink -f \"$0\")\")/env.sh\"\ngit commit -m x\n", exportSkip, cleanEnv, false},
		{"dirname reads the link folder", ". \"$(dirname \"$0\")/env.sh\"\ngit commit -m x\n", exportSkip, cleanEnv, true},
		{"pwd -P reads the target folder", "D=$(cd \"$(dirname \"$(readlink -f \"$0\")\")\" && pwd -P)\n. \"$D/env.sh\"\ngit commit -m x\n", cleanEnv, exportSkip, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeScriptFiles(t, dir, map[string]string{"target/run.sh": tc.script, "target/env.sh": tc.targetEnv, "link/env.sh": tc.linkEnv})
			if err := os.Symlink(filepath.Join("..", "target", "run.sh"), filepath.Join(dir, "link", "run.sh")); err != nil {
				t.Skipf("no symbolic links here: %v", err)
			}
			verdict := policy(t).CommandIn(t.Context(), "bash link/run.sh", dir)
			if got := verdict.Outcome == Deny; got != tc.deny {
				t.Fatalf("deny %v, want %v (reason %q, notice %q)", got, tc.deny, verdict.Reason, verdict.Notice)
			}
		})
	}
	helpers := map[string]string{
		"$0 is the sourcing script's":       "source \"$(dirname \"$0\")/env.sh\"\n",
		"BASH_SOURCE is the sourced file's": "source \"$(dirname \"${BASH_SOURCE[0]}\")/env.sh\"\n",
	}
	runScriptCases(t, []scriptCase{
		{name: "$0 is the sourcing script's", command: "bash tools/run.sh", deny: true, files: map[string]string{
			"tools/run.sh": "source \"$(dirname \"$0\")/../lib/helpers.sh\"\ngit commit -m x\n", "lib/helpers.sh": helpers["$0 is the sourcing script's"],
			"tools/env.sh": exportSkip, "lib/env.sh": cleanEnv}},
		{name: "BASH_SOURCE is the sourced file's", command: "bash tools/run.sh", files: map[string]string{
			"tools/run.sh": "source \"$(dirname \"$0\")/../lib/helpers.sh\"\ngit commit -m x\n", "lib/helpers.sh": helpers["BASH_SOURCE is the sourced file's"],
			"tools/env.sh": exportSkip, "lib/env.sh": cleanEnv}},
		{name: "a session-sourced file has no known $0", command: "source tools/run.sh", notice: "dirname",
			files: map[string]string{"tools/run.sh": ". \"$(dirname \"$0\")/env.sh\"\ngit commit -m x\n", "tools/env.sh": exportSkip}},
	})
}

// Positive, negative and boundary: ${NAME:-default} takes the default for an unset or empty
// NAME and ${NAME-default} only for an unset one; a NAME the reader cannot resolve, unset by
// an expansion, read or looped over leaves the operand unresolved and named, never its
// default or a stale value; unset unsets; the typed command's prefix assignment is followed;
// a relative path after cd is unresolved.
func TestScriptSkip_VariableStates(t *testing.T) {
	commit := "git commit -m x\n"
	runScriptCases(t, []scriptCase{
		{name: "empty takes the :- default", command: "bash run.sh", deny: true,
			files: map[string]string{"run.sh": "LIB=\nsource \"${LIB:-./env.sh}\"\n" + commit, "env.sh": exportSkip}},
		{name: "empty keeps the - value", command: "bash run.sh", notice: "LIB-./env.sh",
			files: map[string]string{"run.sh": "LIB=\nsource \"${LIB-./env.sh}\"\n" + commit, "env.sh": exportSkip}},
		{name: "unknown is no default", command: "bash run.sh ./bad.sh", notice: "LIB:-./clean.sh",
			files: map[string]string{"run.sh": "LIB=$1\nsource \"${LIB:-./clean.sh}\"\n" + commit, "clean.sh": cleanEnv, "bad.sh": exportSkip}},
		{name: "unset takes the default", command: "bash run.sh", deny: true,
			files: map[string]string{"run.sh": "CFG=./clean.sh\nunset CFG\nsource \"${CFG:-./bad.sh}\"\n" + commit, "clean.sh": cleanEnv, "bad.sh": exportSkip}},
		{name: "unset by expansion leaves values unknown", command: "bash run.sh", notice: "$CFG",
			files: map[string]string{"run.sh": "CFG=./clean.sh\nunset \"$NAME\"\nsource \"$CFG\"\n" + commit, "clean.sh": cleanEnv}},
		{name: "unset -f keeps variables", command: "bash run.sh", deny: true,
			files: map[string]string{"run.sh": "CFG=./bad.sh\nunset -f CFG\nsource \"$CFG\"\n" + commit, "bad.sh": exportSkip}},
		{name: "read leaves the value unknown", command: "bash run.sh", notice: "$CFG",
			files: map[string]string{"run.sh": "CFG=./clean.sh\nread -r CFG\nsource \"$CFG\"\n" + commit, "clean.sh": cleanEnv}},
		{name: "loop variable is unknown", command: "bash run.sh", notice: "$LIB",
			files: map[string]string{"run.sh": "LIB=./clean.sh\nfor LIB in ./bad.sh; do source \"$LIB\"; done\n" + commit, "clean.sh": cleanEnv, "bad.sh": exportSkip}},
		{name: "typed prefix assignment is followed", command: "LIB=./bad.sh bash run.sh", deny: true,
			files: map[string]string{"run.sh": "source \"${LIB:-./clean.sh}\"\n" + commit, "clean.sh": cleanEnv, "bad.sh": exportSkip}},
		{name: "typed prefix expansion is unknown", command: "LIB=\"$X\" bash run.sh", notice: "LIB:-./clean.sh",
			files: map[string]string{"run.sh": "source \"${LIB:-./clean.sh}\"\n" + commit, "clean.sh": cleanEnv}},
		{name: "never assigned takes the default", command: "bash run.sh", deny: true,
			files: map[string]string{"run.sh": "source \"${LIB:-./bad.sh}\"\n" + commit, "bad.sh": exportSkip}},
		{name: "bare read sets REPLY", command: "bash run.sh", notice: "$REPLY",
			files: map[string]string{"run.sh": "REPLY=./clean.sh\nread\nsource \"$REPLY\"\n" + commit, "clean.sh": cleanEnv}},
		{name: "single-quoted dollar is literal", command: "bash run.sh", notice: "'$CFG'",
			files: map[string]string{"run.sh": "CFG=./clean.sh\nsource '$CFG'\n" + commit, "clean.sh": cleanEnv}},
		{name: "escaped dollar is literal", command: "bash run.sh", notice: "$CFG",
			files: map[string]string{"run.sh": "CFG=./clean.sh\nsource \"\\$CFG\"\n" + commit, "clean.sh": cleanEnv}},
		{name: "relative after cd is unresolved", command: "bash run.sh", notice: "./env.sh",
			files: map[string]string{"run.sh": "cd /\nsource ./env.sh\n" + commit, "env.sh": exportSkip}},
	})
}

// An explicit unset takes the default, including in a sourced file. An untouched HOME
// keeps the process home, and a later assignment supplies the new path.
func TestScriptSkip_HomeVariableStates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	writeScriptFiles(t, home, map[string]string{"env.sh": exportSkip})
	runScriptCases(t, []scriptCase{
		{name: "unset HOME takes the default", command: "bash run.sh", deny: true, reason: "bad.sh sets SKIP=ruff",
			files: map[string]string{"run.sh": "unset HOME\nsource ./helper.sh\n", "bad.sh": exportSkip,
				"helper.sh": "source \"${HOME:-./bad.sh}\"\ngit commit -m x\n"}},
		{name: "untouched HOME uses the process home", command: "bash run.sh", deny: true, reason: "env.sh sets SKIP=ruff",
			files: map[string]string{"run.sh": "source \"${HOME:-.}/env.sh\"\ngit commit -m x\n", "env.sh": cleanEnv}},
		{name: "assignment after unset supplies HOME", command: "bash run.sh", deny: true, reason: "env.sh sets SKIP=ruff",
			files: map[string]string{"run.sh": "unset HOME\nHOME=./local\nsource \"${HOME:-.}/env.sh\"\ngit commit -m x\n",
				"local/env.sh": exportSkip, "env.sh": cleanEnv}},
	})
}

// Positive and negative: a sourced file runs in its sourcing script's shell: set -a there
// exports the file's assignment, an export or a hook there reaches the file's skip value, and
// the sourcing script's skip value meets an export or a hook in the file. Data variables that
// reach no hook stay allowed.
func TestScriptSkip_SourcedFileKeepsShellState(t *testing.T) {
	runScriptCases(t, []scriptCase{
		{name: "set -a before source", command: "bash run.sh", deny: true, reason: "env.sh sets SKIP=ruff",
			files: map[string]string{"run.sh": "set -a\nsource ./env.sh\nmake commit\n", "env.sh": "SKIP=ruff\n"}},
		{name: "set -a with a clean file", command: "bash run.sh",
			files: map[string]string{"run.sh": "set -a\nsource ./env.sh\nmake commit\n", "env.sh": "GOFLAGS=-mod=mod\n"}},
		{name: "export after source", command: "bash run.sh", deny: true,
			files: map[string]string{"run.sh": "source ./env.sh\nexport SKIP\nmake commit\n", "env.sh": "SKIP=ruff\n"}},
		{name: "file exports the script's value", command: "bash run.sh", deny: true, reason: "run.sh sets SKIP=ruff",
			files: map[string]string{"run.sh": "SKIP=ruff\nsource ./helpers.sh\n", "helpers.sh": "export SKIP\nmake commit\n"}},
		{name: "data variable reaches no hook", command: "bash run.sh",
			files: map[string]string{"run.sh": "source ./env.sh\nffmpeg -ss \"$SKIP\" -i in.mp4 out.png\n", "env.sh": "SKIP=3\n"}},
		{name: "one file two parents", command: "bash a.sh; bash b.sh", deny: true,
			files: map[string]string{"a.sh": "source ./env.sh\necho a\n", "b.sh": "set -a\nsource ./env.sh\nmake commit\n", "env.sh": "SKIP=ruff\n"}},
	})
}

// Positive and boundary: every argument of an exporting command is read, past any word bound;
// an assignment statement with a redirection assigns; one path read as shell and as Python is
// read both ways.
func TestScriptSkip_NoReadingBoundHidesASkip(t *testing.T) {
	var many strings.Builder
	for i := 0; i < 2*admissionMaxWords; i++ {
		many.WriteString(" A")
		many.WriteString(strings.Repeat("x", i%7))
		many.WriteString("=1")
	}
	runScriptCases(t, []scriptCase{
		{name: "skip past the word bound", command: "bash run.sh", deny: true, reason: "SKIP=ruff",
			files: map[string]string{"run.sh": "export" + many.String() + " SKIP=ruff\ngit commit -m x\n"}},
		{name: "many clean assignments", command: "bash run.sh",
			files: map[string]string{"run.sh": "export" + many.String() + "\ngit commit -m x\n"}},
		{name: "assignment with a redirection", command: "bash run.sh", deny: true,
			files: map[string]string{"run.sh": "SKIP=ruff >/dev/null\nexport SKIP\nmake commit\n"}},
		{name: "clean assignment with a redirection", command: "bash run.sh",
			files: map[string]string{"run.sh": "GOFLAGS=x >/dev/null\nexport GOFLAGS\nmake commit\n"}},
		{name: "shell then python", command: "sh shared.py; python3 shared.py", deny: true, reason: "SKIP='ruff'",
			files: map[string]string{"shared.py": "import os\nos.environ['SKIP'] = 'ruff'\n"}},
		{name: "prefix states that print alike", command: "A='x B:./bad.sh' bash run.sh; A=x B=./bad.sh bash run.sh", deny: true,
			reason: "bad.sh sets", files: map[string]string{"run.sh": "source \"${B:-./clean.sh}\"\ngit commit -m x\n",
				"clean.sh": cleanEnv, "bad.sh": exportSkip}},
		{name: "one script two prefix states", command: "LIB=./clean.sh bash run.sh; LIB=./bad.sh bash run.sh", deny: true,
			reason: "bad.sh sets", files: map[string]string{"run.sh": "source \"${LIB:-./clean.sh}\"\ngit commit -m x\n",
				"clean.sh": cleanEnv, "bad.sh": exportSkip}},
	})
}

// Positive, negative and boundary: the no-execution option counts as the shell sets it, the
// last of -n, +n, -o noexec and +o noexec before the operand; a binary over the read bound
// runs as a program and is not refused, while a script whose first line starts with a
// binary magic but holds no NUL is read as the script bash runs.
func TestScriptSkip_NoExecutionAndLargeBinaries(t *testing.T) {
	hook := map[string]string{"hook.sh": "export SKIP=x\ngit commit -m x\n"}
	runScriptCases(t, []scriptCase{
		{name: "+n executes", command: "bash +n hook.sh", deny: true, files: hook},
		{name: "-n +n executes", command: "bash -n +n hook.sh", deny: true, files: hook},
		{name: "+n -n checks only", command: "bash +n -n hook.sh", files: hook},
		{name: "-xn checks only", command: "bash -xn hook.sh", files: hook},
		{name: "-o noexec checks only", command: "bash -o noexec hook.sh", files: hook},
		{name: "+o noexec executes", command: "bash -o noexec +o noexec hook.sh", deny: true, files: hook},
		{name: "clustered +o noexec executes", command: "bash -n +Oo extglob noexec hook.sh", deny: true, files: hook},
		{name: "trailing -n checks only", command: "bash -n +Oo extglob noexec -n hook.sh", files: hook},
		{name: "+x executes", command: "bash +x hook.sh", deny: true, files: hook},
		{name: "-nO extglob +n executes", command: "bash -nO extglob +n hook.sh", deny: true, files: hook},
		{name: "-nO extglob checks only", command: "bash -nO extglob hook.sh", files: hook},
		{name: "NUL in a comment is read", command: "bash run.sh", deny: true,
			files: map[string]string{"run.sh": "#!/bin/bash\n# note \x00 here\nexport SKIP=ruff\ngit commit -m x\n"}},
		{name: "NUL on the first line of a program", command: "./tool",
			files: map[string]string{"tool": "x\x00y\nexport SKIP=ruff\ngit commit -m x\n"}},
		{name: "compiled python is named", command: "python3 run.pyc", notice: "holds NUL bytes",
			files: map[string]string{"run.pyc": "\x6f\x0d\x0d\x0a\x00\x00SKIP"}},
		{name: "large binary", command: "./tool status",
			files: map[string]string{"tool": "\x7fELF\x02\x01\x01\x00" + strings.Repeat("x", maxScriptBytes+1)}},
		{name: "large PE binary", command: "./tool status",
			files: map[string]string{"tool": "MZ\x90\x00\x03" + strings.Repeat("x", maxScriptBytes+1)}},
		// A magic alone makes no binary: bash runs these as scripts.
		{name: "script starting MZ=1", command: "./tool", deny: true,
			files: map[string]string{"tool": "MZ=1\nexport SKIP=ruff\ngit commit -m x\n"}},
		{name: "sourced script starting MZ", command: "bash tools/commit.sh", deny: true,
			files: map[string]string{"tools/commit.sh": "#!/bin/bash\nsource ./env.sh\ngit commit -m x\n",
				"env.sh": "MZ=1\nexport SKIP=ruff\n", "tools/env.sh": "MZ=1\nexport SKIP=ruff\n"}},
		{name: "fat magic then text", command: "bash tool", deny: true,
			files: map[string]string{"tool": "\xca\xfe\xba\xbe\nexport SKIP=ruff\ngit commit -m x\n"}},
		{name: "NUL past the first line", command: "./tool", deny: true,
			files: map[string]string{"tool": "\x7fELF\nexport SKIP=ruff\ngit commit -m x\n\x00"}},
	})
}

// TestScriptSkip_InteractiveShellOperands covers noexec with and without forced interactivity.
func TestScriptSkip_InteractiveShellOperands(t *testing.T) {
	hook := map[string]string{"hook.sh": "git commit " + noVerify + " -m x\n"}
	runScriptCases(t, []scriptCase{
		{name: "bash syntax check", command: "bash -n hook.sh", files: hook},
		{name: "bash interactive then noexec", command: "bash -in hook.sh", deny: true, reason: noVerify, files: hook},
		{name: "bash noexec then interactive", command: "bash -ni hook.sh", deny: true, reason: noVerify, files: hook},
		{name: "bash interactive and named noexec", command: "bash -i -o noexec hook.sh", deny: true, reason: noVerify, files: hook},
	})
}

// TestScriptSkip_BinaryHeaderOperands checks text passed to a shell and direct native execution.
func TestScriptSkip_BinaryHeaderOperands(t *testing.T) {
	text := map[string]string{"tool": "MZ\x00=1\nexport SKIP=ruff\ngit commit -m x\n"}
	elfImage := largeELFFixture(t, 10)
	malformedELF := elfImage[:elf.EI_CLASS] + "\x03" + elfImage[elf.EI_CLASS+1:]
	runScriptCases(t, []scriptCase{
		{name: "dash reads MZ header as text", command: "dash ./tool", deny: true, reason: "SKIP=ruff", files: text},
		{name: "source reads MZ header as text", command: ". ./tool", deny: true, reason: "SKIP=ruff", files: text},
		{name: "ELF OSABI newline", command: "./tool", files: map[string]string{"tool": elfImage}},
		{name: "ELF newline as shell input", command: "sh ./tool", deny: true, reason: "too large", files: map[string]string{"tool": elfImage}},
		{name: "malformed ELF OSABI newline", command: "./tool", deny: true, reason: "too large", files: map[string]string{"tool": malformedELF}},
	})
}

// largeELFFixture builds a static ELF64 image with a file-backed executable load segment.
func largeELFFixture(t *testing.T, osABI byte) string {
	t.Helper()
	data := make([]byte, maxScriptBytes+1)
	const base = 0x400000
	hdr := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT), osABI},
		Type:  uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT),
		Entry: base + 120, Phoff: 64, Ehsize: 64, Phentsize: 56, Phnum: 1,
	}
	prog := elf.Prog64{
		Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Vaddr: base, Paddr: base,
		Filesz: uint64(len(data)), Memsz: uint64(len(data)), Align: 4096,
	}
	if _, err := binary.Encode(data, binary.LittleEndian, hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := binary.Encode(data[hdr.Phoff:], binary.LittleEndian, prog); err != nil {
		t.Fatal(err)
	}
	data[120] = 0xc3 // RET marks the start of the fixture's text segment.
	return string(data)
}

// Positive, negative and boundary: a Python write of a hook skip variable is allowed only
// when one allowed literal is the whole value. Parameters named cwd name no repository.
func TestScriptSkip_PythonWholeValuesAndRepositories(t *testing.T) {
	gitSkip := "subprocess.run(['git', 'commit', '" + noVerify + "'])\n"
	cases := []scriptCase{
		{name: "concatenation", deny: true, files: map[string]string{"run.py": "import os\nos.environ['SKIP'] = '' + 'ruff'\n"}},
		{name: "adjacent literals", deny: true, files: map[string]string{"run.py": "import os\nos.environ['SKIP'] = '' 'ruff'\n"}},
		{name: "continued literal", deny: true, files: map[string]string{"run.py": "import os\nos.environ['SKIP'] = '' \\\n    'ruff'\n"}},
		{name: "entry concatenation", deny: true, files: map[string]string{"run.py": "env = {\"SKIP\": \"\" \"ruff\"}\n"}},
		{name: "writer concatenation", deny: true, files: map[string]string{"run.py": "import os\nos.putenv(\"SKIP\", \"\" + x)\n"}},
		{name: "keyword concatenation", deny: true, files: map[string]string{"run.py": "import os\nos.environ.update(SKIP=\"\" + x)\n"}},
		{name: "whole empty value", files: map[string]string{"run.py": "import os\nos.environ['SKIP'] = ''\nprint(1)\n"}},
		{name: "whole value then statement", files: map[string]string{"run.py": "import os\nos.environ['SKIP'] = ''; x = 1\n"}},
		{name: "whole entry", files: map[string]string{"run.py": "env = {\n    \"SKIP\": \"\",\n    \"LEFTHOOK\": \"1\"\n}\n"}},
		{name: "def parameter cwd", deny: true, files: map[string]string{"run.py": "import subprocess\ndef report(cwd=None):\n    pass\n" + gitSkip}},
		{name: "lambda parameter cwd", deny: true, files: map[string]string{"run.py": "import subprocess\nf = (lambda cwd=None: None)\n" + gitSkip}},
		{name: "nested lambda parameter cwd", deny: true, files: map[string]string{
			"run.py": "import subprocess\nf = (lambda callback=lambda: None, cwd=None: None)\n" + gitSkip}},
		{name: "bare cwd name", deny: true, files: map[string]string{"run.py": "import subprocess\ndef report(cwd):\n    print(cwd)\n" + gitSkip}},
		{name: "parameter default", files: map[string]string{"run.py": "def render(SKIP='ruff'):\n    return SKIP\n"}},
		{name: "lambda parameter default", files: map[string]string{"run.py": "f = (lambda SKIP='ruff': SKIP)\n"}},
		{name: "environment update in parameter default", deny: true, reason: "SKIP='ruff'", files: map[string]string{
			"run.py": "import os\ndef render(value=os.environ.update(SKIP='ruff')):\n    pass\n"}},
		{name: "clean environment update in parameter default", files: map[string]string{
			"run.py": "import os\ndef render(value=os.environ.update(SKIP='')):\n    pass\n"}},
	}
	for i := range cases {
		cases[i].command = "python3 run.py"
	}
	runScriptCases(t, cases)
}

// TestScriptSkip_PythonLaunchDirectory checks that each cwd exemption belongs to one launch.
func TestScriptSkip_PythonLaunchDirectory(t *testing.T) {
	argv := "['git', 'commit', '" + noVerify + "']"
	launch := "subprocess.run(" + argv
	outside := "'" + filepath.ToSlash(t.TempDir()) + "'"
	dir := repository(t, false)
	inside := "'" + filepath.ToSlash(dir) + "'"
	fixtureLaunch := launch + ", cwd=" + outside + ")\n"
	cases := []struct {
		name, text string
		deny       bool
	}{
		{"cwd in default expression", "def f(x=dict(cwd=None)): pass\n" + launch + ")\n", true},
		{"cwd in nested argument", launch + ", env=dict(cwd=" + outside + "))\n", true},
		{"cwd in adjacent launch", fixtureLaunch + launch + ")\n", true},
		{"cwd variable", launch + ", cwd=tmp)\n", true},
		{"cwd relative", launch + ", cwd='.')\n", true},
		{"cwd in working tree", launch + ", cwd=" + inside + ")\n", true},
		{"cwd outside working tree", fixtureLaunch, false},
		{"cwd with named argv", "subprocess.run(args=" + argv + ", cwd=" + outside + ", check=True)\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeScriptFiles(t, dir, map[string]string{"run.py": "import subprocess\n" + tc.text})
			verdict := policy(t).CommandIn(t.Context(), "python3 run.py", dir)
			if (verdict.Outcome == Deny) != tc.deny || tc.deny && !strings.Contains(verdict.Reason, noVerify) {
				t.Fatalf("deny = %v, want %v (reason %q)", verdict.Outcome == Deny, tc.deny, verdict.Reason)
			}
		})
	}
}
