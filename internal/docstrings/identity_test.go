// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/docstrings"
)

// sides holds the files of the common ancestor, the old head, the default branch and the pushed head of one comparison by function.
type sides struct {
	fork, old, main, head map[string]string
}

// snapshot commits files, and nothing else, on top of parents and returns the commit. The message keeps two sides with the same files
// apart: they would be one commit otherwise.
func snapshot(t *testing.T, dir, message string, files map[string]string, parents ...string) string {
	t.Helper()
	runGitCmd(t, dir, "rm", "-rqf", "--ignore-unmatch", ".")
	for rel, body := range files {
		writeTestFile(t, dir, rel, body)
	}
	runGitCmd(t, dir, "add", "-A")
	args := []string{"commit-tree", runGitOut(t, dir, "write-tree"), "-m", message}
	for _, parent := range parents {
		args = append(args, "-p", parent)
	}
	return runGitOut(t, dir, args...)
}

// own returns how many functions of the head of s the check counts, and path and name of each it finds without a docstring.
func (s sides) own(t *testing.T) (int, []string) {
	t.Helper()
	dir := newDocstringTestRepo(t, map[string]string{"keep.txt": "x\n"})
	fork := snapshot(t, dir, "fork", s.fork)
	old := snapshot(t, dir, "old head", s.old, fork)
	merged := snapshot(t, dir, "default branch", s.main, fork)
	head := snapshot(t, dir, "new head", s.head, old, merged)
	rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: dir, BaseRef: old, HeadRef: head,
		LandedMerge: func() docstrings.Landed { return docstrings.Landed{Old: old, Defaults: []string{merged}} }})
	if err != nil || rep.Note != "" {
		t.Fatalf("check: %v, %+v", err, rep)
	}
	var names []string
	for _, fn := range rep.Uncovered {
		names = append(names, fn.Path+" "+fn.Name)
	}
	return rep.Counted, names
}

// goFile renders a Go file of package p.
func goFile(body string) string { return "package p\n\n" + body }

// TestCheck_Landed_CopiesBeyondTheSidesAreOwn: a text is inherited as often as a merge of the old head and the default branch holds it.
func TestCheck_Landed_CopiesBeyondTheSidesAreOwn(t *testing.T) {
	const fn = "func F() {\n\tx()\n}\n"
	one := map[string]string{"a.go": goFile(fn)}
	moved := map[string]string{"b.go": goFile(fn)}
	none := map[string]string{"a.go": goFile("")}
	both := map[string]string{"a.go": goFile(fn), "b.go": goFile(fn)}
	for _, tc := range []struct {
		name string
		sides
		want []string
	}{
		{"a copy of a function that all hold", sides{fork: one, old: one, main: one, head: both}, []string{"b.go F"}},
		{"moved by the default branch", sides{fork: one, old: one, main: moved, head: moved}, nil},
		{"moved by the default branch and copied", sides{fork: one, old: one, main: moved, head: both}, []string{"b.go F"}},
		{"moved by the branch in its own commit", sides{fork: one, old: one, main: one, head: moved}, nil},
		{"the same change on both sides", sides{fork: none, old: one, main: one, head: one}, nil},
		{"the same change on both sides, then copied", sides{fork: none, old: one, main: one, head: both}, []string{"b.go F"}},
		{"each side added it for itself", sides{fork: none, old: one, main: moved, head: both}, nil},
		{"moved by both sides to two files, both copies kept", sides{fork: one,
			old:  map[string]string{"a.go": goFile(""), "b.go": goFile(fn)},
			main: map[string]string{"a.go": goFile(""), "c.go": goFile(fn)},
			head: map[string]string{"a.go": goFile(""), "b.go": goFile(fn), "c.go": goFile(fn)}}, []string{"c.go F"}},
		{"removed by the branch and restored", sides{fork: one, old: none, main: one, head: one}, nil},
		{"removed by the default branch and kept", sides{fork: one, old: one, main: none, head: one}, nil},
		{"removed from another file by each side", sides{fork: both, old: one, main: moved,
			head: map[string]string{"c.go": goFile(fn), "d.go": goFile(fn)}}, []string{"d.go F"}},
		{"new in the merge", sides{fork: none, old: none, main: none, head: one}, []string{"a.go F"}},
		{"renamed by the branch", sides{fork: one, old: one, main: one, head: map[string]string{"a.go": goFile("func G() {\n\tx()\n}\n")}},
			[]string{"a.go G"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if counted, got := tc.own(t); counted != len(tc.want) || !slices.Equal(got, tc.want) {
				t.Errorf("own = %d %q, want %q", counted, got, tc.want)
			}
		})
	}
}

// textCase is one file before and after, and how many functions count as own when only after holds the second text.
type textCase struct {
	name, path, before, after string
	counted                   int
}

// run compares: the old head and the default branch both hold before, so only the text of after can make a function of it own.
func (tc textCase) run(t *testing.T) {
	t.Helper()
	before := map[string]string{tc.path: tc.before}
	if counted, bare := (sides{fork: before, old: before, main: before, head: map[string]string{tc.path: tc.after}}).own(t); counted != tc.counted {
		t.Errorf("own = %d (without a docstring: %q), want %d", counted, bare, tc.counted)
	}
}

// changedText are the pairs in which the text of the function differs: its comment, its signature or its body.
func changedText() []textCase {
	return []textCase{
		{"Python relative indentation", "a.py", "def f():\n    if a:\n        x()\n    y()\n",
			"def f():\n    if a:\n        x()\n        y()\n", 1},
		{"Python decorator over lines", "a.py", "@cache(\n    size=1,\n)\ndef f():\n    x()\n",
			"@cache(\n    size=2,\n)\ndef f():\n    x()\n", 1},
		{"Python comment above a def", "a.py", "# one\ndef f():\n    x()\n", "# two\ndef f():\n    x()\n", 1},
		{"C return type above a brace of its own", "a.c", "static int\nf(int a)\n{\n    return 0;\n}\n",
			"static long\nf(int a)\n{\n    return 0;\n}\n", 1},
		{"C first line of a wrapped list", "a.c", "void f(int a,\n       int b)\n{\n}\n", "void f(long a,\n       int b)\n{\n}\n", 1},
		{"C comment inside a wrapped list", "a.c", "void f(int a,\n       // b\n       int b,\n       int c)\n{\n}\n",
			"void f(long a,\n       // b\n       int b,\n       int c)\n{\n}\n", 1},
		{"C comment removed", "a.c", "/*\n * f.\n */\nvoid f(void)\n{\n}\n", "void f(void)\n{\n}\n", 1},
		{"Rust line between signature and brace", "a.rs", "fn f<T>(a: T)\nwhere\n    T: Copy,\n{\n}\n",
			"fn f<T>(a: u8)\nwhere\n    T: Copy,\n{\n}\n", 1},
		{"Rust attribute", "a.rs", "#[inline]\nfn f() {\n}\n", "#[cold]\nfn f() {\n}\n", 1},
		{"Java annotation", "a.java", "class A {\n    @Get(\"/a\")\n    void f() {\n    }\n}\n",
			"class A {\n    @Get(\"/b\")\n    void f() {\n    }\n}\n", 1},
		{"TypeScript wrapped list", "a.ts", "function f(\n  a: number,\n) {\n}\n", "function f(\n  a: string,\n) {\n}\n", 1},
		{"TypeScript comment above taken-apart props", "a.ts", "class A {\n  /** render. */\n  render({\n    title,\n  }: Props) {\n    x();\n  }\n}\n",
			"class A {\n  render({\n    title,\n  }: Props) {\n    x();\n  }\n}\n", 1},
		{"TypeScript first line above taken-apart props", "a.ts", "function f({\n  title,\n}: Props) {\n  x();\n}\n",
			"export function f({\n  title,\n}: Props) {\n  x();\n}\n", 1},
		{"TypeScript comment above a default parameter", "a.ts", "// init.\nfunction init(\n  opts: Options = {},\n): void {\n  x();\n}\n",
			"function init(\n  opts: Options = {},\n): void {\n  x();\n}\n", 1},
		{"C comment above a list with a blank line", "a.c", "// f.\nvoid f(int a,\n\n       int b)\n{\n}\n", "void f(int a,\n\n       int b)\n{\n}\n", 1},
		{"Kotlin list that closes behind a parameter", "a.kt", "fun f(a: Int,\n  b: Int): Unit {\n}\n",
			"fun f(a: Long,\n  b: Int): Unit {\n}\n", 1},
		{"Kotlin brace of its own", "a.kt", "fun f(a: Int)\n{\n}\n", "fun f(a: Long)\n{\n}\n", 1},
		{"shell header above the brace", "a.sh", "#!/bin/sh\nf()\n{\n\t:\n}\n", "#!/bin/sh\n\nfunction f\n{\n\t:\n}\n", 1},
		{"shell comment above a header of its own", "a.sh", "#!/bin/sh\n\nf()\n{\n\t:\n}\n", "#!/bin/sh\n\n# f\nf()\n{\n\t:\n}\n", 1},
	}
}

// sameText are the pairs in which only the code around the function, its indentation or white space at line ends differ.
func sameText() []textCase {
	return []textCase{
		{"Go declaration without a blank line above", "a.go", goFile("var x = 1\nfunc F() {}\n"), goFile("var x = 2\nfunc F() {}\n"), 0},
		{"Python indented deeper, spaces at line ends", "a.py", "class A:\n    def f(self):\n        x()\n",
			"if a:\n    class A:\n        def f(self):   \n            x()\n", 0},
		{"Python statement above a def", "a.py", "a = 1\ndef f():\n    x()\n", "a = 2\ndef f():\n    x()\n", 0},
		{"C macro above", "a.c", "#define A(x) \\\n    (x)\nvoid f(void)\n{\n}\n", "#define A(x) \\\n    (x + 1)\nvoid f(void)\n{\n}\n", 0},
		{"C statement above", "a.c", "int x = 1;\nvoid f(void)\n{\n}\n", "int x = 2;\nvoid f(void)\n{\n}\n", 0},
		{"C comment apart from a function by a blank line", "a.c", "int x;\n// one\n\nvoid f(void)\n{\n}\n",
			"int x;\n// two\n\nvoid f(void)\n{\n}\n", 0},
		{"TypeScript property above a method", "a.ts", "const o = {\n  a: 1,\n  f() {\n  },\n}\n", "const o = {\n  a: 2,\n  f() {\n  },\n}\n", 0},
		{"shell command above", "a.sh", "#!/bin/sh\nx=1\nf() {\n\t:\n}\n", "#!/bin/sh\nx=2\nf() {\n\t:\n}\n", 0},
		{"CRLF line ends", "a.c", "void f(void)\n{\n}\n", "void f(void)\r\n{\r\n}\r\n", 0},
	}
}

// TestCheck_Landed_TextOfAFunction: a function is compared by its comment, signature and body. Indentation of the block and white space
// at line ends are no part of it, and neither is the code around it.
func TestCheck_Landed_TextOfAFunction(t *testing.T) {
	for _, tc := range slices.Concat(changedText(), sameText(), pythonGroups(), foreignNames(), signatureApart(), signatureRarely(),
		declaredOnOneLine(), renamed(), signatureOutside(), lineAboveRead(), literalAbove()) {
		t.Run(tc.name, tc.run)
	}
}

// edit is the case in which the first old of source becomes replacement.
func edit(name, path, source, old, replacement string, counted int) textCase {
	return textCase{name: name, path: path, before: source, after: strings.Replace(source, old, replacement, 1), counted: counted}
}

// pythonGroups are the pairs in which lines of a bracket group change around a Python function. A group belongs to a function only when
// its first line starts with @, and a bracket in a string or a comment opens and closes none.
func pythonGroups() []textCase {
	const (
		list    = "def check():\n    run([[\"go\", \"run\"],\n         [\"go\", \"verify\"]])\n    def reject(argv):\n        raise argv\n"
		wrapped = "def retry(\n    times,\n):\n    def decorator(fn):\n        return fn\n    return decorator\n"
		bases   = "class Handler(\n    Base,\n):\n    def handle(self):\n        pass\n"
		text    = "def a():\n    log(\"step 1)\")\n    def b():\n        pass\n"
		closing = "x = 1\n@route(\n    \"/a)\",\n)\ndef f():\n    pass\n"
		opening = "@route(\n    \"/a(\",\n)\ndef f():\n    pass\n"
		comment = "@cache(  # 1)\n    size=1,  # (\n)\ndef f():\n    pass\n"
		block   = "@doc(\"\"\"\n)\n\"\"\", 1)\ndef f():\n    pass\n"
		blank   = "@cache(\n    size=1,\n\n    ttl=2,\n)\ndef f():\n    pass\n"
	)
	return []textCase{
		edit("Python list above a nested def", "a.py", list, "verify", "vet", 1),
		edit("Python wrapped signature above a nested def", "a.py", wrapped, "times,", "times,\n    delay,", 1),
		edit("Python base list above a method", "a.py", bases, "Base,", "Base,\n    Mixin,", 0),
		edit("Python bracket in a string above a nested def", "a.py", text, "step", "stage", 1),
		edit("Python closing bracket in a string of a decorator", "a.py", closing, "x = 1", "x = 2", 0),
		edit("Python opening bracket in a string of a decorator", "a.py", opening, "/a(", "/b(", 1),
		edit("Python bracket in a comment of a decorator", "a.py", comment, "size=1", "size=2", 1),
		edit("Python text block in a decorator", "a.py", block, "1)", "2)", 1),
		edit("Python blank line in a decorator", "a.py", blank, "size=1", "size=3", 1),
	}
}

// foreignNames are the pairs in which the scanner names a function after a macro line without a semicolon above it, and a documented
// function takes that place.
func foreignNames() []textCase {
	const (
		macro  = "G_DEFINE_TYPE (Foo, foo, G_TYPE_OBJECT)\n\n"
		init   = "static void\nfoo_init (Foo *self)\n{\n}\n"
		added  = "/* dispose. */\nstatic void\nfoo_dispose (GObject *o)\n{\n}\n\n"
		call   = "register (Foo)\n\n"
		start  = "fun start() {\n}\n"
		second = "/** stop. */\nfun stop() {\n}\n\n"
	)
	return []textCase{
		{"C macro without a semicolon above", "a.c", macro + init, macro + added + init, 1},
		{"C documented function removed below a macro", "a.c", macro + added + init, macro + init, 0},
		{"Kotlin call above", "a.kt", call + start, call + second + start, 1},
	}
}

// signatureApart are the pairs in which the line that names a function stands apart from the brace of its body. That line is part of the
// text, so a change of a parameter or a type on it makes another function; code above it does not.
func signatureApart() []textCase {
	const (
		cBlank     = "void a(void)\n\n{\n\tx();\n}\n"
		cReturn    = "static int\nf(void)\n\n{\n}\n"
		cDirective = "void a(void)\n#ifdef X\n{\n}\n"
		cComment   = "static int\na(int n)\n// why\n\n{\n}\n"
		cMacro     = "G (x)\n\nstatic void\nf(void)\n\n{\n}\n"
		cBelow     = "void g(void)\n{\n\tx();\n}\n\nvoid f(void)\n\n{\n}\n"
		cppInit    = "Foo::Foo(int x)\n\n    : a_(x)\n{\n}\n"
		javaThrows = "class A {\n    void a()\n\n        throws IOException\n    {\n    }\n}\n"
		kotlin     = "fun a(x: Int)\n\n{\n}\n"
		swift      = "func a(x: Int)\n\n{\n}\n"
		rust       = "fn a()\n\n{\n}\n"
		rustWhere  = "fn a<T>(x: T)\n\nwhere\n    T: Copy,\n{\n}\n"
		rustBound  = "fn a<F>(x: F)\n\nwhere F: Fn(u8),\n{\n}\n"
		shell      = "#!/bin/sh\na()\n\n{\n\t:\n}\n"
		keyword    = "#!/bin/sh\nfunction a\n\n{\n\t:\n}\n"
		remarked   = "#!/bin/sh\n\n# one\na()\n# why\n\n{\n\t:\n}\n"
		accessor   = "class A {\n  accessor a = (\n    x: number,\n\n    y: number,\n  ): void => {\n  };\n}\n"
		arrow      = "setup()\nconst a = x => {\n}\n"
		golang     = "package p\n\nfunc\n\na() {\n}\n"
	)
	return []textCase{
		edit("C name above a blank line", "a.c", cBlank, "a(void)", "a(int)", 1),
		edit("C return type above a name above a blank line", "a.c", cReturn, "static int", "static long", 1),
		edit("C name above a directive", "a.c", cDirective, "a(void)", "a(int)", 1),
		edit("C name above a comment and a blank line", "a.c", cComment, "a(int n)", "a(long n)", 1),
		edit("C macro above a signature apart", "a.c", cMacro, "G (x)", "G (y)", 0),
		edit("C function above a signature apart", "a.c", cBelow, "x();", "y();", 1),
		edit("C++ initializer list below a blank line", "a.cpp", cppInit, "int x", "long x", 1),
		edit("Java throws below a blank line", "a.java", javaThrows, "a()", "a(int x)", 1),
		edit("Kotlin name above a blank line", "a.kt", kotlin, "x: Int", "x: Long", 1),
		edit("Swift name above a blank line", "a.swift", swift, "x: Int", "x: Long", 1),
		edit("Rust name above a blank line", "a.rs", rust, "a()", "a(x: u8)", 1),
		edit("Rust where clause below a blank line", "a.rs", rustWhere, "(x: T)", "(x: T, y: u8)", 1),
		edit("Rust bound with a parenthesis below a blank line", "a.rs", rustBound, "(x: F)", "(x: F, y: u8)", 1),
		edit("shell name above a blank line", "a.sh", shell, "a()", "function a", 1),
		edit("shell function word above a blank line", "a.sh", keyword, "function a", "a()", 1),
		edit("shell name above a comment and a blank line", "a.sh", remarked, "a()", "function a", 1),
		edit("shell comment above a name apart from its brace", "a.sh", remarked, "# one", "# two", 1),
		edit("TypeScript name above a list with a blank line", "a.ts", accessor, "x: number", "x: string", 1),
		edit("TypeScript call above an arrow without parentheses", "a.ts", arrow, "setup()", "start()", 0),
		edit("Go name below the func word", "a.go", golang, "a()", "b()", 1),
	}
}

// signatureRarely are the pairs that each rule of the walk up from a brace is for: what takes a declaration on, and where it ends.
func signatureRarely() []textCase {
	const (
		leading    = "Foo::Foo(int x)\n\n    : a_(x)\n\n    , b_(x)\n{\n}\n"
		requires   = "template <class T> void a(T x)\n\nrequires (sizeof(T) > 1)\n{\n}\n"
		both       = "template <class T> void a(T x)\n    requires C<T>\n\n    && (sizeof(T) > 1)\n\n    || (sizeof(T) < 1)\n{\n}\n"
		noexcept   = "void a(int x)\n\nnoexcept(true)\n{\n}\n"
		override   = "class A : B {\n    void a() const\n\n    override\n    {\n    }\n};\n"
		inline     = "class A : B {\n    void a() const\n\n    override { g(); }\n};\n"
		expression = "fun a(x: Int): Int\n\n    = listOf(x).run {\n}\n"
		qualified  = "int y;\n\n::ns::T a(void)\n{\n}\n"
		macro      = "void a(void)\n\n#define N(x) (x)\n{\n}\n"
		carried    = "void a(void)\n\n#define N(x) \\\n    (x)\n{\n}\n"
		shebang    = "#!/bin/sh\nf() {\n\t:\n}\n"
		typed      = "func a()\n\nthrows(Failure)\n{\n}\n"
		worded     = "class Q {\n  a = 1\n\n  where(x: number) {\n  }\n\n  requires(y: number) {\n  }\n}\n"
		generated  = "#define DEF_A \\\n static void a(void) \\\n { \\\n x(); \\\n }\n"
		nested     = "void a(void)\n\n{ if (x) {\n    } }\n"
		members    = "function a(\n  x: {\n    b: string;\n  },\n) {\n}\n"
		unread     = "class A {\n  accessor a = (\n    x: {\n      b: string;\n\n      c: number;\n    },\n  ): void => {\n  };\n}\n"
		branches   = "int x;\n\nvoid f(int a,\n#ifdef X\n       int b)\n#else\n       int c)\n#endif\n{\n}\n"
		split      = "package p\n\nfunc\n\na() {\n}\n"
	)
	grown := "int y;\n\nvoid g(void)\n{\n}\n\n::ns::T a(void)\n{\n}\n"
	return []textCase{
		edit("C++ initializer list with leading commas", "a.cpp", leading, "int x", "long x", 1),
		edit("C++ requires clause below a blank line", "a.cpp", requires, "a(T x)", "a(T *x)", 1),
		edit("C++ requires operators below blank lines", "a.cpp", both, "a(T x)", "a(T *x)", 1),
		edit("C++ noexcept below a blank line", "a.cpp", noexcept, "int x", "long x", 1),
		edit("C++ qualifier below a blank line", "a.cpp", override, "a()", "a(int)", 1),
		edit("C++ qualifier with the body on its line", "a.cpp", inline, "a()", "a(int)", 1),
		edit("Kotlin expression below a blank line", "a.kt", expression, "x: Int", "x: Long", 1),
		edit("C++ qualified return type below a statement", "a.cpp", qualified, "int y;", "int z;", 0),
		{"C++ qualified return type below an added function", "a.cpp", qualified, grown, 1},
		edit("C name above a macro definition", "a.c", macro, "a(void)", "a(int)", 1),
		edit("C name above a macro definition over lines", "a.c", carried, "a(void)", "a(int)", 1),
		edit("shell interpreter line above a function", "a.sh", shebang, "/bin/sh", "/bin/bash", 0),
		edit("Swift typed throws below a blank line", "a.swift", typed, "a()", "a(x: Int)", 1),
		edit("TypeScript methods named like a clause", "a.ts", worded, "a = 1", "a = 2", 0),
		edit("C function that a macro carries", "a.c", generated, "a(void)", "a(int)", 1),
		edit("C name above a brace line that opens a second block", "a.c", nested, "a(void)", "a(int)", 1),
		edit("Go clause above a func word apart from its name", "a.go", split, "package p", "package q", 0),
		edit("TypeScript list with statements of a type inside", "a.ts", members, "b: string", "b: number", 1),
		edit("TypeScript such a list behind a form that no rule reads", "a.ts", unread, "b: string", "b: boolean", 1),
		edit("C statement above a list that two branches close", "a.c", branches, "int x;", "int y;", 0),
	}
}

// TestCheck_Landed_Boundary_BothSidesEditASignature: nothing of the branch is new but the function both sides edited. The function
// nested in it is not charged.
func TestCheck_Landed_Boundary_BothSidesEditASignature(t *testing.T) {
	const retry = "def retry(\n    times,\n    delay,\n):\n    def decorator(fn):\n        return fn\n    return decorator\n"
	file := func(body string) map[string]string { return map[string]string{"a.py": body} }
	ours, theirs := strings.Replace(retry, "times,", "attempts,", 1), strings.Replace(retry, "delay,", "pause,", 1)
	both := strings.Replace(ours, "delay,", "pause,", 1)
	counted, got := sides{fork: file(retry), old: file(ours), main: file(theirs), head: file(both)}.own(t)
	if want := []string{"a.py retry"}; counted != 1 || !slices.Equal(got, want) {
		t.Errorf("own = %d %q, want %q", counted, got, want)
	}
}

// declaredOnOneLine are the pairs in which a line that an annotation or an attribute leads declares something itself. It belongs to
// that declaration, never to the function below. A line of annotations alone belongs to the function.
func declaredOnOneLine() []textCase {
	const (
		java     = "class A {\n    @Override public int a() { return 1; }\n    @Override public int b() { return 1; }\n}\n"
		rust     = "#[inline] fn a() -> u8 { 1 }\n#[inline] fn b() -> u8 { 1 }\n"
		members  = "struct A {\n    [[nodiscard]] int a() { return 1; }\n    [[nodiscard]] int b() { return 1; }\n};\n"
		kotlin   = "class A {\n    @JvmStatic fun a(): Int { return 1 }\n    @JvmStatic fun b(): Int { return 1 }\n}\n"
		declared = "struct A {\n    [[nodiscard]] static int n(int x = 1);\n    [[nodiscard]] static int raw()\n    {\n    }\n};\n"
		field    = "class A {\n    @Column(length = 1) private String name;\n    public String name() {\n    }\n}\n"
		property = "class A {\n  @Input() size = 1\n  ngOnInit() {\n  }\n}\n"
		limit    = "__attribute__((unused)) static int limit = 1;\nstatic void run(void)\n{\n}\n"
		state    = "struct A {\n    @State var size = 1\n    func run() {\n    }\n}\n"
		stacked  = "class A {\n    @Get(\"/a\") @Ann(x = f(2)) // why\n    void a() {\n    }\n}\n"
	)
	return []textCase{
		edit("Java method on one line above another", "A.java", java, "return 1", "return 2", 1),
		edit("Rust function on one line above another", "a.rs", rust, "{ 1 }", "{ 2 }", 1),
		edit("C++ member on one line above another", "a.cpp", members, "return 1", "return 2", 1),
		edit("Kotlin function on one line above another", "a.kt", kotlin, "return 1", "return 2", 1),
		edit("C++ declaration above a definition", "a.hpp", declared, "x = 1", "x = 2", 0),
		edit("Java annotated field above a method", "A.java", field, "length = 1", "length = 2", 0),
		edit("TypeScript decorated property without a semicolon", "a.ts", property, "size = 1", "size = 2", 0),
		edit("C variable with an attribute above a function", "a.c", limit, "limit = 1", "limit = 2", 0),
		edit("Swift property wrapper above a method", "a.swift", state, "size = 1", "size = 2", 0),
		edit("annotations alone on their line", "A.java", stacked, "/a", "/b", 1),
	}
}

// renamed are the pairs in which only the name changes, on a line that the text holds: the usual forms of each language.
func renamed() []textCase {
	name := func(label, path, source string) textCase {
		return edit(label+" renamed", path, source, "alpha", "wipe", 1)
	}
	return []textCase{
		name("Go function", "a.go", goFile("func alpha() {\n}\n")),
		name("Python function", "a.py", "def alpha():\n    pass\n"),
		name("JavaScript function", "a.js", "function alpha() {\n}\n"),
		name("TypeScript method", "a.ts", "class A {\n  alpha(): void {\n  }\n}\n"),
		name("shell function", "a.sh", "#!/bin/sh\nalpha() {\n\t:\n}\n"),
		name("Rust function with a where clause", "a.rs", "fn alpha<T>(x: T)\nwhere\n    T: Copy,\n{\n}\n"),
		name("Kotlin function", "a.kt", "fun alpha(x: Int) {\n}\n"),
		name("Swift function", "a.swift", "func alpha(x: Int) {\n}\n"),
		name("C function with the brace below", "a.c", "static void\nalpha(int a)\n{\n}\n"),
		name("Java method", "a.java", "class A {\n    void alpha() {\n    }\n}\n"),
	}
}

// signatureOutside are the pairs in which the walk takes a line of the signature for its start, so the line that names the function
// stays outside the text and a rename is not seen: the limit the guide states.
func signatureOutside() []textCase {
	const (
		where    = "fn alpha<F, G>(f: F, g: G)\nwhere\n    F: Fn(u8),\n\n    G: Fn(u8),\n{\n    run(1);\n}\n"
		generics = "fn alpha<\n    F: Fn(u8),\n\n    G,\n>(f: F, g: G) {\n    run(1);\n}\n"
		releases = "static void\nalpha(int a)\n#ifdef CONFIG_X\n\t__releases(lock)\n#endif\n{\n\tunlock();\n}\n"
		blank    = "static void alpha(int a)\n\n__releases(lock)\n{\n\tunlock();\n}\n"
		swift    = "func alpha()\n#if X\n    async throws(Failure)\n#endif\n{\n    close()\n}\n"
	)
	return []textCase{
		edit("Rust where clause with a blank line, rename not seen", "a.rs", where, "alpha", "wipe", 0),
		edit("Rust generic list with a blank line, rename not seen", "a.rs", generics, "alpha", "wipe", 0),
		edit("C annotation in a condition before the brace, rename not seen", "a.c", releases, "alpha", "wipe", 0),
		edit("C annotation below a blank line, rename not seen", "a.c", blank, "alpha", "wipe", 0),
		edit("Swift clause in a condition, rename not seen", "a.swift", swift, "alpha", "wipe", 0),
		edit("Python method under another class", "a.py", "class A:\n    def f(self):\n        pass\n", "class A", "class B", 0),
	}
}

// lineAboveRead are the pairs in which a line above the declaration is part of the text: the limit the guide states.
func lineAboveRead() []textCase {
	const (
		macro = "X (a)\nstatic void\nf(void)\n{\n}\n"
		added = "X (a)\nstatic void\ng(void)\n{\n}\n\nstatic void\nf(void)\n{\n}\n"
		block = "val a = make()\n\ninit {\n    a.start()\n}\n"
	)
	return []textCase{
		{"C function added between a macro call and the one below", "a.c", macro, added, 2},
		edit("Kotlin initializer block below a call, the call changed", "a.kt", block, "make()", "load()", 1),
	}
}

// literalAbove are the pairs in which the line above a script function ends on a literal or on the sign that stands in front of one. The
// code view of the scanner holds no literals, so both end on the sign there; only the second goes on into the function.
func literalAbove() []textCase {
	const function = "\nfunction f() {\n  return 2\n}\n"
	var cases []textCase
	for _, ext := range []string{"js", "ts"} {
		for _, line := range []string{
			"const KEY = 'k'", "const KEY = \"k\"", "const KEY = `k`", "const KEY = /k/", "const KEY = a || 'k'", "const KEY = a && 'k'",
			"const KEY = a ? 'x' : 'k'", "const KEY = () => 'k'", "const KEY = 'a=b' // k", "type KEY = 'a' | 'k'", "const KEY = /* why */ 'k'",
			"const KEY = 'k' /* why */", "/* c\n*/ const KEY = 'k'", "const KEY = `x\ny` || 'k'", "const KEY = a ? `x\ny` : 'k'", "const KEY = `x\nk`",
			"const KEY = `x${a}k`", "'k'", "const KEY = " + strings.Repeat("'=' == ", 40) + "'k'",
		} {
			cases = append(cases, edit(ext+" literal above: "+line, "a."+ext, line+function, "k", "other", 0),
				textCase{ext + " line added above: " + line, "a." + ext, function[1:], line + function, 0})
		}
		for _, line := range []string{"const KEY =", "const KEY = // 'k'", "const KEY = a ||", "const KEY = 'a' in b &&", "const KEY = a ? 'x' :", "const KEY = () =>",
			"const KEY = /* 'k' */", "const KEY = `x\ny` ||", "/* 'k'\n*/ const KEY ="} {
			cases = append(cases, edit(ext+" sign above: "+line, "a."+ext, line+function, "KEY", "OTHER", 1))
		}
	}
	for _, ext := range []string{"js", "ts"} {
		for _, key := range []string{"const KEY = 'k'", "const KEY = `k`", "var KEY = a || 'k'"} {
			inside := "const page = `\n  <script>${(() => {\n    " + key + "\n    function f() {\n      return KEY\n    }\n    return f\n  })()}</script>\n`\n"
			cases = append(cases, edit(ext+" literal above, in a substitution: "+key, "a."+ext, inside, "k", "other", 0),
				edit(ext+" sign above, in a substitution: "+key, "a."+ext, strings.Replace(inside, "\n    function f", " ||\n    function f", 1), "KEY", "OTHER", 1))
		}
		// The first limit of the guide: template text does not end a statement.
		cases = append(cases, edit(ext+" template text above a function in a substitution", "a."+ext,
			"const view = {\n  template: `\n    <h1>Title</h1>\n    ${function head() {\n      return 1\n    }}\n  `,\n}\n", "Title", "Other", 1))
	}
	return append(cases, edit("Kotlin literal above", "a.kt", "val key = \"k\"\nfun f() {\n}\n", "\"k", "\"other", 0),
		edit("Swift literal above", "a.swift", "let key = \"k\"\nfunc f() {\n}\n", "\"k", "\"other", 0))
}

// mergedCase is a block that the branch changed and pushed, below or above lines that the default branch changes. The push under check
// is the merge of the two. above and body are the change of the default branch and the one of the branch, each as old and new text.
type mergedCase struct {
	name, path, source string
	above, body        [2]string
}

// run expects no own block for the merge, since the old head holds it as the merge leaves it, and one for a further change.
func (tc mergedCase) run(t *testing.T) {
	t.Helper()
	replace := func(source string, change [2]string) string {
		if !strings.Contains(source, change[0]) {
			t.Fatalf("%q does not hold %q", source, change[0])
		}
		return strings.Replace(source, change[0], change[1], 1)
	}
	file := func(source string) map[string]string { return map[string]string{tc.path: source} }
	pushed, merged := replace(tc.source, tc.body), replace(replace(tc.source, tc.body), tc.above)
	history := sides{fork: file(tc.source), old: file(pushed), main: file(replace(tc.source, tc.above)), head: file(merged)}
	if counted, got := history.own(t); counted != 0 {
		t.Errorf("merge only: own = %d %q, want none", counted, got)
	}
	history.head = file(replace(merged, [2]string{tc.body[1], tc.body[1] + " again();"}))
	if counted, got := history.own(t); counted != 1 {
		t.Errorf("control, changed after the merge: own = %d %q, want 1", counted, got)
	}
}

// TestCheck_Landed_Negative_NameFromALineAbove: the scanner names some blocks after a call, a property or a macro further up. A change
// of that line by the default branch charges nothing, since no name is compared.
func TestCheck_Landed_Negative_NameFromALineAbove(t *testing.T) {
	const (
		property = "class Repo {\n    private val items = makeItems()\n\n    fun reload() {\n        items.clear()\n    }\n}\n"
		swift    = "struct Repo {\n    private let items = makeItems()\n\n    func reload() {\n        items.clear()\n    }\n}\n"
		local    = "fun Activity.lock() {\n    val size = compute()\n    if (check(size)) {\n        apply(size)\n    }\n}\n"
		setter   = "class E {\n    var a: A {\n        get {\n            return A(m: o)\n        }\n" +
			"        set {\n            o.a = v.o\n        }\n    }\n}\n"
		macro = "#define LOG(x) \\\n    printk(x)\n\nstatic void\nflush(struct dev *d)\n{\n\tdrop(d);\n}\n"
		qt    = "class A {\n    Q_PROPERTY(int size READ size)\npublic:\n    int size() const {\n        return 1;\n    }\n};\n"
	)
	for _, tc := range []mergedCase{
		{"Kotlin property above", "a.kt", property, [2]string{"makeItems", "loadItems"}, [2]string{"items.clear()", "items.trim()"}},
		{"Swift property above", "a.swift", swift, [2]string{"makeItems", "loadItems"}, [2]string{"items.clear()", "items.trim()"}},
		{"Kotlin local added in an extension", "a.kt", local, [2]string{"    if (check", "    val margin = 2\n    if (check"},
			[2]string{"apply(size)", "applyAll(size)"}},
		{"Swift setter below a call in the getter", "a.swift", setter, [2]string{"A(m", "B(m"}, [2]string{"v.o", "v.p"}},
		{"C body of a macro above", "a.c", macro, [2]string{"printk(x)", "pr_info(x)"}, [2]string{"drop(d);", "drop_all(d);"}},
		{"C++ property macro added above", "a.cpp", qt, [2]string{"    Q_PROPERTY", "    Q_ENUM(Mode)\n    Q_PROPERTY"},
			[2]string{"return 1;", "return 2;"}},
	} {
		t.Run(tc.name, tc.run)
	}
}

// TestCheck_Landed_Boundary_SeenOnlyBelowALine pins the limit the guide states: the scanner finds some functions only below a line
// that reads like a header, such as a Kotlin fun behind an annotation with an argument. Where the default branch brings that line, a
// function the branch had changed counts, although the merge did not change it.
func TestCheck_Landed_Boundary_SeenOnlyBelowALine(t *testing.T) {
	const bare = "class Repo {\n    @Deprecated(\"x\") fun reload() {\n        items.clear()\n    }\n}\n"
	below := func(source string) string {
		return strings.Replace(source, "class Repo {\n", "class Repo {\n    private val items = makeItems()\n\n", 1)
	}
	pushed := strings.Replace(bare, "items.clear()", "items.trim()", 1)
	file := func(source string) map[string]string { return map[string]string{"a.kt": source} }
	counted, got := sides{fork: file(bare), old: file(pushed), main: file(below(bare)), head: file(below(pushed))}.own(t)
	if want := []string{"a.kt makeItems"}; counted != 1 || !slices.Equal(got, want) {
		t.Errorf("own = %d %q, want %q", counted, got, want)
	}
}

// TestCheck_Landed_Boundary_CutTextsAreCopies pins the limit the guide states: where the walk stops short of the naming line, two
// functions that differ only above that point are copies of one text. The head keeps both renames of one function and one counts.
func TestCheck_Landed_Boundary_CutTextsAreCopies(t *testing.T) {
	fn := func(name string) string {
		return "static void\n" + name + "(int a)\n#ifdef CONFIG_X\n\t__releases(lock)\n#endif\n{\n\tunlock();\n}\n"
	}
	file := func(body string) map[string]string { return map[string]string{"a.c": body} }
	history := sides{fork: file(fn("alpha")), old: file(fn("beta")), main: file(fn("alpha")), head: file(fn("beta") + fn("alpha"))}
	if counted, got := history.own(t); counted != 1 {
		t.Errorf("own = %d %q, want 1", counted, got)
	}
}

// TestCheck_Landed_Negative_BasesNotRead: a shallow clone answers that two commits have no merge base when the history that holds it is
// cut off, and git may fail to walk a damaged one. Neither is a range without a common commit: the check says why and counts the
// changed lines.
func TestCheck_Landed_Negative_BasesNotRead(t *testing.T) {
	held := map[string]string{"a.go": goFile("func F() {\n}\n")}
	grown := map[string]string{"a.go": goFile("func F() {\n}\n\nfunc G() {\n}\n")}
	for _, tc := range []struct {
		name, note string
		damage     func(dir, between, old, merged string)
	}{
		{"shallow clone", "in a shallow clone", func(dir, _, old, merged string) {
			writeTestFile(t, dir, ".git/shallow", old+"\n"+merged+"\n")
		}},
		{"commit of the history missing", "merge bases of", func(dir, between, _, _ string) {
			if err := os.Remove(filepath.Join(dir, ".git", "objects", between[:2], between[2:])); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		dir := newDocstringTestRepo(t, map[string]string{"keep.txt": "x\n"})
		fork := snapshot(t, dir, "fork", held)
		between := snapshot(t, dir, "between", held, fork)
		old := snapshot(t, dir, "old head", held, between)
		merged := snapshot(t, dir, "default branch", held, fork)
		head := snapshot(t, dir, "new head", grown, old, merged)
		tc.damage(dir, between, old, merged)
		rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: dir, BaseRef: old, HeadRef: head,
			LandedMerge: func() docstrings.Landed { return docstrings.Landed{Old: old, Defaults: []string{merged}} }})
		if err != nil || rep.Counted != 1 || !strings.Contains(rep.Note, tc.note) {
			t.Errorf("%s: %v, %+v, want the changed lines and a note with %q", tc.name, err, rep, tc.note)
		}
	}
}

// TestCheck_Landed_Boundary_BasesOfTheOldHead: the old head and the default branch may have no common commit, and after crossed merges
// more of them than are compared. Without one every copy of each side counts; past the bound the check says so and counts changed lines.
func TestCheck_Landed_Boundary_BasesOfTheOldHead(t *testing.T) {
	file := func(name string) map[string]string {
		return map[string]string{name + ".go": goFile("func F" + name + "() {}\n")}
	}
	for _, tc := range []struct {
		shared int
		note   string
	}{{0, ""}, {16, ""}, {17, "17 merge bases"}} {
		dir := newDocstringTestRepo(t, map[string]string{"keep.txt": "x\n"})
		fork := snapshot(t, dir, "fork", file("a"))
		var early []string
		for i := range tc.shared {
			early = append(early, snapshot(t, dir, fmt.Sprintf("early %d", i), file("a"), fork))
		}
		old := snapshot(t, dir, "old head", file("a"), early...)
		merged := snapshot(t, dir, "default branch", file("a"), early...)
		if tc.shared == 0 {
			merged = snapshot(t, dir, "default branch", file("a"), fork)
			old = snapshot(t, dir, "old head", file("a"))
		}
		head := snapshot(t, dir, "new head", file("b"), old, merged)
		rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: dir, BaseRef: old, HeadRef: head,
			LandedMerge: func() docstrings.Landed { return docstrings.Landed{Old: old, Defaults: []string{merged}} }})
		if err != nil || rep.Counted != 1 || tc.note == "" && rep.Note != "" || !strings.Contains(rep.Note, tc.note) {
			t.Errorf("%d shared commits: %v, %+v, want one function and the note %q", tc.shared, err, rep, tc.note)
		}
	}
}

// TestCheck_Landed_Boundary_TwoBasesOfTheOldHead: the old head and the default branch merged each other's earlier commit, so they have
// two merge bases, of which one holds the function. A base that holds it says that both sides have the same copy, so a second one is own,
// whichever base git names first.
func TestCheck_Landed_Boundary_TwoBasesOfTheOldHead(t *testing.T) {
	const fn = "func F() {\n\tx()\n}\n"
	with := map[string]string{"p.go": goFile(fn)}
	without := map[string]string{"k.go": goFile("")}
	for _, onDefault := range []bool{true, false} {
		early := map[bool]map[string]string{true: with, false: without}
		dir := newDocstringTestRepo(t, map[string]string{"keep.txt": "x\n"})
		fork := snapshot(t, dir, "fork", without)
		first := snapshot(t, dir, "early default", early[onDefault], fork)
		second := snapshot(t, dir, "early topic", early[!onDefault], fork)
		old := snapshot(t, dir, "old head", with, second, first)
		crossed := snapshot(t, dir, "default merged topic", with, first, second)
		merged := snapshot(t, dir, "default moves F", map[string]string{"q.go": goFile(fn)}, crossed)
		head := snapshot(t, dir, "new head", map[string]string{"q.go": goFile(fn), "r.go": goFile(fn)}, old, merged)
		if bases := strings.Fields(runGitOut(t, dir, "merge-base", "--all", old, merged)); len(bases) != 2 {
			t.Fatalf("merge bases of the old head and the default branch: %q, want two", bases)
		}
		rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: dir, BaseRef: old, HeadRef: head,
			LandedMerge: func() docstrings.Landed { return docstrings.Landed{Old: old, Defaults: []string{merged}} }})
		if err != nil || rep.Note != "" || rep.Counted != 1 || len(rep.Uncovered) != 1 || rep.Uncovered[0].Path != "r.go" {
			t.Errorf("function on the early default commit %v: %v, %+v, want r.go F alone", onDefault, err, rep)
		}
	}
}

// TestCheck_Landed_CommentIsPartOfAFunction: the same body under another owner is own when a comment stands above it in the old head and
// the default branch, and none in the new head.
func TestCheck_Landed_CommentIsPartOfAFunction(t *testing.T) {
	documented := "impl F1 {\n    /// close is documented.\n    fn close(&self) {\n        x();\n    }\n}\n"
	bare := "impl H1 {\n    fn close(&self) {\n        x();\n    }\n}\n"
	before := map[string]string{"a.rs": documented}
	counted, got := sides{fork: before, old: before, main: before, head: map[string]string{"a.rs": bare}}.own(t)
	if want := []string{"a.rs close"}; counted != 1 || !slices.Equal(got, want) {
		t.Errorf("own = %d %q, want %q", counted, got, want)
	}
	const render = "  render({\n    title,\n  }: Props) {\n    x();\n  }\n}\n"
	page := "class X {\n  /** render draws the page. */\n" + render
	before = map[string]string{"a.ts": page}
	counted, got = sides{fork: before, old: before, main: before, head: map[string]string{"a.ts": "class Y {\n" + render + page}}.own(t)
	if want := []string{"a.ts render"}; counted != 1 || !slices.Equal(got, want) {
		t.Errorf("behind taken-apart props: own = %d %q, want %q", counted, got, want)
	}
}

// TestCheck_Landed_Negative_UnreadableFunctions: a side whose file cannot be parsed is named, and never read as a side without functions: that
// would charge the branch with every function of the file.
func TestCheck_Landed_Negative_UnreadableFunctions(t *testing.T) {
	good := map[string]string{"a.go": goFile("func F() {\n\tx()\n}\n")}
	dir := newDocstringTestRepo(t, map[string]string{"keep.txt": "x\n"})
	fork := snapshot(t, dir, "fork", good)
	old := snapshot(t, dir, "old head", map[string]string{"a.go": goFile("func F( {\n")}, fork)
	merged := snapshot(t, dir, "default branch", good, fork)
	head := snapshot(t, dir, "new head", good, old, merged)
	rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: dir, BaseRef: old, HeadRef: head,
		LandedMerge: func() docstrings.Landed { return docstrings.Landed{Old: old, Defaults: []string{merged}} }})
	if err != nil || !strings.Contains(rep.Note, "a.go") {
		t.Errorf("check: %v, %+v, want a note that names a.go", err, rep)
	}
}
