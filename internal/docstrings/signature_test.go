// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// coveredIn counts the functions the scanners find in source and those with a comment.
func coveredIn(t *testing.T, file, source string) (covered, counted int) {
	t.Helper()
	functions, err := hiss.ExtractFileFunctions(file, []byte(source))
	if err != nil {
		t.Fatal(err)
	}
	src := NewSource(file, []byte(source))
	for _, fn := range functions {
		if src.HasDocstring(fn) {
			covered++
		}
	}
	return covered, len(functions)
}

// signatureLanguage holds, for one language, declarations whose parameter list wraps, and lines that end or hold another
// declaration. The %s in wrap stands for the source, for members of a class.
type signatureLanguage struct {
	file, comment, wrap string
	headers, foreign    []string
}

var signatureLanguages = []signatureLanguage{
	{
		file: "a.c", comment: "/* d */", wrap: "%s",
		headers: []string{
			"static int wrapped(int alpha, int beta,\n                   int gamma)\n{\n}",
			"int bar(int a,\n        int (*cb)(int)) {\n}",
			"__attribute__((unused)) static int bar(int a,\n    int b) {\n}",
		},
		foreign: []string{
			"int x = f(1);", "typedef int (*cb)(int);", "#define A(x) (x)", "static int y[] = { 1 };", "int decl(int a);", "enum e { A };",
			"__attribute__((unused)) static int counter;",
		},
	},
	{
		file: "a.cpp", comment: "// d", wrap: "%s",
		headers: []string{
			"[[nodiscard]] Status run(int a,\n    Options o = {}) {\n}",
			"void ns::Foo::bar(int a,\n    int b) const noexcept\n{\n}",
			"template <typename T> T half(T v,\n    int w) {\n}",
			"Foo::~Foo(\n) {\n}",
			"auto f(int a,\n    int b) -> int {\n}",
		},
		foreign: []string{
			"int x = f(1);", "using A = B<int>;", "template class V<int>;", "static_assert(sizeof(int) == 4);", "public:", "#include <x>",
			"extern int f(int);", "[[nodiscard]] virtual int g(int a) = 0;", "[[maybe_unused]] static int n;",
		},
	},
	{
		file: "A.java", comment: "/** d */", wrap: "class A {\n%s\n}",
		headers: []string{
			"void run(int a,\n  int b) {\n}",
			"public <T> Map<String, T> run(@Nullable int a,\n  int b) throws IOException {\n}",
			"protected A(int a,\n  int b) {\n}",
			"@Override\npublic void run(int a,\n  int b) {\n}",
		},
		foreign: []string{"private final int x = f(1);", "abstract void g(int a);", "List<String> z = new ArrayList<>();", "enum E { A }"},
	},
	{
		file: "a.kt", comment: "// d", wrap: "%s",
		headers: []string{
			"fun a(\n  x: Int,\n) {\n}",
			"suspend fun a(\n  x: Int = f(1),\n): List<Int> {\n}",
			"@Composable fun Card(\n  onClick: () -> Unit = {},\n) {\n}",
			"constructor(\n  a: Int\n) : this(a, 0) {\n}",
		},
		foreign: []string{"val size = compute(1)", "typealias A = (Int) -> Unit", "var x: Int = 0", "import a.b", "abstract fun g(a: Int)"},
	},
	{
		file: "a.swift", comment: "// d", wrap: "%s",
		headers: []string{
			"func a(\n  _ b: Int\n) {\n}",
			"public func a(\n  b: Int = f(1)\n) async throws -> Int {\n}",
		},
		foreign: []string{"let x = f(1)", "var y: Int", "import Foo", "typealias A = (Int) -> Void", "case a(Int)", "func g(a: Int)"},
	},
	{
		file: "a.ts", comment: "// d", wrap: "%s",
		headers: []string{
			"function a(\n  b: number,\n) {\n}",
			"export async function a(\n  b: number,\n): Promise<void> {\n}",
			"export function route(\n  a: number,\n  b = f(1),\n) {\n}",
			"export const a = async (\n  b: number,\n) => {\n}",
		},
		foreign: []string{"register(foo)", "const x = f(1)", "type A = (a: number) => void", "import x from 'y'", "export { a }", "let y", "foo.bar(1)\n  .baz(2)"},
	},
	{
		file: "a.js", comment: "// d", wrap: "export default {\n%s,\n}",
		headers: []string{"handler: async (\n    req,\n  ) => {\n  }", "load(\n    a,\n  ) {\n  }", "async load(\n    a,\n  ) {\n  }"},
		foreign: []string{"name: 'Foo',", "path: '/users',", "items: [1, 2],", "kind: flag ? 'a' : 'b',"},
	},
	{
		file: "a.rs", comment: "/// d", wrap: "%s",
		headers: []string{
			"fn a(\n  b: u8,\n) {\n}",
			"#[inline]\npub(crate) fn a(\n  b: u8,\n) -> Result<u8, E> {\n}",
			"pub async unsafe fn a<T: Into<u8>>(\n  b: [u8; 2],\n) {\n}",
			"fn a(\n) -> impl Iterator<Item = u8> {\n}",
		},
		foreign: []string{"my_macro!(a, b);", "use a::b;", "const X: usize = f(1);", "type A = fn(u8) -> u8;", "struct S(u8);", "static Y: [u8; 2] = [1, 2];"},
	},
}

// TestSignature_EveryHeaderAgainstEveryForeignLine: a comment above a wrapped parameter list counts, and a comment above anything
// else never reaches the function below it.
func TestSignature_EveryHeaderAgainstEveryForeignLine(t *testing.T) {
	check := func(language signatureLanguage, source string, want int) {
		t.Helper()
		source = strings.Replace(language.wrap, "%s", source, 1) + "\n"
		if covered, counted := coveredIn(t, language.file, source); covered != want || counted != 1 {
			t.Errorf("%s: %d of %d covered, want %d of 1:\n%s", language.file, covered, counted, want, source)
		}
	}
	for _, language := range signatureLanguages {
		for _, header := range language.headers {
			check(language, language.comment+"\n"+header, 1)
			check(language, header, 0)
			check(language, language.comment+"\n\n"+header, 0)
			for _, foreign := range language.foreign {
				want := 0
				if isAttributeOrDecorator(foreign) && isAttributeOrDecorator(header) {
					want = 1 // hasCommentAbove passes over every line that begins with an attribute, whatever else the line holds
				}
				check(language, language.comment+"\n"+foreign+"\n"+header, want)
				check(language, foreign+"\n"+language.comment+"\n"+header, 1)
			}
		}
	}
}

// TestSignature_CommentOfAnotherDeclaration gives no credit for the comment above a line that ends before the function starts, whatever the first
// word of the next line is. Each form was credited by one of the attempts to list the lines that go on with a declaration (#1872).
func TestSignature_CommentOfAnotherDeclaration(t *testing.T) {
	for _, tc := range []struct{ file, above, below string }{
		{"a.kt", "abstract fun load(id: Int): Item", "override fun toString(): String {\n}"},
		{"a.kt", "fun name() = x(1)", "final override fun toString(): String {\n}"},
		{"a.kt", "data class Key(val id: Int)", "override fun toString(\n  a: Int\n): String {\n}"},
		{"a.kt", "private val log = logger(1)", "init {\n}"},
		{"a.kt", "val query = sql(\"\"\"\n  SELECT (*\n\"\"\")", "init {\n}"},
		{"a.kt", "val query = sql(\"\"\"\n  SELECT (*\n\"\"\")", "fun open() {\n}"},
		{"a.kt", "register(Foo)", "object Baz : Qux() {\n}"},
		{"a.kt", "val button = Button(\n  1) {", "}"},
		{"a.kt", "val button by lazy(\n  MODE) {", "}"},
		{"a.swift", "private let table = UITableView()", "override func viewDidLoad() {\n}"},
		{"a.swift", "let shared = Manager()", "final class Store {\n}"},
		{"a.swift", "register(foo)", "override init?(a: Int) {\n}"},
		{"a.swift", "let view = make(\n  1) {", "}"},
		{"a.cpp", "REGISTER_PLUGIN(Foo)", "const std::string& Foo::name() const {\n}"},
		{"a.cpp", "REGISTER_PLUGIN(Foo)", "::std::string Foo::name() {\n}"},
		{"a.cpp", "MODULE_NOTE(\"x\")", "const struct ops o = {\n};"},
		{"a.cpp", "DISALLOW_COPY(Foo)", "namespace bar {\n}"},
		{"a.cpp", "auto f = make([](int a,\n  int b) {", "});"},
		{"a.c", "DEFINE_FOO(foo)", "const char *f(void)\n{\n}"},
		{"a.c", "DEFINE_FOO(foo,\n  bar)", "volatile int *reg(void)\n{\n}"},
		{"A.java", "private final Foo x = new Foo(\n  1) {", "};"},
		{"a.ts", "const x = useMemo(", "(a: number,\n  b: number) => {\n}, [])"},
	} {
		source := "// d\n" + tc.above + "\n" + tc.below + "\n"
		if covered, _ := coveredIn(t, tc.file, source); covered != 0 {
			t.Errorf("%s: %d covered, want none:\n%s", tc.file, covered, source)
		}
	}
}

// TestSignature_NeverLosesCredit keeps what the line above the body gives, whatever stands there or above it: a wrapped list can only add credit.
func TestSignature_NeverLosesCredit(t *testing.T) {
	for _, tc := range []struct{ file, source string }{
		{"a.cpp", "struct K {\n  // d\n  [[intel::reqd_sub_group_size(16)]] __attribute__((flatten)) void\n  operator()(sycl::nd_item<1> it) const {\n  }\n};\n"},
		{"a.c", "G_DEFINE_TYPE (Foo, foo, G_TYPE_OBJECT)\n/** Doc. */\n__attribute__((constructor)) static void bar(void)\n{\n}\n"},
		{"a.c", "DEFINE(\n  a,\n// d\nint bar(void) {\n}\n"},
		{"a.c", "#define FIELD_LIST a, b,\n\n// d\nvoid run()\n{\n}\n"},
		{"a.swift", "// d\n@objc dynamic\nfunc a() {\n}\n"},
		{"a.kt", "// d\n@Composable internal actual\nfun a() {\n}\n"},
		{"a.rs", "/// d\n#[no_mangle] pub extern \"C\"\nfn a() {\n}\n"},
		{"A.java", "class A {\n/** d */\n@Override public @Nullable\nString a() {\n}\n}\n"},
	} {
		if covered, counted := coveredIn(t, tc.file, tc.source); covered != 1 || counted != 1 {
			t.Errorf("%s: %d of %d covered:\n%s", tc.file, covered, counted, tc.source)
		}
	}
}

// TestSignature_CommentInside gives no credit for a comment inside a parameter list that is not directly above the body.
func TestSignature_CommentInside(t *testing.T) {
	for _, tc := range []struct{ file, source string }{
		{"a.c", "int bar(int a,\n        // the second\n        int b,\n        int c)\n{\n}\n"},
		{"a.rs", "fn f(\n    // The key.\n    k: K,\n    v: V,\n) {\n}\n"},
	} {
		if covered, counted := coveredIn(t, tc.file, tc.source); covered != 0 || counted != 1 {
			t.Errorf("%s: %d of %d covered:\n%s", tc.file, covered, counted, tc.source)
		}
	}
}

// TestSignatureStart_Bounds stops at the line bound and outside the file, and reads no line twice.
func TestSignatureStart_Bounds(t *testing.T) {
	long := func(lines int) []string {
		code := []string{"void f("}
		for range lines {
			code = append(code, "a,")
		}
		return append(code, "b) {")
	}
	for _, tc := range []struct {
		name        string
		language    string
		code        []string
		start, want int
	}{
		{"the last line within the bound", "c", long(maxWrappedLines - 1), maxWrappedLines + 1, 1},
		{"one line more", "c", long(maxWrappedLines), maxWrappedLines + 2, 0},
		{"no lines", "c", nil, 1, 0},
		{"above the file", "c", long(1), 0, 0},
		{"below the file", "c", long(1), 4, 0},
		{"the first line", "c", []string{"void f() {"}, 1, 0},
		{"a list on one line", "c", []string{"int x;", "void f() {"}, 2, 0},
		{"a brace that nothing opens", "c", []string{"{", "b) {"}, 2, 0},
		{"a language without parentheses", "python", long(1), 3, 0},
		{"a brace on its own line", "c", []string{"void f(", "b)", "{"}, 3, 1},
		{"a statement behind the list", "c", []string{"void f(", "b); struct s {"}, 2, 0},
		{"a default value with braces", "kotlin", []string{"fun f(", "b: () -> Unit = {}) {"}, 2, 1},
		{"a call in the last default value", "kotlin", []string{"fun f(", "b: Int = g(", "1)) {"}, 3, 1},
		{"a name alone in C", "cpp", []string{"b_(", "1)", "{"}, 3, 0},
		{"a constructor outside its class", "cpp", []string{"ns::A::A(", "1)", "{"}, 3, 1},
		{"a name of another class", "cpp", []string{"ns::A::B(", "1)", "{"}, 3, 0},
		{"a statement in a script", "javascript", []string{"while (", "a) {"}, 2, 0},
		{"a call and no function", "kotlin", []string{"g(", "1) {"}, 2, 0},
	} {
		if got := signatureStart(tc.language, tc.code, tc.start); got != tc.want {
			t.Errorf("%s: line %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestSource_GoAndLiterals: a Go function starts at its func keyword already, and parentheses in literals and comments are no
// part of a declaration. A comment behind a literal in a ${...} documents the function below it.
func TestSource_GoAndLiterals(t *testing.T) {
	for _, tc := range []struct {
		file, source string
		want         int
	}{
		{"a.go", "package a\n\n// d\nfunc A(\n\ta int,\n) {\n}\n", 1},
		{"a.go", "package a\n\n// d\nvar x = f(1)\nfunc A(\n\ta int,\n) {\n}\n", 0},
		{"a.c", "/* d */\nint bar(const char *a, /* ) */\n        char b)\n{\n}\n", 1},
		{"a.kt", "// d\nfun a(\n  x: String = \")(\",\n) {\n}\n", 1},
		{"a.ts", "const p = `${(() => {\n  const K = 'k'\n  // d\n  function f(\n    a,\n  ) {\n  }\n})()}`\n", 1},
	} {
		if covered, counted := coveredIn(t, tc.file, tc.source); covered != tc.want || counted != 1 {
			t.Errorf("%s: %d of %d covered, want %d:\n%s", tc.file, covered, counted, tc.want, tc.source)
		}
	}
}

// TestSignature_AttributeLines: above a wrapped list only lines that hold attributes and nothing else are passed over. One that declares something
// itself, with or without a sign at its end, has the comment for itself.
func TestSignature_AttributeLines(t *testing.T) {
	for _, tc := range []struct {
		file, line, function string
		want                 int
	}{
		{"a.kt", "@Test", "fun a(\n  b: Int,\n) {\n}", 1},
		{"a.kt", "@Deprecated(\"a (b\", ReplaceWith(\"c()\")) @Test", "fun a(\n  b: Int,\n) {\n}", 1},
		{"a.kt", "@Serializable object Empty", "fun load(\n  id: Int,\n) {\n}", 0},
		{"a.kt", "@Stable interface Marker", "fun load(\n  id: Int,\n) {\n}", 0},
		{"a.kt", "@Target(AnnotationTarget.CLASS) annotation class NoArg", "fun load(\n  id: Int,\n) {\n}", 0},
		{"a.kt", "@Inject lateinit var a: Foo", "fun a(\n  b: Int,\n) {\n}", 0},
		{"a.swift", "@State private var a = 0", "func a(\n  b: Int\n) {\n}", 0},
		{"a.ts", "@Input() name", "function load(\n  a: string,\n) {\n}", 0},
		{"a.ts", "@HostListener('window:resize', ['$event'])", "function load(\n  a: string,\n) {\n}", 1},
		{"A.java", "@Inject private Foo a;", "void a(int b,\n  int c) {\n}", 0},
		{"a.rs", "#[derive(Debug)] struct A(u8);", "fn a(\n  b: u8,\n) {\n}", 0},
		{"a.rs", "#[cfg(all(test, not(foo)))]", "fn a(\n  b: u8,\n) {\n}", 1},
		{"a.cpp", "[[maybe_unused]] static int n;", "int a(int b,\n  int c) {\n}", 0},
		{"a.cpp", "[[nodiscard]]", "int a(int b,\n  int c) {\n}", 1},
		{"a.c", "__attribute__((format(printf, 1, 2)))", "int a(char *b,\n  int c)\n{\n}", 1},
	} {
		if covered, counted := coveredIn(t, tc.file, "// d\n"+tc.line+"\n"+tc.function+"\n"); covered != tc.want || counted != 1 {
			t.Errorf("%s: %q above %q: %d of %d covered, want %d of 1", tc.file, tc.line, tc.function, covered, counted, tc.want)
		}
	}
}

// TestSignature_CommentInsideADeclaration: a comment above a clause of a declaration that began further up is no documentation of the function.
func TestSignature_CommentInsideADeclaration(t *testing.T) {
	for _, source := range []string{
		"Widget::Widget(int a)\n    : a_(a),\n      // d\n      b_(compute(a,\n                 2))\n{\n}",
		"Widget::Widget(QWidget *parent, int flags)\n    // d\n    : QWidget(parent,\n              flags)\n{\n}",
		"Widget::Widget(int a)\n    : a_(a),\n      // d\n      b_(std::make_unique<B>(a,\n                             2))\n{\n}",
		"void f(int a)\n    // d\n    noexcept(noexcept(g(a,\n                        2)))\n{\n}",
		"void f(int a)\n    // d\n    const noexcept(g(a,\n                     2))\n{\n}",
		"template <typename T>\nvoid f(T a)\n    // d\n    requires(sizeof(T) > 1 &&\n             sizeof(T) < 9)\n{\n}",
		"auto f(int a)\n    // d\n    -> decltype(g(a,\n                  2))\n{\n}",
		"// d\nREGISTER(Foo,\n         Bar)\nint f(int a) {\n}",
		"Derived::Derived(int n) :\n    // d\n    LruBase<int, int>(n,\n                      kLoad) {\n}",
		"Derived::Derived(int n)\n    : Base(n),\n      // d\n      std::map<std::string, std::pair<int, int>>(less,\n          Alloc())\n{\n}",
		"int Queue::size(int lane)\n    // d\n    const LOCKS_EXCLUDED(mu_,\n                         ring_) {\n}",
		"int Queue::size(int lane)\n    // d\n    override MACRO(mu_,\n                   ring_) {\n}",
		"int Queue::size(int lane)\n    // d\n    const& MACRO(mu_,\n                 ring_) {\n}",
		"template <typename T>\nvoid f(T a)\n    // d\n    requires X && check<T>(1,\n                          2) {\n}",
		"static const std::string\n    // d\n    Queue::name(int a,\n                int b) {\n}",
		"int x = 1; /* d */\nint f(int a,\n      int b) {\n}",
		"Derived::Derived(int n) :\n#ifdef TRACE\n    // d\n    Outer<T>::Inner(n,\n                    kTag) {\n}",
		"void Foo::bar(int a)\n#if THREAD_SAFE\n    // d\n    ANNOTATE HOLDS(mu_,\n                   ring_) {\n#endif\n}",
		"static const struct entry table[] = {\n    // d\n    kRead, handler_for(a,\n                       b), {0, 0},\n};",
		"static const int sizes[] = {\n    // d\n    kSize < limit(kA,\n                  kB), {0}};",
		"class Q {\n  // d\n  public: Q_PROPERTY(int a,\n                     READ a) {",
		"enum State {\n  // d\n  DONE, FAILED(1,\n               2) {",
	} {
		if covered, _ := coveredIn(t, "a.cpp", source+"\n"); covered != 0 {
			t.Errorf("%d covered, want none:\n%s", covered, source)
		}
	}
}

// TestTypedFunction: only a line made of a type and a name, or of a name qualified by its own class, declares a function of the C family.
func TestTypedFunction(t *testing.T) {
	for _, tc := range []struct {
		before string
		want   bool
	}{
		{"static int f", true}, {"std::map<K, std::pair<A, B>> ns::Foo::f", true}, {"java.util.List<? extends T> run", true}, {"int[] f", true},
		{"const char *f", true}, {"Foo<T>::Foo", true}, {"Outer<T>::Inner<U>::~Inner", true}, {"bool operator<", true}, {"X operator<<", true},
		{"explicit Foo", true}, {"::std::string Foo::name", true}, {"T f<int>", true},
		{"f", false}, {"ns::f", false}, {"Outer<T>::Inner", false}, {"Outer<A, B<C>>::Inner", false}, {"const f", false}, {"override MACRO", false},
		{"X && check<T>", false}, {"kRead, handler_for", false}, {"kSize < limit", false}, {"public: Q_PROPERTY", false}, {"DONE, FAILED", false},
		{"return f", false}, {"throw f", false}, {"new Foo", false}, {"else f", false}, {"case f", false}, {"goto f", false}, {"using f", false},
		{"typedef f", false}, {"co_return f", false}, {"co_await f", false}, {"co_yield f", false}, {"x if", false}, {"x for", false}, {"x while", false},
		{"x switch", false}, {"x catch", false}, {"x noexcept", false}, {"x requires", false}, {"x decltype", false}, {"x alignas", false},
		{"x sizeof", false}, {"x static_assert", false}, {"&", false}, {"", false}, {"x = f", false},
	} {
		if got := typedFunction(tc.before); got != tc.want {
			t.Errorf("typedFunction(%q) = %v, want %v", tc.before, got, tc.want)
		}
	}
}

// TestStartsDeclaration: which line of code above a comment is complete.
func TestStartsDeclaration(t *testing.T) {
	for language, lines := range map[string]map[string]bool{
		"cpp": {
			"int x;": true, "}": true, "class A {": true, "public:": true, "protected:": true, "private slots:": true, "signals:": true, "Q_SIGNALS:": true,
			"public Q_SLOTS:": true, "Foo::Foo(int a) :": false, "f(a,": false, "MACRO(x)": false, "#include <x>": true, "case 1:": false,
			"Foo::Foo(int a) :\n#ifdef TRACE": false, "void f(int a)\n#if X\n\n#endif": false, "int x;\n#endif": true, "# pragma once": true,
		},
		"javascript": {
			"f(a": true, "let a =": false, "let a = \"x\"": true, "let a = 'a=b'": true, "let a = `x`": true, "let a = /^b+$/": true, "let a = // later": false,
			"let a = /* later */": false, "a => ": false, "f(": false, "[": false, "a ?": false, "b:": false, "a &&": false, "a ||": false, "a +": false,
			"a -": false, "a *": false, "a /": false, "a <": false, "a.": false, "a++": true, "a--": true, "class A extends": false, "class A implements": false,
			"import * as a from 'b'": true, "let a = // b = c": false, "let a = /* b = c */": false, "let a = \"\" // b=": true, "a[\"x=y\"] = \"z\"": true,
			"a[\"x=y\"] = // z=\"z\"": false, "a = b = \"\"": true, "x = 1;\n#error =": false, "#error = 'a'": true, "a" + strings.Repeat("=", 80) + " \"\"": true,
			"let a = /* b */ 'c'": true, "let a = 'b' /* c */": true, "/* a\n*/ let b = 'c'": true, "`a\nb` + c = 'd'": true, "let a = `b\n${c}`": true, "let a = `b\nc`": true, "'use strict'": true,
		},
		"kotlin": {"val a: Int?": true, "val a: List<Int>?": true, "import a.b.*": true, "val a =": false, "a ?": false, "val t = \"x\"": true, "a * ": false},
		"swift":  {"var a: [Int]?": true, "#if DEBUG": true, "let a =\n#if DEBUG": false, "let a =": false},
	} {
		for text, want := range lines {
			raw := strings.Split(text, "\n")
			rel := "a." + map[string]string{"cpp": "cpp", "javascript": "js", "kotlin": "kt", "swift": "swift"}[language]
			code, literal := hiss.CodeLines(rel, raw)
			if got := startsDeclaration(language, code, literal); got != want {
				t.Errorf("%s: %q complete: %v, want %v", language, text, got, want)
			}
		}
	}
}

// TestSignature_CommentInsideAScript: a comment above a parameter is no documentation of the function, and a line in brackets is no attribute.
func TestSignature_CommentInsideAScript(t *testing.T) {
	for _, tc := range []struct {
		file, source string
		want         int
	}{
		{"a.js", "const a = (\n  // d\n  run = (\n    1),\n  {z}) => {\n}", 0},
		{"a.ts", "const a =\n  // d\n  async function b(\n    c: number,\n  ) {\n}", 0},
		{"a.js", "class Panel extends\n  // d\n  mixin(\n    Draggable,\n  ) {\n}", 0},
		{"a.rs", "//! d\n#![allow(dead_code)]\nfn helper(\n    a: u8,\n) {\n}", 0},
		{"a.rs", "mod ffi {\n    // d\n    #![allow(non_snake_case)]\n    pub fn open(\n        a: u8,\n    ) {\n    }\n}", 0},
		{"a.rs", "#![allow(dead_code)]\n// d\n#[inline]\nfn helper(\n    a: u8,\n) {\n}", 1},
		{"a.kt", "val t = \"x\"\n\n/** d */\nfun load(\n    id: Int,\n) {\n}", 1},
		{"a.ts", "// d\n[first, second]\nexport function a(\n  b: number,\n) {\n}", 0},
		{"a.cpp", "// d\n[registry]\nint a(int b,\n  int c) {\n}", 0},
		{"a.js", "// d\nexport const a = (\n  b,\n  { c }) => {\n}", 1},
		{"a.ts", "type A = Array<number>\n// d\nexport function a(\n  b: number,\n) {\n}", 1},
		{"a.cpp", "class A {\npublic:\n  // d\n  int a(int b,\n    int c) {\n  }\n};", 1},
		{"a.cpp", "class A {\npublic slots:\n  // d\n  int a(int b,\n    int c) {\n  }\n};", 1},
		{"a.cpp", "#include <x>\n[[nodiscard]]\n// d\n[[gnu::cold]]\nint a(int b,\n  int c) {\n}", 1},
		{"a.svelte", "<script>\n// d\nfunction a(\n  b,\n) {\n}\n</script>", 1},
		{"a.cu", "// d\n__global__ void a(float *b,\n  int c) {\n}", 1},
		{"a.mm", "// d\nstatic void a(NSString *b,\n  int c) {\n}", 1},
		{"a.mm", "// d\n@end\nstatic void a(int b,\n  int c) {\n}", 0},
		{"a.rs", "/// d\npub unsafe extern \"C\" fn a(\n  b: u8,\n) {\n}", 1},
		{"A.java", "class A {\n/** d */\n" + strings.Repeat("@Deprecated\n", maxAttributeLines) + "public void a(int b,\n  int c) {\n}\n}", 1},
		{"A.java", "class A {\n/** d */\n" + strings.Repeat("@Deprecated\n", maxAttributeLines+1) + "public void a(int b,\n  int c) {\n}\n}", 0},
		{"a.c", "int x;\n" + strings.Repeat("// d\n", maxLinesAbove-1) + "int a(int b,\n  int c) {\n}", 1},
		{"a.c", "int x;\n" + strings.Repeat("// d\n", maxLinesAbove+1) + "int a(int b,\n  int c) {\n}", 0},
	} {
		if covered, counted := coveredIn(t, tc.file, tc.source+"\n"); covered != tc.want || counted == 0 {
			source := tc.source[:min(len(tc.source), 200)]
			t.Errorf("%s: %d of %d covered, want %d:\n%s", tc.file, covered, counted, tc.want, source)
		}
	}
}

// TestSignature_Names: a word that is a statement in one place is a name in another, and an array type holds a semicolon.
func TestSignature_Names(t *testing.T) {
	for _, tc := range []struct{ file, source string }{
		{"a.rs", "/// d\npub fn new(\n  a: u8,\n) -> [u8; 32] {\n}\n"},
		{"a.rs", "/// d\nfn r#type(\n  a: u8,\n) {\n}\n"},
		{"a.js", "class A {\n  // d\n  async *#gen(\n    a,\n  ) {\n  }\n}\n"},
		{"a.cpp", "/* d */\n__attribute__((unused)) static int bar(int a,\n    int b,\n    int c) {\n}\n"},
		{"a.rs", "/// d\npub(crate) const unsafe fn with<T: Into<u8>>(\n  a: T,\n) -> Result<[u8; 16], E> {\n}\n"},
		{"a.kt", "// d\noverride suspend fun delete(\n  a: Int,\n) {\n}\n"},
		{"A.java", "class A {\n/** d */\npublic ResponseEntity<?> delete(int a,\n  int b) {\n}\n}\n"},
		{"A.java", "class A {\n/** d */\npublic <T extends Comparable<? super T>> void with(T a,\n  int b) {\n}\n}\n"},
		{"a.ts", "// d\nexport default async function delete_(\n  a: number,\n) {\n}\n"},
		{"a.swift", "// d\npublic override init(\n  a: Int\n) {\n}\n"},
		{"a.swift", "// d\npublic nonisolated(unsafe) func new(\n  a: Int\n) {\n}\n"},
		{"a.cpp", "// d\nns::Box::~Box(\n) {\n}\n"},
		{"a.cpp", "// d\nns::Box::Box(int a,\n  int b) {\n}\n"},
		{"a.cpp", "// d\nexplicit Box(int a,\n  int b) {\n}\n"},
	} {
		if covered, counted := coveredIn(t, tc.file, tc.source); covered != 1 || counted != 1 {
			t.Errorf("%s: %d of %d covered:\n%s", tc.file, covered, counted, tc.source)
		}
	}
}
