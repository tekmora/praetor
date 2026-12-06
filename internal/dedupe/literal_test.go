package dedupe_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/dedupe"
)

type literalCloneCase struct {
	name          string
	sources       map[string]string
	wantPassed    bool
	wantLOC       int
	wantLocations []dedupe.FileLocation
}

// TestScanRepo_CompositeLiteralClones_3D covers long short bodies, embedded composite literals,
// floor boundaries, nested literals, canonical local/import normalization and distinct values.
func TestScanRepo_CompositeLiteralClones_3D(t *testing.T) {
	var cases []literalCloneCase
	cases = append(cases, literalShortBodyCases()...)
	cases = append(cases, literalEmbeddedAndNestedCases()...)
	cases = append(cases, literalBoundaryCases()...)
	cases = append(cases, literalNormalizationCases()...)
	for i := 0; i < len(cases); i++ {
		tc := cases[i]
		t.Run(tc.name, func(t *testing.T) {
			sources := map[string]string{"go.mod": "module example.com/planted\n\ngo 1.24\n"}
			maps.Copy(sources, tc.sources)
			report := scanSources(t, sources)
			assertLiteralCloneCase(t, report, tc)
		})
	}
}

// assertLiteralCloneCase asserts that report matches tc's expected pass verdict, duplicate count, LOC, and locations.
func assertLiteralCloneCase(t *testing.T, report *dedupe.DedupeReport, tc literalCloneCase) {
	t.Helper()
	if report.Passed != tc.wantPassed {
		t.Fatalf("Passed = %v, want %v (duplicates=%+v)", report.Passed, tc.wantPassed, report.Duplicates)
	}
	if len(tc.wantLocations) == 0 {
		if len(report.Duplicates) != 0 {
			t.Fatalf("Duplicates = %+v, want none", report.Duplicates)
		}
		return
	}
	if len(report.Duplicates) != 1 {
		t.Fatalf("len(Duplicates) = %d, want 1: %+v", len(report.Duplicates), report.Duplicates)
	}
	got := report.Duplicates[0]
	if got.LOC != tc.wantLOC || !slices.Equal(got.Locations, tc.wantLocations) {
		t.Fatalf("group = (LOC=%d, Locations=%+v), want (LOC=%d, Locations=%+v)",
			got.LOC, got.Locations, tc.wantLOC, tc.wantLocations)
	}
}

// literalShortBodyCases plants positive clone cases for function bodies under three statements that span at least 12 lines.
func literalShortBodyCases() []literalCloneCase {
	return []literalCloneCase{
		{
			name: "a_single_return_39_line_literals",
			sources: map[string]string{
				"a.go": singleReturnConfigFile(true, "DefaultA", 37, "val"),
				"b.go": singleReturnConfigFile(false, "DefaultB", 37, "val"),
			},
			wantPassed: false,
			wantLOC:    41,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 43, EndLine: 83, FuncName: "DefaultA"},
				{Path: "b.go", Line: 3, EndLine: 43, FuncName: "DefaultB"},
			},
		},
		{
			name: "a_single_statement_12_line_switch_body",
			sources: map[string]string{
				"a.go": switchTwelveLineFile("ClassifyA"),
				"b.go": switchTwelveLineFile("ClassifyB"),
			},
			wantPassed: false,
			wantLOC:    12,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 3, EndLine: 14, FuncName: "ClassifyA"},
				{Path: "b.go", Line: 3, EndLine: 14, FuncName: "ClassifyB"},
			},
		},
	}
}

// literalEmbeddedAndNestedCases plants clone cases for composite literals inside divergent functions and nested literals.
func literalEmbeddedAndNestedCases() []literalCloneCase {
	return []literalCloneCase{
		{
			name: "b_literal_in_longer_different_functions",
			sources: map[string]string{
				"a.go": longerAlphaConfigFile(37, "val"),
				"b.go": longerBetaConfigFile(37, "val"),
			},
			wantPassed: false,
			wantLOC:    39,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 45, EndLine: 83, FuncName: "BuildAlpha"},
				{Path: "b.go", Line: 6, EndLine: 44, FuncName: "BuildBeta"},
			},
		},
		{
			name: "d_nested_20_line_outer_with_12_line_inner",
			sources: map[string]string{
				"a.go": nestedLiteralAlphaFile(),
				"b.go": nestedLiteralBetaFile(),
			},
			wantPassed: false,
			wantLOC:    20,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 28, EndLine: 47, FuncName: "WrapAlpha"},
				{Path: "b.go", Line: 6, EndLine: 25, FuncName: "WrapBeta"},
			},
		},
	}
}

// literalBoundaryCases plants floor-boundary cases for 11-line and 12-line literals and short function bodies below 12 lines.
func literalBoundaryCases() []literalCloneCase {
	return []literalCloneCase{
		{
			name: "c_11_line_literal_below_floor",
			sources: map[string]string{
				"a.go": longerAlphaConfigFile(9, "val"),
				"b.go": longerBetaConfigFile(9, "val"),
			},
			wantPassed: true,
		},
		{
			name: "c_12_line_literal_at_floor",
			sources: map[string]string{
				"a.go": longerAlphaConfigFile(10, "val"),
				"b.go": longerBetaConfigFile(10, "val"),
			},
			wantPassed: false,
			wantLOC:    12,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 18, EndLine: 29, FuncName: "BuildAlpha"},
				{Path: "b.go", Line: 6, EndLine: 17, FuncName: "BuildBeta"},
			},
		},
		{
			name: "c_two_statement_4_line_accessor_below_floor",
			sources: map[string]string{
				"a.go": "package sample\n\nfunc GetAlpha(x int) int {\n\ty := x + 1\n\treturn y\n}\n",
				"b.go": "package sample\n\nfunc GetBeta(v int) int {\n\tw := v + 1\n\treturn w\n}\n",
			},
			wantPassed: true,
		},
		{
			name: "c_two_statement_11_line_body_below_floor",
			sources: map[string]string{
				"a.go": switchElevenLineFile("ShortA"),
				"b.go": switchElevenLineFile("ShortB"),
			},
			wantPassed: true,
		},
	}
}

// literalNormalizationCases plants cases for renamed locals with aliased imports and for distinct literal field values.
func literalNormalizationCases() []literalCloneCase {
	return []literalCloneCase{
		{
			name: "e_renamed_locals_and_import_alias_group",
			sources: map[string]string{
				"a.go": renamedLocalLiteralFileA(),
				"b.go": renamedLocalLiteralFileB(),
			},
			wantPassed: false,
			wantLOC:    12,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 20, EndLine: 31, FuncName: "BuildFromInputs"},
				{Path: "b.go", Line: 11, EndLine: 22, FuncName: "MakeConfig"},
			},
		},
		{
			name: "e_different_field_values_no_group",
			sources: map[string]string{
				"a.go": longerAlphaConfigFile(10, "alpha"),
				"b.go": longerBetaConfigFile(10, "beta"),
			},
			wantPassed: true,
		},
	}
}

// TestScanRepo_MultipleLiteralsInSameFunctionCountOnce verifies FindingFunctions counts each
// enclosing function once even when two distinct composite-literal groups appear inside it.
func TestScanRepo_MultipleLiteralsInSameFunctionCountOnce(t *testing.T) {
	decl := configStructDecl(10)
	litOne := configLiteral(10, "\t", "first")
	litTwo := configLiteral(10, "\t", "second")
	report := scanSources(t, map[string]string{
		"go.mod": "module example.com/planted\n\ngo 1.24\n",
		"a.go":   "package sample\n\n" + decl + "\nfunc PairA(tag string) (Config, Config, string) {\n\ta := " + litOne + "\n\tb := " + litTwo + "\n\treturn a, b, tag\n}\n",
		"b.go":   "package sample\n\nfunc PairB(n int) (Config, Config) {\n\tn++\n\tx := " + litOne + "\n\ty := " + litTwo + "\n\treturn x, y\n}\n",
	})
	if len(report.Duplicates) != 2 || report.TotalFuncsScanned != 2 || report.FindingFunctions != 2 {
		t.Fatalf("groups=%d funcs=%d participants=%d, want 2, 2, 2",
			len(report.Duplicates), report.TotalFuncsScanned, report.FindingFunctions)
	}
}

// configStructDecl plants a Config struct declaration with the requested number of string fields.
func configStructDecl(fields int) string {
	var b strings.Builder
	b.WriteString("type Config struct {\n")
	for i := 1; i <= fields; i++ {
		fmt.Fprintf(&b, "\tF%02d string\n", i)
	}
	b.WriteString("}\n")
	return b.String()
}

// configLiteral plants a multi-line Config composite literal with the given field count, indentation, and value prefix.
func configLiteral(fields int, indent, prefix string) string {
	var b strings.Builder
	b.WriteString("Config{\n")
	for i := 1; i <= fields; i++ {
		fmt.Fprintf(&b, "%s\tF%02d: %q,\n", indent, i, fmt.Sprintf("%s-%02d", prefix, i))
	}
	b.WriteString(indent + "}")
	return b.String()
}

// singleReturnConfigFile plants a Go source file whose function fnName returns a single Config literal, optionally declaring Config.
func singleReturnConfigFile(withType bool, fnName string, fields int, prefix string) string {
	header := "package sample\n\n"
	if withType {
		header += configStructDecl(fields) + "\n"
	}
	return header + "func " + fnName + "() Config {\n\treturn " + configLiteral(fields, "\t", prefix) + "\n}\n"
}

// longerAlphaConfigFile plants a Go source file declaring Config and BuildAlpha with an embedded Config literal and string-label steps.
func longerAlphaConfigFile(fields int, prefix string) string {
	return "package sample\n\n" + configStructDecl(fields) + "\n" +
		"func BuildAlpha(tag string) (Config, string) {\n" +
		"\tlabel := \"alpha:\" + tag\n" +
		"\tcfg := " + configLiteral(fields, "\t", prefix) + "\n" +
		"\tlabel += \":done\"\n" +
		"\treturn cfg, label\n" +
		"}\n"
}

// longerBetaConfigFile plants a Go source file whose BuildBeta function embeds a Config literal amid arithmetic and guard statements.
func longerBetaConfigFile(fields int, prefix string) string {
	return "package sample\n\n" +
		"func BuildBeta(count int) Config {\n" +
		"\ttotal := count * 2\n" +
		"\ttotal++\n" +
		"\tcfg := " + configLiteral(fields, "\t", prefix) + "\n" +
		"\tif total < 0 {\n" +
		"\t\tcfg.F01 = \"neg\"\n" +
		"\t}\n" +
		"\treturn cfg\n" +
		"}\n"
}

// switchTwelveLineFile plants a Go source file whose function fnName has a single-statement, 12-line switch body.
func switchTwelveLineFile(fnName string) string {
	return "package sample\n\nfunc " + fnName + "(code int) string {\n" +
		"\tswitch code {\n" +
		"\tcase 1:\n\t\treturn \"one\"\n" +
		"\tcase 2:\n\t\treturn \"two\"\n" +
		"\tcase 3:\n\t\treturn \"three\"\n" +
		"\tdefault:\n\t\treturn \"other\"\n" +
		"\t}\n}\n"
}

// switchElevenLineFile plants a Go source file whose function fnName has a two-statement, 11-line body below the floor.
func switchElevenLineFile(fnName string) string {
	return "package sample\n\nfunc " + fnName + "(code int) string {\n" +
		"\tswitch code {\n" +
		"\tcase 1:\n\t\treturn \"one\"\n" +
		"\tcase 2:\n\t\treturn \"two\"\n" +
		"\tcase 3:\n\t\treturn \"three\"\n" +
		"\t}\n\treturn \"other\"\n}\n"
}

// nestedOuterBody plants a 20-line Outer composite literal containing a nested 12-line Inner composite literal.
func nestedOuterBody(indent string) string {
	var b strings.Builder
	b.WriteString("Outer{\n")
	for i := 1; i <= 6; i++ {
		fmt.Fprintf(&b, "%s\tO%02d: %q,\n", indent, i, fmt.Sprintf("outer-%02d", i))
	}
	b.WriteString(indent + "\tSub: Inner{\n")
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&b, "%s\t\tI%02d: %q,\n", indent, i, fmt.Sprintf("inner-%02d", i))
	}
	b.WriteString(indent + "\t},\n")
	b.WriteString(indent + "}")
	return b.String()
}

// nestedTypesDecl plants Go struct declarations for Inner and Outer used by nested literal test files.
func nestedTypesDecl() string {
	var b strings.Builder
	b.WriteString("type Inner struct {\n")
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&b, "\tI%02d string\n", i)
	}
	b.WriteString("}\n\ntype Outer struct {\n")
	for i := 1; i <= 6; i++ {
		fmt.Fprintf(&b, "\tO%02d string\n", i)
	}
	b.WriteString("\tSub Inner\n}\n")
	return b.String()
}

// nestedLiteralAlphaFile plants a Go source file declaring Inner, Outer, and WrapAlpha around a nested Outer literal.
func nestedLiteralAlphaFile() string {
	return "package sample\n\n" + nestedTypesDecl() + "\n" +
		"func WrapAlpha(tag string) (Outer, string) {\n" +
		"\tlabel := \"alpha:\" + tag\n" +
		"\tout := " + nestedOuterBody("\t") + "\n" +
		"\tlabel += \":ok\"\n" +
		"\treturn out, label\n" +
		"}\n"
}

// nestedLiteralBetaFile plants a Go source file whose WrapBeta function embeds the nested Outer literal in distinct surrounding code.
func nestedLiteralBetaFile() string {
	return "package sample\n\n" +
		"func WrapBeta(n int) Outer {\n" +
		"\tstep := n + 1\n" +
		"\tstep *= 3\n" +
		"\tout := " + nestedOuterBody("\t") + "\n" +
		"\tif step < 0 {\n" +
		"\t\tout.O01 = \"neg\"\n" +
		"\t}\n" +
		"\treturn out\n" +
		"}\n"
}

// renamedLocalLiteralFileA plants a Go source file building a 12-line Config literal from rawHost, portText, and unaliased strings.
func renamedLocalLiteralFileA() string {
	var b strings.Builder
	b.WriteString("package sample\n\nimport \"strings\"\n\n")
	b.WriteString(configStructDecl(10))
	b.WriteString("\nfunc BuildFromInputs(rawHost, portText string) (Config, string) {\n")
	b.WriteString("\tseen := rawHost + \":\" + portText\n")
	b.WriteString("\tcfg := Config{\n")
	b.WriteString("\t\tF01: strings.TrimSpace(rawHost),\n")
	b.WriteString("\t\tF02: portText,\n")
	for i := 3; i <= 10; i++ {
		fmt.Fprintf(&b, "\t\tF%02d: %q,\n", i, fmt.Sprintf("const-%02d", i))
	}
	b.WriteString("\t}\n")
	b.WriteString("\treturn cfg, seen\n}\n")
	return b.String()
}

// renamedLocalLiteralFileB plants a Go source file building the matching Config literal with renamed parameters and an aliased strings import.
func renamedLocalLiteralFileB() string {
	var b strings.Builder
	b.WriteString("package sample\n\nimport str \"strings\"\n\ntype Builder struct{}\n\n")
	b.WriteString("func (b Builder) MakeConfig(endpoint, listen string, retries int) Config {\n")
	b.WriteString("\tif retries < 0 {\n\t\tretries = 0\n\t}\n")
	b.WriteString("\tcfg := Config{\n")
	b.WriteString("\t\tF01: str.TrimSpace(endpoint),\n")
	b.WriteString("\t\tF02: listen,\n")
	for i := 3; i <= 10; i++ {
		fmt.Fprintf(&b, "\t\tF%02d: %q,\n", i, fmt.Sprintf("const-%02d", i))
	}
	b.WriteString("\t}\n")
	b.WriteString("\t_ = retries\n\treturn cfg\n}\n")
	return b.String()
}
