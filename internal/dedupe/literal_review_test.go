package dedupe_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/dedupe"
)

const plantedGoMod = "module example.com/planted\n\ngo 1.24\n"

// genericBoxDeclFile plants a generic struct type Box[T] with the F01, G01 and S03..S11 fields
// crossFileStructFuncFile fills.
func genericBoxDeclFile() string {
	var b strings.Builder
	b.WriteString("package sample\n\ntype Box[T any] struct {\n\tF01 T\n\tG01 T\n")
	for i := 3; i <= 11; i++ {
		fmt.Fprintf(&b, "\tS%02d T\n", i)
	}
	b.WriteString("}\n")
	return b.String()
}

// TestScanRepo_AmbiguousPackageTypeNames_3D verifies that a type name declared with different
// types in two files of one package (build variants the scanner cannot choose between) keeps
// struct-key behavior for its literals, while a name declared twice with the same type still
// resolves (review of PR 2100).
func TestScanRepo_AmbiguousPackageTypeNames_3D(t *testing.T) {
	t.Run("negative_struct_and_map_declarations_keep_field_names_distinct", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod":           plantedGoMod,
			"types_linux.go":   pairStructDeclFile("sample"),
			"types_windows.go": "package sample\n\ntype PairStruct map[string]string\n",
			"a.go":             crossFileStructFuncFile("", "DiffFieldA", "seed string", "s := seed; _ = s", "PairStruct", "F01", "F01"),
			"b.go":             crossFileStructFuncFile("", "DiffFieldB", "seed string, n int", "n += 2; _ = n", "PairStruct", "G01", "G01"),
		}))
	})
	t.Run("boundary_definition_naming_an_ambiguous_type_is_ambiguous_too", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod":           plantedGoMod,
			"types_linux.go":   pairStructDeclFile("sample"),
			"types_windows.go": "package sample\n\ntype PairStruct map[string]string\n",
			"alias.go":         "package sample\n\ntype Pairs PairStruct\n",
			"a.go":             crossFileStructFuncFile("", "AliasFieldA", "seed string", "s := seed; _ = s", "Pairs", "F01", "F01"),
			"b.go":             crossFileStructFuncFile("", "AliasFieldB", "seed string, n int", "n += 2; _ = n", "Pairs", "G01", "G01"),
		}))
	})
	t.Run("positive_same_map_declaration_in_two_files_still_resolves", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod":           plantedGoMod,
			"types_linux.go":   "package sample\n\ntype Table map[string]string\n",
			"types_windows.go": "package sample\n\ntype Table map[string]string\n",
			"a.go":             mapLiteralFuncFile("", "SameDeclA", "aKey, bKey string", "s := aKey; _ = s", "Table", "aKey", "bKey"),
			"b.go":             mapLiteralFuncFile("", "SameDeclB", "xKey, yKey string, c int", "c += 2; _ = c", "Table", "xKey", "yKey"),
		}), dedupe.CloneKindLiteral)
	})
}

// TestScanRepo_InstantiatedGenericLiterals_3D verifies that literals of an instantiated generic
// map type (one or several type arguments) rename local keys like the map they name, while an
// instantiated generic struct keeps its field names (review of PR 2100).
func TestScanRepo_InstantiatedGenericLiterals_3D(t *testing.T) {
	t.Run("positive_single_parameter_map_instantiation_matches", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod":   plantedGoMod,
			"types.go": "package sample\n\ntype Table[V any] map[string]V\n",
			"a.go":     mapLiteralFuncFile("", "GenA", "aKey, bKey string", "s := aKey; _ = s", "Table[string]", "aKey", "bKey"),
			"b.go":     mapLiteralFuncFile("", "GenB", "xKey, yKey string, c int", "c += 2; _ = c", "Table[string]", "xKey", "yKey"),
		}), dedupe.CloneKindLiteral)
	})
	t.Run("boundary_multi_parameter_map_instantiation_matches", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod":   plantedGoMod,
			"types.go": "package sample\n\ntype Pair[K comparable, V any] map[K]V\n",
			"a.go":     mapLiteralFuncFile("", "PairA", "aKey, bKey string", "s := aKey; _ = s", "Pair[string, string]", "aKey", "bKey"),
			"b.go":     mapLiteralFuncFile("", "PairB", "xKey, yKey string, c int", "c += 2; _ = c", "Pair[string, string]", "xKey", "yKey"),
		}), dedupe.CloneKindLiteral)
	})
	t.Run("negative_instantiated_generic_struct_keeps_field_names", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod":   plantedGoMod,
			"types.go": genericBoxDeclFile(),
			"a.go":     crossFileStructFuncFile("", "BoxA", "seed string", "s := seed; _ = s", "Box[string]", "F01", "F01"),
			"b.go":     crossFileStructFuncFile("", "BoxB", "seed string, n int", "n += 2; _ = n", "Box[string]", "G01", "G01"),
		}))
	})
}

// TestScanRepo_PackageLiteralsNotCountedAsFunctions_3D verifies that a clone group of
// package-level literals fails the scan without counting their lines as scanned functions, and
// that a function literal in the same group still counts (review of PR 2100).
func TestScanRepo_PackageLiteralsNotCountedAsFunctions_3D(t *testing.T) {
	const helpers = "package sample\n\nfunc one() {}\n\nfunc two() {}\n\nfunc three() {}\n"
	t.Run("negative_package_only_group_counts_no_function", func(t *testing.T) {
		report := scanSources(t, map[string]string{
			"go.mod": plantedGoMod,
			"a.go":   pkgVarAlphaFile(10, "pkg"),
			"b.go":   pkgVarBetaFile(10, "pkg"),
			"c.go":   helpers,
		})
		assertSingleDuplicateKind(t, report, dedupe.CloneKindLiteral)
		if report.Passed || report.TotalFuncsScanned != 3 || report.FindingFunctions != 0 || report.CleanlinessScore != 100 {
			t.Fatalf("package-only group: passed=%v scanned=%d finding=%d score=%v",
				report.Passed, report.TotalFuncsScanned, report.FindingFunctions, report.CleanlinessScore)
		}
	})
	t.Run("boundary_no_function_scanned_counts_zero_not_two", func(t *testing.T) {
		report := scanSources(t, map[string]string{
			"go.mod": plantedGoMod,
			"a.go":   pkgVarAlphaFile(10, "none"),
			"b.go":   pkgVarBetaFile(10, "none"),
		})
		if report.Passed || len(report.Duplicates) != 1 || report.TotalFuncsScanned != 0 || report.FindingFunctions != 0 {
			t.Fatalf("no functions: passed=%v groups=%d scanned=%d finding=%d",
				report.Passed, len(report.Duplicates), report.TotalFuncsScanned, report.FindingFunctions)
		}
	})
	t.Run("positive_function_member_of_mixed_group_still_counts", func(t *testing.T) {
		report := scanSources(t, map[string]string{
			"go.mod": plantedGoMod,
			"a.go":   pkgVarAlphaFile(10, "mixed"),
			"b.go":   longerBetaConfigFile(10, "mixed"),
			"c.go":   helpers,
		})
		assertSingleDuplicateKind(t, report, dedupe.CloneKindLiteral)
		if report.FindingFunctions != 1 {
			t.Fatalf("mixed group: finding=%d, want 1 (BuildBeta)", report.FindingFunctions)
		}
	})
}

// elidedChildFuncFile plants a function returning typeExpr{{fieldName: localName, S03..S11}}: one
// slice element whose composite literal type is elided and inferred from typeExpr.
func elidedChildFuncFile(fnName, params, preStmt, typeExpr, fieldName, localName string) string {
	var b strings.Builder
	b.WriteString("package sample\n\nfunc " + fnName + "(" + params + ") " + typeExpr + " {\n")
	b.WriteString("\t" + localName + " := seed + \"!\"\n\t" + preStmt + "\n")
	b.WriteString("\tv := " + typeExpr + "{{\n\t\t" + fieldName + ": " + localName + ",\n")
	for i := 3; i <= 11; i++ {
		fmt.Fprintf(&b, "\t\tS%02d: %q,\n", i, fmt.Sprintf("sv-%02d", i))
	}
	b.WriteString("\t}}\n\treturn v\n}\n")
	return b.String()
}

// TestScanRepo_TruncatedTypeTable_3D verifies that a package whose type table reached the
// type-spec cap before a build-variant struct declaration keeps struct-key behavior for every
// literal, while a table that ends exactly at the cap still resolves (review of PR 2100).
func TestScanRepo_TruncatedTypeTable_3D(t *testing.T) {
	t.Run("negative_variant_struct_past_the_cap_keeps_field_names_distinct", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod":     plantedGoMod,
			"types_0.go": "package sample\n\ntype PairStruct map[string]string\n",
			"types_1.go": paddedStructTypesFile(1, 2048),
			"types_2.go": paddedStructTypesFile(2049, 2047),
			"types_9.go": pairStructDeclFile("sample"),
			"a.go":       crossFileStructFuncFile("", "TruncA", "seed string", "s := seed; _ = s", "PairStruct", "F01", "F01"),
			"b.go":       crossFileStructFuncFile("", "TruncB", "seed string, n int", "n += 2; _ = n", "PairStruct", "G01", "G01"),
		}))
	})
	t.Run("boundary_table_ending_at_the_cap_still_resolves", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod":     plantedGoMod,
			"types_0.go": "package sample\n\ntype Table map[string]string\n",
			"types_1.go": paddedStructTypesFile(1, 2048),
			"types_2.go": paddedStructTypesFile(2049, 2047),
			"a.go":       mapLiteralFuncFile("", "CapEndA", "aKey, bKey string", "s := aKey; _ = s", "Table", "aKey", "bKey"),
			"b.go":       mapLiteralFuncFile("", "CapEndB", "xKey, yKey string, c int", "c += 2; _ = c", "Table", "xKey", "yKey"),
		}), dedupe.CloneKindLiteral)
	})
}

// TestScanRepo_GenericChildLiteralTypes_3D verifies that an elided child of an instantiated
// generic slice is not resolved through a package type that shares the type parameter's name,
// so struct field keys stay distinct (review of PR 2100).
func TestScanRepo_GenericChildLiteralTypes_3D(t *testing.T) {
	t.Run("negative_type_parameter_named_like_a_package_map_keeps_field_names", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod":   plantedGoMod,
			"types.go": pairStructDeclFile("sample") + "\ntype Row map[string]string\n\ntype Batch[Row any] []Row\n",
			"a.go":     elidedChildFuncFile("BatchA", "seed string", "s := seed; _ = s", "Batch[PairStruct]", "F01", "F01"),
			"b.go":     elidedChildFuncFile("BatchB", "seed string, n int", "n += 2; _ = n", "Batch[PairStruct]", "G01", "G01"),
		}))
	})
	t.Run("positive_generic_map_keys_still_normalize", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod":   plantedGoMod,
			"types.go": "package sample\n\ntype Row map[string]string\n\ntype Table[Row any] map[string]Row\n",
			"a.go":     mapLiteralFuncFile("", "GenRowA", "aKey, bKey string", "s := aKey; _ = s", "Table[string]", "aKey", "bKey"),
			"b.go":     mapLiteralFuncFile("", "GenRowB", "xKey, yKey string, c int", "c += 2; _ = c", "Table[string]", "xKey", "yKey"),
		}), dedupe.CloneKindLiteral)
	})
}
