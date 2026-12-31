// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// decodedSources are the structs of lefthook that the types here stand for.
var decodedSources = map[string]any{
	"Config": decodedSettings{}, "Remote": decodedRemote{}, "AI": decodedAI{}, "Hook": decodedHook{}, "SetupInstruction": decodedSetup{},
	"Job": decodedJob{}, "Group": decodedGroup{}, "Command": decodedCommand{}, "Script": decodedScript{},
}

// Boundary: each field has the name, the tag and the type it has in the source of the pinned release. A tag decides whether a key in another
// case counts, and the schema does not show it.
func TestDecoded_Boundary_MatchThePinnedSource(t *testing.T) {
	_, dir := pinnedLefthook(t)
	files, err := filepath.Glob(filepath.Join(dir, "internal", "config", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no source in %s: %v", dir, err)
	}
	source := map[string][]string{}
	for _, name := range files {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		maps.Copy(source, sourceFields(t, file))
	}
	for name, value := range decodedSources {
		if got := decodedFields(reflect.TypeOf(value)); !slices.Equal(got, source[name]) {
			t.Errorf("%s: decoded %q, lefthook %q", name, got, source[name])
		}
	}
}

// sourceFields lists the fields of each struct of decodedSources that file declares, as name, tag and type.
func sourceFields(t *testing.T, file *ast.File) map[string][]string {
	t.Helper()
	found := map[string][]string{}
	ast.Inspect(file, func(node ast.Node) bool {
		spec, declares := node.(*ast.TypeSpec)
		if !declares {
			return true
		}
		body, isStruct := spec.Type.(*ast.StructType)
		if _, wanted := decodedSources[spec.Name.Name]; !isStruct || !wanted {
			return false
		}
		for _, field := range body.Fields.List {
			tag, err := strconv.Unquote(field.Tag.Value)
			if err != nil || len(field.Names) != 1 {
				t.Fatalf("%s: a field of another form: %v", spec.Name, err)
			}
			if key := reflect.StructTag(tag).Get("koanf"); key != "-" {
				found[spec.Name.Name] = append(found[spec.Name.Name], strings.Join([]string{field.Names[0].Name, key, types.ExprString(field.Type)}, " "))
			}
		}
		slices.Sort(found[spec.Name.Name])
		return false
	})
	return found
}

// decodedFields is sourceFields for one of the types here, those of the types it takes in included.
func decodedFields(of reflect.Type) []string {
	names := strings.NewReplacer("lefthookconfig.decodedSetup", "SetupInstruction", "lefthookconfig.decoded", "", "interface {}", "any")
	var found []string
	for _, field := range reflect.VisibleFields(of) {
		if !field.Anonymous {
			found = append(found, strings.Join([]string{field.Name, field.Tag.Get("koanf"), names.Replace(field.Type.String())}, " "))
		}
	}
	slices.Sort(found)
	return found
}
