package lefthookconfig

import (
	"bytes"
	_ "embed" // the schema below
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// SourceFile and EmbedDirective name the embed below, and AssetPaths its file, for the source a devcontainer bundle captures
// (bootstrapAssetFamilies in internal/devcontainer).
const (
	SourceFile     = "internal/lefthookconfig/form.go"
	EmbedDirective = "//go:embed upstream/lefthook.schema.json"
)

// AssetPaths are the repository paths of the embedded files.
func AssetPaths() []string { return []string{"internal/lefthookconfig/upstream/lefthook.schema.json"} }

// upstreamSchema is schema.json of lefthook Release, unchanged (TestHookSchema_Boundary_IsThePinnedOne). "lefthook validate" judges with it.
//
//go:embed upstream/lefthook.schema.json
var upstreamSchema []byte

// hookSchema is the part of upstreamSchema that describes one hook, compiled once.
var hookSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(upstreamSchema))
	if err != nil {
		return nil, fmt.Errorf("decode the schema of lefthook: %w", err)
	}
	const identity = "https://schemas.praetor.invalid/lefthook.json"
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{}) // no file and no network
	if err := compiler.AddResource(identity, document); err != nil {
		return nil, fmt.Errorf("add the schema of lefthook: %w", err)
	}
	return compiler.Compile(identity + "#/$defs/Hook")
})

// plainKey is how lefthook spells its keys. Its decoder also takes one in other letter cases (strings.EqualFold in mapstructure), and one with
// a dot can name a key of a key, so an entry can hold run twice and only the decoder knows which one counts.
var plainKey = regexp.MustCompile(`^[a-z0-9_]+$`)

// plainType are the types of a value that is no list and no mapping. Lefthook's decoder converts one to another, and decodes has judged that.
var plainType = map[string]bool{"string": true, "number": true, "integer": true, "boolean": true}

// otherForm is a part of a hook in another form than the schema of lefthook documents, or "". The decoder of lefthook converts such a part,
// or fails on it later, and Active and Refused pass over it. The schema decides, and harmless names what it refuses and lefthook reads as it stands.
func otherForm(section map[string]any) string {
	schema, err := hookSchema()
	if err != nil {
		return err.Error()
	}
	document, err := schemaValue(section)
	if err != nil {
		return "a value that the schema of lefthook cannot judge"
	}
	err = schema.Validate(document)
	var refused *jsonschema.ValidationError
	switch {
	case err == nil:
		return ""
	case !errors.As(err, &refused):
		return "a value that the schema of lefthook cannot judge"
	}
	drops := len(droppedEntries(section["jobs"])) > 0
	first := ""
	for _, finding := range findings(refused) { // in no fixed order, so the first by name
		if part := refusedPart(document, finding, drops); part != "" && (first == "" || part < first) {
			first = part
		}
	}
	return first
}

// schemaValue is a hook as the schema reads it. The schema wants text for fail_on_changes, YAML reads true as none, and lefthook takes both.
func schemaValue(section map[string]any) (any, error) {
	section = maps.Clone(section)
	switch value := section["fail_on_changes"].(type) {
	case nil, string, []any, map[string]any:
	default: // true or a number of any size
		section["fail_on_changes"] = fmt.Sprint(value)
	}
	data, err := json.Marshal(section)
	if err != nil {
		return nil, fmt.Errorf("encode the hook: %w", err)
	}
	return jsonschema.UnmarshalJSON(bytes.NewReader(data))
}

// findings are the findings of the schema that no other one explains. Their tree is finite, and each is added once, by the one above it.
func findings(refused *jsonschema.ValidationError) []*jsonschema.ValidationError {
	var last []*jsonschema.ValidationError
	pending := []*jsonschema.ValidationError{refused}
	for i := 0; i < len(pending); i++ {
		pending = append(pending, pending[i].Causes...)
		if len(pending[i].Causes) == 0 {
			last = append(last, pending[i])
		}
	}
	return last
}

// refusedPart is otherForm for one finding of the schema, or "" for one that hides nothing: a key lefthook does not know, which it ignores, a
// job without a run line, which Refused judges, and the values harmless names.
func refusedPart(document any, finding *jsonschema.ValidationError, drops bool) string {
	switch why := finding.ErrorKind.(type) {
	case *kind.Required, *kind.OneOf:
		return ""
	case *kind.AdditionalProperties:
		odd := slices.DeleteFunc(slices.Clone(why.Properties), plainKey.MatchString)
		if len(odd) == 0 {
			return ""
		}
		return "the key " + Shown(slices.Min(odd)) + ", which is no spelling lefthook documents"
	case *kind.Type:
		if harmless(document, finding.InstanceLocation, why, drops) {
			return ""
		}
	}
	return Shown(strings.Join(finding.InstanceLocation, "/")) + " in another form than lefthook documents"
}

// harmless reports a value of another type that lefthook reads as it stands: a key without a value, an entry it drops from the jobs (drops), a
// text for skip or only, which its guide documents and its schema leaves out, and one plain value in the place of another, such as a number as a tag. A timeout without a unit is none: it counts nanoseconds, so the job
// ends before it starts.
func harmless(document any, at []string, why *kind.Type, drops bool) bool {
	if why.Got == "null" && !listed(document, at) || drops && len(at) == 2 && at[0] == "jobs" {
		return true
	}
	if key := at[len(at)-1]; why.Got == "string" && (key == "skip" || key == "only") {
		return true
	}
	converts := plainType[why.Got] && !slices.ContainsFunc(why.Want, func(want string) bool { return !plainType[want] })
	return converts && at[len(at)-1] != "timeout"
}

// listed reports whether the value at a place of the document is an entry of a list.
func listed(document any, at []string) bool {
	for i, name := range at {
		switch value := document.(type) {
		case map[string]any:
			document = value[name]
		case []any:
			var index int
			if _, err := fmt.Sscan(name, &index); err != nil || index < 0 || index >= len(value) {
				return true
			}
			if i == len(at)-1 {
				return true
			}
			document = value[index]
		}
	}
	return false
}

// maxGroupDepth bounds the groups inside one another. The schema names each finding with its whole path, so the memory it takes grows with the
// depth times the findings (HISS-02).
const maxGroupDepth = 16

// readWhole reports whether the hook has at most maxGroupEntries entries in all, those lefthook drops as well, and groups at most
// maxGroupDepth deep. Active and Refused stop at that number of steps, so nothing hides behind it (HISS-01: a queue, not a recursion).
func readWhole(section map[string]any) bool {
	type place struct {
		value any
		depth int
	}
	pending := []place{{value: section}}
	for _, kind := range []string{"commands", "scripts"} {
		for _, entry := range asMap(section[kind]) {
			pending = append(pending, place{value: entry})
		}
	}
	for i := 0; i < len(pending) && i <= maxGroupEntries; i++ {
		entry, depth := asMap(pending[i].value), pending[i].depth
		if group := asMap(entry["group"]); group != nil {
			if depth == maxGroupDepth {
				return false
			}
			pending = append(pending, place{group, depth + 1})
		}
		for _, job := range listOf(entry["jobs"]) {
			pending = append(pending, place{job, depth})
		}
	}
	return len(pending) <= maxGroupEntries
}
