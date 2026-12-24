// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package clientjson

import (
	"encoding/json/jsontext"
	"strings"
	"testing"
)

// values turns JSON texts into the elements ReplaceArray takes.
func values(texts ...string) []jsontext.Value {
	out := make([]jsontext.Value, 0, len(texts))
	for _, text := range texts {
		out = append(out, jsontext.Value(text))
	}
	return out
}

// TestReplaceArray pins that only what differs is written, in the layout of the document.
func TestReplaceArray(t *testing.T) {
	const tabs = "{\n\t\"keep\": [\"a\", \"b\"],\n\t\"r\": [\n\t\t{\"n\": 1, \"l\": [\"x\", \"y\"]},\n\t\t{\"n\": 2}\n\t]\n}\n"
	first, second := `{"n":1,"l":["x","y"]}`, `{"n":2}`
	for _, tc := range []struct {
		name, raw string
		elements  []jsontext.Value
		want      string
	}{
		{"equal in another spelling", tabs, values(`{"l":["x","y"],"n":1}`, second), tabs},
		{"one member of one element", tabs, values(`{"l":["x","y"],"n":3}`, second),
			strings.Replace(tabs, `"n": 1`, `"n": 3`, 1)},
		{"a one-line array stays on one line", tabs, values(`{"n":1,"l":["x","y","z"]}`, second),
			strings.Replace(tabs, `["x", "y"]}`, `["x", "y", "z"]}`, 1)},
		{"other member names replace the element", tabs, values(first, `{"m":2}`),
			strings.Replace(tabs, "{\"n\": 2}", `{"m": 2}`, 1)},
		{"append", tabs, values(first, second, `{"n":3}`),
			strings.Replace(tabs, "{\"n\": 2}\n", "{\"n\": 2},\n\t\t{\n\t\t\t\"n\": 3\n\t\t}\n", 1)},
		{"patch and append", tabs, values(first, `{"n":4}`, `7`),
			strings.Replace(tabs, "{\"n\": 2}\n", "{\"n\": 4},\n\t\t7\n", 1)},
		{"remove the first", tabs, values(second),
			strings.Replace(tabs, "{\"n\": 1, \"l\": [\"x\", \"y\"]},\n\t\t", "", 1)},
		{"remove the last", tabs, values(first), strings.Replace(tabs, ",\n\t\t{\"n\": 2}", "", 1)},
		{"remove the only one", "{\"r\": [ 1 ]}", nil, "{\"r\": []}"},
		{"fill an empty array", "{\n  \"r\": [],\n  \"z\": 1\n}", values(`1`, `2`),
			"{\n  \"r\": [\n    1,\n    2\n  ],\n  \"z\": 1\n}"},
		{"one-line array in a document over lines", "{\n  \"r\": [1]\n}\n", values(`1`, `2`), "{\n  \"r\": [1, 2]\n}\n"},
		{"add the member", "{\n    \"z\": {\n        \"y\": 1\n    }\n}\n", values(`{"n":1}`),
			"{\n    \"z\": {\n        \"y\": 1\n    },\n    \"r\": [\n        {\n            \"n\": 1\n        }\n    ]\n}\n"},
		{"add to an empty object", "{}\n", values(`1`), "{\n  \"r\": [\n    1\n  ]\n}\n"},
		{"add to a one-line object", `{"z":1}`, values(`{"n": 1}`), `{"z":1,"r":[{"n":1}]}`},
		{"append on one line", `{"r":[1]}`, values(`1`, `2`), `{"r":[1,2]}`},
		{"fill an empty one-line array", `{"r":[]}`, values(`1`, `2`), `{"r":[1,2]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReplaceArray([]byte(tc.raw), "r", tc.elements)
			if err != nil || string(got) != tc.want {
				t.Fatalf("got %q, %v\nwant %q", got, err, tc.want)
			}
		})
	}
}

// TestReplaceArrayRefuses pins the inputs ReplaceArray returns no document for.
func TestReplaceArrayRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		elements  []jsontext.Value
	}{
		{"not an object", `[]`, values(`1`)},
		{"not JSON", `{"r":[`, values(`1`)},
		{"duplicate member", `{"r":[],"r":[]}`, values(`1`)},
		{"member is no array", `{"r":{}}`, values(`1`)},
		{"two removed", `{"r":[1,2]}`, nil},
		{"removed and rewritten", `{"r":[1,2,3]}`, values(`9`, `3`)},
		{"new element is no JSON", `{"r":[]}`, values(`{`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ReplaceArray([]byte(tc.raw), "r", tc.elements); err == nil || got != nil {
				t.Fatalf("got %q, %v, want a refusal", got, err)
			}
		})
	}
}

// TestSameValue pins that member order and formatting do not differ, and values and invalid texts do.
func TestSameValue(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{`{"a":1,"b":"<"}`, "{ \"b\": \"\\u003c\",\n \"a\": 1.0 }", true},
		{`[1,2]`, `[2,1]`, false},
		{`{`, `{`, false},
	} {
		if got := SameValue(jsontext.Value(tc.a), jsontext.Value(tc.b)); got != tc.same {
			t.Errorf("SameValue(%s, %s) = %t", tc.a, tc.b, got)
		}
	}
}
