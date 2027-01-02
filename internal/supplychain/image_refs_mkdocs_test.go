// SPDX-FileCopyrightText: 2027 lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

package supplychain

import (
	"fmt"
	"slices"
	"testing"
)

// Planted: the picture of a link preview in mkdocs.yml was reported as a container without a digest.
// Positive: a picture that stands at that place alone on its line is none. Negative: a container is still reported at another place of the same file,
// on the same line, with a quoted key and with the same words, and so are a container at that place and the same words in a file of another name.
// Boundary: a picture beside anything else on its line, behind an alias, or in a file with line ends that only YAML knows is still reported. Each of
// these forms once hid a container on the same or a later line.
func TestCollectImageRefFindings_LinkPreviewPicture(t *testing.T) {
	const unpinned = "registry.example.org/acme/kit:1.2"
	for name, tc := range map[string]struct {
		file, text string
		want       []string
	}{
		"block":                  {"mkdocs.yml", "site_name: x\nextra:\n  link_preview:\n    image: assets/preview.png\n", nil},
		"quoted, in a folder":    {"docs/mkdocs.yaml", "extra:\n  link_preview:\n    image: \"assets/preview.PNG\"  # 1200x630\n", nil},
		"address":                {"mkdocs.yml", "extra:\n  link_preview:\n    image: https://example.org/preview.webp\n", nil},
		"on the next line":       {"mkdocs.yml", "extra:\n  link_preview:\n    image:\n      assets/preview.jpg\n", []string{"4 assets/preview.jpg"}},
		"flow":                   {"mkdocs.yml", "extra: {link_preview: {image: assets/preview.svg}}\n", []string{"1 assets/preview.svg"}},
		"beside a tag of python": {"mkdocs.yml", "markdown_extensions:\n  - x:\n      format: !!python/name:a.b\nextra:\n  link_preview:\n    image: a.png\n", nil},
		"container elsewhere":    {"mkdocs.yml", "extra:\n  link_preview:\n    image: a.png\n  build:\n    image: " + unpinned + "\n", []string{"5 " + unpinned}},
		"container on the line":  {"mkdocs.yml", "extra: {link_preview: {image: a.png}, build: {image: " + unpinned + "}}\n", []string{"1 a.png", "1 " + unpinned}},
		"quoted key on the line": {"mkdocs.yml", "extra: {link_preview: {image: a.png}, build: {\"image\": \"" + unpinned + "\"}}\n", []string{"1 a.png"}},
		"same words on the line": {"mkdocs.yml", "extra: {link_preview: {image: a.png}, build: {image: a.png}}\n", []string{"1 a.png", "1 a.png"}},
		"behind other signs":     {"mkdocs.yml", "extra: {name: 'äöü €', link_preview: {image: 'a.png'}, build: {image: " + unpinned + "}}\n", []string{"1 a.png", "1 " + unpinned}},
		"container before it":    {"mkdocs.yml", "extra: {build: {image: a.png:1.2}, link_preview: {image: a.png}}\n", []string{"1 a.png:1.2", "1 a.png"}},
		"line ends of YAML":      {"mkdocs.yml", "# a\u2028\nextra:\n  link_preview:\n    image: a.png\nx: {name_: a.png.bak}\ny: {\"image\": \"" + unpinned + "\"}\n", []string{"4 a.png", "5 a.png", "7 " + unpinned}},
		"lone carriage return":   {"mkdocs.yml", "# a\rextra:\n  link_preview:\n    image: a.png\nb: {image: a.png:1.2}\n", []string{"3 a.png", "4 a.png:1.2", "5 a.png:1.2"}},
		"CRLF":                   {"mkdocs.yml", "extra:\r\n  link_preview:\r\n    image: a.png\r\nb: {image: a.png:1.2}\r\n", []string{"4 a.png:1.2"}},
		"in braces over lines":   {"mkdocs.yml", "extra: {link_preview: {\n    image: \"a.png\"\n}, t: \"{{ x }}\"}\nb: {\"image\": \"" + unpinned + "\"}\n", []string{"4 " + unpinned}},
		"text behind in braces":  {"mkdocs.yml", "extra: {link_preview: {\n    image: \"a.png\"}, build: {image: " + unpinned + "}, other: {image: x}}\n", []string{"2 a.png"}},
		"line in a quoted text":  {"mkdocs.yml", "{a: \"x\n  image: a.png # \", extra: {link_preview: {image: a.png}}, build: {image: " + unpinned + "}}\n", []string{"2 a.png"}},
		"comma behind":           {"mkdocs.yml", "extra:\n  link_preview: {\n    image: a.png,\n    width: 1\n  }\n", []string{"3 a.png,"}},
		"tab before a comment":   {"mkdocs.yml", "extra:\n  link_preview:\n    image: 'a.png'\t# c\n", nil},
		"space and text behind":  {"mkdocs.yml", "extra: {link_preview: {\n    image: a.png }, build: {image: " + unpinned + "}}\n", []string{"2 a.png }, build: {image: " + unpinned + "}}"}},
		"line of another key":    {"mkdocs.yml", "# a\u2028\nextra:\n  link_preview:\n    image: a.png\nimage: a.png\n", []string{"4 a.png", "5 a.png", "6 a.png"}},
		"path with a space":      {"mkdocs.yml", "extra:\n  link_preview:\n    image: a b.png\n", []string{"3 a b.png"}},
		"empty text elsewhere":   {"mkdocs.yml", "extra: {link_preview: {image: \"\"}}\n", nil},
		"tag like a picture":     {"mkdocs.yml", "extra:\n  link_preview:\n    image: registry.example.org/acme/kit:v2.svg\n", []string{"3 registry.example.org/acme/kit:v2.svg"}},
		"through an alias":       {"mkdocs.yml", "x: &p a.png\nextra:\n  link_preview:\n    image: *p\n", []string{"4 *p"}},
		"broken file":            {"mkdocs.yml", "extra:\n  link_preview:\n    image: a.png\n\t- x\n", []string{"0 yaml: line 3: found a tab character that violates indentation", "3 a.png"}},
		"picture elsewhere":      {"mkdocs.yml", "extra:\n  image: a.png\n", []string{"2 a.png"}},
		"container at the place": {"mkdocs.yml", "extra:\n  link_preview:\n    image: " + unpinned + "\n", []string{"3 " + unpinned}},
		"another file":           {"compose.yml", "extra:\n  link_preview:\n    image: a.png\n", []string{"3 a.png"}},
	} {
		var got []string
		for _, found := range CollectImageRefFindings(tc.file, tc.text) {
			got = append(got, fmt.Sprintf("%d %s", found.Line, found.Reference))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
