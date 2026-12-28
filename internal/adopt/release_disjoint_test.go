// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"strings"
	"testing"
)

// TestDisjointReleaseTags keeps overlaps and ambiguous dispatch inputs under the normal gate.
func TestDisjointReleaseTags(t *testing.T) {
	const config = `{"packages":{".":{"release-type":"simple","component":"nucleus","package-name":"nucleus","include-component-in-tag":true}}}`
	const workflow = `on:
  push:
    tags: ["v*"]
  workflow_dispatch:
jobs:
  publish:
    if: startsWith(needs.build.outputs.release_tag, 'v')
    runs-on: ubuntu-latest
    steps:
      - uses: softprops/action-gh-release@efb35369e0ad2afab669f228072c1b0d510eae64
        with:
          tag_name: ${{ needs.build.outputs.release_tag }}
`
	for _, tc := range []struct {
		name, manifest, publisher string
		pass                      bool
	}{
		{"disjoint", config, workflow, true},
		{"overlap", config, strings.Replace(workflow, "'v'", "'n'", 1), false},
		{"case insensitive", config, strings.Replace(workflow, "'v'", "'N'", 1), false},
		{"dispatch without guard", config, strings.Replace(workflow, "if:", "name:", 1), false},
		{"wrong output", config, strings.Replace(workflow, "release_tag", "stream", 1), false},
		{"additional publisher", config, workflow + "      - run: gh release create nucleus-v1\n", false},
		{"disabled prefix", strings.Replace(config, "true", "false", 1), workflow, false},
		{"unknown strategy", strings.Replace(config, "simple", "node", 1), workflow, false},
		{"mixed packages", strings.Replace(config, `".":`, `"lib":{},".":`, 1), workflow, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := supplyChainRepo(t, map[string]string{
				"release-please-config.json":    tc.manifest,
				".github/workflows/publish.yml": tc.publisher,
			})
			out, err := AuditOwnReleasePublisher(context.Background(), root)
			if tc.pass != (err == nil) || (tc.pass && !strings.Contains(out, "disjoint")) {
				t.Fatalf("audit = %q, %v; want pass %t", out, err, tc.pass)
			}
		})
	}
}
