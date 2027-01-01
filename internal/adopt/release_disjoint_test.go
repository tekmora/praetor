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
	const workflow = disjointReleaseWorkflow
	const pin = "efb35369e0ad2afab669f228072c1b0d510eae64"
	selectors := workflow[strings.Index(workflow, "  tooling:"):strings.Index(workflow, "  publish:")]
	for _, tc := range []struct {
		name, manifest, publisher string
		pass                      bool
	}{
		{"disjoint", config, workflow, true},
		{"two selectors", config, workflow + strings.Replace(selectors, "tooling:", "second:", 1), false},
		{"mutable selector", config, strings.Replace(workflow, "45996ed1f6d02564a971a2fa1b5860e934307cf7", "v5", 1), false},
		{"extra input", config, strings.Replace(workflow, "manifest-file:", "path: lib\n          manifest-file:", 1), false},
		{"mutable action", config, strings.Replace(workflow, pin, "v2", 1), false},
		{"short sha", config, strings.Replace(workflow, pin, pin[:8], 1), false},
		{"reverse overlap", config, strings.Replace(workflow, "'v'", "'nucleus-v'", 1), false},
		{"alternate config", config, strings.Replace(workflow, "release-please-config.json", "other.json", 1), false},
		{"override", config, strings.Replace(workflow, "manifest-file:", "release-type:", 1), false},
		{"no selector", config, strings.Replace(workflow, "googleapis/", "example/", 1), false},
		{"overlap", config, strings.Replace(workflow, "'v'", "'n'", 1), false},
		{"case insensitive", config, strings.Replace(workflow, "'v'", "'N'", 1), false},
		{"dispatch without guard", config, strings.Replace(workflow, "if:", "name:", 1), false},
		{"guard as an expression", config, strings.Replace(workflow, "if: startsWith(needs.build.outputs.release_tag, 'v')", "if: ${{ startsWith(needs.build.outputs.release_tag, 'v') }}", 1), true},
		{"guard as a text", config, strings.Replace(workflow, "if: startsWith(needs.build.outputs.release_tag, 'v')", "if: \"${{ startsWith(needs.build.outputs.release_tag, 'v') }} \"", 1), false},
		{"wrong output", config, strings.Replace(workflow, "release_tag,", "stream,", 1), false},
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

const disjointReleaseWorkflow = `on:
  push:
    tags: ["v*"]
  workflow_dispatch:
jobs:
  build:
    runs-on: ubuntu-latest
    outputs:
      release_tag: ${{ steps.tag.outputs.release_tag }}
    steps:
      - id: tag
        run: echo "release_tag=v6.12.1" >> "$GITHUB_OUTPUT"
  tooling:
    runs-on: ubuntu-latest
    steps:
      - uses: googleapis/release-please-action@45996ed1f6d02564a971a2fa1b5860e934307cf7
        with:
          config-file: release-please-config.json
          manifest-file: .release-please-manifest.json
  publish:
    needs: build
    if: startsWith(needs.build.outputs.release_tag, 'v')
    runs-on: ubuntu-latest
    steps:
      - uses: softprops/action-gh-release@efb35369e0ad2afab669f228072c1b0d510eae64
        with:
          tag_name: ${{ needs.build.outputs.release_tag }}
`
