// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// TestOwnReleasePublisherReusable: a publisher that only other repositories can start is no publisher of this one. Any
// other trigger and a call from here, in either spelling, keep it one.
func TestOwnReleasePublisherReusable(t *testing.T) {
	const (
		draft    = ".github/workflows/draft-release.yml"
		body     = "jobs:\n  draft:\n    runs-on: ubuntu-26.04\n    steps:\n      - run: gh release create v1 --draft\n"
		only     = "on:\n  workflow_call:\n    inputs:\n      runner: {type: string}\n" + body
		skipped  = "(workflow_call alone, no caller here): " + draft + "."
		failed   = "[FAIL] release-own-publisher:"
		callHead = "on:\n  push:\n    tags: ['v*']\njobs:\n  release:\n    uses: "
	)
	origin := "https://github.com/acme/widgets.git"
	for _, tc := range []struct{ name, workflow, caller, want string }{
		{"no caller", only, "", skipped},
		{"trigger as a word", "on: workflow_call\n" + body, "", skipped},
		{"trigger as a list", "on: [workflow_call]\n" + body, "", skipped},
		{"local caller by path", only, callHead + "./" + draft + "\n", failed},
		{"local caller by the recommended path", only, callHead + "$/" + draft + "\n", failed},
		{"trigger that an alias spells", "env:\n  EVENT: &ev workflow_call\non: [*ev]\n" + body, "", skipped},
		{"local caller by repository", only, callHead + "acme/widgets/" + draft + "@v1\n", failed},
		{"local caller by repository in other case", only, callHead + "Acme/Widgets/" + draft + "@v1\n", failed},
		{"same file of another repository", only, callHead + "acme/shared/" + draft + "@v1\n", skipped},
		{"same file of another owner", only, callHead + "other/widgets/" + draft + "@v1\n", skipped},
		{"trigger that an alias names", "name: &workflow_call push\non: [*workflow_call]\n" + body, "", failed},
		{"trigger whose key an alias names", "name: &workflow_call push\non:\n  *workflow_call : {tags: ['v*']}\n" + body, "", failed},
		{"caller of another workflow", only, callHead + "./.github/workflows/other.yml\n", skipped},
		{"caller of a longer name", only, callHead + "./.github/workflows/my-draft-release.yml\n", skipped},
		{"file named in a step only", only, "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: cat " + draft + "\n", skipped},
		{"second trigger", "on:\n  workflow_call:\n  workflow_dispatch:\n" + body, "", failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				".github/workflows/release-please.yml": passingReleaseWorkflow,
				"release-please-config.json":           `{"packages":{".":{}}}`,
				draft:                                  tc.workflow,
			}
			if tc.caller != "" {
				files[".github/workflows/release.yml"] = tc.caller
			}
			root := supplyChainRepo(t, files)
			testsupport.InitGitRepoWithOrigin(t, root, origin)
			out, err := AuditReleaseToken(context.Background(), ReleaseTokenOptions{Root: root})
			if err != nil {
				out = err.Error()
			}
			if (err != nil) != (tc.want == failed) || !strings.Contains(out, tc.want) {
				t.Fatalf("error %v, output %q; want %q", err, out, tc.want)
			}
		})
	}
}

// TestOwnReleasePublisherReusableBesideAnother: a publisher of the repository itself is still judged, and the reusable one
// is not named with it.
func TestOwnReleasePublisherReusableBesideAnother(t *testing.T) {
	files := map[string]string{
		".github/workflows/release-please.yml": passingReleaseWorkflow,
		"release-please-config.json":           `{"packages":{".":{}}}`,
		".github/workflows/shared.yml":         "on: workflow_call\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: gh release create v1\n",
		".github/workflows/publish.yml":        releaseSteps("      - run: gh release create v1\n"),
	}
	_, err := AuditReleaseToken(context.Background(), ReleaseTokenOptions{Root: supplyChainRepo(t, files)})
	if err == nil || !strings.Contains(err.Error(), ".github/workflows/publish.yml") || strings.Contains(err.Error(), "shared.yml") {
		t.Fatalf("error = %v; want publish.yml alone", err)
	}
}

// TestOwnReleasePublisherReusableBesideSeparateTags: a publisher of a separate tag family decides before the reusable one,
// so the audit passes and names it.
func TestOwnReleasePublisherReusableBesideSeparateTags(t *testing.T) {
	pin := strings.Repeat("a", 40)
	files := map[string]string{
		"release-please-config.json": `{"packages":{".":{"release-type":"simple","component":"tooling","package-name":"tooling","include-component-in-tag":true}}}`,
		".github/workflows/release-please.yml": "on: push\njobs:\n  r:\n    runs-on: x\n    steps:\n      - uses: googleapis/release-please-action@" + pin +
			"\n        with:\n          config-file: release-please-config.json\n          manifest-file: .release-please-manifest.json\n",
		".github/workflows/kernel.yml": "on: workflow_dispatch\njobs:\n  build:\n    runs-on: x\n    outputs: {release_tag: v1}\n    steps: [{run: make}]\n" +
			"  publish:\n    needs: build\n    if: startsWith(needs.build.outputs.release_tag, 'v')\n    runs-on: x\n    steps:\n      - uses: softprops/action-gh-release@" + pin +
			"\n        with: {tag_name: \"${{ needs.build.outputs.release_tag }}\"}\n",
		".github/workflows/shared.yml": "on: workflow_call\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: gh release create v1\n",
	}
	out, err := AuditOwnReleasePublisher(t.Context(), supplyChainRepo(t, files))
	if err != nil || !strings.HasPrefix(out, "[PASS] release-own-publisher:") || !strings.Contains(out, "kernel.yml") || strings.Contains(out, "shared.yml") {
		t.Fatalf("out %q, error %v; want the pass over kernel.yml", out, err)
	}
	// The same publisher of separate tags, started by other repositories alone, is no publisher here either.
	delete(files, ".github/workflows/shared.yml")
	files[".github/workflows/kernel.yml"] = strings.Replace(files[".github/workflows/kernel.yml"], "on: workflow_dispatch", "on: workflow_call", 1)
	out, err = AuditOwnReleasePublisher(t.Context(), supplyChainRepo(t, files))
	if err != nil || !strings.HasPrefix(out, "[SKIP] release-own-publisher") || !strings.Contains(out, "no caller here): .github/workflows/kernel.yml.") {
		t.Fatalf("out %q, error %v; want the skip that names kernel.yml", out, err)
	}
}
