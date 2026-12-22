// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// TestInspectionTrackedOnly checks index membership before and after staging the same bytes.
func TestInspectionTrackedOnly(t *testing.T) {
	root := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, root, "")
	const path = "base.yml"
	main := []byte("extends: [base.yml]\n")
	writeLayer(t, filepath.Join(root, path), "pre-push: {commands: {refs: {run: cat, use_stdin: true}}}\n")
	in := Inspection{}
	writeLayer(t, filepath.Join(root, "lefthook.yml"), string(main))
	testsupport.RunFixtureGit(t, root, []string{"add", "lefthook.yml"})
	err := in.Inspect(t.Context(), root, main)
	if err != nil || in.files[path] != nil || !slices.Equal(in.Untracked, []string{path}) {
		t.Fatalf("untracked: ignored %q, err %v", in.Untracked, err)
	}
	if err := in.Verify(t.Context(), root); err != nil {
		t.Fatal(err)
	}
	testsupport.RunFixtureGit(t, root, []string{"add", "--", path})
	if err := in.Verify(t.Context(), root); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("missed newly staged layer: %v", err)
	}
	assertTrackedReader(t, &in, root, main)
}

// assertTrackedReader confirms that a fresh inspection clears both ignored paths and old snapshots.
func assertTrackedReader(t *testing.T, in *Inspection, root string, main []byte) {
	t.Helper()
	err := in.Inspect(t.Context(), root, main)
	if err != nil || !strings.Contains(string(in.files["base.yml"]), "use_stdin: true") || len(in.Untracked) != 0 {
		t.Fatalf("tracked: ignored %q, err %v", in.Untracked, err)
	}
	if err := in.Verify(t.Context(), root); err != nil {
		t.Fatal(err)
	}
}

// TestInspectionVerify distinguishes unchanged, edited and newly created inputs.
func TestInspectionVerify(t *testing.T) {
	for _, path := range []string{"base.yml", "missing.yml", "lefthook-local.yml"} {
		t.Run(path, func(t *testing.T) {
			root := t.TempDir()
			writeLayer(t, filepath.Join(root, "base.yml"), "{}\n")
			var in Inspection
			main := []byte("extends: [base.yml, missing.yml]\n")
			testsupport.InitGitRepoWithOrigin(t, root, "")
			writeLayer(t, filepath.Join(root, "lefthook.yml"), string(main))
			testsupport.RunFixtureGit(t, root, []string{"add", "."})
			if err := in.Inspect(t.Context(), root, main); err != nil {
				t.Fatal(err)
			}
			if err := in.Verify(t.Context(), root); err != nil {
				t.Fatal(err)
			}
			writeLayer(t, filepath.Join(root, path), "")
			if err := in.Verify(t.Context(), root); err == nil || !strings.Contains(err.Error(), path) {
				t.Fatalf("missed change to %q: %v", path, err)
			}
		})
	}
}

// TestPolicyLayers requires existing policies under the dedicated directory, including nested files.
func TestPolicyLayers(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, ".config", "lefthook")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fixture directory needs owner search permission.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeLayer(t, filepath.Join(dir, "base.yml"), "extends: [.config/lefthook/nested.yml]\n")
	writeLayer(t, filepath.Join(dir, "nested.yml"), "pre-push: {}\n")
	writeLayer(t, filepath.Join(dir, "base.jsonc"), `{"pre-push": {"commands": {"guard": {}, /* repeated */ "guard": {}}}}`)
	writeLayer(t, filepath.Join(root, "other.yml"), "{}\n")
	for _, tc := range []struct{ name, path, refusal string }{
		{"nested", ".config/lefthook/base.yml", ""},
		{"duplicate JSONC key", ".config/lefthook/base.jsonc", `read ".config/lefthook/base.jsonc": duplicate JSON key "guard"`},
		{"missing", ".config/lefthook/missing.yml", "missing Lefthook policy"},
		{"outside", ".config/lefthook/../../other.yml", "unsafe Lefthook extension"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeLayer(t, filepath.Join(root, "lefthook.yml"), "extends: ["+tc.path+"]\n")
			layers, err := PolicyLayers(t.Context(), root)
			if tc.refusal != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refusal) || len(layers) != 0 {
					t.Fatalf("want %q, got %v, %v", tc.refusal, layers, err)
				}
			} else if err != nil || len(layers) != 3 || layers[2]["pre-push"] == nil {
				t.Fatalf("want nested policy, got %v, %v", layers, err)
			}
		})
	}
}

// TestExtensions shares list-only selection between policy identity and layer traversal.
func TestExtensions(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []any
	}{
		{"list", "extends: [base.yml, extra.yml]", []any{"base.yml", "extra.yml"}},
		{"scalar", "extends: base.yml", nil},
		{"empty", "extends: []", []any{}},
		{"absent", "pre-push: {}", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Extensions(parse(t, tc.body))
			if !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
				t.Fatalf("Extensions = %#v, want %#v", got, tc.want)
			}
		})
	}
}

// TestTrackedLayerRefusals checks file existence independently of whether a layer can be decoded.
func TestTrackedLayerRefusals(t *testing.T) {
	for _, tc := range []struct{ name, path, main, want string }{
		{"repeated untracked extension", "base.yml", "extends: [base.yml, ./base.yml]", "repeated Lefthook extension"},
		{"tracked JSONC local", "lefthook-local.jsonc", "pre-push: {}", "unsupported Lefthook configuration \"lefthook-local.jsonc\""},
		{"tracked JSONC extension", "base.jsonc", "extends: [base.jsonc]", "unsupported Lefthook configuration \"base.jsonc\""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			testsupport.InitGitRepoWithOrigin(t, root, "")
			writeLayer(t, filepath.Join(root, tc.path), "{}\n")
			if filepath.Ext(tc.path) == ".jsonc" {
				testsupport.RunFixtureGit(t, root, []string{"add", "--", tc.path})
			}
			in := Inspection{}
			writeLayer(t, filepath.Join(root, "lefthook.yml"), tc.main)
			testsupport.RunFixtureGit(t, root, []string{"add", "lefthook.yml"})
			err := in.Inspect(t.Context(), root, []byte(tc.main))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}
