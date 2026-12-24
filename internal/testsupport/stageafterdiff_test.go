// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The git of StageAfterDiff stages the file after the diff of a change set and after no other call, and answers as git does.
func TestStageAfterDiff_3D(t *testing.T) {
	root := t.TempDir()
	git := func(args ...string) (string, error) { return util.RunGit(t.Context(), root, args...) }
	if out, err := git("init", "-q"); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(root, "new.sh"), []byte("echo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	StageAfterDiff(t, root, "new.sh")
	staged := func() string {
		out, err := git("ls-files")
		if err != nil {
			t.Fatalf("git ls-files: %v", err)
		}
		return out
	}
	if out, err := git("diff", "--name-only"); err != nil || out != "" || staged() != "" {
		t.Errorf("a diff that lists no change set: %q %v, index %q", out, err, staged())
	}
	if _, err := git("diff", "--no-relative", "--name-only", "no-such-revision"); err == nil || !strings.Contains(err.Error(), "128") {
		t.Errorf("a failing diff: %v", err)
	}
	if got := staged(); got != "new.sh" {
		t.Errorf("after the diff of a change set the index holds %q", got)
	}
}
