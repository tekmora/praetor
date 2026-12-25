// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// #1205: the ruff.toml adoption scaffolds into a Python project leaves every Python file adoption
// writes alone, since ruff format would rewrite it to the project's target and the hooks run it
// on the host's python3; the project's own files stay covered.
func TestAdopt_Positive_ScaffoldedRuffSkipsAdoptedScripts(t *testing.T) {
	repo := newTestRepo(t, "pyml")
	mustWrite(t, filepath.Join(repo, "pyproject.toml"),
		"[project]\nname = \"pyml\"\nversion = \"0\"\nrequires-python = \">=3.14\"\ndependencies = [\"torch\"]\n")
	mustWrite(t, filepath.Join(repo, "model", "__init__.py"), "x = 1\n")
	report, err := Adopt(t.Context(), AdoptOptions{Path: repo, Profile: "app-service", LockSourceRoot: checkpointLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Target  string   `toml:"target-version"`
		Exclude []string `toml:"extend-exclude"`
	}
	if err := util.DecodeTOML("ruff.toml", []byte(mustRead(t, filepath.Join(repo, "ruff.toml"))), &document); err != nil {
		t.Fatal(err)
	}
	excluded := func(rel string) bool {
		return slices.ContainsFunc(document.Exclude, func(entry string) bool { return rel == entry || strings.HasPrefix(rel, entry+"/") })
	}
	scripts := 0
	for _, rel := range writtenFiles(report, repo, false).paths {
		if !strings.HasSuffix(rel, ".py") {
			continue
		}
		scripts++
		if !excluded(rel) {
			t.Errorf("the scaffolded ruff.toml lets ruff rewrite %s", rel)
		}
	}
	if scripts < 3 || excluded("model/__init__.py") || document.Target != "" {
		t.Errorf("adopted scripts %d, project file excluded %v, target %q", scripts, excluded("model/__init__.py"), document.Target)
	}
}

// pythonAdoption returns a python-ml repository whose pyproject.toml holds project.
func pythonAdoption(t *testing.T, name, project string) string {
	t.Helper()
	repo := newTestRepo(t, name)
	mustWrite(t, filepath.Join(repo, "pyproject.toml"),
		"[project]\nname = \"p\"\nversion = \"0\"\ndependencies = [\"torch\"]\n"+project)
	return repo
}

// adoptPython adopts repo as a Python service and fails the test on any error.
func adoptPython(t *testing.T, repo, source string) *AdoptReport {
	t.Helper()
	report, err := Adopt(t.Context(), AdoptOptions{Path: repo, Profile: "app-service", LockSourceRoot: source})
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	if len(report.Errors) > 0 {
		t.Fatalf("adopt recorded errors: %v", report.Errors)
	}
	return report
}

// Positive: adoption warns with what the flavor apply says about the ruff.toml it wrote.
func TestAdopt_Positive_ScaffoldedRuffNoteIsAWarning(t *testing.T) {
	report := adoptPython(t, pythonAdoption(t, "pynone", ""), checkpointLockSource(t))
	const want = "flavor python-ml: ruff.toml sets no target-version and pyproject.toml declares no requires-python"
	if warned := strings.Join(report.Warnings, "\n"); !strings.Contains(warned, want) {
		t.Errorf("warnings %v", report.Warnings)
	}
}

// Boundary: a ruff.toml that is a link is the repository's own file: adoption leaves it and goes
// on, wherever it resolves (#1205).
func TestAdopt_Boundary_LinkedRuffConfigStays(t *testing.T) {
	const own = "line-length = 88\n"
	source := checkpointLockSource(t)
	for _, where := range []string{"inside", "outside"} {
		repo := pythonAdoption(t, "linked-"+where, "requires-python = \">=3.12\"\n")
		target := filepath.Join(t.TempDir(), "ruff.toml")
		if where == "inside" {
			target = filepath.Join(repo, "config", "ruff.toml")
		}
		mustWrite(t, target, own)
		if err := os.Symlink(target, filepath.Join(repo, "ruff.toml")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		adoptPython(t, repo, source)
		info, err := os.Lstat(filepath.Join(repo, "ruff.toml"))
		if err != nil || info.Mode()&os.ModeSymlink == 0 || mustRead(t, target) != own {
			t.Errorf("%s: the link or its file changed: %v", where, err)
		}
	}
}
