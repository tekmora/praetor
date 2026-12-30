package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func mkdirAll(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestHostClientEnvTakesNothingFromTheProcessForAForeignHome(t *testing.T) {
	t.Setenv("APPDATA", filepath.Join(t.TempDir(), "roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(t.TempDir(), "local"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "xdg"))
	home := t.TempDir()

	own := hostClientEnv(home, false)
	if own.GOOS != runtime.GOOS || own.Home != home || own.AppData == "" || own.LocalAppData == "" || own.ConfigHome == "" {
		t.Fatalf("own home must carry the process locations: %+v", own)
	}
	foreign := hostClientEnv(home, true)
	if foreign.Home != home || foreign.AppData != "" || foreign.LocalAppData != "" || foreign.ConfigHome != "" {
		t.Fatalf("foreign home must derive from the home alone: %+v", foreign)
	}
	if foreign.Getenv != nil {
		t.Fatal("foreign: the running user's relocation variables must not move a foreign home")
	}
}

// Positive + negative: the own-home environment reads verified relocation variables and
// never the unverified Antigravity ones, so harvest keeps AGY on its default root.
func TestHostClientEnvReadsOnlyVerifiedRelocations(t *testing.T) {
	codex := t.TempDir()
	t.Setenv("CODEX_HOME", codex)
	t.Setenv("ANTIGRAVITY_CONFIG_DIR", t.TempDir())
	home := t.TempDir()
	own := hostClientEnv(home, false)
	if own.Getenv == nil {
		t.Fatal("own home must consult verified relocation variables")
	}
	if got := own.Getenv("CODEX_HOME"); got != codex {
		t.Fatalf("CODEX_HOME = %q, want %q", got, codex)
	}
	if got := own.Getenv("ANTIGRAVITY_CONFIG_DIR"); got != "" {
		t.Fatalf("unverified ANTIGRAVITY_CONFIG_DIR leaked: %q", got)
	}
	roots, err := harvestClientRoots(own)
	if err != nil || roots.AGYConfig != filepath.Join(home, ".gemini", "config") {
		t.Fatalf("AGY root = %q, %v; want the default under %s", roots.AGYConfig, err, home)
	}
}

func TestHostClientEnvAnchorsARelativeHome(t *testing.T) {
	t.Chdir(t.TempDir())
	if got := hostClientEnv("home", true).Home; !filepath.IsAbs(got) || filepath.Base(got) != "home" {
		t.Fatalf("relative home was not anchored: %q", got)
	}
	if got := hostClientEnv("", true).Home; got != "" {
		t.Fatalf("an empty home must stay empty so the helper rejects it, got %q", got)
	}
}

func TestHarvestClientRoots(t *testing.T) {
	home := t.TempDir()
	ide := mkdirAll(t, filepath.Join(home, ".gemini", "antigravity-ide", "brain"))
	legacy := mkdirAll(t, filepath.Join(home, ".gemini", "antigravity", "brain"))

	roots, err := harvestClientRoots(hostClientEnv(home, true))
	if err != nil {
		t.Fatalf("harvestClientRoots: %v", err)
	}
	if roots.AGYConfig != filepath.Join(home, ".gemini", "config") {
		t.Fatalf("configuration root = %q", roots.AGYConfig)
	}
	if !slices.Equal(roots.AGYBrains, []string{legacy, ide}) {
		t.Fatalf("brain roots = %v, want both spellings in winning order", roots.AGYBrains)
	}
	if filepath.Base(roots.ClaudeDesktopConfig) != "claude_desktop_config.json" {
		t.Fatalf("desktop configuration = %q", roots.ClaudeDesktopConfig)
	}
	if (roots.PowerShellHistory != "") != (runtime.GOOS == "windows") {
		t.Fatalf("PowerShell history applies to Windows only, got %q", roots.PowerShellHistory)
	}
}

func TestHarvestClientRootsRejectsAnEmptyHome(t *testing.T) {
	t.Parallel()
	if _, err := harvestClientRoots(hostClientEnv("", true)); err == nil {
		t.Fatal("an empty home must be rejected")
	}
}
