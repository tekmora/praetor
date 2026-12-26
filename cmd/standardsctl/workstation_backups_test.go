package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/workstation"
)

// backupsFixture writes an install manifest and five backup folders beside the binaries it names.
func backupsFixture(t *testing.T) (manifest, binDir string) {
	t.Helper()
	root := t.TempDir()
	binDir, manifest = filepath.Join(root, "bin"), filepath.Join(root, "install.json")
	for i := range workstation.KeptBackups + 2 {
		path := filepath.Join(binDir, fmt.Sprintf(".praetor-workstation-backup-%d", i))
		mkdirAll(t, path)
		if err := os.WriteFile(filepath.Join(path, "praetorctl"), []byte("12345"), 0o600); err != nil {
			t.Fatal(err)
		}
		taken := time.Now().Add(-time.Duration(i+1) * time.Hour)
		if err := os.Chtimes(filepath.Join(path, "praetorctl"), taken, taken); err != nil {
			t.Fatal(err)
		}
	}
	document := config.InstallManifest{
		Version: config.InstallManifestVersion, InstalledAt: time.Now().UTC().Format(time.RFC3339), EngineCommit: strings.Repeat("a", 40), BinDir: binDir,
		Binaries: map[string]config.InstalledBinary{"praetorctl": {SHA256: strings.Repeat("b", 64)}},
		Previous: &config.InstalledPrevious{EngineCommit: strings.Repeat("c", 40), Backup: filepath.Join(binDir, ".praetor-workstation-backup-4")},
	}
	if err := config.WriteInstallManifest(manifest, document); err != nil {
		t.Fatal(err)
	}
	return manifest, binDir
}

// The listing removes nothing and says what would go. --remove takes exactly those folders and still
// reports the others.
func TestRunWorkstationBackups(t *testing.T) {
	manifest, binDir := backupsFixture(t)
	for _, tc := range []struct {
		args                             []string
		listed, removable, removed, left int
	}{{nil, 5, 1, 0, 5}, {[]string{"--remove"}, 5, 0, 1, 4}, {nil, 4, 0, 0, 4}} {
		out, err := captureStdout(t, func() error { return runWorkstation(append([]string{"backups", "--manifest", manifest}, tc.args...)) })
		var report workstation.BackupReport
		if err != nil || json.Unmarshal([]byte(out), &report) != nil {
			t.Fatalf("%v: %v, %q", tc.args, err, out)
		}
		entries, readErr := os.ReadDir(binDir)
		if readErr != nil || len(report.Backups) != tc.listed || report.Removable != tc.removable || report.RemovableBytes != int64(5*tc.removable) ||
			report.Removed != tc.removed || report.RemovedBytes != int64(5*tc.removed) || len(entries) != tc.left {
			t.Fatalf("%v: %+v, %d folders left, %v", tc.args, report, len(entries), readErr)
		}
	}
}

// A folder that cannot be read fails the command, which still prints its report.
func TestRunWorkstationBackups_Negative_Unreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("the mode of a folder does not keep this user out")
	}
	manifest, binDir := backupsFixture(t)
	closed := filepath.Join(binDir, ".praetor-workstation-backup-0")
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the closed folder opens again so that the test folder can be removed
		if err := os.Chmod(closed, 0o700); err != nil { // #nosec G302 -- so the test folder can be removed
			t.Error(err)
		}
	})
	out, err := captureStdout(t, func() error { return runWorkstation([]string{"backups", "--remove", "--manifest", manifest}) })
	if err == nil || !strings.Contains(err.Error(), closed) || !strings.Contains(out, `"bin_dir"`) {
		t.Fatalf("%v, %q", err, out)
	}
}

// Without a readable manifest nothing is listed or removed.
func TestRunWorkstationBackups_Negative_NoManifest(t *testing.T) {
	manifest, binDir := backupsFixture(t)
	if err := os.WriteFile(manifest, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"backups", "--remove", "--manifest", manifest}, {"backups", "--manifest", manifest + ".missing"}, {"backups", "--manifest", manifest, "stray"}} {
		if err := runWorkstation(args); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
	if err := runWorkstation([]string{"backups", "stray"}); err == nil || !strings.Contains(err.Error(), "no positional arguments") {
		t.Fatalf("a stray word: %v", err)
	}
	if entries, err := os.ReadDir(binDir); err != nil || len(entries) != workstation.KeptBackups+2 {
		t.Fatalf("%d folders left, %v", len(entries), err)
	}
}
