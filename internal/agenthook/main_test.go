// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

var testConfigRoot string

// TestMain points the user configuration directory at a fresh temporary directory across
// Linux (XDG_CONFIG_HOME/HOME), macOS (HOME), and Windows (AppData/APPDATA) so tests never touch
// the developer's real configuration or claim keys.
func TestMain(m *testing.M) {
	root, cleanup, err := testsupport.IsolateUserConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "isolate user config: %v\n", err)
		os.Exit(2)
	}
	testConfigRoot = root
	// gh's account decides whether a stored review verdict counts, so no test may see the one of the host. The tests run as
	// fixtureStopReviewAccount.
	gh := filepath.Join(root, "gh")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder needs the owner search bit; 0o700 is least privilege
	if err := errors.Join(os.Setenv("GH_CONFIG_DIR", gh), os.Unsetenv("GH_TOKEN"), os.Unsetenv("GITHUB_TOKEN"), os.MkdirAll(gh, 0o700),
		os.WriteFile(filepath.Join(gh, "hosts.yml"), []byte("github.com:\n    user: fixture\n"), 0o600)); err != nil {
		fmt.Fprintf(os.Stderr, "isolate gh account: %v\n", err)
		os.Exit(2)
	}

	code := m.Run()
	cleanup()
	os.Exit(code)
}

func TestClaimKey_DefaultPathUnderTempRoot(t *testing.T) {
	if testConfigRoot == "" {
		t.Fatal("testConfigRoot not initialized by TestMain")
	}
	p, err := forge.DefaultClaimKeyPath()
	if err != nil {
		t.Fatalf("DefaultClaimKeyPath: %v", err)
	}
	rel, under, err := testsupport.PathUnder(testConfigRoot, filepath.Dir(p))
	if err != nil || !under {
		t.Fatalf("DefaultClaimKeyPath %s does not lie under testConfigRoot %s (rel: %s, %v)", p, testConfigRoot, rel, err)
	}
}
