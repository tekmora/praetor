// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/tools/apicompat"
	"github.com/cordanaLLM/praetor/tools/markdownlint"
	"github.com/cordanaLLM/praetor/tools/secrets"
)

const managedHolder = "SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>"

// TestManagedHolder checks the holder on each source shared with adopters.
func TestManagedHolder(t *testing.T) {
	check := func(name, text string) {
		t.Helper()
		if !strings.Contains(text, managedHolder) {
			t.Errorf("%s lacks the canonical holder", name)
		}
	}
	check(reuseRequirementsFile, reuseRequirementsTxt)
	for _, name := range config.RegisterSkillBundle() {
		check(name, sourceSkillText(t, name))
	}
	for _, family := range []struct {
		names []string
		read  func(string) ([]byte, error)
	}{
		{[]string{apicompat.GateFile, apicompat.PlaceholderFile}, apicompat.Read},
		{[]string{"verify.mjs", "no-private-scratch-links.mjs"}, markdownlint.Read},
		{secrets.Names(), secrets.Read},
	} {
		for _, name := range family.names {
			data, err := family.read(name)
			if err != nil {
				t.Fatal(err)
			}
			check(name, string(data))
		}
	}
}

// TestSecretsHolderMigration exercises both generations of the shipped gate.
func TestSecretsHolderMigration(t *testing.T) {
	engine := &engineFiles{paths: make(map[string]*enginePath)}
	if err := engine.addSecretsGate(); err != nil {
		t.Fatal(err)
	}
	for _, name := range secrets.Names() {
		content, err := secrets.Read(name)
		if err != nil {
			t.Fatal(err)
		}
		current := string(content)
		old := strings.Replace(current, "2026 Lusoris <", "2026 lusoris <", 1)
		checkSecretsMigration(t, engine, name, old, current)
		if name == secrets.GateFile {
			// Amussis still carries the program shipped before HEAD joined the scan.
			previous := mustRead(t, "testdata/secrets/main-before-head.go.prior")
			checkSecretsMigration(t, engine, name, previous, current)
		}
	}
}

// checkSecretsMigration checks classification and adoption of both supported line endings.
func checkSecretsMigration(t *testing.T, engine *engineFiles, name, old, current string) {
	t.Helper()
	edit := old + "// local change\n"
	rel := secrets.Directory + "/" + name
	if known, note := engine.path(rel).judge([]byte(old)); !known || note != engineTextEarlier {
		t.Errorf("%s: prior holder not recognized", rel)
	}
	if known, _ := engine.path(rel).judge([]byte(edit)); known {
		t.Errorf("%s: local changes mistaken for shipped bytes", rel)
	}
	for _, tc := range []struct{ input, want string }{
		{old, current}, {crlfText(old), crlfText(current)}, {current, current}, {edit, edit},
	} {
		s := familySession(t, false)
		mustWrite(t, filepath.Join(s.repoPath, rel), tc.input)
		for pass := 0; pass < 2; pass++ {
			if err := s.scaffoldSecretsGateAssets(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got, ok := familyFile(t, s, rel); !ok || got != tc.want {
				t.Fatalf("%s pass %d: unexpected refresh or lost edit", rel, pass)
			}
		}
	}
}
