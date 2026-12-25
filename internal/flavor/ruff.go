// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/templates"
)

// The scaffolded ruff.toml sets no target-version (#1205). ruff reads the target from
// requires-python of the pyproject.toml beside a ruff.toml that sets none ("Inferring the Python
// version", https://docs.astral.sh/ruff/configuration/), and applies its own default release
// where none is stated. A target written by the scaffold overruled both: at py314 ruff format
// wrote "except A, B:", which no earlier interpreter parses.

// pyprojectFile is the Python project manifest ruff also reads its configuration from.
const pyprojectFile = "pyproject.toml"

// ruffConfigFile is the name python-ml scaffolds.
const ruffConfigFile = "ruff.toml"

// priorRuffDigests are the digests (util.CanonicalTextDigest) of the ruff.toml texts of earlier
// templates, keyed to what produced them. Each names one target-version whatever the project
// supports, so an unedited copy is refreshed (TemplateItem.Prior). flavor apply wrote the
// py314 text; the py311 one it never wrote, a comment line standing in until it scaffolded
// template bodies, and it is listed for a copy taken from the template. testdata/ruff-prior
// holds each text.
var priorRuffDigests = map[string]string{
	"3f4687265f3800c745725ca039ba5ae2bb6a6b5fa10134cc0e37945da651efd8": "target-version py311, the template up to eed57331",
	"ae203965150a715bde32ad10d439e903c6ef5707bcae1cd9433c1443d6ab2ce0": "target-version py314 for every project (the template from eed57331 to #1205)",
}

// ruffSearch lists the files ruff takes its configuration from in one directory, in its order:
// .ruff.toml, then ruff.toml, then pyproject.toml where it has a [tool.ruff] table.
func ruffSearch() *ConfigSearch {
	return &ConfigSearch{Tool: "ruff", Names: []string{".ruff.toml", ruffConfigFile, pyprojectFile}, Reads: ruffReads, Valid: validRuffConfig}
}

// pyproject is a decoded pyproject.toml. It is read by exact key, as ruff reads it: a struct would take
// [Tool.ruff] for [tool.ruff], and would not show a table header that holds nothing.
type pyproject map[string]any

// configuresRuff reports whether the manifest has a [tool.ruff] table, an empty one included.
func (p pyproject) configuresRuff() bool {
	tool, ok := p["tool"].(map[string]any)
	if !ok {
		return false
	}
	_, table := tool["ruff"].(map[string]any)
	return table
}

// requiresPython is the Python range the project states, or "".
func (p pyproject) requiresPython() string {
	project, ok := p["project"].(map[string]any)
	if !ok {
		return ""
	}
	if text, ok := project["requires-python"].(string); ok {
		return text
	}
	return ""
}

// readPyproject decodes the root pyproject.toml of repoPath. A repository without one decodes to
// the zero value; one that cannot be read or parsed is an error.
func readPyproject(repoPath string) (pyproject, error) {
	var document pyproject
	data, err := util.ReadConfinedLimited(repoPath, pyprojectFile, maxSettingBytes)
	if errors.Is(err, os.ErrNotExist) {
		return document, nil
	}
	if err != nil {
		return document, err
	}
	return decodePyproject(data)
}

// decodePyproject reads a pyproject.toml whose tables have the shape the format gives them. Any other
// is an error, not a manifest without ruff: ruff also reads a tool that is an array, and it refuses a
// project whose tool.ruff is no table, which a ruff.toml written beside it would hide.
func decodePyproject(data []byte) (pyproject, error) {
	var document pyproject
	// ruff reads past a byte-order mark, which the TOML decoder refuses.
	if err := util.DecodeTOML(pyprojectFile, gomanifest.TrimBOM(data), &document); err != nil {
		return nil, err
	}
	for _, key := range []string{"tool", "project"} {
		if value, set := document[key]; set {
			if _, table := value.(map[string]any); !table {
				return nil, fmt.Errorf("parse %s: %s is no table", pyprojectFile, key)
			}
		}
	}
	if tool, ok := document["tool"].(map[string]any); ok && tool["ruff"] != nil {
		if _, table := tool["ruff"].(map[string]any); !table {
			return nil, fmt.Errorf("parse %s: tool.ruff is no table", pyprojectFile)
		}
	}
	if project, ok := document["project"].(map[string]any); ok {
		if _, text := project["requires-python"].(string); !text && project["requires-python"] != nil {
			return nil, fmt.Errorf("parse %s: requires-python is no text", pyprojectFile)
		}
	}
	return document, nil
}

// assignsRuffKey is assignsTOMLKey for a file ruff reads, which may start with a byte-order
// mark the TOML decoder refuses.
func assignsRuffKey(content []byte) bool { return assignsTOMLKey(gomanifest.TrimBOM(content)) }

// validRuffConfig judges the shape of content as a ruff configuration under name: that it is TOML and
// holds a setting where ruff looks for one. It does not know ruff's options, so a wrong name or value is
// left to ruff. In pyproject.toml the [tool.ruff] table is the configuration, an empty one included. In
// its own files ruff refuses a tool table as an unknown field, a bare [tool] header included, so that
// content configures nothing.
func validRuffConfig(name string, content []byte) bool {
	if name == pyprojectFile {
		document, err := decodePyproject(content)
		return err == nil && document.configuresRuff()
	}
	var document map[string]any
	if util.DecodeTOML(name, gomanifest.TrimBOM(content), &document) != nil {
		return false
	}
	_, tool := document["tool"]
	return !tool && assignsRuffKey(content)
}

// ruffReads reports whether ruff takes name as configuration: every searched name but
// pyproject.toml, which ruff reads as configuration only where it has a [tool.ruff] table. A
// manifest that cannot be read shows no table; ruffFacts then withholds the scaffold.
func ruffReads(repoPath, name string) bool {
	if name != pyprojectFile {
		return true
	}
	document, err := readPyproject(repoPath)
	return err == nil && document.configuresRuff()
}

// ruffFacts withholds ruff.toml where pyproject.toml cannot be read: whether it configures ruff
// is then unknown, and a ruff.toml beside it would take precedence over that configuration.
func ruffFacts(_ context.Context, repoPath string) (templates.Context, string) {
	if _, err := readPyproject(repoPath); err != nil {
		return templates.Context{}, pyprojectFile + " cannot be read, so whether it configures ruff is unknown: " + err.Error()
	}
	return templates.Context{}, ""
}

// ruffNotes says what a written ruff.toml leaves to the reader: that the project states no
// minimum Python, and that the file takes precedence over a [tool.ruff] table, which only an
// earlier scaffold or --force can leave beside it.
func ruffNotes(repoPath string) []string {
	document, err := readPyproject(repoPath)
	if err != nil {
		return nil
	}
	var notes []string
	if document.requiresPython() == "" {
		notes = append(notes, ruffConfigFile+" sets no target-version and "+pyprojectFile+
			" declares no requires-python, so ruff applies its own default release")
	}
	if document.configuresRuff() {
		notes = append(notes, ruffConfigFile+" takes precedence over [tool.ruff] of "+pyprojectFile+
			", which ruff then ignores; delete "+ruffConfigFile+" to use the project's own table")
	}
	return notes
}
