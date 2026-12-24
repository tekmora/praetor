// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor

import (
	"context"
	"errors"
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
	return &ConfigSearch{Tool: "ruff", Names: []string{".ruff.toml", ruffConfigFile, pyprojectFile}, Reads: ruffReads}
}

// pyproject is what the ruff scaffold reads of pyproject.toml.
type pyproject struct {
	Project struct {
		RequiresPython string `toml:"requires-python"`
	} `toml:"project"`
	// Tool is read by key: an empty [tool.ruff] table decodes to a present key only.
	Tool map[string]any `toml:"tool"`
}

// configuresRuff reports whether the manifest has a [tool.ruff] table, an empty one included.
func (p pyproject) configuresRuff() bool {
	_, ok := p.Tool["ruff"]
	return ok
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
	// ruff reads past a byte-order mark, which the TOML decoder refuses.
	err = util.DecodeTOML(pyprojectFile, gomanifest.TrimBOM(data), &document)
	return document, err
}

// assignsRuffKey is assignsTOMLKey for a file ruff reads, which may start with a byte-order
// mark the TOML decoder refuses.
func assignsRuffKey(content []byte) bool { return assignsTOMLKey(gomanifest.TrimBOM(content)) }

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
	if document.Project.RequiresPython == "" {
		notes = append(notes, ruffConfigFile+" sets no target-version and "+pyprojectFile+
			" declares no requires-python, so ruff applies its own default release")
	}
	if document.configuresRuff() {
		notes = append(notes, ruffConfigFile+" takes precedence over [tool.ruff] of "+pyprojectFile+
			", which ruff then ignores; delete "+ruffConfigFile+" to use the project's own table")
	}
	return notes
}
