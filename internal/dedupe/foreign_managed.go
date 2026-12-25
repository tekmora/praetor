// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dedupe

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/cordanaLLM/praetor/internal/util"
)

// maxManagedTextBytes bounds one file read for the managed check (HISS-02).
const maxManagedTextBytes = 4 << 20

// managedFile is what ScanOptions.Managed answered for one file of the scanned repository.
type managedFile struct {
	engine bool
	note   string
}

// managedTexts tells which files of the scanned repository hold a text the engine writes or wrote there (ScanOptions.Managed). It reads
// each file once. A duplicate inside such files is not the repository's writing: it is fixed in the engine's text, and editing the copy here
// would only fork it from that text.
type managedTexts struct {
	root  string
	check func(relPath string, text []byte) (bool, string, error)
	known map[string]managedFile
}

// newManagedTexts returns the reader for the repository at root. In the engine itself no text counts as managed, because there the files are
// the source and a duplicate in them is to be fixed.
func newManagedTexts(root string, engine bool, check func(string, []byte) (bool, string, error)) *managedTexts {
	if engine {
		check = nil
	}
	return &managedTexts{root: root, check: check, known: make(map[string]managedFile)}
}

// split parts groups into the findings of the repository and the groups that lie only in engine text, whose expired entries it names as
// stale (nameExpiredEntries). Both are the classification of native and foreign groups.
func (m *managedTexts) split(groups []DuplicateGroup, report *DedupeReport) (findings, moved []DuplicateGroup, err error) {
	findings = make([]DuplicateGroup, 0, len(groups))
	for i := 0; i < len(groups) && i < maxDuplicatePairs; i++ {
		group := groups[i]
		engineOwned, err := m.holds(group)
		if err != nil {
			return nil, nil, err
		}
		if engineOwned {
			moved = append(moved, group)
			nameExpiredEntries(group, report)
		} else {
			findings = append(findings, group)
		}
	}
	return findings, moved, nil
}

// holds reports whether every location of group lies in engine text. Where each location holds engine text or carries a note on what ends a
// finding in it, it writes the notes to the locations of group, so a finding made only of files the engine writes says what to do.
func (m *managedTexts) holds(group DuplicateGroup) (bool, error) {
	if m.check == nil || len(group.Locations) == 0 {
		return false, nil
	}
	notes := make([]string, 0, len(group.Locations))
	all := true
	for i := 0; i < len(group.Locations) && i < maxDuplicatePairs; i++ {
		file, err := m.file(group.Locations[i])
		if err != nil || (!file.engine && file.note == "") {
			return false, err
		}
		all = all && file.engine
		notes = append(notes, file.note)
	}
	for i := range notes {
		group.Locations[i].EngineNote = notes[i]
	}
	return all, nil
}

// file answers for the file of loc. A file of another root is judged in its own repository.
func (m *managedTexts) file(loc FileLocation) (managedFile, error) {
	if loc.Root != "" && loc.Root != m.root {
		return managedFile{}, nil
	}
	if file, ok := m.known[loc.Path]; ok {
		return file, nil
	}
	file, err := m.compare(loc.Path)
	if err != nil {
		return managedFile{}, err
	}
	m.known[loc.Path] = file
	return file, nil
}

// compare reads the file at relPath below the root and asks the check about it. A file that lies outside the repository, by name or through
// a link, is not one the engine wrote there: it counts as the repository's own, unread.
func (m *managedTexts) compare(relPath string) (managedFile, error) {
	text, err := util.ReadConfinedLimited(m.root, filepath.FromSlash(relPath), maxManagedTextBytes)
	if errors.Is(err, util.ErrPathEscapesRoot) || errors.Is(err, util.ErrAbsoluteRelPath) {
		return managedFile{}, nil
	}
	if err != nil {
		return managedFile{}, fmt.Errorf("read %s for the managed check: %w", relPath, err)
	}
	engine, note, err := m.check(relPath, text)
	if err != nil {
		return managedFile{}, fmt.Errorf("compare %s with the engine's text: %w", relPath, err)
	}
	return managedFile{engine: engine, note: note}, nil
}
