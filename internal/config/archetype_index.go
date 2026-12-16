package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// One extra directory entry permits the facets directory alongside 256 profiles.
const maxArchetypeDirectoryEntries = maxLockEntries + 1

// The same bounded index validates on-disk catalogs and prospective replacements.
// Snapshot keys are absolute paths, selected and validated by the projection API.
func indexArchetypesWithSnapshots(ctx context.Context, root, dir string, snapshots map[string][]byte) (map[string]string, error) {
	directory, err := contextopt.OpenDirectory(ctx, dir)
	var entries []os.DirEntry
	if err != nil {
		absent, inspectErr := util.DirectoryAbsentContext(ctx, dir, err)
		if !absent {
			return nil, fmt.Errorf("read archetype directory %s: %w", dir, inspectErr)
		}
		// A projection may introduce the first entries of a new catalog.
		if snapshots == nil {
			return nil, nil
		}
	} else if entries, err = readArchetypeEntries(ctx, directory); err != nil {
		return nil, err
	}
	if err := validateProspectiveEntryCount(dir, entries, snapshots); err != nil {
		return nil, err
	}
	names, err := prospectiveArchetypeNames(dir, entries, snapshots)
	if err != nil {
		return nil, err
	}
	return indexArchetypeFiles(ctx, root, dir, names, snapshots)
}

// indexArchetypeFiles populates the archetype index mapping ID to path.
func indexArchetypeFiles(ctx context.Context, root, dir string, names []string, snapshots map[string][]byte) (map[string]string, error) {
	index := make(map[string]string, len(names))
	for i := 0; i < len(names) && i < maxLockEntries; i++ {
		path, err := confinedArchetypePath(root, dir, names[i])
		if err != nil {
			return nil, err
		}
		id, err := indexedArchetypeID(ctx, path, snapshots)
		if err != nil {
			return nil, err
		}
		if _, duplicate := index[id]; duplicate {
			return nil, fmt.Errorf("duplicate archetype ID %q in %s", id, dir)
		}
		index[id] = path
	}
	return index, nil
}

func readArchetypeEntries(ctx context.Context, root *os.Root) (entries []os.DirEntry, err error) {
	defer func() { err = errors.Join(err, root.Close()) }()
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, directory.Close()) }()
	entries, err = directory.ReadDir(maxArchetypeDirectoryEntries + 1)
	if err != nil && !contextopt.IsDirectoryEOF(err) {
		return nil, err
	}
	if len(entries) > maxArchetypeDirectoryEntries {
		return nil, fmt.Errorf("archetype directory exceeds %d entries", maxArchetypeDirectoryEntries)
	}
	return entries, ctx.Err()
}

func prospectiveArchetypeNames(dir string, entries []os.DirEntry, snapshots map[string][]byte) ([]string, error) {
	names := make(map[string]bool, len(entries))
	if err := recordEntryArchetypeNames(dir, entries, snapshots, names); err != nil {
		return nil, err
	}
	for path := range snapshots {
		if filepath.Dir(path) == dir {
			names[filepath.Base(path)] = true
		}
	}
	if len(names) > maxLockEntries {
		return nil, fmt.Errorf("archetype index exceeds %d YAML files", maxLockEntries)
	}
	result := make([]string, 0, len(names))
	for name := range names {
		result = append(result, name)
	}
	sort.Strings(result)
	return result, nil
}

// recordEntryArchetypeNames validates and collects YAML archetype file names from directory entries.
func recordEntryArchetypeNames(dir string, entries []os.DirEntry, snapshots map[string][]byte, names map[string]bool) error {
	for i := 0; i < len(entries) && i < maxArchetypeDirectoryEntries; i++ {
		entry := entries[i]
		_, replaced := snapshots[filepath.Join(dir, entry.Name())]
		if replaced && !entry.Type().IsRegular() {
			return fmt.Errorf("catalog replacement must target a regular file: %s", entry.Name())
		}
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".yaml") {
			names[entry.Name()] = true
		}
	}
	return nil
}

func validateProspectiveEntryCount(dir string, entries []os.DirEntry, snapshots map[string][]byte) error {
	names := make(map[string]bool, len(entries))
	for i := 0; i < len(entries) && i < maxArchetypeDirectoryEntries; i++ {
		names[entries[i].Name()] = true
	}
	for path := range snapshots {
		parent := filepath.Dir(path)
		if parent == dir {
			names[filepath.Base(path)] = true
		} else if filepath.Dir(parent) == dir {
			// A planned facet also creates its parent entry in the profile index.
			names[filepath.Base(parent)] = true
		}
	}
	if len(names) > maxArchetypeDirectoryEntries {
		return fmt.Errorf("prospective archetype directory exceeds %d entries", maxArchetypeDirectoryEntries)
	}
	return nil
}

// indexedArchetypeID decodes the whole archetype, not only its id, so on-disk and planned
// catalogs reject an invalid file when it is indexed rather than when it is first selected.
func indexedArchetypeID(ctx context.Context, path string, snapshots map[string][]byte) (string, error) {
	data, ok := snapshots[path]
	if !ok {
		var err error
		data, err = contextopt.ReadSnapshot(ctx, path)
		if err != nil {
			return "", err
		}
	}
	archetype, err := decodeArchetype(ctx, path, data)
	if err != nil {
		return "", err
	}
	return archetype.ID, nil
}
