// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package nodemanifest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// PnpmLockFile is the lockfile pnpm writes beside the workspace's package.json.
const PnpmLockFile = "pnpm-lock.yaml"

// MaxPnpmLockBytes bounds the pnpm-lock.yaml ResolveCatalogs reads (HISS-02).
const MaxPnpmLockBytes = 32 << 20

// maxPnpmLockDocuments bounds the YAML documents of one lockfile: pnpm 11 and newer write the
// lock of pnpm itself and of the config dependencies as a first document before the project's.
const maxPnpmLockDocuments = 4

// catalogProtocol starts a dependency range that names a pnpm catalog instead of a version:
// "catalog:" is the catalog called default, "catalog:<name>" a named one
// (https://pnpm.io/catalogs).
const catalogProtocol = "catalog:"

// defaultCatalog is the name pnpm-lock.yaml records the unnamed catalog under.
const defaultCatalog = "default"

type pnpmLockCatalogs struct {
	Catalogs map[string]map[string]struct {
		Specifier string `yaml:"specifier"`
	} `yaml:"catalogs"`
}

// WithoutPeers returns the manifest with only Dependencies and DevDependencies, for a reader that
// judges nothing else. pnpm-lock.yaml may lack the catalog entry of a package that only
// PeerDependencies names, so resolving that group would fail on a manifest pnpm installs.
func (m Manifest) WithoutPeers() Manifest {
	m.PeerDependencies, m.OptionalDependencies = nil, nil
	return m
}

// UsesCatalogs reports whether a dependency of the manifest names a pnpm catalog.
func (m Manifest) UsesCatalogs() bool {
	for _, group := range m.Groups() {
		for _, declared := range group {
			if strings.HasPrefix(declared, catalogProtocol) {
				return true
			}
		}
	}
	return false
}

// ResolveCatalogs returns the manifest with every catalog range replaced by the range the
// catalog gives that package, read from the pnpm-lock.yaml text in lock. The lock is the
// source because a catalog may come from a config dependency, whose files are not in the
// repository. A manifest without a catalog range is returned as it is and lock is not read. A
// range whose catalog entry the lock lacks is an error, never a guess.
func ResolveCatalogs(manifest Manifest, lock []byte) (Manifest, error) {
	if !manifest.UsesCatalogs() {
		return manifest, nil
	}
	catalogs, err := parseLockCatalogs(lock)
	if err != nil {
		return Manifest{}, err
	}
	for _, group := range []*map[string]string{
		&manifest.Dependencies, &manifest.DevDependencies, &manifest.PeerDependencies, &manifest.OptionalDependencies,
	} {
		if *group, err = resolveCatalogGroup(*group, catalogs); err != nil {
			return Manifest{}, err
		}
	}
	return manifest, nil
}

// resolveCatalogGroup returns a copy of one dependency group with its catalog ranges replaced.
func resolveCatalogGroup(group map[string]string, catalogs pnpmLockCatalogs) (map[string]string, error) {
	resolved := maps.Clone(group)
	for _, pkg := range slices.Sorted(maps.Keys(group)) {
		name, isCatalog := strings.CutPrefix(group[pkg], catalogProtocol)
		if !isCatalog {
			continue
		}
		if name == "" {
			name = defaultCatalog
		}
		specifier := catalogs.Catalogs[name][pkg].Specifier
		if specifier == "" {
			return nil, fmt.Errorf("%s has no entry for %s in catalog %q; run pnpm install", PnpmLockFile, pkg, name)
		}
		resolved[pkg] = specifier
	}
	return resolved, nil
}

// parseLockCatalogs reads the catalogs of the project's document, the last one of the lockfile.
func parseLockCatalogs(lock []byte) (pnpmLockCatalogs, error) {
	if len(lock) > MaxPnpmLockBytes {
		return pnpmLockCatalogs{}, fmt.Errorf("%s exceeds %d bytes", PnpmLockFile, MaxPnpmLockBytes)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(lock))
	var last pnpmLockCatalogs
	for range maxPnpmLockDocuments {
		var document pnpmLockCatalogs
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return last, nil
		}
		if err != nil {
			return pnpmLockCatalogs{}, fmt.Errorf("parse %s: %w", PnpmLockFile, err)
		}
		last = document
	}
	if err := decoder.Decode(new(pnpmLockCatalogs)); !errors.Is(err, io.EOF) {
		return pnpmLockCatalogs{}, fmt.Errorf("%s holds more than %d documents", PnpmLockFile, maxPnpmLockDocuments)
	}
	return last, nil
}
