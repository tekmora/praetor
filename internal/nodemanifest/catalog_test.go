// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package nodemanifest

import (
	"bytes"
	"maps"
	"strings"
	"testing"
)

// catalogLock has the two documents pnpm 12 writes: its own lock first, then the project's.
const catalogLock = `---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies: {}
---
lockfileVersion: '9.0'
catalogs:
  default:
    ajv:
      specifier: ^8.20.0
      version: 8.20.1
  shared:
    svelte:
      specifier: 5.63.0
      version: 5.63.0
`

// Positive: the unnamed and a named catalog give their range, in every group, and a plain range stays.
func TestResolveCatalogsReadsTheLock(t *testing.T) {
	declared := map[string]string{"ajv": "catalog:", "svelte": "catalog:shared", "vite": "8.4.5"}
	want := map[string]string{"ajv": "^8.20.0", "svelte": "5.63.0", "vite": "8.4.5"}
	manifest := Manifest{
		Dependencies: maps.Clone(declared), DevDependencies: maps.Clone(declared),
		PeerDependencies: maps.Clone(declared), OptionalDependencies: maps.Clone(declared),
	}
	resolved, err := ResolveCatalogs(manifest, []byte(catalogLock))
	if err != nil {
		t.Fatal(err)
	}
	for index, group := range resolved.Groups() {
		if !maps.Equal(group, want) {
			t.Errorf("group %d = %v, want %v", index, group, want)
		}
	}
	if !maps.Equal(manifest.Dependencies, declared) {
		t.Errorf("the caller's manifest changed: %v", manifest.Dependencies)
	}
}

// Negative: an entry the lock lacks, a broken lock and a repeated key are errors.
func TestResolveCatalogsRefusesWhatTheLockDoesNotSay(t *testing.T) {
	for name, tc := range map[string]struct{ declared, lock, want string }{
		"no lock":         {"catalog:shared", "", `no entry for svelte in catalog "shared"`},
		"unknown catalog": {"catalog:other", catalogLock, `no entry for svelte in catalog "other"`},
		"unknown package": {"catalog:", catalogLock, `no entry for svelte in catalog "default"`},
		"broken lock":     {"catalog:shared", "catalogs: [", "parse pnpm-lock.yaml"},
		"repeated key": {
			"catalog:shared", "catalogs:\n  shared:\n    svelte: {specifier: 1.0.0}\n    svelte: {specifier: 2.0.0}\n",
			"already defined",
		},
		"catalog in an earlier document only": {
			"catalog:shared", "catalogs:\n  shared:\n    svelte: {specifier: 1.0.0}\n---\nlockfileVersion: '9.0'\n",
			`no entry for svelte in catalog "shared"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ResolveCatalogs(Manifest{Dependencies: map[string]string{"svelte": tc.declared}}, []byte(tc.lock))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one naming %q", err, tc.want)
			}
		})
	}
}

// Boundary: without a catalog range the lock is not read; the document and byte bounds hold.
func TestResolveCatalogsBounds(t *testing.T) {
	plain := Manifest{Dependencies: map[string]string{"svelte": "5.63.0"}}
	if _, err := ResolveCatalogs(plain, []byte("catalogs: [")); err != nil {
		t.Fatalf("a manifest without a catalog read the lock: %v", err)
	}
	shared := Manifest{Dependencies: map[string]string{"svelte": "catalog:shared"}}
	project := "catalogs:\n  shared:\n    svelte: {specifier: 5.63.0}\n"
	atLimit := strings.Repeat("a: 1\n---\n", maxPnpmLockDocuments-1) + project
	if _, err := ResolveCatalogs(shared, []byte(atLimit)); err != nil {
		t.Fatalf("%d documents refused: %v", maxPnpmLockDocuments, err)
	}
	// Each refusal is told by its own words: a lock whose entry is out of reach fails anyway.
	if _, err := ResolveCatalogs(shared, []byte("a: 1\n---\n"+atLimit)); err == nil || !strings.Contains(err.Error(), "documents") {
		t.Fatalf("%d documents: err = %v, want the document bound", maxPnpmLockDocuments+1, err)
	}
	tooLong := append([]byte(project), bytes.Repeat([]byte("#"), MaxPnpmLockBytes)...)
	if _, err := ResolveCatalogs(shared, tooLong); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("a lock over the byte bound: err = %v, want the byte bound", err)
	}
}
