// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dedupe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// DedupeExceptionsFileName is the generated HISS-19 exception file at repository root.
	DedupeExceptionsFileName = ".dedupe-exceptions.json"
	// MaxDedupeFileExceptions bounds generated entries independently of the manifest limit.
	MaxDedupeFileExceptions = 20000
	maxDedupeFileBytes      = 16 << 20
	foreignGroupHashVersion = 2
)

// DedupeFileException is one generated HISS-19 exception for one file and foreign clone group.
type DedupeFileException struct {
	Path     string `json:"path"`
	Group    string `json:"group"`
	Places   int    `json:"places"`
	Reason   string `json:"reason"`
	Category string `json:"category"`
	Entered  string `json:"entered"`
	Expires  string `json:"expires"`
}

type dedupeExceptionsFile struct {
	Version int                   `json:"version"`
	Entries []DedupeFileException `json:"entries"`
}

type foreignExceptionKey struct {
	path  string
	group string
}

type foreignExceptionEntry struct {
	file   DedupeFileException
	config config.Exception
}

type foreignExceptionIndex struct {
	entries map[foreignExceptionKey]*foreignExceptionEntry
	used    map[foreignExceptionKey]bool
}

// LoadDedupeExceptions reads the bounded generated exception file. Missing files mean no generated exceptions.
func LoadDedupeExceptions(ctx context.Context, repoPath string, today time.Time) ([]DedupeFileException, error) {
	if ctx == nil {
		return nil, errors.New("load dedupe exceptions requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file := filepath.Join(repoPath, DedupeExceptionsFileName)
	info, err := os.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", DedupeExceptionsFileName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", DedupeExceptionsFileName)
	}
	data, err := util.ReadFileLimited(file, maxDedupeFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", DedupeExceptionsFileName, err)
	}
	var held dedupeExceptionsFile
	if err := strictjson.Decode(data, &held, strictjson.Options{MaxBytes: maxDedupeFileBytes, MaxDepth: 4, MaxTokens: MaxDedupeFileExceptions * 20}); err != nil {
		return nil, fmt.Errorf("decode %s: %w", DedupeExceptionsFileName, err)
	}
	if err := validateDedupeExceptionsFile(held, today); err != nil {
		return nil, fmt.Errorf("validate %s: %w", DedupeExceptionsFileName, err)
	}
	return held.Entries, ctx.Err()
}

// ValidateDedupeExceptions applies the manifest exception rules to every generated entry.
func ValidateDedupeExceptions(entries []DedupeFileException, today time.Time) error {
	return validateDedupeExceptionsFile(dedupeExceptionsFile{Version: 1, Entries: entries}, today)
}

// validateDedupeExceptionsFile checks version, bound, order and every entry of the generated file.
func validateDedupeExceptionsFile(file dedupeExceptionsFile, today time.Time) error {
	if file.Version != 1 {
		return fmt.Errorf("version %d is unsupported; want 1", file.Version)
	}
	if len(file.Entries) > MaxDedupeFileExceptions {
		return fmt.Errorf("entries has %d entries; maximum is %d", len(file.Entries), MaxDedupeFileExceptions)
	}
	previous := ""
	for i, entry := range file.Entries {
		key := foreignExceptionKey{path: entry.Path, group: entry.Group}
		if i > 0 && keyString(key) == previous {
			return fmt.Errorf("entries[%d] repeats path %q and group %q", i, entry.Path, entry.Group)
		}
		if i > 0 && keyString(key) < previous {
			return fmt.Errorf("entries[%d] is not sorted by path and group", i)
		}
		previous = keyString(key)
		if err := validateDedupeEntry(entry, today); err != nil {
			return fmt.Errorf("entries[%d]: %w", i, err)
		}
	}
	return nil
}

// validateDedupeEntry applies the manifest rules to one entry. Its path is one exact file, so the signs of a glob that a manifest path
// may not hold, as in app/[id]/page.py, are part of the name here.
func validateDedupeEntry(entry DedupeFileException, today time.Time) error {
	if entry.Places < 1 {
		return errors.New("places must be positive")
	}
	if len(entry.Group) != 64 || strings.Trim(entry.Group, "0123456789abcdef") != "" {
		return errors.New("group must be a hash of 64 lowercase hexadecimal characters")
	}
	if entry.Path != path.Clean(entry.Path) || !filepath.IsLocal(entry.Path) || entry.Path == "." || strings.ContainsAny(entry.Path, "\\\x00\n") {
		return fmt.Errorf("path %q is no clean path of a file in the repository", entry.Path)
	}
	return config.ValidateExceptions([]config.Exception{{
		Rule: config.ExceptionRuleDedupe, Path: "generated-entry", Fingerprint: entry.Group,
		Reason: entry.Reason, Category: entry.Category, Entered: entry.Entered, Expires: entry.Expires,
	}}, today)
}

// keyString orders the entries: by path, then by group.
func keyString(key foreignExceptionKey) string {
	return key.path + "\x00" + key.group
}

// RenderDedupeExceptions renders entries in their stable generated-file form.
func RenderDedupeExceptions(entries []DedupeFileException) ([]byte, error) {
	copyEntries := append([]DedupeFileException{}, entries...) // never nil, which JSON writes as null
	sort.Slice(copyEntries, func(i, j int) bool {
		return keyString(foreignExceptionKey{path: copyEntries[i].Path, group: copyEntries[i].Group}) <
			keyString(foreignExceptionKey{path: copyEntries[j].Path, group: copyEntries[j].Group})
	})
	if err := ValidateDedupeExceptions(copyEntries, time.Now()); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(dedupeExceptionsFile{Version: 1, Entries: copyEntries}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", DedupeExceptionsFileName, err)
	}
	if data = append(data, '\n'); len(data) > maxDedupeFileBytes {
		return nil, fmt.Errorf("%s would hold %d bytes and the reader takes %d: shorten the reason", DedupeExceptionsFileName, len(data), maxDedupeFileBytes)
	}
	return data, nil
}

// newForeignExceptionIndex indexes the entries by file and group.
func newForeignExceptionIndex(entries []DedupeFileException) *foreignExceptionIndex {
	index := &foreignExceptionIndex{entries: make(map[foreignExceptionKey]*foreignExceptionEntry, len(entries)), used: make(map[foreignExceptionKey]bool, len(entries))}
	for _, entry := range entries {
		key := foreignExceptionKey{path: entry.Path, group: entry.Group}
		index.entries[key] = &foreignExceptionEntry{file: entry, config: config.Exception{
			Rule: config.ExceptionRuleDedupe, Path: entry.Path, Fingerprint: entry.Group,
			Reason: entry.Reason, Category: entry.Category, Entered: entry.Entered, Expires: entry.Expires,
		}}
	}
	return index
}

// match returns the entry of path and group, whether it was given for this number of places, and whether there is one.
func (index *foreignExceptionIndex) match(path, group string, places int) (*foreignExceptionEntry, bool, bool) {
	if index == nil {
		return nil, false, false
	}
	key := foreignExceptionKey{path: path, group: group}
	entry, ok := index.entries[key]
	if !ok {
		return nil, false, false
	}
	index.used[key] = true
	return entry, entry.file.Places == places, true
}

// stale reports each entry that excused nothing. A scan without the foreign scanner has judged none of them.
func (index *foreignExceptionIndex) stale(report *DedupeReport) {
	if index == nil || report.ForeignSkipped != "" {
		return
	}
	keys := make([]foreignExceptionKey, 0, len(index.entries))
	for key := range index.entries {
		if !index.used[key] {
			keys = append(keys, key)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keyString(keys[i]) < keyString(keys[j]) })
	const maxReported = 100
	for i, key := range keys {
		if i == maxReported {
			rest := len(keys) - maxReported
			report.StaleExceptions = append(report.StaleExceptions, fmt.Sprintf("%d more generated dedupe exception(s) are stale; remove them", rest))
			break
		}
		report.StaleExceptions = append(report.StaleExceptions, fmt.Sprintf(
			"generated exceptions entry %s (HISS-19, group %s): excuses no foreign duplicate block; remove the entry", key.path, key.group))
	}
}

// foreignExtentHash is the hash of a group with the number of its places in each file and all their lines. A copy pasted right below another
// one is the same place with more lines. The files of other roots are told apart in the hash the group has already, so their names here
// need no root, and a scan with other roots gives the same hash.
func foreignExtentHash(group DuplicateGroup) string {
	type extent struct{ places, lines int }
	extents := make(map[string]extent, len(group.Locations))
	for i := 0; i < len(group.Locations) && i < maxDuplicatePairs; i++ {
		loc := group.Locations[i]
		extents[loc.Path] = extent{places: extents[loc.Path].places + 1, lines: extents[loc.Path].lines + loc.lines}
	}
	values := make([]string, 0, len(extents))
	for file, held := range extents {
		values = append(values, fmt.Sprintf("%s\x00%d places, %d lines", file, held.places, held.lines))
	}
	sort.Strings(values)
	return sha256Digest(group.Hash + "\n" + strings.Join(values, "\n"))
}

// computeJscpdGroupHash returns the part of the version 2 hash that all blocks of one text in the same files share: the language, the
// digests of the copied texts and the files. Where in a file a copy stands is not part of it.
func computeJscpdGroupHash(language string, dups []rawJscpdDuplicate, locations []FileLocation, mainAbs string, roots []rootMapping) string {
	fragments := make(map[string]struct{}, len(dups))
	files := make(map[string]struct{}, len(locations))
	for i := 0; i < len(dups) && i < maxDuplicatePairs; i++ {
		sum := sha256Digest(dups[i].Fragment)
		fragments[sum] = struct{}{}
	}
	for i := 0; i < len(locations) && i < maxDuplicatePairs; i++ {
		rootKey, rel := relPathForGroupHash(locationAbsolutePath(locations[i], mainAbs, roots), mainAbs, roots)
		files[rootKey+"\x00"+rel] = struct{}{}
	}
	values := make([]string, 0, len(fragments)+len(files))
	for fragment := range fragments {
		values = append(values, "fragment:"+fragment)
	}
	for file := range files {
		values = append(values, "file:"+file)
	}
	sort.Strings(values)
	text := "v" + fmt.Sprint(foreignGroupHashVersion) + "\n" + language + "\n" + strings.Join(values, "\n")
	return sha256Digest(text)
}

// sha256Digest is the SHA-256 of value in hexadecimal digits.
func sha256Digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// locationAbsolutePath joins the path of loc to the root it was found in.
func locationAbsolutePath(loc FileLocation, mainAbs string, roots []rootMapping) string {
	root := mainAbs
	for i := 0; i < len(roots) && i < 1000; i++ {
		if roots[i].raw == loc.Root {
			root = roots[i].abs
			break
		}
	}
	return filepath.Join(root, filepath.FromSlash(loc.Path))
}
