// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/clientjson"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

// renovateMerge is what one adoption makes of a Renovate configuration.
type renovateMerge struct {
	data    []byte
	changed bool
	preset  sharedPreset
	paths   []string
	// branch is the one a pin manager written here follows, engineBranch the engine's default one.
	branch, engineBranch string
	// declared are the paths the managed-files entry has to list, files says what became of it where not a rewrite.
	declared []string
	files    string
	// removed names the entries taken out because the preset has their effect, kept the edited ones that stay as they
	// are, unlisted the paths and package names a rewrite of an entry of adoption's no longer lists.
	removed, kept, unlisted []string
}

// mergeRenovateAdoptionRules returns data with the entries adoption owns: the managed files, the engine packages and
// the workflow pin manager, the last two outside the engine's own repository.
func mergeRenovateAdoptionRules(ctx context.Context, s *adoptSession, data []byte, paths []string) (*renovateMerge, error) {
	engine, err := engineRepository(ctx, s.repoPath)
	if err != nil {
		return nil, err
	}
	preset, err := readSharedPreset(ctx, s.repoPath, data)
	if err != nil {
		return nil, err
	}
	branch, _, err := renovatePinBranch(ctx, s.opts.LockSourceRoot, data)
	if err != nil {
		return nil, err
	}
	engineBranch, unrecorded := recordedEngineBranch(ctx, s.opts.LockSourceRoot)
	if unrecorded != nil {
		engineBranch = forge.FallbackDefaultBranch
	}
	m := &renovateMerge{data: data, preset: preset, paths: paths, branch: branch, engineBranch: engineBranch}
	if err := m.settle(0, func() error { return m.writeFiles(ctx) }); err != nil || engine {
		return m, err
	}
	if err := m.settle(1, func() error { return m.writeEngine(ctx) }); err != nil {
		return nil, err
	}
	err = m.settle(2, func() error {
		next, changed, err := mergeEnginePin(ctx, s, m.data)
		return m.take(next, changed, err)
	})
	m.nameOtherBranch()
	return m, err
}

// nameOtherBranch names the pin manager that stays because it follows another branch than the engine's default one, for
// which the preset carries a manager: Renovate runs both.
func (m *renovateMerge) nameOtherBranch() {
	if !m.preset.read || m.branch == m.engineBranch || slices.Contains(m.kept, pinEntryName) {
		return
	}
	carried, err := renderRenovatePinManager(m.engineBranch)
	if err != nil || !slices.ContainsFunc(m.preset.managers, func(one jsontext.Value) bool { return clientjson.SameValue(one, carried) }) {
		return
	}
	held, err := renovateEntries(m.data, "customManagers")
	if err == nil && slices.ContainsFunc(held, func(one jsontext.Value) bool {
		return entryMember(one, "description") == renovatePinDescription && !clientjson.SameValue(one, carried)
	}) {
		m.kept = append(m.kept, pinEntryName)
	}
}

// settle runs write, the merge adoption makes without the preset, for the owned entry at index, unless the preset
// stands in for it: then it writes none and removes the copies. Where the preset has the effect of the entry, or may
// have it, adoption never rewrites one the configuration holds: a later run would remove what this one wrote.
func (m *renovateMerge) settle(index int, write func() error) error {
	owned, err := m.preset.entries(m.data, m.paths, m.branch)
	if err != nil {
		return write() // which reads the same document and says why it refuses it
	}
	entry := owned[index]
	switch {
	case !m.preset.keepsEdited(entry):
		return write()
	case m.preset.unread != nil || entry.out != "":
		return m.keep(index, entry, write)
	}
	return m.leave(index, entry)
}

// keep runs write and takes its result back where it changed an edited entry the configuration holds in the place of
// entry, which then stays as it is. A text an earlier release wrote may be rewritten.
func (m *renovateMerge) keep(index int, entry ownedEntry, write func() error) error {
	held, err := renovateEntries(m.data, entry.member)
	if err != nil {
		return write()
	}
	before := *m
	if err := write(); err != nil {
		return err
	}
	after, err := renovateEntries(m.data, entry.member)
	if err != nil {
		return err
	}
	changed := func(old jsontext.Value) bool {
		return entry.edited(old) && !slices.ContainsFunc(after, sameAsOneOf(old))
	}
	if slices.ContainsFunc(held, changed) {
		*m = before
		m.kept = append(m.kept, entry.name)
		if index == 0 {
			m.files = "kept the Praetor-managed files entry as it is"
		}
	}
	return nil
}

// leave writes nothing for entry, whose effect the preset has: it removes each text a release wrote and keeps each edited
// one.
func (m *renovateMerge) leave(index int, entry ownedEntry) error {
	entries, err := renovateEntries(m.data, entry.member)
	if err != nil {
		return err
	}
	if index == 0 {
		m.declared, m.files = nil, renovateSharedPreset+" carries the Praetor-managed files"
	}
	if slices.ContainsFunc(entries, entry.edited) {
		m.kept = append(m.kept, entry.name)
	}
	// One entry at a time: clientjson.ReplaceArray takes out no more than one.
	for i := len(entries) - 1; i >= 0; i-- {
		if !entry.written(entries[i]) {
			continue
		}
		m.unlisted = append(m.unlisted, m.preset.keepsOn(entries[i])...) // as a rewrite without the preset would drop them
		entries = slices.Delete(slices.Clone(entries), i, i+1)
		next, err := withRenovateEntries(m.data, entry.member, entries)
		if err := m.take(next, true, err); err != nil {
			return err
		}
		m.removed = append(m.removed, entry.name)
	}
	return nil
}

// writeFiles merges the managed-files entry.
func (m *renovateMerge) writeFiles(ctx context.Context) error {
	listed := listedValues(m.data, renovateRuleDescription, "matchFileNames")
	next, declared, changed, err := mergeRenovateRule(ctx, m.data, m.paths)
	m.declared = declared
	if changed {
		m.unlist(listed, declared)
	}
	return m.take(next, changed, err)
}

// writeEngine merges the engine entry.
func (m *renovateMerge) writeEngine(ctx context.Context) error {
	listed := listedValues(m.data, renovateEngineDescription, "matchPackageNames")
	next, changed, err := mergeRenovateEngineRule(ctx, m.data)
	if changed {
		m.unlist(listed, renovateEngineNames())
	}
	return m.take(next, changed, err)
}

// listedValues returns the values of matcher in the packageRules entry of data described description, none where the
// document is one the merge refuses, which says why.
func listedValues(data []byte, description, matcher string) []string {
	var listed []string
	if rules, err := renovateRulesIn(data); err == nil {
		for _, rule := range rules {
			if object, _ := decodeRenovateRule(rule); entryMember(rule, "description") == description {
				listed = append(listed, stringMembers(object, matcher)...)
			}
		}
	}
	return listed
}

// unlist records the values of listed that a rewrite into kept drops.
func (m *renovateMerge) unlist(listed, kept []string) {
	for _, value := range listed {
		if !slices.Contains(kept, value) {
			m.unlisted = append(m.unlisted, value)
		}
	}
}

// take makes next the configuration when changed says a merge changed it.
func (m *renovateMerge) take(next []byte, changed bool, err error) error {
	if err == nil && changed {
		m.data, m.changed = next, true
	}
	return err
}

// withRenovateEntries returns data with entries in its array member, and without the member when none is left.
func withRenovateEntries(data []byte, member string, entries []jsontext.Value) ([]byte, error) {
	text, crlf, err := normalizeRenovateDocument(data)
	if err != nil {
		return nil, err
	}
	var encoded []byte
	if len(entries) > 0 {
		encoded, err = encodeRenovateArray(text, member, entries)
	} else if encoded, err = clientjson.RemoveMember([]byte(text), member); err != nil {
		err = fmt.Errorf("remove Renovate %s: %w", member, err)
	}
	if err != nil {
		return nil, err
	}
	return []byte(util.RestoreLineEndings(string(encoded), crlf)), nil
}

// renovateEntries returns the entries of the array member, packageRules or customManagers, of the configuration data.
func renovateEntries(data []byte, member string) ([]jsontext.Value, error) {
	text, _, err := normalizeRenovateDocument(data)
	if err != nil {
		return nil, err
	}
	root, err := clientjson.DecodeObject([]byte(text))
	if err != nil {
		return nil, renovateUnsafe("it is not one JSON object")
	}
	if member == "customManagers" {
		return readRenovatePinManagers(root)
	}
	return renovatePackageRules(root)
}

func renovateRulesIn(data []byte) ([]jsontext.Value, error) {
	return renovateEntries(data, "packageRules")
}

// entryMember returns the string member name of entry, "" when entry is no object or has no such string.
func entryMember(entry jsontext.Value, name string) string {
	object, _ := decodeRenovateRule(entry)
	value, _ := object.Get(name)
	return clientjson.StringValue(value)
}

// keptAdvice says what becomes of an edited entry that stays.
func (m *renovateMerge) keptAdvice() string {
	if m.preset.unread != nil {
		return "adoption does not rewrite it while " + renovateSharedPreset + " is not read"
	}
	return "remove it by hand to leave it to " + renovateSharedPreset
}

// report warns about a preset that does not count and about each edited entry that stays, one line each, and returns
// what the report line of rel adds.
func (m *renovateMerge) report(s *adoptSession, rel string) string {
	if m.preset.unread != nil {
		s.report.addWarning("renovate-shared-preset: %s was not read, so adoption adds to %s what it writes without it: %v",
			renovateSharedPreset, rel, m.preset.unread)
	} else if note := m.preset.note(m.data); note != "" {
		s.report.addWarning("renovate-shared-preset: %s:%s", rel, note)
	}
	if len(m.kept) > 0 {
		s.report.addWarning("renovate-shared-preset: %s keeps %s as it is, though it is not what adoption writes anew; "+
			"%s", rel, strings.Join(m.kept, " and "), m.keptAdvice())
	}
	detail := ""
	if len(m.unlisted) > 0 {
		detail = "; no longer listed by adoption's entries: " + strings.Join(m.unlisted, ", ")
	}
	if len(m.removed) > 0 {
		detail += "; removed, because " + renovateSharedPreset + " has the same effect: " + strings.Join(m.removed, ", ")
	}
	return detail
}
