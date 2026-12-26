// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/buildid"
	"github.com/cordanaLLM/praetor/internal/clientjson"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/generated"
	"github.com/cordanaLLM/praetor/internal/util"
)

const renovateGate = "renovate-engine-bumps: "

// auditRenovateEntries judges the entries adoption owns in the Renovate configuration data, read from rel. The shared
// preset stands in for what it has the effect of, and each copy beside it is reported. A preset that does not count, or
// was not read, passes no missing entry, and one line says why.
func auditRenovateEntries(ctx context.Context, s *adoptSession, rel string, data []byte, running buildid.Identity) (string, error) {
	preset, err := auditedPreset(ctx, s, data)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s%w", renovateGate, err)
	}
	line, paths, err := auditOwnedEntries(ctx, s, rel, data, preset, running)
	if err == nil && preset.read {
		line, err = auditPresetCopies(ctx, s, rel, data, preset, paths, line)
	}
	note := preset.note(data)
	switch {
	case err == nil:
		return line + note, nil
	case note == "":
		return "", err
	}
	return "", fmt.Errorf("%w.%s", err, note)
}

// auditedPreset returns what the audit of data takes the shared preset to give. Where adoption.decline names
// renovate-ignore, adoption writes and removes nothing there, so the configuration is judged as one that does not name
// the preset.
func auditedPreset(ctx context.Context, s *adoptSession, data []byte) (sharedPreset, error) {
	if namesSharedPreset(data) {
		manifest, _ := declaredManifest(ctx, s.repoPath)
		verdict, err := AuditDecline(manifest, "renovate-ignore")
		if err != nil {
			return sharedPreset{}, err
		}
		if verdict.Declined {
			return sharedPreset{declined: true}, nil
		}
	}
	return readSharedPreset(ctx, s.repoPath, data)
}

// auditOwnedEntries judges the entries of adoption's in data: the engine packages, beside the shared preset the managed
// files and the pins too, and the pin manager against what running writes. paths are the managed paths, read for a
// configuration that names the preset.
func auditOwnedEntries(ctx context.Context, s *adoptSession, rel string, data []byte, preset sharedPreset,
	running buildid.Identity) (line string, paths []string, err error) {
	line, err = auditEngineEntry(ctx, rel, data, preset)
	if err == nil && preset.judged() {
		line, paths, err = auditLeftEntries(ctx, s, rel, data, preset, line)
	}
	if err != nil {
		return "", nil, err
	}
	judged, err := auditRenovatePinRule(ctx, s, rel, data, running, line, func(found jsontext.Value) string {
		return preset.keptRepair(data, 2, found)
	})
	if err == nil && judged != line {
		judged = withWarning(line, judged)
	}
	return judged, paths, err
}

// auditEngineEntry judges that updates of the engine packages are off, by the preset or by the configuration. An
// offline audit, which every generated pre-commit hook runs, asks for no preset: where the preset could carry a missing
// entry it warns, and the pre-push hook and CI judge the same online.
func auditEngineEntry(ctx context.Context, rel string, data []byte, preset sharedPreset) (string, error) {
	owned, unreadable := preset.entries(data, nil, pinBranchOf(data))
	if unreadable == nil && owned[1].covered() {
		return "[PASS] " + renovateGate + rel + " leaves the engine to " + renovateSharedPreset + ".", nil
	}
	_, changed, err := mergeRenovateEngineRule(ctx, data)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s%s: %w", renovateGate, rel, err)
	}
	if !changed {
		return "[PASS] " + renovateGate + rel + " disables engine packages; updates arrive through coordinated adoption.", nil
	}
	if preset.mayCarryUnasked(data, owned[1]) {
		return absentWarning(rel, []string{engineEntryName}), nil
	}
	line, err := renovateEngineMissing(ctx, rel, data, renovateEngineNow())
	if err != nil {
		return "", preset.withKeptRepair(data, 1, err)
	}
	return line, nil
}

// auditLeftEntries judges the managed files and the pins of a configuration that names the shared preset: each has to
// stand in data or in a preset that counts. Adoption removes a copy while the preset has its effect, so a preset that drops one
// would otherwise go unnoticed. It returns pass, the verdict so far, with a warning where one is due, and the managed
// paths.
func auditLeftEntries(ctx context.Context, s *adoptSession, rel string, data []byte, preset sharedPreset,
	pass string) (string, []string, error) {
	paths, err := auditManagedPaths(ctx, s.repoPath)
	if err != nil {
		return "", nil, fmt.Errorf("[FAIL] %s%w", renovateGate, err)
	}
	unheld, err := preset.unheld(data, paths)
	if err != nil {
		return "", nil, fmt.Errorf("[FAIL] %s%s: %w", renovateGate, rel, err)
	}
	var unasked, byHand []string
	unheld = slices.DeleteFunc(unheld, func(entry ownedEntry) bool {
		carried := preset.mayCarryUnasked(data, entry)
		if carried {
			unasked = append(unasked, entry.name)
		}
		return carried
	})
	for _, entry := range unheld {
		byHand = append(byHand, "add "+string(entry.want)+" to "+entry.member)
	}
	if len(unheld) > 0 {
		return "", nil, errors.New("[FAIL] " + renovateGate + preset.lacking(rel, unheld) + "; " +
			presetRepair(ctx, s, rel, data, strings.Join(byHand, " and ")))
	}
	if len(unasked) > 0 {
		pass = withWarning(pass, absentWarning(rel, unasked))
	}
	return pass, paths, nil
}

// unheld returns those of the managed-files entry and the pin manager that data has to hold itself and does not: this
// run writes one, the preset does not have its effect and no entry of data stands under its description.
func (p sharedPreset) unheld(data []byte, paths []string) ([]ownedEntry, error) {
	held, err := p.holding(data, paths, ownedEntry.under)
	if err != nil {
		return nil, err
	}
	owned, err := p.entries(data, paths, pinBranchOf(data))
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc([]ownedEntry{owned[0], owned[2]}, func(entry ownedEntry) bool {
		return entry.want == nil || entry.covered() || slices.Contains(held, entry.name)
	}), nil
}

// mayCarryUnasked reports whether an offline audit, which asks for no preset, has to allow that the preset carries
// entry, which data lacks: for a packageRules entry no rule of the repository rules the preset out.
func (p sharedPreset) mayCarryUnasked(data []byte, entry ownedEntry) bool {
	rules, err := renovateRulesIn(data)
	reason, _ := ruledOut(rules)
	return err == nil && errors.Is(p.unread, forge.ErrForgeOffline) && (entry.member != "packageRules" || reason == "")
}

// keptRepair says how to repair found, an entry of data in the place of the owned one at index, where adoption keeps it
// as it is: by hand. It is "" where adoption rewrites or removes it.
func (p sharedPreset) keptRepair(data []byte, index int, found jsontext.Value) string {
	owned, err := p.entries(data, nil, pinBranchOf(data))
	if err != nil || !p.keepsEdited(owned[index]) || !owned[index].edited(found) {
		return ""
	}
	exact := found.Clone()
	if err := exact.Compact(); err != nil {
		exact = found
	}
	return "adoption keeps an edited entry, so remove this one from " + owned[index].member + " by hand: " + string(exact)
}

// withKeptRepair adds to failure, which says to run adoption, each edited entry in the place of the packageRules one at
// index that adoption keeps, so it has to go by hand first.
func (p sharedPreset) withKeptRepair(data []byte, index int, failure error) error {
	held, err := renovateRulesIn(data)
	if err != nil {
		return failure
	}
	for _, one := range held {
		if repair := p.keptRepair(data, index, one); repair != "" {
			return fmt.Errorf("%w; %s", failure, repair)
		}
	}
	return failure
}

// lacking says that rel lacks the entries of missing, and that the preset has the effect of none where it was read.
func (p sharedPreset) lacking(rel string, missing []ownedEntry) string {
	names := make([]string, len(missing))
	for i, entry := range missing {
		names[i] = entry.name
	}
	if !p.read || slices.ContainsFunc(missing, func(entry ownedEntry) bool { return entry.has }) {
		return rel + " holds no " + strings.Join(names, " and no ")
	}
	return "neither " + rel + " nor " + renovateSharedPreset + " has the effect of " + strings.Join(names, " or of ")
}

// absentWarning names the entries an offline audit does not find in rel.
func absentWarning(rel string, names []string) string {
	return "[WARN] " + renovateGate + rel + " holds no " + strings.Join(names, " and no ") + " itself."
}

// withWarning adds warning to the verdict line: it takes the place of a pass and follows any other line.
func withWarning(line, warning string) string {
	if strings.HasPrefix(line, "[PASS]") {
		return warning
	}
	return line + "\n" + warning
}

// pinBranchOf is the branch a pin manager of the configuration data has to follow where no engine checkout records one
// (renovatePinBranch).
func pinBranchOf(data []byte) string {
	return cmp.Or(presentPinBranch(data), forge.FallbackDefaultBranch)
}

// presetRepair says how to repair rel: with adoption, or by hand, doing what, where adoption does not write the file.
func presetRepair(ctx context.Context, s *adoptSession, rel string, data []byte, what string) string {
	byHand, err := renovateByHand(ctx, s, rel, data)
	switch {
	case err != nil:
		return err.Error()
	case byHand != "":
		return byHand + ": by hand, " + what
	}
	return "run praetorctl adopt"
}

// auditManagedPaths returns the managed paths an adoption of the repository at root declares: with the facets, declines
// and owner its manifest and origin record.
func auditManagedPaths(ctx context.Context, root string) ([]string, error) {
	declared, _ := declaredManifest(ctx, root)
	identity, name, err := resolveRepositoryIdentity(ctx, root, nil)
	if err != nil {
		return nil, err
	}
	report := &AdoptReport{}
	if declared != nil {
		report.Facets, identity.owner = declared.Facets, cmp.Or(identity.owner, declared.Repository.Owner)
	}
	return renovateManagedPaths(ctx, newAdoptSession(root, AdoptOptions{}, report, declared, identity, name))
}

// auditPresetCopies reports each copy in data of an entry the preset has the effect of, after line, the verdict of the
// other checks. A managed-files entry is one where the preset turns off every managed path it lists. A copy is refused where the default branch holds no entry of adoption's in its place yet. Otherwise it is
// a warning: the preset can start to carry an entry at any time, which changes nothing in the repository.
func auditPresetCopies(ctx context.Context, s *adoptSession, rel string, data []byte, preset sharedPreset, paths []string,
	line string) (string, error) {
	copies, err := preset.holding(data, paths, func(owned ownedEntry, entry jsontext.Value) bool {
		return owned.covered() && owned.written(entry) && len(preset.keepsOn(entry)) == 0
	})
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s%s: %w", renovateGate, rel, err)
	}
	if len(copies) == 0 {
		return line, nil
	}
	repair := presetRepair(ctx, s, rel, data, "remove it")
	landed, unknown := landedEntries(ctx, s.repoPath, rel, preset)
	added := slices.DeleteFunc(slices.Clone(copies), func(name string) bool { return slices.Contains(landed, name) })
	if unknown == "" && len(added) > 0 {
		return "", errors.New("[FAIL] " + renovateGate + rel + " adds " + strings.Join(added, ", ") + ", which " + renovateSharedPreset +
			" already carries; " + repair)
	}
	warning := "[WARN] " + renovateGate + rel + " holds " + strings.Join(copies, ", ") + " beside " + renovateSharedPreset +
		", which carries the same; " + repair
	if unknown != "" {
		warning += ". Not checked whether this is new: " + unknown
	}
	return withWarning(line, warning), nil
}

// holding names the entries of adoption's for which data holds an entry that is accepts.
func (p sharedPreset) holding(data []byte, paths []string, is func(ownedEntry, jsontext.Value) bool) ([]string, error) {
	owned, err := p.entries(data, paths, pinBranchOf(data))
	if err != nil {
		return nil, err
	}
	var names []string
	for _, candidate := range owned {
		entries, err := renovateEntries(data, candidate.member)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(entries, func(entry jsontext.Value) bool { return is(candidate, entry) }) {
			names = append(names, candidate.name)
		}
	}
	return names, nil
}

// landedEntries names the entries of adoption's, copies or not, that rel held where HEAD left the default branch of
// origin. unknown says why that is not known, "" when it is.
func landedEntries(ctx context.Context, root, rel string, preset sharedPreset) (names []string, unknown string) {
	branch, err := forge.RepositoryDefaultBranch(ctx, root, nil)
	if err != nil {
		return nil, err.Error()
	}
	commit, err := util.ResolveGitCommit(ctx, root, "refs/remotes/origin/"+branch)
	if err != nil || commit == "" {
		return nil, "this checkout does not hold origin/" + branch
	}
	base, err := util.RunGitProbe(ctx, root, 1024, "merge-base", "HEAD", commit)
	if err != nil {
		return nil, "this checkout holds no common commit of HEAD and origin/" + branch
	}
	data, held, err := generated.CommitTree(root, strings.TrimSpace(string(base.Stdout))).Read(ctx, rel)
	if err == nil && held && rel == packageJSONFile {
		var object clientjson.Object
		object, err = clientjson.DecodeObject(data)
		data, held = object.Get("renovate")
	}
	if err == nil && held {
		names, err = preset.holding(data, nil, ownedEntry.under)
	}
	if err != nil {
		return nil, fmt.Sprintf("%s of origin/%s: %v", rel, branch, err)
	}
	return names, ""
}
