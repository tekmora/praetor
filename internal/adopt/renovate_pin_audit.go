// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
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
)

// auditRenovatePinRule judges the workflow pin manager adoption owns in the Renovate configuration data, read from rel:
// it has to hold what running writes, on the branch the entry follows (renovatePinBranch without an engine checkout). A
// configuration without the entry is not judged. A difference fails, except in a repository that pins only other engine
// builds than running: nothing there changed, so it is a warning until the pin moves. Without a difference it returns
// pass. kept gives the repair of an entry adoption does not rewrite, "" for one it does.
func auditRenovatePinRule(ctx context.Context, s *adoptSession, rel string, data []byte, running buildid.Identity,
	pass string, kept func(jsontext.Value) string) (string, error) {
	const gate = renovateGate
	found, want, err := differingRenovatePin(ctx, data)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s%s: %w", gate, rel, err)
	}
	if found == nil {
		return pass, nil
	}
	builds, err := declaredEngineBuilds(ctx, s)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s%w", gate, err)
	}
	byHand, err := renovateByHand(ctx, s, rel, data)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s%w", gate, err)
	}
	differences, repair, err := renovatePinDifference(found, want, byHand)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s%s: %w", gate, rel, err)
	}
	repair = cmp.Or(kept(found), repair)
	fault := fmt.Sprintf("%s: the Renovate entry %q differs from what engine %s writes: %s; %s", rel, renovatePinDescription,
		running, strings.Join(differences, ", "), repair)
	if pinsOnlyOtherBuilds(builds, running) {
		return fmt.Sprintf("[WARN] %s%s. The repository pins engine %s, so nothing here changed; this fails once it pins "+
			"this engine", gate, fault, engineBuildList(builds)), nil
	}
	return "", errors.New("[FAIL] " + gate + fault)
}

// differingRenovatePin returns the pin manager in data and the one that belongs there, both nil when data holds none or
// already holds the right one.
func differingRenovatePin(ctx context.Context, data []byte) (found, want jsontext.Value, err error) {
	text, _, err := normalizeRenovateDocument(data)
	if err != nil {
		return nil, nil, err
	}
	root, err := clientjson.DecodeObject([]byte(text))
	if err != nil {
		return nil, nil, renovateUnsafe("pin manager requires an object: %v", err)
	}
	managers, err := readRenovatePinManagers(root)
	if err != nil {
		return nil, nil, err
	}
	index, err := findRenovateRule(managers, renovatePinDescription, "customManagers")
	if err != nil || index < 0 {
		return nil, nil, err
	}
	branch, _, err := renovatePinBranch(ctx, "", data)
	if err != nil {
		return nil, nil, err
	}
	want, err = renderRenovatePinManager(branch)
	if err != nil || clientjson.SameValue(managers[index], want) {
		return nil, nil, err
	}
	return managers[index], want, nil
}

// renovatePinDifference compares the entry found with the one that belongs there: it names each member that differs, with
// both values where both are strings, and says how to repair the entry, with adoption or, where byHand says why, by hand.
func renovatePinDifference(found, want jsontext.Value, byHand string) (differences []string, repair string, err error) {
	have, err := clientjson.DecodeObject(found)
	if err != nil {
		return nil, "", fmt.Errorf("read the pin manager: %w", err)
	}
	wanted, err := clientjson.DecodeObject(want)
	if err != nil {
		return nil, "", fmt.Errorf("read the rendered pin manager: %w", err)
	}
	names := differingMembers(have, wanted)
	for _, name := range names {
		old, _ := have.Get(name)
		next, _ := wanted.Get(name)
		differences = append(differences, describeDifference(name, old, next))
	}
	return differences, renovatePinRepair(byHand, names, wanted, want), nil
}

// differingMembers names the members in which have and wanted differ, the engine's first.
func differingMembers(have, wanted clientjson.Object) []string {
	names := []string{}
	for _, member := range append(slices.Clone(wanted), have...) {
		old, present := have.Get(member.Name)
		next, written := wanted.Get(member.Name)
		if (!present || !written || !clientjson.SameValue(old, next)) && !slices.Contains(names, member.Name) {
			names = append(names, member.Name)
		}
	}
	return names
}

// describeDifference words the difference of one member; old or next is nil where that side lacks it.
func describeDifference(name string, old, next jsontext.Value) string {
	switch {
	case clientjson.StringValue(old) != "" && clientjson.StringValue(next) != "":
		return fmt.Sprintf("%s is %q, want %q", name, clientjson.StringValue(old), clientjson.StringValue(next))
	case old == nil:
		return name + " is missing"
	case next == nil:
		return name + " is not written by the engine"
	}
	return name + " differs"
}

// renovateByHand says why adoption leaves the Renovate configuration rel alone, "" where it repairs the entry itself.
func renovateByHand(ctx context.Context, s *adoptSession, rel string, data []byte) (string, error) {
	if !renovateStrictJSONFiles[rel] {
		return "adoption does not rewrite this file", nil
	}
	manifest, _ := declaredManifest(ctx, s.repoPath)
	verdict, err := AuditDecline(manifest, "renovate-ignore")
	if err != nil {
		return "", err
	}
	if verdict.Declined {
		return "adoption.decline names " + verdict.Step, nil
	}
	// One path is enough to learn whether adoption can write its other entry, and with it the file.
	var unsafe *renovateUnsafeError
	if _, _, _, err := mergeRenovateRule(ctx, data, []string{lockFile}); errors.As(err, &unsafe) {
		return "adoption leaves this file alone, " + unsafe.reason, nil
	} else if err != nil {
		return "", err
	}
	return "", nil
}

// renovatePinRepair says how to repair the entry whose members names differ from wanted, rendered as want: with
// adoption, or by hand where byHand says why adoption does not write it.
func renovatePinRepair(byHand string, names []string, wanted clientjson.Object, want jsontext.Value) string {
	if byHand == "" {
		return "run praetorctl adopt"
	}
	sets := []string{}
	for _, name := range names {
		if name != "packageNameTemplate" && name != "currentValueTemplate" {
			return byHand + ": by hand, replace the entry with " + string(want)
		}
		value, _ := wanted.Get(name)
		sets = append(sets, fmt.Sprintf("set %s to %s", name, value))
	}
	slices.Sort(sets)
	slices.Reverse(sets)
	return byHand + ": by hand, " + strings.Join(sets, " and ")
}

// pinsOnlyOtherBuilds reports whether the repository pins engine builds and each is proven to be another than running. A
// commit pin proves nothing about a released engine, nor a tag about one built from a commit.
func pinsOnlyOtherBuilds(builds []buildid.Identity, running buildid.Identity) bool {
	return len(builds) > 0 && !slices.ContainsFunc(builds, func(build buildid.Identity) bool { return !build.Differs(running) })
}

// engineBuildList names each build once.
func engineBuildList(builds []buildid.Identity) string {
	names := []string{}
	for _, build := range builds {
		if !slices.Contains(names, build.String()) {
			names = append(names, build.String())
		}
	}
	return strings.Join(names, ", ")
}
