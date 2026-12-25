// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/buildid"
	"github.com/cordanaLLM/praetor/internal/clientjson"
)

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

// renovatePinDifference names each member in which the entry found differs from the one that belongs there, with both
// values where both are strings.
func renovatePinDifference(found, want jsontext.Value) (differences []string, err error) {
	have, err := clientjson.DecodeObject(found)
	if err != nil {
		return nil, fmt.Errorf("read the pin manager: %w", err)
	}
	wanted, err := clientjson.DecodeObject(want)
	if err != nil {
		return nil, fmt.Errorf("read the rendered pin manager: %w", err)
	}
	for _, name := range differingMembers(have, wanted) {
		old, _ := have.Get(name)
		next, _ := wanted.Get(name)
		differences = append(differences, describeDifference(name, old, next))
	}
	return differences, nil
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
