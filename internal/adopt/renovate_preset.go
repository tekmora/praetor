// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/cordanaLLM/praetor/internal/clientjson"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The repositories of a fleet extend one shared Renovate preset, so an entry every one of them needs belongs there, in
// one place, and not in the renovate.json of each (order fleet-renovate-shared-preset-20261224). Where the preset counts
// (renovate_preset_form.go) and has the whole effect of an entry this run would write without it, adoption writes none
// and removes each copy of it: an entry equal to it, or to a text an earlier release wrote in its place, as a JSON value
// (renovate_preset_written.go). An edited entry of adoption's stays as it is and is named. Everywhere else adoption acts
// as without the preset.

const (
	sharedPresetOwner      = "plurano"
	sharedPresetRepository = "horistes"
	sharedPresetFile       = "default.json"
	// renovateSharedPreset is the extends entry that names the shared preset. An entry with a branch, a tag or another
	// preset name is another text and does not count.
	renovateSharedPreset = "github>" + sharedPresetOwner + "/" + sharedPresetRepository

	filesEntryName  = `packageRules entry "praetor-managed files"`
	engineEntryName = `packageRules entry "praetor-managed engine"`
	pinEntryName    = `customManagers entry "` + renovatePinDependency + `"`
)

// sharedPreset is what the shared preset gives a configuration. The zero value is that of one that does not name it.
type sharedPreset struct {
	// read reports whether the preset was read, unread says why one that counts was not, outside what of the
	// configuration is outside the plain form, and declined that the audit judges without the preset (auditedPreset).
	read            bool
	unread          error
	outside         string
	declined        bool
	rules, managers []jsontext.Value
	// answers keeps what disables said, for the rules of a preset that was read do not change.
	answers *sync.Map
}

// judged reports whether the configuration names the preset, so audit needs each entry from one of the two.
func (p sharedPreset) judged() bool {
	return p.read || p.unread != nil || p.outside != ""
}

// note says why the preset does not give the configuration data what it could, "" where it counts or is not named.
func (p sharedPreset) note(data []byte) string {
	switch {
	case p.declined:
		return " adoption.decline names renovate-ignore, so this is judged without " + renovateSharedPreset + "."
	case p.unread != nil:
		return " Whether " + renovateSharedPreset + " carries these entries was not checked: " + p.unread.Error()
	case p.outside != "":
		return " " + renovateSharedPreset + " does not count here: " + p.outside + "."
	}
	rules, err := renovateRulesIn(data)
	if reason, _ := ruledOut(rules); p.read && err == nil && reason != "" {
		return " " + renovateSharedPreset + " does not count for the packageRules entries: " + reason + "."
	}
	return ""
}

// readSharedPreset returns what the shared preset gives the configuration data of the repository at root, as its default
// branch holds it. Nothing is read for a configuration that does not name it or is outside the plain form.
func readSharedPreset(ctx context.Context, root string, data []byte) (sharedPreset, error) {
	if !namesSharedPreset(data) {
		return sharedPreset{}, nil
	}
	preset := sharedPreset{outside: outsidePlainForm(ctx, data)}
	if preset.outside == "" {
		var unread error
		preset, unread = fetchSharedPreset(ctx, renovateRepository(ctx, root))
		preset.unread = unread
	}
	if err := ctx.Err(); err != nil {
		return sharedPreset{}, fmt.Errorf("read %s: %w", renovateSharedPreset, err)
	}
	return preset, nil
}

// renovateRepository names the repository at root as Renovate does, by the path of its origin remote, "" where that is
// not known.
func renovateRepository(ctx context.Context, root string) string {
	remote, err := util.ReadOriginRemote(ctx, root)
	if err != nil {
		return ""
	}
	return remote.Path
}

// fetchSharedPreset reads the shared preset for repository. The error says why it is not known, and the preset is then
// empty.
func fetchSharedPreset(ctx context.Context, repository string) (sharedPreset, error) {
	text, err := forge.DefaultBranchFile(ctx, sharedPresetOwner, sharedPresetRepository, sharedPresetFile)
	if err != nil {
		return sharedPreset{}, err
	}
	preset, err := decodeSharedPreset(text, repository)
	if err != nil {
		return sharedPreset{}, fmt.Errorf("its %s: %w", sharedPresetFile, err)
	}
	return preset, nil
}

// decodeSharedPreset reads the text of the preset as it stands in repository.
func decodeSharedPreset(text []byte, repository string) (sharedPreset, error) {
	// DecodeObject stops at the end of the first object, so what follows it is checked here.
	if !jsontext.Value(text).IsValid() {
		return sharedPreset{}, errors.New("not one JSON object: it is no JSON value, or text follows it")
	}
	root, err := clientjson.DecodeObject(text)
	if err != nil {
		return sharedPreset{}, fmt.Errorf("not one JSON object: %w", err)
	}
	rules, err := renovatePackageRules(root)
	if err != nil {
		return sharedPreset{}, err
	}
	managers, err := readRenovatePinManagers(root)
	if err != nil {
		return sharedPreset{}, err
	}
	for i := range rules {
		rules[i] = ruleIn(rules[i], repository)
	}
	return sharedPreset{read: true, rules: rules, managers: managers, answers: new(sync.Map)}, nil
}

// ruleIn returns the preset rule as it stands in repository: without a matchRepositories that only excludes other
// repositories (excludesOthersOnly). Any other rule stays as it is, and with that member it is no plain rule.
func ruleIn(rule jsontext.Value, repository string) jsontext.Value {
	object, err := clientjson.DecodeObject(rule)
	if err != nil {
		return rule
	}
	if raw, _ := object.Get("matchRepositories"); !excludesOthersOnly(raw, repository) {
		return rule
	}
	encoded, err := slices.DeleteFunc(object, func(member clientjson.Member) bool { return member.Name == "matchRepositories" }).Encode()
	if err != nil {
		return rule
	}
	return encoded
}

// excludedRepository is the one form of a matchRepositories entry that counts: "!owner/name" or "!owner/*".
var excludedRepository = regexp.MustCompile(`^![A-Za-z0-9_.-]+/(\*|[A-Za-z0-9_.-]+)$`)

// excludesOthersOnly reports whether the matchRepositories value raw leaves a rule on for repository: the name is known,
// every entry has the form excludedRepository and none names it. Renovate ignores letter case here: matchRegexOrGlobList
// hands each entry to minimatch with nocase, and "*" stays within one path segment (Renovate 45.49.5,
// dist/util/string-match.js:11-14 and :21-27, called by dist/util/package-rules/repositories.js:9).
func excludesOthersOnly(raw jsontext.Value, repository string) bool {
	var patterns []string
	if repository == "" || json.Unmarshal(raw, &patterns) != nil || len(patterns) == 0 || len(patterns) > maxRenovatePatterns {
		return false
	}
	return !slices.ContainsFunc(patterns, func(pattern string) bool {
		if !excludedRepository.MatchString(pattern) {
			return true
		}
		named, err := path.Match(strings.ToLower(pattern[1:]), strings.ToLower(repository))
		return err != nil || named
	})
}

// stringMembers returns the strings of the array member name of object, nil when it is no array of strings.
func stringMembers(object clientjson.Object, name string) []string {
	raw, _ := object.Get(name)
	var values []string
	if !isList(raw) || json.Unmarshal(raw, &values) != nil {
		return nil
	}
	return values
}

// has reports whether the preset turns updates of every one of values off.
func (p sharedPreset) has(values []string, matcher string) bool {
	return len(values) > 0 && !slices.ContainsFunc(values, func(value string) bool { return !p.answered(value, matcher) })
}

// answered is disables, asked once for each value and matcher: a repair is searched over many candidates.
func (p sharedPreset) answered(value, matcher string) bool {
	if p.answers == nil {
		return p.disables(value, matcher)
	}
	key := [2]string{matcher, value}
	if off, asked := p.answers.Load(key); asked {
		return off == true
	}
	off := p.disables(value, matcher)
	p.answers.Store(key, off)
	return off
}

// disables reports whether the packageRules of the preset turn updates of value off. Plain rules require a matcher and
// enabled false. They may also carry a description and the engine age. A later rule that may apply to value takes that back. The preset's own
// extends is not read: Renovate resolves it first, and it takes lower precedence than the settings of the file
// (docs.renovatebot.com/config-overview/).
func (p sharedPreset) disables(value, matcher string) bool {
	off := false
	for _, rule := range p.rules {
		if patterns, plain := renovateDisablingPatterns(rule, matcher); plain && renovatePatternsCoverValue(patterns, value) {
			off = true
		} else if mayEnable(rule, matcher, value) {
			off = false
		}
	}
	return off
}

// mayEnable reports whether the preset rule rule may turn updates of value on. A rule inside the plain form turns
// nothing on. Of the others, one that is outside it by enabled true alone is read too: it turns nothing on where it
// selects other names or paths only by matcher.
func mayEnable(rule jsontext.Value, matcher, value string) bool {
	if outsideRule(rule) == "" {
		return false
	}
	object, _ := decodeRenovateRule(rule)
	for _, member := range object {
		if member.Name == "enabled" && member.Value.Kind() == 't' {
			continue
		}
		if holds, listed := plainRuleMembers[member.Name]; !listed || !holds(member.Value) {
			return true
		}
	}
	raw, _ := object.Get(matcher)
	patterns, supported := supportedRenovatePatterns(raw)
	return !supported || slices.ContainsFunc(patterns, func(pattern string) bool { return mayMatch(pattern, value) })
}

// mayMatch reports whether pattern may match value, or a name below it where value ends in "**". Renovate ignores
// letter case.
func mayMatch(pattern, value string) bool {
	pattern, value = strings.ToLower(pattern), strings.ToLower(value)
	if namespace, ok := strings.CutSuffix(value, "**"); ok {
		return strings.ContainsAny(pattern, "*?") || strings.HasPrefix(pattern, namespace)
	}
	return util.RenovatePatternsCover([]string{pattern}, value)
}

// ownedEntry is one of the three entries adoption owns: want is the one this run writes without the preset, nil where
// it writes none, and earlier holds for a text an earlier release wrote. has says that the preset has its whole effect,
// out why packageRules entries of the repository rule the preset out, and foreign that one of those is not adoption's.
type ownedEntry struct {
	member, name, description string
	want                      jsontext.Value
	earlier                   func(jsontext.Value) bool
	has, foreign              bool
	out                       string
}

// covered reports whether the preset stands in for the entry.
func (e ownedEntry) covered() bool {
	return e.has && e.out == ""
}

// keepsEdited reports whether adoption leaves an edited entry in the place of entry as it is: the preset has its effect,
// or may have it since it was not read, so a later run would remove what a rewrite made of it.
func (p sharedPreset) keepsEdited(entry ownedEntry) bool {
	return p.unread != nil || p.read && entry.has && !entry.foreign
}

// entries returns the three for the configuration data, the managed paths and the branch the pins follow. The preset
// gives the pin manager for forge.FallbackDefaultBranch alone: where a configuration holds no manager, the audit, which
// has no engine checkout, takes that branch, so a manager removed for another one could not be judged again.
func (p sharedPreset) entries(data []byte, paths []string, branch string) ([3]ownedEntry, error) {
	rules, err := renovateRulesIn(data)
	if err != nil {
		return [3]ownedEntry{}, err
	}
	declared := uncoveredRenovatePaths(rules, paths)
	var files jsontext.Value
	if len(declared) > 0 {
		files, err = renderRenovateRule(declared)
	}
	engine, engineErr := renderRenovateEngineRule()
	formerEngine, formerEngineErr := formerEngineRules()
	pin, pinErr := renderRenovatePinManager(branch)
	formerPins, formerPinsErr := formerEnginePins(branch, forge.FallbackDefaultBranch)
	out, foreign := ruledOut(rules)
	return [3]ownedEntry{
		{member: "packageRules", name: filesEntryName, description: renovateRuleDescription, want: files,
			earlier: isWrittenFilesRule, has: p.has(declared, "matchFileNames"), foreign: foreign, out: out},
		{member: "packageRules", name: engineEntryName, description: renovateEngineDescription, want: engine,
			earlier: sameAsOneOf(formerEngine...), has: p.has(renovateEngineNames(), "matchPackageNames"), foreign: foreign, out: out},
		{member: "customManagers", name: pinEntryName, description: renovatePinDescription, want: pin,
			earlier: sameAsOneOf(formerPins...),
			has:     branch == forge.FallbackDefaultBranch && slices.ContainsFunc(p.managers, sameAsOneOf(pin))},
	}, errors.Join(err, engineErr, formerEngineErr, pinErr, formerPinsErr)
}

// copy reports whether entry is a copy of the one this run writes.
func (e ownedEntry) copy(entry jsontext.Value) bool {
	return clientjson.SameValue(entry, e.want)
}

// under reports whether entry stands under the description of the one this run writes.
func (e ownedEntry) under(entry jsontext.Value) bool {
	return entryMember(entry, "description") == e.description
}

// written reports whether entry is a text this run or an earlier release writes, which nobody edited.
func (e ownedEntry) written(entry jsontext.Value) bool {
	return e.copy(entry) || e.earlier != nil && e.earlier(entry)
}

// edited reports whether entry stands under that description and is a text no release wrote.
func (e ownedEntry) edited(entry jsontext.Value) bool {
	return e.under(entry) && !e.written(entry)
}
