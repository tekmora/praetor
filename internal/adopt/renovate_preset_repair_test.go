// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/buildid"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// firstValue reads the JSON value text starts with and returns what follows it.
func firstValue(t *testing.T, text string) (jsontext.Value, string) {
	t.Helper()
	decoder := jsontext.NewDecoder(strings.NewReader(text))
	value, err := decoder.ReadValue()
	if err != nil {
		t.Fatalf("no JSON value in %q: %v", text, err)
	}
	return value.Clone(), text[decoder.InputOffset():]
}

var (
	addedEntry = regexp.MustCompile(`add \{`)
	// namedEntry is how a message names an entry to remove.
	namedEntry = regexp.MustCompile(`(packageRules|customManagers) entry "([^"]*)"`)
)

// Own rules of an adopter that turn updates on again for one engine package and one managed path.
const (
	reenablingEngine = `    {"matchPackageNames": ["tekmora/praetor"], "enabled": true}`
	reenablingFiles  = `    {"matchFileNames": [".devcontainer/devcontainer.json"], "enabled": true}`
)

// The sentences of the gate, written out here: the tests compare the messages with fixed text.
const (
	keepOwnEdit = ". Keep an edit of your own under another description, or declare an exception for renovate.json (rule " +
		"renovate-engine-bumps) in .standards.yaml"
	removeThenAdopt = "; to repair: remove the entries named above from renovate.json, then run praetorctl adopt" + keepOwnEdit
	removeAlone     = "; to repair: remove the entries named above from renovate.json; nothing has to take their place" + keepOwnEdit
	foundPin        = `; found in renovate.json: customManagers entry "praetor workflow engine commit pin: track the engine default branch"`
	foundEngine     = `packageRules entry "praetor-managed engine: updates arrive in one coordinated adoption pull request"`
)

// advisedEntries returns the entries the advice of adoption says to add to member: those of its steps, or the list it
// gives for a configuration that does not name the shared preset.
func advisedEntries(t *testing.T, advice, member string) []jsontext.Value {
	t.Helper()
	var entries []jsontext.Value
	if _, list, found := strings.Cut(advice, "engine pins alone: "); found && member == "packageRules" {
		value, _ := firstValue(t, list)
		if err := json.Unmarshal(value, &entries); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	for _, at := range addedEntry.FindAllStringIndex(advice, -1) {
		if entry, rest := firstValue(t, advice[at[1]-1:]); strings.HasPrefix(rest, " to "+member) {
			entries = append(entries, entry)
		}
	}
	return entries
}

// namedIn returns the descriptions message says to remove, by the array they stand in, read from the text alone: the list
// behind lead, up to the next clause.
func namedIn(message, lead string) map[string][]string {
	_, list, found := strings.Cut(message, lead)
	if !found {
		return nil
	}
	list, _, _ = strings.Cut(list, "; ")
	list, _, _ = strings.Cut(list, ", then ")
	named := map[string][]string{}
	for _, match := range namedEntry.FindAllStringSubmatch(list, -1) {
		named[match[1]] = append(named[match[1]], match[2])
	}
	return named
}

// describedAs reports whether entry is an object whose description is one of names.
func describedAs(entry any, names []string) bool {
	object, ok := entry.(map[string]any)
	if !ok {
		return false
	}
	description, ok := object["description"].(string)
	return ok && slices.Contains(names, description)
}

// edit does what a person does to data: it takes out every entry under a named description and appends each added one.
func edit(t *testing.T, data []byte, named map[string][]string, advice string) []byte {
	t.Helper()
	var config map[string]any
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"packageRules", "customManagers"} {
		entries, listed := config[member].([]any)
		if !listed && config[member] != nil {
			t.Fatalf("%s is no list: %s", member, data)
		}
		entries = slices.DeleteFunc(entries, func(entry any) bool { return describedAs(entry, named[member]) })
		for _, added := range advisedEntries(t, advice, member) {
			var entry any
			if err := json.Unmarshal(added, &entry); err != nil {
				t.Fatal(err)
			}
			entries = append(entries, entry)
		}
		if len(entries) > 0 || config[member] != nil {
			config[member] = append([]any{}, entries...)
		}
	}
	written, err := json.Marshal(config, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	return written
}

// entryState is one way a configuration holds one of the three entries.
type entryState struct {
	name    string
	entries []string
}

func oneLine(t *testing.T, entry string) string {
	t.Helper()
	value := jsontext.Value(entry)
	compact := value.Clone()
	if err := compact.Compact(); err != nil {
		t.Fatal(err)
	}
	return string(compact)
}

// statesOf returns the eight ways: absent, the current entry, the text of an earlier release, edited, short of a value,
// with a member more, doubled, and last as given.
func statesOf(t *testing.T, current, earlier, more, short, labelled, last string) []entryState {
	t.Helper()
	line := func(entry string) string { return oneLine(t, entry) }
	return []entryState{{"absent", nil}, {"equal", []string{line(current)}}, {"earlier", []string{line(earlier)}},
		{"edited", []string{line(more)}}, {"short", []string{line(short)}}, {"labelled", []string{line(labelled)}},
		{"doubled", []string{line(current), line(current)}}, {"last", []string{line(last)}}}
}

// releaseLinePins are a manager that follows another branch than the engine's default one, as written for it, with the
// address of the former owner and with a match string of its own.
func releaseLinePins(t *testing.T) (written, former, drifted string) {
	t.Helper()
	written = edited(t, writtenPinEntry, `"main"`, `"release-line"`)
	return written, edited(t, written, currentPinAddress, formerPinAddress), edited(t, written, "{40}", "{39}")
}

// matrixStates returns the states of the managed-files entry, the engine entry and the pin manager.
func matrixStates(t *testing.T) (files, engine, pins []entryState) {
	t.Helper()
	const dockerfile = `".devcontainer/Dockerfile.praetor"`
	labelled := func(entry string) string {
		return edited(t, entry, `"enabled": false`, `"enabled": false, "labels": ["x"]`)
	}
	enabling := func(entry string) string { return edited(t, entry, `"enabled": false`, `"enabled": true`) }
	files = statesOf(t, writtenFilesEntry, edited(t, writtenFilesEntry, `".devcontainer/devcontainer.json",`, ""),
		edited(t, writtenFilesEntry, dockerfile, dockerfile+`, "tools/own/package.json"`),
		edited(t, writtenFilesEntry, dockerfile, `"tools/own/package.json"`), labelled(writtenFilesEntry), enabling(writtenFilesEntry))
	_, former := historicalEngineEntries(t)
	engine = statesOf(t, writtenEngineEntry, former,
		edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"tekmora/praetor/**", "acme/own-tool"`),
		edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`), labelled(writtenEngineEntry), enabling(writtenEngineEntry))
	pattern := `"/^\\.github/workflows/[^/]+\\.ya?ml$/"`
	release, releaseFormer, releaseDrifted := releaseLinePins(t)
	pins = statesOf(t, writtenPinEntry,
		edited(t, edited(t, writtenPinEntry, `"main"`, `"HEAD"`), currentPinAddress, formerPinAddress),
		edited(t, writtenPinEntry, pattern, pattern+`, "/^x$/"`), edited(t, writtenPinEntry, "{40}", "{39}"),
		edited(t, writtenPinEntry, `"customType": "regex",`, `"customType": "regex", "labels": ["x"],`), release)
	pins = append(pins, entryState{"release-line, former address", []string{oneLine(t, releaseFormer)}},
		entryState{"release-line, drifted", []string{oneLine(t, releaseDrifted)}})
	return files, engine, pins
}

// matrixPresets are the four a preset can be: with the effect of all three entries, with none, unread and, for an
// offline audit, not asked for.
func matrixPresets(t *testing.T) map[string]sharedPreset {
	t.Helper()
	read := func(text string) sharedPreset {
		preset, err := decodeSharedPreset([]byte(text), "acme/widgets")
		if err != nil {
			t.Fatal(err)
		}
		return preset
	}
	return map[string]sharedPreset{
		"carries":     read(presetFixture(t)),
		"carries not": read(`{"packageRules":[],"customManagers":[]}`),
		"unread":      {unread: errors.New("default.json of plurano/horistes: HTTP 403")},
		"offline":     {unread: fmt.Errorf("%w: rerun without --offline to read it", forge.ErrForgeOffline)},
	}
}

// matrixSide is what stands beside the three entries in one part of the matrix: the preset, the branch of the engine
// checkout adoption runs from ("none" without one), whether adoption writes the file, whether the step is declined, and
// what else the configuration holds (around).
type matrixSide struct {
	preset, branch, around string
	writes, declined       bool
}

// What else a configuration of the matrix holds.
const (
	aroundOwnFirst  = "own rule first"
	aroundReversed  = "entries in reverse order"
	aroundReenabled = "own rules that turn updates on again"
	aroundOutside   = "setting outside the form"
)

// matrixCount adds up what the parts of the matrix found. seen holds every input taken: an input a second part makes, as
// reverse order does where no entry is held, is left out.
type matrixCount struct {
	all, clean, repaired, named, outside, wrong, again, parts atomic.Int64
	seen                                                      sync.Map
}

const matrixEntries = 8 * 8 * 10

// matrixSides returns the parts whose inputs differ. A file adoption does not write takes the branch out, and a declined
// step the preset as well. A setting outside the form decides only beside a preset that would count.
func matrixSides() []matrixSide {
	var sides []matrixSide
	for _, around := range []string{aroundOwnFirst, aroundReversed, aroundReenabled, aroundOutside} {
		for _, preset := range []string{"carries", "carries not", "unread", "offline"} {
			if around == aroundOutside && preset != "carries" {
				continue
			}
			for _, branch := range []string{"main", "trunk", "none"} {
				sides = append(sides, matrixSide{preset: preset, branch: branch, around: around, writes: true})
			}
		}
	}
	for _, preset := range []string{"carries", "carries not", "unread", "offline"} {
		sides = append(sides, matrixSide{preset: preset, branch: "main", around: aroundOwnFirst})
	}
	return append(sides, matrixSide{preset: "carries", branch: "main", around: aroundOwnFirst, declined: true})
}

func (side matrixSide) name() string {
	return fmt.Sprintf("%s, preset %s, %s, writes=%t declined=%t", side.around, side.preset, side.branch, side.writes, side.declined)
}

// document is the configuration that holds the three entries as given among what else the side holds.
func (side matrixSide) document(files, engine, pin entryState) string {
	rules := slices.Concat([]string{ownRule}, files.entries, engine.entries)
	managers := slices.Concat([]string{ownManager}, pin.entries)
	switch side.around {
	case aroundReversed:
		rules = slices.Concat(engine.entries, files.entries, []string{ownRule})
		managers = slices.Concat(pin.entries, []string{ownManager})
	case aroundReenabled:
		rules = append(rules, reenablingEngine, reenablingFiles)
	}
	text := presetAdopter(rules, managers)
	if side.around == aroundOutside {
		return strings.Replace(text, "{\n", "{\n  \"ignorePaths\": [\"vendor/**\"],\n", 1)
	}
	return text
}

func (side matrixSide) subject(t *testing.T, presets map[string]sharedPreset) renovateCase {
	t.Helper()
	preset, rel := presets[side.preset], "renovate.json"
	if side.around == aroundOutside {
		// readSharedPreset asks for no preset beside a configuration outside the plain form.
		bare := side.document(entryState{}, entryState{}, entryState{})
		preset = sharedPreset{outside: outsidePlainForm(t.Context(), []byte(bare))}
	}
	if side.declined {
		preset = sharedPreset{declined: true}
	} else if !side.writes {
		rel = "renovate.jsonc"
	}
	return renovateCase{
		rel: rel, preset: preset, running: runningEngine, now: time.Date(2026, time.December, 26, 0, 0, 0, 0, time.UTC),
		paths:    func() ([]string, error) { return []string{devcontainerFile, ".devcontainer/Dockerfile.praetor"}, nil },
		builds:   func() ([]buildid.Identity, error) { return nil, nil },
		declined: func() (bool, error) { return side.declined, nil },
		landed:   func() ([]string, string) { return nil, "" },
	}
}

// reading is the case adoption takes: it asks for the preset where the offline audit did not.
func (side matrixSide) reading(t *testing.T, presets map[string]sharedPreset) renovateCase {
	t.Helper()
	c := side.subject(t, presets)
	if side.preset == "offline" && side.around != aroundOutside {
		c.preset = presets["carries"]
	}
	return c
}

// adoption returns what praetorctl adopt makes of a configuration, run from an engine checkout on the branch of the side
// or without one, nil where it does not write the file.
func (side matrixSide) adoption(t *testing.T, presets map[string]sharedPreset) func([]byte) []byte {
	t.Helper()
	if !side.writes {
		return nil
	}
	c := side.reading(t, presets)
	paths, err := c.paths()
	if err != nil {
		t.Fatal(err)
	}
	return func(data []byte) []byte {
		branch, engineBranch := side.branch, side.branch
		if side.branch == "none" { // as mergeRenovateAdoptionRules takes them without a checkout
			branch, engineBranch = pinBranchOf(data), forge.FallbackDefaultBranch
		}
		m := &renovateMerge{data: data, preset: c.preset, paths: paths, branch: branch, engineBranch: engineBranch}
		err := m.run(t.Context(), false, func(held []byte) ([]byte, bool, error) { return mergeRenovatePinManager(held, branch) })
		var unsafe *renovateUnsafeError
		if errors.As(err, &unsafe) {
			return data
		}
		if err != nil {
			t.Fatalf("adopt %s: %v", data, err)
		}
		return m.data
	}
}

// ask returns what the gate says about data and whether it fails. A context that ended is no state of the configuration.
func ask(t *testing.T, c renovateCase, data []byte) (string, bool) {
	t.Helper()
	line, err := c.answer(t.Context(), data, nil)
	if ended := t.Context().Err(); ended != nil {
		t.Fatalf("the context of the test ended: %v", ended)
	}
	if err != nil {
		return err.Error(), true
	}
	return line, false
}

// follow takes the repair the gate gives for data and says what is wrong, "" where nothing is: in a file adoption writes,
// removing the named entries passes, after praetorctl adopt where the gate says to run it, and a second adoption changes
// nothing. Elsewhere the sentence says that adoption does not write the file, and where adoption lists what to add, doing
// that passes.
func (side matrixSide) follow(t *testing.T, presets map[string]sharedPreset, data []byte, adopt func([]byte) []byte,
	count *matrixCount) string {
	t.Helper()
	c := side.subject(t, presets)
	if c.preset.outside != "" {
		count.outside.Add(1)
	}
	message, failed := ask(t, c, data)
	given := strings.Contains(message, "to repair")
	switch {
	case !given && !failed:
		count.clean.Add(1)
		return ""
	case !given:
		return "a failure without a repair: " + message
	case adopt != nil:
		count.repaired.Add(1)
		return side.written(t, c, data, message, adopt)
	case !strings.Contains(message, "; to repair by hand, for praetorctl adopt does not write "+c.rel+" (") ||
		strings.Contains(message, "then run praetorctl adopt"):
		return "no sentence that adoption does not write the file: " + message
	}
	count.named.Add(1)
	return side.byHand(t, presets, edit(t, data, namedIn(message, "; found in "+c.rel+": "), ""))
}

// written does the repair message gives for a file adoption writes.
func (side matrixSide) written(t *testing.T, c renovateCase, data []byte, message string, adopt func([]byte) []byte) string {
	t.Helper()
	_, tail, found := strings.Cut(message, "; to repair: remove the entries named above from "+c.rel)
	after := edit(t, data, namedIn(message, "; found in "+c.rel+": "), "")
	switch {
	case found && strings.HasPrefix(tail, ", then run praetorctl adopt. Keep"):
		after = adopt(after)
	case !found || !strings.HasPrefix(tail, "; nothing has to take their place. Keep"):
		return "not a repair of a file adoption writes: " + message
	}
	if left, failed := ask(t, c, after); failed || strings.Contains(left, "to repair") {
		return fmt.Sprintf("after the repair of %q: %s", message, left)
	}
	again := adopt(after)
	if string(adopt(again)) != string(again) {
		return "a second adoption changes the file"
	}
	return ""
}

// byHand does what adoption lists for a file it does not write, after the named entries are out: the gate passes then.
func (side matrixSide) byHand(t *testing.T, presets map[string]sharedPreset, data []byte) string {
	t.Helper()
	reading := side.reading(t, presets)
	if side.declined || reading.passes(t.Context(), data) {
		return "" // a declined step gets no list from adoption
	}
	paths, err := reading.paths()
	if err != nil {
		return err.Error()
	}
	advice, err := reading.byHand(t.Context(), "", data, paths)
	if err != nil {
		return err.Error()
	}
	after := edit(t, data, namedIn(advice, "remove "), advice)
	if left, failed := ask(t, side.subject(t, presets), after); failed || strings.Contains(left, "to repair") {
		return fmt.Sprintf("after %q: %s", advice, left)
	}
	return ""
}

// run takes the inputs of the side, first being the number of its first one in the whole matrix.
func (side matrixSide) run(t *testing.T, first int, presets map[string]sharedPreset, states [3][]entryState, count *matrixCount) {
	t.Helper()
	adopt := side.adoption(t, presets)
	count.parts.Add(1)
	for index := range matrixEntries {
		if (first+index)%matrixStride != 0 {
			continue
		}
		files, engine, pin := states[0][index%8], states[1][index/8%8], states[2][index/64]
		data := side.document(files, engine, pin)
		key := fmt.Sprintf("%s|%s|%t|%t|%s", side.preset, side.branch, side.writes, side.declined, data)
		if _, again := count.seen.LoadOrStore(key, true); again {
			count.again.Add(1)
			continue
		}
		count.all.Add(1)
		if wrong := side.follow(t, presets, []byte(data), adopt, count); wrong != "" && count.wrong.Add(1) <= 8 {
			t.Errorf("files %s, engine %s, pin %s: %s", files.name, engine.name, pin.name, wrong)
		}
	}
}

// TestRenovateRepairMatrix takes the ways a configuration holds the three entries, ten for the pin manager, beside each
// preset and among other own entries, one of them a setting outside the form: in a file adoption writes, run from an engine
// checkout on main, on another branch or from none, in one it does not write and with the step declined. It takes every
// input once, under the race detector a fixed sample (matrixStride). Where the gate says to remove the named entries, doing
// that passes, after praetorctl adopt where it says to run it; every other state gets a sentence that adoption does not
// write the file. It reads and writes no file: TestRenovateRepairFollowed does. The whole matrix takes one to three
// minutes on a build machine.
func TestRenovateRepairMatrix(t *testing.T) {
	var states [3][]entryState
	states[0], states[1], states[2] = matrixStates(t)
	presets := matrixPresets(t)
	sides := matrixSides()
	var count matrixCount
	t.Run("all", func(t *testing.T) {
		for index, side := range sides {
			t.Run(side.name(), func(t *testing.T) {
				t.Parallel()
				side.run(t, index*matrixEntries, presets, states, &count)
			})
		}
	})
	total := int64(len(sides) * matrixEntries)
	done := count.clean.Load() + count.repaired.Load() + count.named.Load()
	t.Logf("%d distinct inputs, %d of them beside a setting outside the form: %d pass as they are, %d repaired in a file "+
		"adoption writes, %d where it does not write, %d wrong (%d repeats left out)", count.all.Load(), count.outside.Load(),
		count.clean.Load(), count.repaired.Load(), count.named.Load(), count.wrong.Load(), count.again.Load())
	whole := count.parts.Load() == int64(len(sides)) // -run can select single parts, whose total says nothing
	if whole && (count.all.Load()+count.again.Load() != (total+matrixStride-1)/matrixStride || count.outside.Load() == 0) ||
		count.wrong.Load() == 0 && done != count.all.Load() {
		t.Errorf("%d inputs, %d accounted for, %d judged outside the form", count.all.Load(), done, count.outside.Load())
	}
}

// repairState is one state the gate fails in a repository: status and preset are what the forge answers, file holds
// document, and adoption runs from an engine checkout on engine, "" from none.
type repairState struct {
	name, preset           string
	status                 int
	file, document, engine string
}

func repairStates(t *testing.T) []repairState {
	t.Helper()
	const read, unread, plain = http.StatusOK, http.StatusForbidden, "renovate.json"
	full, main := presetFixture(t), mainPreset(t)
	entries := []string{ownRule, writtenFilesEntry, writtenEngineEntry}
	release, former, drifted := releaseLinePins(t)
	held := func(pin string) string { return presetAdopter(entries, []string{pin}) }
	short := edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)
	labelled := edited(t, writtenFilesEntry, `"enabled": false`, `"enabled": false, "labels": ["x"]`)
	doubled := withoutPreset(presetAdopter([]string{writtenFilesEntry, writtenFilesEntry, writtenEngineEntry, writtenEngineEntry},
		[]string{release, release}))
	return []repairState{
		{"drifted manager on another branch, engine main", main, read, plain, held(drifted), "main"},
		{"former address on another branch, engine main", main, read, plain, held(former), "main"},
		{"former address on another branch, no checkout", main, read, plain, held(former), ""},
		{"former address on another branch, preset unread", "", unread, plain, held(former), "main"},
		{"former address on another branch, preset not named", main, read, plain, withoutPreset(held(former)), "main"},
		{"former address on another branch, engine trunk", main, read, plain, held(former), "trunk"},
		{"files labelled and engine short", full, read, plain, presetAdopter([]string{labelled, short}, []string{writtenPinEntry}), ""},
		{"own rules turn updates on again", full, read, plain, presetAdopter(append(entries, reenablingEngine), nil), "main"},
		{"files, engine and pin doubled, preset not named", full, read, plain, doubled, "main"},
		{"new copies", full, read, plain, copies(), ""},
	}
}

// gateOf returns what the audit of root says, the failure's text where it fails.
func gateOf(ctx context.Context, t *testing.T, root string) (string, bool) {
	t.Helper()
	line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
	if err != nil {
		return err.Error(), true
	}
	return line, false
}

// checkoutOn returns an engine checkout whose origin's default branch is branch, "" for none.
func checkoutOn(t *testing.T, branch string) string {
	t.Helper()
	if branch == "" {
		return ""
	}
	return engineCheckout(t, "https://github.com/tekmora/praetor.git", branch)
}

// adoptFrom runs the Renovate step of praetorctl adopt in root, from the engine checkout at checkout, "" from none.
func adoptFrom(ctx context.Context, t *testing.T, root, checkout string) *AdoptReport {
	t.Helper()
	s := &adoptSession{repoPath: root, report: &AdoptReport{}, opts: AdoptOptions{LockSourceRoot: checkout}}
	if err := reconcileRenovateIgnore(ctx, s); err != nil {
		t.Fatal(err)
	}
	return s.report
}

// followed is one state the gate fails or warns about in a repository, and how the repair it prints goes: "adopt" and
// "remove" for the two repairs of a file adoption writes, else a part of the reason adoption does not write the file.
type followed struct {
	repairState
	want string
}

// followedStates are the repair states and those in which adoption writes nothing. Removing alone repairs new copies and
// a manager on another branch beside a preset that carries one for main, which the audit takes without an engine checkout.
func followedStates(t *testing.T) []followed {
	t.Helper()
	states := []followed{}
	for _, state := range repairStates(t) {
		want := "adopt"
		carried := state.status == http.StatusOK && strings.Contains(state.name, "on another branch") &&
			namesSharedPreset([]byte(state.document))
		if carried || state.name == "new copies" {
			want = "remove"
		}
		states = append(states, followed{state, want})
	}
	return append(states, unwrittenStates(t)...)
}

// unwrittenStates are texts adoption cannot rewrite, each with a part of the reason, and file names it does not write.
func unwrittenStates(t *testing.T) []followed {
	t.Helper()
	full := presetFixture(t)
	const nothing = `{"packageRules":[],"customManagers":[]}`
	held := presetAdopter([]string{writtenFilesEntry, writtenEngineEntry}, []string{writtenPinEntry})
	bare := withoutPreset(presetAdopter([]string{ownRule}, nil))
	short := presetAdopter([]string{edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)}, nil)
	const notStrict = "not one strict JSON object"
	nested := strings.Replace(bare, "{\n", "{\n  \"x\": "+strings.Repeat("[", 40)+strings.Repeat("]", 40)+",\n", 1)
	rules := presetAdopter(slices.Repeat([]string{`{"matchPackageNames":["a"],"enabled":false}`}, maxRenovateRules-1), nil)
	managers := presetAdopter([]string{writtenFilesEntry, writtenEngineEntry},
		slices.Repeat([]string{`{"customType":"regex"}`}, maxRenovateRules))
	// Files and engine are held, so the pin manager is all adoption writes: a text just under 1 MiB then passes it.
	padded := func(pad int) string {
		return presetAdopter([]string{writtenFilesEntry, writtenEngineEntry,
			`{"matchPackageNames":["a"],"enabled":false,"description":"` + strings.Repeat("x", pad) + `"}`}, nil)
	}
	// The pin manager is all adoption writes there, so its writer alone gives the size of the result.
	written, _, err := mergeRenovatePinManager([]byte(padded(0)), forge.FallbackDefaultBranch)
	if err != nil {
		t.Fatal(err)
	}
	state := func(name, preset, file, document, want string) followed {
		return followed{repairState{name: name, preset: preset, status: http.StatusOK, file: file, document: document}, want}
	}
	const plain = "renovate.json"
	return []followed{
		state("a comment behind, preset not named", full, plain, bare+"// ours\n", notStrict),
		state("a comment behind, all three held", full, plain, held+"// ours\n", notStrict),
		state("a second object behind", full, plain, held+"{}\n", notStrict),
		state("a comment in front", full, plain, "// ours\n"+held, notStrict),
		state("nesting of 40", full, plain, nested, notStrict),
		state("an empty file", full, plain, "", notStrict),
		state("mixed line ends", full, plain, strings.Replace(short, "\n", "\r\n", 2), "line endings are mixed"),
		state("windows line ends", nothing, plain, strings.ReplaceAll(short, "\n", "\r\n"), "adopt"),
		state("rules that are no list", full, plain, `{"extends": ["github>plurano/horistes"], "packageRules": null}`, "not an array"),
		state("managers that are no list", full, plain, `{"extends": ["github>plurano/horistes"], "customManagers": {}}`,
			"customManagers must be an array"),
		state("1023 rules and two entries to add", nothing, plain, rules, "exceeds 1024 rules"),
		state("1024 managers and the pin to add", nothing, plain, managers, "exceeds 1024 customManagers"),
		state("no room in 1 MiB for what adoption adds", nothing, plain, padded(1<<20-10-len(padded(0))), "exceeds 1048576 bytes"),
		state("what adoption adds just fits 1 MiB", nothing, plain, padded(1<<20-len(written)), "adopt"),
		state("one engine copy and one edited", full, plain, presetAdopter([]string{writtenEngineEntry,
			edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)}, nil), "remove"),
		state("the same beside a preset that carries nothing", nothing, plain, presetAdopter([]string{writtenEngineEntry,
			edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)}, nil), "adopt"),
		state("a jsonc file", nothing, "renovate.jsonc", short, "its file name marks JSONC or JSON5"),
		state("a commented jsonc file", full, "renovate.jsonc", "// ours\n"+held, notStrict),
		state("package.json", nothing, packageJSONFile, `{"name": "widgets", "renovate": `+short+"}\n",
			"adoption does not rewrite package.json"),
	}
}

// TestRenovateRepairFollowed does what the gate prints, on the file of a repository with adoption as it runs there. Where
// the gate says to remove entries, one round ends in a passing gate and a second adoption changes nothing. Where it says
// that adoption does not write the file, it says no command to run, and adoption indeed leaves the file as it is.
func TestRenovateRepairFollowed(t *testing.T) {
	for _, tc := range followedStates(t) {
		t.Run(tc.name, func(t *testing.T) {
			checkout := checkoutOn(t, tc.engine)
			root := presetHistory(t, tc.file, tc.document, tc.document)
			ctx := answering(t, tc.status, tc.preset)
			message, failed := gateOf(ctx, t, root)
			switch tc.want {
			case "adopt", "remove":
				tc.repaired(ctx, t, root, checkout, message)
			default:
				tc.leftAlone(ctx, t, root, checkout, message, failed)
			}
		})
	}
}

// repaired does the one round of the repair message gives.
func (tc followed) repaired(ctx context.Context, t *testing.T, root, checkout, message string) {
	t.Helper()
	sentence := map[string]string{"adopt": removeThenAdopt, "remove": removeAlone}[tc.want]
	if !strings.Contains(message, sentence) {
		t.Fatalf("want %q: %s", sentence, message)
	}
	path := filepath.Join(root, tc.file)
	mustWrite(t, path, string(edit(t, []byte(mustRead(t, path)), namedIn(message, "; found in "+tc.file+": "), "")))
	if tc.want == "adopt" {
		adoptFrom(ctx, t, root, checkout)
	}
	if left, failed := gateOf(ctx, t, root); failed || strings.Contains(left, "to repair") {
		t.Fatalf("after %q: %s", message, left)
	}
	adoptFrom(ctx, t, root, checkout)
	once := mustRead(t, path)
	adoptFrom(ctx, t, root, checkout)
	if again := mustRead(t, path); again != once {
		t.Errorf("a second adoption changed %s into %s", once, again)
	}
}

// leftAlone needs the sentence that adoption does not write the file, with its reason, and adoption to leave it.
func (tc followed) leftAlone(ctx context.Context, t *testing.T, root, checkout, message string, failed bool) {
	t.Helper()
	sentence := "; to repair by hand, for praetorctl adopt does not write " + tc.file + " ("
	if !failed || !strings.Contains(message, sentence) || !strings.Contains(message, tc.want) ||
		strings.Contains(message, "run praetorctl adopt") {
		t.Fatalf("want a step by hand for %q: %.600s", tc.want, message)
	}
	path := filepath.Join(root, tc.file)
	before := mustRead(t, path)
	adoptFrom(ctx, t, root, checkout)
	if mustRead(t, path) != before {
		t.Errorf("adoption wrote a file the gate says it does not write")
	}
}

// TestSharedPresetRepairTexts pins the whole text of the gate where it gives the repair or a sentence in its place.
func TestSharedPresetRepairTexts(t *testing.T) {
	short := edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)
	own := withoutPreset(presetAdopter([]string{writtenFilesEntry, short}, []string{writtenPinEntry}))
	doubled := withoutPreset(presetAdopter([]string{writtenEngineEntry, writtenEngineEntry}, []string{writtenPinEntry}))
	declined := "version: 1\nrepository:\n  owner: acme\n  name: widgets\nadoption:\n  decline: [renovate-ignore]\n"
	found := "; found in renovate.json: " + foundEngine
	const byHand = "; to repair by hand, for praetorctl adopt does not write "
	const jsonc = byHand + "renovate.jsonc (its file name marks JSONC or JSON5, which a rewrite cannot keep): remove the " +
		"entries named above from it and add those praetorctl adopt lists"
	const allThree = `packageRules entry "praetor-managed files: praetorctl adopt ships their updates and praetorctl audit ` +
		`locks them byte for byte", ` + foundEngine + `, customManagers entry "praetor workflow engine commit pin: track the ` +
		`engine default branch"`
	for _, tc := range []struct{ name, file, document, landed, manifest, tail string }{
		{"an edited engine entry", "renovate.json", own, own, "", found + removeThenAdopt},
		{"a doubled engine entry", "renovate.json", doubled, doubled, "", found + removeThenAdopt},
		{"nothing held", "renovate.json", withoutPreset(presetAdopter(nil, nil)), "", "", "enabled=false" + removeThenAdopt},
		{"new copies", "renovate.json", copies(), presetAdopter(nil, nil), "", "; found in renovate.json: " + allThree + removeAlone},
		{"a file adoption does not write", "renovate.jsonc", own, own, "", "; found in renovate.jsonc: " + foundEngine + jsonc},
		{"new copies in such a file", "renovate.jsonc", copies(), presetAdopter(nil, nil), "",
			"; found in renovate.jsonc: " + allThree + jsonc},
		{"a declined step", "renovate.json", own, own, declined, found + byHand + "renovate.json (adoption.decline names " +
			"renovate-ignore): remove the entries named above from it and add the current ones"},
		{"a declined step over a text adoption cannot rewrite", "renovate.json", own + "// ours\n", own + "// ours\n", declined,
			found + byHand + "renovate.json (adoption.decline names renovate-ignore): remove the entries named above from it and " +
				"add the current ones"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := presetHistory(t, tc.file, tc.landed, tc.document)
			if tc.manifest != "" {
				mustWrite(t, filepath.Join(root, manifestFile), tc.manifest)
			}
			message, failed := gateOf(answering(t, http.StatusOK, presetFixture(t)), t, root)
			if !failed || !strings.HasSuffix(message, tc.tail) {
				t.Errorf("want the failure to end %q: %s", tc.tail, message)
			}
		})
	}
}

// TestSharedPresetWarnText pins a whole warning with its repair and the note behind it: no word of the note runs on from
// the command.
func TestSharedPresetWarnText(t *testing.T) {
	labelled := `    {"matchPackageNames": ["undici"], "labels": ["deps"]}`
	document := presetAdopter([]string{labelled, writtenFilesEntry, writtenEngineEntry}, []string{writtenPinEntry})
	message, failed := gateOf(answering(t, http.StatusOK, mainPreset(t)), t, presetHistory(t, "renovate.json", document, document))
	want := "[WARN] renovate-engine-bumps: renovate.json holds customManagers entry \"praetor-workflow-engine-pin\" beside " +
		"github>plurano/horistes, which carries the same" + foundPin + removeAlone + ". github>plurano/horistes does not count " +
		"for the packageRules entries: a packageRules entry is outside the plain form by its member labels."
	if failed || message != want {
		t.Errorf("want %q\ngot  %q", want, message)
	}
}

// TestSharedPresetCommentedSaysTheSame pins that adoption and audit say the same about a file that names the preset and
// neither can rewrite, though it holds all three entries.
func TestSharedPresetCommentedSaysTheSame(t *testing.T) {
	document := "// ours\n" + presetAdopter([]string{writtenFilesEntry, writtenEngineEntry}, []string{writtenPinEntry})
	for _, rel := range []string{"renovate.json", "renovate.json5", "renovate.jsonc"} {
		t.Run(rel, func(t *testing.T) {
			want := "to repair by hand, for praetorctl adopt does not write " + rel + " (it is not one strict JSON object"
			message, _ := gateOf(answering(t, http.StatusOK, presetFixture(t)), t, presetHistory(t, rel, document, document))
			_, _, report := adviceFor(t, presetFixture(t), rel, document)
			if advice := lastDetails(report); !strings.Contains(message, want) || !strings.Contains(advice, want) ||
				strings.Contains(advice, "add {") {
				t.Errorf("audit %q, adoption %q", message, advice)
			}
		})
	}
}

// TestSharedPresetDeclaredException pins that a declared exception of the file turns a failure into a line that names it,
// while it holds and for that file alone, keeps the warnings and the note about the preset behind that line, and leaves a
// warning without a failure as it is.
func TestSharedPresetDeclaredException(t *testing.T) {
	drifted := presetAdopter([]string{writtenFilesEntry, writtenEngineEntry},
		[]string{edited(t, writtenPinEntry, "{40}", "{39}")})
	full := presetFixture(t)
	today := time.Now().UTC()
	const excused, failure, warned = "[INFO] ", "[FAIL] ", "[WARN] "
	const differs, alsoWarned = "differs from what engine", "\n[WARN] renovate-engine-bumps: renovate.json holds "
	for _, tc := range []struct {
		name, path, document, preset string
		entered, status              int
		begins                       string
		parts                        []string
	}{
		{"live", "renovate.json", drifted, full, 0, http.StatusOK, excused, []string{differs, alsoWarned}},
		{"live, preset not read", "renovate.json", drifted, "x", 0, http.StatusForbidden, excused, []string{differs, "was not checked"}},
		{"expired", "renovate.json", drifted, full, -30, http.StatusOK, failure, []string{differs, alsoWarned}},
		{"another file", "renovate.json5", drifted, full, 0, http.StatusOK, failure, []string{differs}},
		{"warnings alone", "renovate.json", copies(), full, 0, http.StatusOK, warned, []string{"; to repair: remove the entries"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := presetHistory(t, "renovate.json", tc.document, tc.document)
			from := today.AddDate(0, 0, tc.entered)
			until := from.AddDate(0, 0, 10).Format(time.DateOnly)
			mustWrite(t, filepath.Join(root, manifestFile), "version: 1\nrepository:\n  owner: acme\n  name: widgets\n"+
				"exceptions:\n  - rule: renovate-engine-bumps\n    path: "+tc.path+"\n    category: C\n    entered: \""+
				from.Format(time.DateOnly)+"\"\n    expires: \""+until+"\"\n    reason: the manager is ours on purpose\n")
			message, failed := gateOf(answering(t, tc.status, tc.preset), t, root)
			begins := tc.begins
			if begins == excused {
				begins += "renovate-engine-bumps: excused until " + until + " by the declared exception of renovate.json (the " +
					"manager is ours on purpose): "
			}
			if failed != (tc.begins == failure) || !strings.HasPrefix(message, begins) ||
				tc.begins == excused && strings.Contains(message, "to repair") {
				t.Errorf("want %q first: %s", begins, message)
			}
			for _, part := range tc.parts {
				if !strings.Contains(message, part) {
					t.Errorf("want %q: %s", part, message)
				}
			}
		})
	}
}

// TestSharedPresetEndedContext pins that a context that ended is an error of its own, never a finding about the file nor a
// pass: beside a preset that carries the entries nothing needs a repair, so only the check of the audit sees it.
func TestSharedPresetEndedContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, preset := range []string{"carries", "carries not"} {
		c := matrixSide{preset: preset, branch: "main", writes: true}.subject(t, matrixPresets(t))
		line, err := c.answer(ctx, []byte(presetAdopter(nil, nil)), nil)
		if !errors.Is(err, context.Canceled) || line != "" || strings.Contains(err.Error(), "to repair") {
			t.Errorf("%s: line %q, error %v", preset, line, err)
		}
	}
}

// endingContext is a context whose deadline passes after a number of checks of its error.
type endingContext struct {
	context.Context
	left *atomic.Int64
}

func (c endingContext) Err() error {
	if c.left.Add(-1) < 0 {
		return context.DeadlineExceeded
	}
	return nil
}

// TestSharedPresetDeadlineAtEveryCheck ends the context at each check of it in turn, in judging and in repairing: the
// answer is the one of a context that did not end, or the deadline, never a finding or a repair that names it.
func TestSharedPresetDeadlineAtEveryCheck(t *testing.T) {
	c := matrixSide{preset: "carries not", branch: "main", writes: true}.subject(t, matrixPresets(t))
	short := edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)
	data := []byte(presetAdopter([]string{short}, nil))
	_, whole := c.answer(t.Context(), data, nil)
	if whole == nil {
		t.Fatal("the state does not fail")
	}
	for checks := range int64(1000) {
		left := &atomic.Int64{}
		left.Store(checks)
		_, err := c.answer(endingContext{t.Context(), left}, data, nil)
		deadline := errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "to repair")
		if err == nil || !deadline && err.Error() != whole.Error() {
			t.Fatalf("after %d checks: %v", checks, err)
		}
		if !deadline && left.Load() >= 0 {
			return
		}
	}
	t.Fatal("the context was checked more often than the test ends it")
}

// TestSharedPresetUnreadablePaths pins that managed paths that cannot be read, here a folder in the place of a
// managed source file, replace no finding. A preset that is not judged asks for none; beside a judged one the finding keeps its
// severity, the repair is by hand, and without a finding the error is the answer, never a pass.
func TestSharedPresetUnreadablePaths(t *testing.T) {
	const why = "inspect tools/markdownlint/assets.go: "
	drifted := presetAdopter([]string{writtenFilesEntry, writtenEngineEntry}, []string{edited(t, writtenPinEntry, "{40}", "{39}")})
	for _, tc := range []struct {
		name, document, begins string
		parts                  []string
	}{
		{"preset not named", withoutPreset(drifted), "[WARN] ", []string{"differs from what engine", removeThenAdopt}},
		{"preset judged", drifted, "[WARN] ", []string{"differs from what engine", "the managed-files entry was not judged: " + why,
			"; to repair by hand, for praetorctl adopt does not write renovate.json (" + why}},
		{"preset judged, nothing found", presetAdopter(nil, nil), "renovate-engine-bumps: " + why, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := presetHistory(t, "renovate.json", tc.document, tc.document)
			mustWrite(t, filepath.Join(root, ".standards.yaml"), "facets: [\"docs:seo-portal\"]\n")
			mustWrite(t, filepath.Join(root, "tools/markdownlint/assets.go/a-folder"), "")
			mustWrite(t, filepath.Join(root, ".standards.lock"), "pinned_version: v0.0.0+bbbbbbbbbbbb\n")
			message, failed := gateOf(answering(t, http.StatusOK, presetFixture(t)), t, root)
			want := tc.begins
			if tc.parts == nil {
				want = "[FAIL] " + tc.begins
			}
			if failed != (tc.parts == nil) || !strings.HasPrefix(message, want) {
				t.Fatalf("want %q first: %s", want, message)
			}
			for _, part := range tc.parts {
				if !strings.Contains(message, part) {
					t.Errorf("want %q: %s", part, message)
				}
			}
		})
	}
}

// TestSharedPresetIgnoredNameDoesNotCount pins that the preset named in ignorePresets alone is not named: nothing is
// read, and the configuration is judged as without it.
func TestSharedPresetIgnoredNameDoesNotCount(t *testing.T) {
	ctx, reads := servePreset(t, http.StatusOK, presetFixture(t))
	document := strings.Replace(withoutPreset(presetAdopter([]string{writtenEngineEntry}, nil)), "{\n",
		"{\n  \"ignorePresets\": [\"github>plurano/horistes\"],\n", 1)
	line, err := AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", document, document), runningEngine)
	checkVerdict(t, line, err, "[PASS]", []string{"disables engine packages"})
	if reads.Load() != 0 {
		t.Errorf("the preset was read %d times", reads.Load())
	}
}

// TestSharedPresetAdviceByHand pins adoption's advice for a file it does not write: what goes and what is added, written
// out.
func TestSharedPresetAdviceByHand(t *testing.T) {
	short := edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)
	const carriesNothing = `{"packageRules":[],"customManagers":[]}`
	document := presetAdopter([]string{writtenFilesEntry, short}, []string{writtenPinEntry})
	want := "to repair by hand: remove " + foundEngine + " from renovate.jsonc, then add " + oneLine(t, writtenEngineEntry) +
		" to packageRules"
	_, _, report := adviceFor(t, carriesNothing, "renovate.jsonc", document)
	if advice := lastDetails(report); !strings.HasSuffix(advice, want) {
		t.Errorf("want %q: %s", want, advice)
	}
}

// TestSharedPresetEngineRepositoryAdvice pins adoption's advice in the engine's own repository, which the audit skips:
// only the managed files are its business there, also beside copies of the other two entries, and beside a preset that
// carries nothing it lists the managed-files entry alone.
func TestSharedPresetEngineRepositoryAdvice(t *testing.T) {
	const carriesNothing = `{"packageRules":[],"customManagers":[]}`
	held := presetAdopter([]string{writtenEngineEntry}, []string{writtenPinEntry})
	enabled := presetAdopter([]string{writtenEngineEntry, reenablingEngine}, nil)
	for _, tc := range []struct{ name, preset, document, want string }{
		{"the preset carries the files", presetFixture(t), held, "no entry is missing"},
		{"the preset carries nothing", carriesNothing, presetAdopter(nil, nil),
			"to repair by hand: add " + oneLine(t, writtenFilesEntry) + " to packageRules."},
		// The engine's own rule behind its engine entry is no reason adoption cannot write the files entry there.
		{"an own rule behind the engine entry", carriesNothing, enabled,
			"to repair by hand: add " + oneLine(t, writtenFilesEntry) + " to packageRules."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := answering(t, http.StatusOK, tc.preset)
			root := presetRepository(t)
			mustWrite(t, filepath.Join(root, "go.mod"), "module github.com/cordanaLLM/praetor\n\ngo 1.27\n")
			mustWrite(t, filepath.Join(root, "renovate.jsonc"), tc.document)
			advice := lastDetails(adoptFrom(ctx, t, root, "")) + "."
			if !strings.Contains(advice, tc.want) || strings.Contains(advice, "to customManagers") {
				t.Errorf("want %q: %q", tc.want, advice)
			}
		})
	}
}

// TestSharedPresetUnreadNamesEditedEntries pins that an edited entry that turns every engine package off, which a run
// without the preset leaves as it is, is named too while the preset is not read.
func TestSharedPresetUnreadNamesEditedEntries(t *testing.T) {
	ctx := answering(t, http.StatusForbidden, "rate limit")
	wider := edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"tekmora/praetor/**", "acme/own-tool"`)
	document := presetAdopter([]string{wider}, nil)
	got, report := reconcilePreset(ctx, t, presetRepository(t), document)
	if ownedEntries(t, got)[engineEntryName] != ownedEntries(t, document)[engineEntryName] {
		t.Errorf("the entry changed:\n%s", got)
	}
	if warned := strings.Join(presetWarnings(report), "\n"); !strings.Contains(warned, "keeps "+engineEntryName) {
		t.Errorf("the edited entry is not named: %q", warned)
	}
}

// TestSharedPresetByHandUnreadNothingMissing pins that a preset that was not read is said for a file adoption does not
// write and that lacks no entry.
func TestSharedPresetByHandUnreadNothingMissing(t *testing.T) {
	ctx := answering(t, http.StatusForbidden, "rate limit")
	held := `{"name": "widgets", "renovate": ` + copies() + "}\n"
	s := &adoptSession{repoPath: presetHistory(t, packageJSONFile, held, held), report: &AdoptReport{}}
	if err := reconcileRenovateIgnore(ctx, s); err != nil {
		t.Fatal(err)
	}
	warned := strings.Join(presetWarnings(s.report), "\n")
	if !strings.Contains(warned, "was not checked") || !strings.Contains(warned, "HTTP 403") {
		t.Errorf("warnings %q", s.report.Warnings)
	}
	if strings.Contains(lastDetails(s.report), "or the configuration gives each") {
		t.Errorf("the unread preset is credited: %s", lastDetails(s.report))
	}
}

// TestSharedPresetOfflineOutsideForm pins that an offline audit allows for the preset in the plain form alone: outside
// it a missing manager fails there too.
func TestSharedPresetOfflineOutsideForm(t *testing.T) {
	offline := forge.WithOfflineWorkflowAudit(t.Context(), "--offline")
	document := presetAdopter([]string{writtenFilesEntry, writtenEngineEntry}, nil)
	line, err := AuditRenovateEngineBumps(offline, presetHistory(t, "renovate.json", document, document), runningEngine)
	checkVerdict(t, line, err, "[WARN]", []string{pinEntryName})
	ignoring := strings.Replace(document, "{\n", "{\n  \"ignorePaths\": [\"vendor/**\"],\n", 1)
	line, err = AuditRenovateEngineBumps(offline, presetHistory(t, "renovate.json", ignoring, ignoring), runningEngine)
	checkVerdict(t, line, err, "[FAIL]", []string{pinEntryName, "ignorePaths"})
}

// TestSharedPresetRepairHistory keeps the historical selector independent of later schema additions.
func TestSharedPresetRepairHistory(t *testing.T) {
	_, engine, _ := matrixStates(t)
	index := slices.IndexFunc(engine, func(state entryState) bool { return state.name == "earlier" })
	if index < 0 || len(engine[index].entries) != 1 {
		t.Fatal("repair matrix must contain one historical engine rule")
	}
	entry := engine[index].entries[0]
	if strings.Contains(entry, "minimumReleaseAge") || strings.Contains(entry, "tekmora/praetor") {
		t.Fatalf("former-name rule acquired a later field or name: %s", entry)
	}
}
