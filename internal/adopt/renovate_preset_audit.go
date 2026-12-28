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
	"sync"
	"time"

	"github.com/cordanaLLM/praetor/internal/buildid"
	"github.com/cordanaLLM/praetor/internal/clientjson"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/devcontainer"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/generated"
	"github.com/cordanaLLM/praetor/internal/util"
)

const renovateGate = "renovate-engine-bumps: "

// renovateCase is a Renovate configuration as the audit judges it: what stands beside its text. The facts that cost a
// read are asked for only where they decide.
type renovateCase struct {
	rel     string
	preset  sharedPreset
	running buildid.Identity
	now     time.Time
	// engine is the engine's own repository, where the managed files alone have an entry.
	engine   bool
	paths    func() ([]string, error)
	builds   func() ([]buildid.Identity, error)
	declined func() (bool, error)
	// landed names the entries of adoption's the default branch holds (landedEntries).
	landed func() (names []string, unknown string)
}

// renovateFinding is one thing the audit says about a configuration, without its repair: fail makes it a failure, mend
// that the repair ends it, and about names the entries of adoption's it is about.
type renovateFinding struct {
	text       string
	fail, mend bool
	about      []string
}

func failed(text string, about ...string) renovateFinding {
	return renovateFinding{text: text, fail: true, mend: true, about: about}
}

// auditRenovateEntries judges the entries adoption owns in the Renovate configuration data, read from rel. The shared
// preset stands in for what it has the effect of, and each copy beside it is reported. A preset that does not count, or
// was not read, passes no missing entry, and one line says why.
func auditRenovateEntries(ctx context.Context, s *adoptSession, rel string, data []byte, running buildid.Identity) (string, error) {
	preset, err := auditedPreset(ctx, s, data)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s%w", renovateGate, err)
	}
	c := sessionCase(ctx, s, rel, preset, running)
	return c.answer(ctx, data, renovateExcuse(ctx, s.repoPath, rel, c.now))
}

// answer is what the gate says about data: the line of a pass or a warning, or the failure. excuse is the declared
// exception of the file, nil where none holds.
func (c renovateCase) answer(ctx context.Context, data []byte, excuse *config.Exception) (string, error) {
	findings, pass, err := c.judge(ctx, data)
	repair := ""
	if err == nil && slices.ContainsFunc(findings, func(f renovateFinding) bool { return f.mend }) {
		repair, err = c.repair(ctx, data, findings)
	}
	if ended := ctx.Err(); ended != nil {
		err = ended // what a read the context ended said, in judging or repairing, is nothing about the configuration
	}
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s%w", renovateGate, err)
	}
	return verdict(findings, pass, repair, c.preset.note(data), excuse)
}

// renovateOwnEdit is what the repair says about an edit the adopter wants to keep, with the file and the exception rule.
const renovateOwnEdit = "Keep an edit of your own under another description, or declare an exception for %s (rule %s) in " +
	config.ManifestFileName

// repair returns the one repair of every finding that can be mended: the entries of adoption's in its way go, and
// what follows is what adoption's own writing makes of the text without them.
func (c renovateCase) repair(ctx context.Context, data []byte, findings []renovateFinding) (string, error) {
	about := map[string]bool{}
	for _, finding := range findings {
		for _, name := range finding.about {
			about[name] = true
		}
	}
	rest, named := takeOut(data, about)
	held := ""
	if len(named) > 0 {
		held = "; found in " + c.rel + ": " + strings.Join(named, ", ")
	}
	step, err := c.step(ctx, rest, len(named) > 0)
	return held + "; " + step, err
}

// step returns what the repair says to do once the entries named are out of rest: praetorctl adopt where it would write
// something, nothing where it would write nothing, and a step by hand where it does not write the file. named says that
// entries were named.
func (c renovateCase) step(ctx context.Context, rest []byte, named bool) (string, error) {
	declined, err := c.declined()
	if err != nil {
		return "", err
	}
	refusal, changes, err := c.adoptionWrites(ctx, rest)
	if err != nil {
		return "", err
	}
	remove := ""
	if named {
		remove = "remove the entries named above from it and "
	}
	own := ". " + fmt.Sprintf(renovateOwnEdit, c.rel, config.ExceptionRuleRenovateBumps)
	switch {
	case declined:
		return byHandRepair(c.rel, "adoption.decline names renovate-ignore", remove+"add the current ones"), nil
	case refusal != "":
		return byHandRepair(c.rel, refusal, "change that first"), nil
	case unwrittenName(c.rel) != "":
		return byHandRepair(c.rel, unwrittenName(c.rel), remove+"add those praetorctl adopt lists"), nil
	case changes:
		return "to repair: remove the entries named above from " + c.rel + ", then run praetorctl adopt" + own, nil
	}
	return "to repair: remove the entries named above from " + c.rel + "; nothing has to take their place" + own, nil
}

// byHandRepair is what audit and adoption say of a configuration praetorctl adopt does not write: why, and what to do.
func byHandRepair(rel, reason, step string) string {
	return "to repair by hand, for praetorctl adopt does not write " + rel + " (" + reason + "): " + step
}

// adoptionWrites asks the writing of praetorctl adopt (writeRenovate), from no engine checkout and publishing nothing,
// what it makes of data: refusal is why it cannot rewrite the text, "" where it can, and changes that it would write.
// The managed paths are asked for beside a judged preset alone, and paths that cannot be read are why adoption does not
// write. Elsewhere the DevContainer pair stands in for them: any paths tell what adoption can write.
func (c renovateCase) adoptionWrites(ctx context.Context, data []byte) (refusal string, changes bool, err error) {
	paths := devcontainer.UpdateBotBundleFiles(devcontainerFile)
	if c.preset.judged() {
		if paths, err = c.paths(); err != nil {
			return fmt.Sprint(err), false, nil
		}
	}
	m, err := writeRenovate(ctx, &adoptSession{report: &AdoptReport{}}, data, c.preset, paths, c.engine)
	var unsafe *renovateUnsafeError
	if errors.As(err, &unsafe) {
		return unsafe.reason, false, nil
	}
	if err != nil {
		return "", false, err
	}
	return "", m.changed, nil
}

// ownedKinds are the three entries of adoption's: the array each stands in, its description and the name of a report.
var ownedKinds = [...]struct{ member, name, description string }{
	{"packageRules", filesEntryName, renovateRuleDescription},
	{"packageRules", engineEntryName, renovateEngineDescription},
	{"customManagers", pinEntryName, renovatePinDescription},
}

// takeOut names the entries of adoption's the repair removes from data, each one of about that data holds and each that
// stands more than once, which adoption refuses, and returns data without them. A text that refuses the edit keeps them,
// and adoption then says why it cannot rewrite it.
func takeOut(data []byte, about map[string]bool) (rest []byte, named []string) {
	rest = data
	for _, kind := range ownedKinds {
		entries, err := renovateEntries(rest, kind.member)
		if err != nil {
			continue
		}
		under := func(entry jsontext.Value) bool { return entryMember(entry, "description") == kind.description }
		held := len(entries) - len(slices.DeleteFunc(slices.Clone(entries), under))
		if held == 0 || held == 1 && !about[kind.name] {
			continue
		}
		named = append(named, fmt.Sprintf("%s entry %q", kind.member, kind.description))
		if next, err := dropEntries(rest, kind.member, under, func(jsontext.Value) {}); err == nil {
			rest = next
		}
	}
	return rest, named
}

// renovateExcuse returns the declared exception of the Renovate file rel that holds on now, nil where none does.
func renovateExcuse(ctx context.Context, root, rel string, now time.Time) *config.Exception {
	manifest, _ := declaredManifest(ctx, root)
	if manifest == nil {
		return nil
	}
	for _, entry := range config.ExceptionsFor(manifest.Exceptions, config.ExceptionRuleRenovateBumps) {
		if entry.Matches(rel) && !entry.Expired(now) {
			return &entry
		}
	}
	return nil
}

// sessionCase reads the facts of a case from the repository of s, each once.
func sessionCase(ctx context.Context, s *adoptSession, rel string, preset sharedPreset, running buildid.Identity) renovateCase {
	manifest := sync.OnceValue(func() bool {
		declared, _ := declaredManifest(ctx, s.repoPath)
		return declared != nil
	})
	return renovateCase{
		rel: rel, preset: preset, running: running, now: renovateEngineNow(),
		paths:  sync.OnceValues(func() ([]string, error) { return auditManagedPaths(ctx, s.repoPath) }),
		builds: sync.OnceValues(func() ([]buildid.Identity, error) { return declaredEngineBuilds(ctx, s) }),
		declined: sync.OnceValues(func() (bool, error) {
			if !manifest() {
				return false, nil
			}
			return renovateDeclined(ctx, s.repoPath)
		}),
		landed: func() ([]string, string) { return landedEntries(ctx, s.repoPath, rel, preset) },
	}
}

// renovateDeclined reports whether adoption.decline of the repository at root names renovate-ignore.
func renovateDeclined(ctx context.Context, root string) (bool, error) {
	manifest, _ := declaredManifest(ctx, root)
	verdict, err := AuditDecline(manifest, "renovate-ignore")
	if err != nil {
		return false, err
	}
	return verdict.Declined, nil
}

// auditedPreset returns what the audit of data takes the shared preset to give. Where adoption.decline names
// renovate-ignore, adoption writes and removes nothing there, so the configuration is judged as one that does not name
// the preset.
func auditedPreset(ctx context.Context, s *adoptSession, data []byte) (sharedPreset, error) {
	if namesSharedPreset(data) {
		declined, err := renovateDeclined(ctx, s.repoPath)
		if err != nil {
			return sharedPreset{}, err
		}
		if declined {
			return sharedPreset{declined: true}, nil
		}
	}
	return readSharedPreset(ctx, s.repoPath, data)
}

// verdict is the line or failure of the gate: every finding, then the one repair, then why the preset does not count. A
// declared exception turns a failure into a line that names it, the warnings and that reason behind it.
func verdict(findings []renovateFinding, pass, repair, note string, excuse *config.Exception) (string, error) {
	var failures, warnings []string
	for _, finding := range findings {
		if finding.fail {
			failures = append(failures, finding.text)
		} else {
			warnings = append(warnings, "[WARN] "+renovateGate+finding.text)
		}
	}
	switch {
	case len(failures) > 0:
		head := "[FAIL] " + renovateGate + strings.Join(failures, "; ") + repair
		if excuse != nil {
			head = fmt.Sprintf("[INFO] %sexcused until %s by the declared exception of %s (%s): %s", renovateGate, excuse.Expires,
				excuse.Target(), excuse.Reason, strings.Join(failures, "; "))
		}
		message := strings.Join(append([]string{head}, warnings...), "\n")
		if note != "" {
			message += "." + note
		}
		if excuse != nil {
			return message, nil
		}
		return "", errors.New(message)
	case len(warnings) > 0:
		if repair != "" && note != "" {
			repair += "." // so that the note does not run on from the command the repair ends with
		}
		return strings.Join(warnings, "\n") + repair + note, nil
	}
	return "[PASS] " + renovateGate + pass + note, nil
}

// judged is one text of a configuration under the audit: adoption's three entries, rendered once for it, or why it
// cannot be read.
type judged struct {
	data       []byte
	owned      [3]ownedEntry
	unreadable error
}

// judge returns what the audit finds in data, and the text that passes it where it finds nothing. Managed paths that
// cannot be read hide no finding: the managed-files entry alone is then not judged, and a line says so. Without any
// finding their error is the answer.
func (c renovateCase) judge(ctx context.Context, data []byte) ([]renovateFinding, string, error) {
	var paths []string
	var unread error
	if c.preset.judged() {
		paths, unread = c.paths()
	}
	findings, pass, err := c.judgeEntries(ctx, data, paths)
	switch {
	case err != nil || unread == nil:
		return findings, pass, err
	case len(findings) == 0:
		return nil, "", unread
	}
	text := c.rel + ": the managed-files entry was not judged: " + unread.Error()
	return append(findings, renovateFinding{text: text}), pass, nil
}

// judgeEntries is judge with the managed paths of the repository, none where they are not asked for or not read.
func (c renovateCase) judgeEntries(ctx context.Context, data []byte, paths []string) ([]renovateFinding, string, error) {
	text := judged{data: data}
	text.owned, text.unreadable = c.preset.entries(data, paths, pinBranchOf(data))
	findings, pass, alone := c.judgeEngine(ctx, text)
	if alone {
		return findings, "", nil
	}
	findings = append(findings, c.judgeLeft(text)...)
	pins, err := c.judgePin(ctx, data)
	if err != nil {
		return nil, "", err
	}
	return append(append(findings, pins...), c.judgeCopies(text)...), pass, nil
}

// judgeEngine judges that updates of the engine packages are off, by the preset or by the configuration. An offline
// audit, which every generated pre-commit hook runs, asks for no preset: where the preset could carry a missing entry it
// warns, and the pre-push hook and CI judge the same online. alone says that nothing else can be judged.
func (c renovateCase) judgeEngine(ctx context.Context, text judged) (findings []renovateFinding, pass string, alone bool) {
	if c.engine || text.unreadable == nil && text.owned[1].covered() {
		return nil, c.rel + " leaves the engine to " + renovateSharedPreset + ".", false
	}
	_, changed, err := planRenovateEngineRule(ctx, text.data, false)
	switch {
	case err != nil:
		_, readError := renovateEntries(text.data, "packageRules")
		return []renovateFinding{failed(c.rel+": "+err.Error(), engineEntryName)}, "", readError != nil
	case !changed:
		return nil, c.rel + " disables engine packages; updates arrive through coordinated adoption.", false
	case c.preset.mayCarryUnasked(text.data, text.owned[1]):
		return []renovateFinding{{text: absentText(c.rel, []string{engineEntryName})}}, "", false
	}
	missing, fail := renovateEngineMissing(ctx, c.rel, text.data, c.now)
	return []renovateFinding{{text: missing, fail: fail, mend: true, about: []string{engineEntryName}}}, "", false
}

// manages reports whether the entry of name is adoption's to manage in the repository of the case: the engine's own
// repository holds the engine entry and the pin manager as its own, so there the managed files alone are.
func (c renovateCase) manages(name string) bool { return !c.engine || name == filesEntryName }

// judgeLeft judges the managed files and the pins of a configuration that names the shared preset: each has to stand in
// data or in a preset that counts. Adoption removes a copy while the preset has its effect, so a preset that drops one
// would otherwise go unnoticed.
func (c renovateCase) judgeLeft(text judged) []renovateFinding {
	if !c.preset.judged() {
		return nil
	}
	unheld, err := text.unheld()
	if err != nil {
		return []renovateFinding{failed(c.rel + ": " + err.Error())}
	}
	unheld = slices.DeleteFunc(unheld, func(entry ownedEntry) bool { return !c.manages(entry.name) })
	var unasked []string
	unheld = slices.DeleteFunc(unheld, func(entry ownedEntry) bool {
		carried := c.preset.mayCarryUnasked(text.data, entry)
		if carried {
			unasked = append(unasked, entry.name)
		}
		return carried
	})
	var findings []renovateFinding
	if len(unheld) > 0 {
		findings = append(findings, failed(c.preset.lacking(c.rel, unheld))) // none is held, so none is named to remove
	}
	if len(unasked) > 0 {
		findings = append(findings, renovateFinding{text: absentText(c.rel, unasked)})
	}
	return findings
}

// judgePin judges the pin manager in data against the one the running engine writes.
func (c renovateCase) judgePin(ctx context.Context, data []byte) ([]renovateFinding, error) {
	if c.engine {
		return nil, nil
	}
	found, want, err := differingRenovatePin(ctx, data)
	if err != nil {
		return c.refused(err), nil
	}
	if found == nil {
		return nil, nil
	}
	builds, err := c.builds()
	if err != nil {
		return nil, err
	}
	differences, err := renovatePinDifference(found, want)
	if err != nil {
		return c.refused(err), nil
	}
	text := fmt.Sprintf("%s: the Renovate entry %q differs from what engine %s writes: %s", c.rel, renovatePinDescription,
		c.running, strings.Join(differences, ", "))
	if pinsOnlyOtherBuilds(builds, c.running) {
		text += ". The repository pins engine " + engineBuildList(builds) + ", so nothing here changed; this fails once it pins this engine"
		return []renovateFinding{{text: text, mend: true, about: []string{pinEntryName}}}, nil
	}
	return []renovateFinding{failed(text, pinEntryName)}, nil
}

// refused is the finding for a configuration the audit cannot read.
func (c renovateCase) refused(err error) []renovateFinding {
	return []renovateFinding{failed(c.rel + ": " + err.Error())}
}

// judgeCopies reports each copy in data of an entry the preset has the effect of. A managed-files entry is one where the
// preset turns off every managed path it lists. A copy is refused where the default branch holds no entry of adoption's
// in its place yet. Otherwise it is a warning: the preset can start to carry an entry at any time, which changes nothing
// in the repository.
func (c renovateCase) judgeCopies(text judged) []renovateFinding {
	if !c.preset.read {
		return nil
	}
	if text.unreadable != nil {
		return []renovateFinding{failed(c.rel + ": " + text.unreadable.Error())}
	}
	copies, err := heldOf(text.data, text.owned, func(owned ownedEntry, entry jsontext.Value) bool {
		return c.manages(owned.name) && owned.covered() && owned.written(entry) && len(c.preset.keepsOn(entry)) == 0
	})
	if err != nil {
		return []renovateFinding{failed(c.rel + ": " + err.Error())}
	}
	if len(copies) == 0 {
		return nil
	}
	landed, unknown := c.landed()
	added := slices.DeleteFunc(slices.Clone(copies), func(name string) bool { return slices.Contains(landed, name) })
	if unknown == "" && len(added) > 0 {
		return []renovateFinding{failed(c.rel+" adds "+strings.Join(added, ", ")+", which "+renovateSharedPreset+" already carries",
			added...)}
	}
	warning := c.rel + " holds " + strings.Join(copies, ", ") + " beside " + renovateSharedPreset + ", which carries the same"
	if unknown != "" {
		warning += ". Not checked whether this is new: " + unknown
	}
	return []renovateFinding{{text: warning, mend: true, about: copies}}
}

// unheld returns those of the managed-files entry and the pin manager that the text has to hold itself and does not:
// this run writes one, the preset does not have its effect and no entry stands under its description.
func (text judged) unheld() ([]ownedEntry, error) {
	if text.unreadable != nil {
		return nil, text.unreadable
	}
	held, err := heldOf(text.data, text.owned, ownedEntry.under)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc([]ownedEntry{text.owned[0], text.owned[2]}, func(entry ownedEntry) bool {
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

// absentText names the entries an offline audit does not find in rel.
func absentText(rel string, names []string) string {
	return rel + " holds no " + strings.Join(names, " and no ") + " itself."
}

// pinBranchOf is the branch a pin manager of the configuration data has to follow where no engine checkout records one
// (renovatePinBranch).
func pinBranchOf(data []byte) string {
	return cmp.Or(presentPinBranch(data), forge.FallbackDefaultBranch)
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

// heldOf names the entries of adoption's in owned for which data holds an entry that is accepts.
func heldOf(data []byte, owned [3]ownedEntry, is func(ownedEntry, jsontext.Value) bool) ([]string, error) {
	rules, err := renovateRulesIn(data)
	if err != nil {
		return nil, err
	}
	managers, err := renovateEntries(data, "customManagers")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, candidate := range owned {
		entries := rules
		if candidate.member == "customManagers" {
			entries = managers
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
	names, err = namesAt(ctx, generated.CommitTree(root, strings.TrimSpace(string(base.Stdout))).Read, rel, preset)
	if err != nil {
		return nil, fmt.Sprintf("%s of origin/%s: %v", rel, branch, err)
	}
	return names, ""
}

// namesAt names the entries of adoption's, copies or not, that rel holds where read reads it.
func namesAt(ctx context.Context, read func(context.Context, string) ([]byte, bool, error), rel string,
	preset sharedPreset,
) ([]string, error) {
	data, held, err := read(ctx, rel)
	if err != nil || !held {
		return nil, err
	}
	if rel == packageJSONFile {
		object, err := clientjson.DecodeObject(data)
		if err != nil {
			return nil, err
		}
		if data, held = object.Get("renovate"); !held {
			return nil, nil
		}
	}
	owned, err := preset.entries(data, nil, pinBranchOf(data))
	if err != nil {
		return nil, err
	}
	return heldOf(data, owned, ownedEntry.under)
}
