package lefthookconfig

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// maxGroupEntries bounds the jobs-list entries read while groups are opened (HISS-02).
const maxGroupEntries = 4 * MaxJobs

// The keys that neither keep an entry from running nor change where it runs: of an entry with a
// run line, of one with a script, of a jobs-list entry that holds a group, of a group and of a
// hook (Job and Hook in internal/config of lefthook 2.2.2). Every other key limits the jobs
// under it: glob, files, exclude and file_types filter, skip and only make conditional, root
// moves, env can put another program first on PATH, setup runs before, and a key these lists do
// not know may do any of that.
var (
	plainRunKeys    = map[string]bool{"fail_text": true, "name": true, "priority": true, "run": true, "tags": true}
	plainScriptKeys = map[string]bool{
		"fail_text": true, "name": true, "priority": true, "runner": true, "script": true, "tags": true,
		"use_stdin": true,
	}
	plainHolderKeys = map[string]bool{"group": true, "name": true, "priority": true, "tags": true}
	plainGroupKeys  = map[string]bool{"jobs": true, "parallel": true, "piped": true}
	plainHookKeys   = map[string]bool{
		"commands": true, "exclude_tags": true, "fail_on_changes": true, "fail_on_changes_diff": true,
		"follow": true, "jobs": true, "parallel": true, "piped": true, "scripts": true,
	}
	filterKeys = map[string]bool{"exclude": true, "file_types": true, "files": true, "glob": true}
)

// The keys of a hook and of a job that run no program and leave a job's run line the one thing it
// runs. files, setup, env, root, args, runner, script and group are not among them.
var (
	lineHookKeys = map[string]bool{
		"commands": true, "exclude": true, "exclude_tags": true, "fail_on_changes": true,
		"fail_on_changes_diff": true, "follow": true, "jobs": true, "only": true, "parallel": true,
		"piped": true, "scripts": true, "skip": true,
	}
	lineJobKeys = map[string]bool{
		"exclude": true, "fail_text": true, "file_types": true, "glob": true, "interactive": true,
		"name": true, "only": true, "priority": true, "run": true, "skip": true, "stage_fixed": true,
		"tags": true, "timeout": true, "use_stdin": true,
	}
)

// Started is one job lefthook may start for a hook.
type Started struct {
	Job
	// Keys is the job's own mapping.
	Keys map[string]any
	// Limits says, one reason each, what the hook, its groups and the job do that can keep the
	// job from running or change where it runs. A job without any always runs as written.
	Limits []string
}

// Active returns the jobs lefthook may start for hook: those of Jobs the configuration does not
// switch off, with the jobs of every group in place of the group. A hook or job is off with
// `skip: true` or `only: false`, and a job also when the hook's exclude_tags names it or one of
// its tags (Controller.skipReason in internal/run/controller/job.go of lefthook 2.2.2).
func Active(parsed map[string]any, hook string) []Started {
	section := asMap(parsed[hook])
	if section == nil || switchedOff(section) {
		return nil
	}
	exclude := section["exclude_tags"]
	excluded := nameSet(exclude)
	above := limits(section, plainHookKeys)
	var started []Started
	for _, kind := range []string{"commands", "scripts"} {
		named, plain := asMap(section[kind]), plainRunKeys
		if kind == "scripts" {
			plain = plainScriptKeys
		}
		for _, job := range appendMapJobs(nil, hook, kind, section[kind]) {
			name := job.Name[len(kind)+1:]
			keys := asMap(named[name])
			if starts(keys, name, excluded) {
				started = append(started, Started{Job: job, Keys: keys,
					Limits: slices.Concat(above, limits(keys, plain), unreadExclusion(above, exclude, keys))})
			}
		}
	}
	return appendActiveList(started, hook, queued(section["jobs"], above), exclude)
}

// entry is one jobs-list entry still to read, with the limits of what holds it.
type entry struct {
	value any
	above []string
}

// queued lists the entries of a jobs list under the limits above.
func queued(list any, above []string) []entry {
	values, ok := list.([]any)
	if !ok {
		return nil
	}
	entries := make([]entry, 0, len(values))
	for i := 0; i < len(values) && i < maxGroupEntries; i++ {
		entries = append(entries, entry{value: values[i], above: above})
	}
	return entries
}

// appendActiveList appends the jobs the pending entries start, opening groups in place
// (HISS-01: a queue, not a recursion).
func appendActiveList(started []Started, hook string, pending []entry, exclude any) []Started {
	excluded := nameSet(exclude)
	numbered := namesByNumber(excluded)
	for i := 0; i < maxGroupEntries && len(pending) > 0 && len(started) < MaxJobs; i++ {
		job, above := asMap(pending[0].value), pending[0].above
		pending = pending[1:]
		if !starts(job, printedName(job), excluded) {
			continue
		}
		if opensGroup(job) {
			group := asMap(job["group"])
			held := slices.Concat(above, limits(job, plainHolderKeys), withoutValue(job), limits(group, plainGroupKeys),
				unreadExclusion(above, exclude, job), numberedExclusion(above, job, numbered))
			pending = append(queued(group["jobs"], held), pending...)
			continue
		}
		plain, run := plainRunKeys, field(job, "run")
		if field(job, "script") != "" {
			plain, run = plainScriptKeys, ""
		}
		started = append(started, Started{Job: Job{Hook: hook, Name: listJobName(job, i), Run: run}, Keys: job,
			Limits: slices.Concat(above, limits(job, plain), unreadExclusion(above, exclude, job))})
	}
	return started
}

// opensGroup reports an entry that stands for the jobs of its group. Lefthook runs the run line or the script of an entry and drops a group
// beside it, and passes over an empty one for the group (Controller.runJob in internal/run/controller/job.go of lefthook 2.2.2).
func opensGroup(job map[string]any) bool {
	return job["group"] != nil && empty(job["run"]) && empty(job["script"])
}

// printedName is the name by which exclude_tags finds an entry: its own, else its run line, else its script (Job.PrintableName in
// internal/config/job.go of lefthook 2.2.2).
func printedName(job map[string]any) string {
	return cmp.Or(field(job, "name"), field(job, "run"), field(job, "script"))
}

// numberedLimit is what stands in the way of the jobs of a group without a name: lefthook calls it "group (N)" by its place in the list,
// and Active does not count places.
const numberedLimit = "a group without a name beside exclude_tags that names a group by its number"

// namesByNumber reports an exclude_tags that names a group by its place.
func namesByNumber(excluded map[string]bool) bool {
	for name := range excluded {
		if strings.HasPrefix(name, "group (") {
			return true
		}
	}
	return false
}

// numberedExclusion is numberedLimit for a group that exclude_tags may name by its place, unless the limits above hold it already.
func numberedExclusion(above []string, job map[string]any, numbered bool) []string {
	if !numbered || printedName(job) != "" || slices.Contains(above, numberedLimit) {
		return nil
	}
	return []string{numberedLimit}
}

// withoutValue is the limit of a run or script key with no value beside a group, which limits
// does not see.
func withoutValue(job map[string]any) []string {
	var found []string
	for _, key := range []string{"run", "script"} {
		if value, set := job[key]; set && value == nil {
			found = append(found, limit(key))
		}
	}
	return found
}

// empty reports a run line or script name lefthook takes for none.
func empty(value any) bool {
	return value == nil || value == ""
}

// unreadLimit is what stands in the way of an entry exclude_tags may name by a value that is not
// text: lefthook converts a number to its spelling, and Active does not.
const unreadLimit = "a name or tag that is not text beside exclude_tags"

// unreadExclusion is unreadLimit for job, unless the limits above hold it already.
func unreadExclusion(above []string, exclude any, job map[string]any) []string {
	if exclude == nil || slices.Contains(above, unreadLimit) ||
		allText(exclude) && allText(job["tags"]) && allText(job["name"]) {
		return nil
	}
	return []string{unreadLimit}
}

// allText reports a value, or a list, that holds text or nothing.
func allText(value any) bool {
	entries, ok := value.([]any)
	if !ok {
		entries = []any{value}
	}
	return !slices.ContainsFunc(entries, func(entry any) bool {
		_, text := entry.(string)
		return entry != nil && !text
	})
}

// limits says what the keys of section outside plain do to the jobs under it, sorted by key.
// skip: false and only: true change nothing; a skip or only condition on git state or a command
// is a limit, since what it decides is not known here.
func limits(section map[string]any, plain map[string]bool) []string {
	var found []string
	for _, key := range slices.Sorted(maps.Keys(section)) {
		if value := section[key]; value != nil && !plain[key] && !changesNothing(key, value) {
			found = append(found, limit(key))
		}
	}
	return found
}

// changesNothing reports a switch set to what lefthook assumes without it.
func changesNothing(key string, value any) bool {
	return key == "skip" && value == false || key == "only" && value == true
}

// limit says what a key outside the plain ones does to a job.
func limit(key string) string {
	switch {
	case filterKeys[key]:
		return "filtered by " + key
	case key == "skip" || key == "only":
		return "conditional on " + key
	case key == "root":
		return "run in another directory (root)"
	case key == "group":
		return "group beside run or script"
	default:
		return "key " + Shown(key) + " the audit does not read"
	}
}

// starts reports whether lefthook may start the job named name.
func starts(job map[string]any, name string, excluded map[string]bool) bool {
	if switchedOff(job) || excluded[name] {
		return false
	}
	for tag := range nameSet(job["tags"]) {
		if excluded[tag] {
			return false
		}
	}
	return true
}

// WithCommands is parsed with added, run lines by name, put under the commands of hook. It is
// false where the hook or its commands is no mapping or a name is taken. parsed stays as it is.
func WithCommands(parsed map[string]any, hook string, added map[string]string) (map[string]any, bool) {
	section := asMap(parsed[hook])
	commands := asMap(section["commands"])
	if section == nil && parsed[hook] != nil || commands == nil && section["commands"] != nil {
		return nil, false
	}
	doc, section, commands := maps.Collect(maps.All(parsed)), maps.Collect(maps.All(section)), maps.Collect(maps.All(commands))
	for name, run := range added {
		if _, taken := commands[name]; taken {
			return nil, false
		}
		commands[name] = map[string]any{"run": run}
	}
	section["commands"], doc[hook] = commands, section
	return doc, true
}

// Refused says why lefthook fails hook whatever its programs return: it is parallel and piped, or
// it holds a job, a skipped one too, that is not one run line, one script or one group with jobs
// (resolveHook in internal/command/run.go and Controller.runJob in
// internal/run/controller/job.go of lefthook 2.2.2). Where several files set the hook, any of
// them may complete a job of another, so nothing is said.
func (c *Configuration) Refused(hook string) []string {
	setting := c.Setting(hook)
	if len(setting) != 1 || switchedOff(asMap(setting[0].Parsed[hook])) {
		return nil
	}
	section := asMap(setting[0].Parsed[hook])
	places := appendRefusedNamed(nil, hook, "commands", section)
	places = appendRefusedNamed(places, hook, "scripts", section)
	places = appendRefusedList(places, hook, jobEntries(section["jobs"]), nameSet(section["exclude_tags"]))
	for i := range places {
		places[i] = Shown(places[i]) + " is not one run line, script or group with jobs, so lefthook fails the hook"
	}
	var set decodedHook // what lefthook reads of "true" or 1
	if decodes(map[string]any{"parallel": section["parallel"], "piped": section["piped"]}, &set) && set.Parallel && set.Piped {
		places = append(places, hook+" is parallel and piped, so lefthook fails it")
	}
	return places
}

// appendRefusedNamed appends the commands or scripts of section lefthook refuses.
func appendRefusedNamed(places []string, hook, kind string, section map[string]any) []string {
	for _, job := range appendMapJobs(nil, hook, kind, section[kind]) {
		keys := asMap(asMap(section[kind])[job.Name[len(kind)+1:]])
		if keys == nil || kind == "commands" && valueOf(keys, "run") == nil {
			places = append(places, job.Path())
		}
	}
	return places
}

// jobEntries are the entries of a jobs list that are mappings. Lefthook drops any other
// (mergeJobsSlice in internal/config/loader.go of lefthook 2.2.2).
func jobEntries(list any) []map[string]any {
	values, ok := list.([]any)
	if !ok {
		return nil
	}
	var jobs []map[string]any
	for i := 0; i < len(values) && i < maxGroupEntries; i++ {
		if job := asMap(values[i]); job != nil {
			jobs = append(jobs, job)
		}
	}
	return jobs
}

// appendRefusedList appends the pending jobs lefthook refuses, those of a group it opens too.
func appendRefusedList(places []string, hook string, pending []map[string]any, excluded map[string]bool) []string {
	for i := 0; i < maxGroupEntries && len(pending) > 0; i++ {
		job := pending[0]
		pending = pending[1:]
		group := valueOf(job, "group")
		nested := jobEntries(valueOf(asMap(group), "jobs"))
		run, script := valueOf(job, "run") != nil, valueOf(job, "script") != nil
		opened := !run && !script && group != nil
		switch {
		case opened && !starts(job, field(job, "name"), excluded):
		case opened && len(nested) > 0:
			pending = append(nested, pending...)
		case run == script:
			places = append(places, hook+"/"+listJobName(job, i))
		}
	}
	return places
}

// valueOf is the value of key in job, in any case as lefthook's decoder reads it, nil for an
// empty one.
func valueOf(job map[string]any, key string) any {
	for name, value := range job {
		if strings.EqualFold(name, key) && !empty(value) {
			return value
		}
	}
	return nil
}

// switchedOff reports a hook or job no git state can start.
func switchedOff(section map[string]any) bool {
	skip, skipped := section["skip"].(bool)
	only, limited := section["only"].(bool)
	return skipped && skip || limited && !only
}

// nameSet reads a list of names, or one name, as lefthook's weakly typed decoder does.
func nameSet(value any) map[string]bool {
	entries, ok := value.([]any)
	if !ok {
		entries = []any{value}
	}
	names := map[string]bool{}
	for i := range entries { // all of them: a name left out here would leave a job that lefthook skips without a limit
		if name, isString := entries[i].(string); isString {
			names[name] = true
		}
	}
	return names
}

// Opaque names where hook may run a program other than the run lines of the jobs Active returns:
// a key that is not one of those above, a condition that runs a command, a group, a job that is
// no mapping, or a section in a shape Active passes over. None means a commit runs those lines
// and nothing else.
func Opaque(parsed map[string]any, hook string) []string {
	value := parsed[hook]
	section := asMap(value)
	switch {
	case value == nil || section != nil && switchedOff(section):
		return nil
	case section == nil:
		return []string{hook}
	}
	places := misshapen(hook, section)
	for _, key := range slices.Sorted(maps.Keys(section)) {
		if !runsNoProgram(key, section[key], lineHookKeys) {
			places = append(places, hook+"/"+key)
		}
	}
	places = append(places, groupPlaces(hook, section["jobs"])...)
	return append(places, jobPlaces(Active(parsed, hook))...)
}

// groupPlaces names the entries of a jobs list that hold a group, which Active opens.
func groupPlaces(hook string, list any) []string {
	var places []string
	if entries, listed := list.([]any); listed {
		for i := 0; i < len(entries) && i < MaxJobs; i++ {
			if job := asMap(entries[i]); job["group"] != nil {
				places = append(places, hook+"/"+listJobName(job, i))
			}
		}
	}
	return places
}

// jobPlaces names the jobs that are no mapping or hold a key that may run a program.
func jobPlaces(jobs []Started) []string {
	var places []string
	for _, job := range jobs {
		opaque := job.Keys == nil
		for key, value := range job.Keys {
			opaque = opaque || !runsNoProgram(key, value, lineJobKeys)
		}
		if opaque {
			places = append(places, job.Path())
		}
	}
	return places
}

// misshapen names the sections of hook Active passes over, and a hook with more jobs than it
// reads.
func misshapen(hook string, section map[string]any) []string {
	var places []string
	jobs := 0
	for _, kind := range []string{"commands", "scripts"} {
		if section[kind] != nil && asMap(section[kind]) == nil {
			places = append(places, hook+"/"+kind)
		}
		jobs += len(asMap(section[kind]))
	}
	entries, listed := section["jobs"].([]any)
	if section["jobs"] != nil && !listed {
		places = append(places, hook+"/jobs")
	}
	if jobs+len(entries) > MaxJobs {
		places = append(places, hook+"/jobs beyond the first "+strconv.Itoa(MaxJobs))
	}
	return places
}

// runsNoProgram reports a key among known whose value starts nothing: a skip or only condition
// only as a switch, a git state or a list of states.
func runsNoProgram(key string, value any, known map[string]bool) bool {
	if !known[key] || key != "skip" && key != "only" {
		return known[key]
	}
	states, listed := value.([]any)
	if !listed {
		states = []any{value}
	}
	return !slices.ContainsFunc(states, func(state any) bool {
		switch state.(type) {
		case nil, bool, string:
			return false
		}
		return true
	})
}
