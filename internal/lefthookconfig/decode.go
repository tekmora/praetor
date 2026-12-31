package lefthookconfig

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/go-viper/mapstructure/v2"
)

// The types below hold the keys lefthook decodes, with the types it decodes them to (internal/config of lefthook 2.2.2), and Misread decodes
// into them with mapstructure, set as koanf sets it for lefthook. So a value is judged by a decoder and by no list of this package. A field
// has a tag where lefthook has one, since a field without one takes a key in another case too. Three things differ from lefthook: its go.mod
// names mapstructure v2.4.0, koanf lets a type decode itself from text, which none of these does, and lefthook reads "remotes" once more by
// that spelling alone. TestDecoded_Boundary_MatchThePinnedSchema compares the keys with the schema of the pinned release, and
// TestDecoded_Boundary_MatchThePinnedSource names, tags and types with its source.

type decodedSettings struct {
	MinVersion              string `koanf:"min_version"`
	Lefthook                string
	SourceDir               string `koanf:"source_dir"`
	SourceDirLocal          string `koanf:"source_dir_local"`
	Rc                      string
	Output                  any
	Colors                  any
	Extends                 []string
	NoTTY                   bool   `koanf:"no_tty"`
	AssertLefthookInstalled bool   `koanf:"assert_lefthook_installed"`
	SkipLFS                 bool   `koanf:"skip_lfs"`
	NoAutoInstall           bool   `koanf:"no_auto_install"`
	InstallNonGitHooks      bool   `koanf:"install_non_git_hooks"`
	GlobMatcher             string `koanf:"glob_matcher"`
	Remotes                 []*decodedRemote
	Templates               map[string]string
	AI                      *decodedAI
	Hooks                   map[string]*decodedHook
}

type decodedRemote struct {
	GitURL           string `koanf:"git_url"`
	Ref              string
	Configs          []string
	Refetch          bool
	RefetchFrequency string `koanf:"refetch_frequency"`
}

type decodedAI struct {
	Claude  map[string]string
	Codex   map[string]string
	Cursor  map[string]string
	Copilot map[string]string
}

type decodedHook struct {
	Parallel          bool
	Piped             bool
	Follow            bool
	FailOnChanges     string `koanf:"fail_on_changes"`
	FailOnChangesDiff *bool  `koanf:"fail_on_changes_diff"`
	Files             string
	ExcludeTags       []string `koanf:"exclude_tags"`
	Exclude           []string `koanf:"exclude"`
	Skip              any
	Only              any
	Setup             []*decodedSetup
	Jobs              []*decodedJob
	Commands          map[string]*decodedCommand
	Scripts           map[string]*decodedScript
}

type decodedSetup struct {
	Run string
}

// decodedShared are the keys that a job, a command and a script have in common.
type decodedShared struct {
	FailText    string `koanf:"fail_text"`
	Timeout     time.Duration
	Tags        []string
	Env         map[string]string
	Interactive bool
	UseStdin    bool `koanf:"use_stdin"`
	StageFixed  bool `koanf:"stage_fixed"`
	Skip        any
	Only        any
}

// decodedFilters are the keys that a job and a command have in common beside decodedShared.
type decodedFilters struct {
	Run       string
	Root      string
	Files     string
	Glob      []string
	Exclude   []string
	FileTypes []string `koanf:"file_types"`
}

type decodedJob struct {
	decodedShared  `koanf:",squash"`
	decodedFilters `koanf:",squash"`
	Args           string
	Name           string
	Script         string
	Runner         string
	Group          *decodedGroup
}

type decodedGroup struct {
	Root     string
	Parallel bool
	Piped    bool
	Jobs     []*decodedJob
}

type decodedCommand struct {
	decodedShared  `koanf:",squash"`
	decodedFilters `koanf:",squash"`
	Priority       int
}

type decodedScript struct {
	decodedShared `koanf:",squash"`
	Args          string
	Runner        string
	Priority      int
}

// ownHook finds the name of any other hook in a key path, as lefthook does (hookKeyRegexp in the same package): a section is a hook when one of
// the files gives it a key that starts with one of the three words.
var ownHook = regexp.MustCompile(`^([^.]+)\.(?:scripts|commands|jobs)`)

// gitHooks are the hooks lefthook reads whatever they hold (AvailableHooks in internal/config of lefthook 2.2.2).
var gitHooks = map[string]bool{
	"applypatch-msg": true, "pre-applypatch": true, "post-applypatch": true, "pre-commit": true, "pre-merge-commit": true,
	"prepare-commit-msg": true, "commit-msg": true, "post-commit": true, "pre-rebase": true, "post-checkout": true, "post-merge": true,
	"pre-push": true, "pre-receive": true, "update": true, "proc-receive": true, "post-receive": true, "post-update": true,
	"reference-transaction": true, "push-to-checkout": true, "pre-auto-gc": true, "post-rewrite": true, "sendemail-validate": true,
	"fsmonitor-watchman": true, "p4-changelist": true, "p4-prepare-changelist": true, "p4-post-changelist": true, "p4-pre-submit": true,
	"post-index-change": true,
}

// Misread says why the audit cannot tell that lefthook loads the configuration: a value its decoder refuses, a setting or in any hook, which
// fails every hook, and a hook with more jobs than are read here. Which sections are hooks is decided over all files, and then each file is
// decoded on its own. Where lefthook combines several, one of them can replace such a value of another, so the text says "may".
func (c *Configuration) Misread() []string {
	var found []string
	hooks := c.hookNames()
	for _, part := range c.Parts {
		if !decodes(part.Parsed, &decodedSettings{}) {
			found = append(found, "lefthook may not read a setting of "+Shown(part.Name)+", and then fails every hook")
		}
		for _, name := range slices.Sorted(maps.Keys(part.Parsed)) {
			if section := asMap(part.Parsed[name]); section != nil && (gitHooks[name] || hooks[name]) {
				found = append(found, misreadHook(name, section)...)
			}
		}
	}
	slices.Sort(found)
	return slices.Compact(found)
}

// hookNames are the sections beside gitHooks that lefthook takes for hooks. A file can make a section of another file one.
func (c *Configuration) hookNames() map[string]bool {
	names := map[string]bool{}
	for _, part := range c.Parts {
		for name, value := range part.Parsed {
			paths := []string{name}
			for key := range asMap(value) {
				paths = append(paths, name+"."+key)
			}
			for _, path := range paths {
				if match := ownHook.FindStringSubmatch(path); match != nil {
					names[match[1]] = true
				}
			}
		}
	}
	return names
}

// misreadHook is Misread for one hook. It names the first job that is refused, else the hook.
func misreadHook(name string, section map[string]any) []string {
	var found []string
	odd, whole := otherForm(section)
	if !whole || tooMany(section) {
		found = append(found, fmt.Sprintf("%s holds more than %d jobs or %d entries, which the audit does not read",
			Shown(name), MaxJobs, maxGroupEntries))
	}
	section = maps.Clone(section)
	if entries := droppedEntries(section["jobs"]); len(entries) > 0 {
		section["jobs"] = entries
	}
	if decodes(section, &decodedHook{}) {
		if odd != "" {
			found = append(found, fmt.Sprintf("%s holds %s, which lefthook may still read and the audit does not", Shown(name), odd))
		}
		return found
	}
	place := name
	for _, kind := range []string{"commands", "scripts"} {
		named := asMap(section[kind])
		for _, job := range slices.Sorted(maps.Keys(named)) {
			if place == name && !decodes(map[string]any{kind: map[string]any{job: named[job]}}, &decodedHook{}) {
				place = name + "/" + kind + "/" + job
			}
		}
	}
	return append(found, "lefthook may not read a value of "+Shown(place)+", and then fails every hook")
}

// droppedEntries is a jobs list without the entries that are no mapping, which lefthook drops while one mapping is there (mergeJobsSlice in
// internal/config/loader.go of lefthook 2.2.2). It drops none in a group, and none where no mapping is there.
func droppedEntries(list any) []any {
	entries, listed := list.([]any)
	if !listed {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(entries), func(entry any) bool { return asMap(entry) == nil })
}

// decodes reports whether lefthook's decoder takes value for the type of into. A value it panics on, such as a mapping with .nan as a key, is
// one it does not take: lefthook ends there too, unless another file replaces the value.
func decodes(value map[string]any, into any) (taken bool) {
	defer func() {
		if recover() != nil {
			taken = false
		}
	}()
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		DecodeHook: mapstructure.StringToTimeDurationHookFunc(), WeaklyTypedInput: true, TagName: "koanf", Result: into,
	})
	return err == nil && decoder.Decode(value) == nil
}

// tooMany reports a hook of which Active or Refused leaves a part unread: more jobs than MaxJobs, or more entries of its lists, groups
// included, than maxGroupEntries (HISS-01: a queue, not a recursion).
func tooMany(section map[string]any) bool {
	jobs, entries := len(asMap(section["commands"]))+len(asMap(section["scripts"])), 0
	pending := [][]any{listOf(section["jobs"])}
	for len(pending) > 0 && jobs <= MaxJobs && entries <= maxGroupEntries {
		list := pending[0]
		pending = pending[1:]
		entries += len(list)
		for i := 0; i < len(list) && i <= maxGroupEntries; i++ {
			job := asMap(list[i])
			if group := asMap(job["group"]); group != nil && opensGroup(job) {
				pending = append(pending, listOf(group["jobs"]))
			} else {
				jobs++
			}
		}
	}
	return jobs > MaxJobs || entries > maxGroupEntries
}

// plainKey is how lefthook spells its keys. Its decoder also takes one in other letter cases (strings.EqualFold in mapstructure), and one with
// a dot can name a key of a key, so an entry can hold run twice and only the decoder knows which one counts.
var plainKey = regexp.MustCompile(`^[a-z0-9_]+$`)

// otherForm is the first part of a hook, its jobs and their groups in another form than lefthook documents, or "": a key in another spelling,
// jobs that are no list, and commands, scripts or a group that are no mapping. The decoder of lefthook converts such a value, one job to a
// list of it as well, and Active and Refused pass over it. Names of commands and scripts and the variables of env are no keys. The walk
// reads every entry, one lefthook drops as well, and whole is false where the hook holds more than maxGroupEntries of them: then neither
// this walk nor Active and Refused, which stop at that number of steps, has seen all of it (HISS-01: a queue, not a recursion).
func otherForm(section map[string]any) (odd string, whole bool) {
	pending := []any{section}
	for _, kind := range []string{"commands", "scripts"} {
		named := asMap(section[kind])
		if section[kind] != nil && named == nil {
			return kind + " that are no mapping", true
		}
		for _, name := range slices.Sorted(maps.Keys(named)) {
			if named[name] != nil && asMap(named[name]) == nil {
				return Shown(kind+"/"+name) + " that is no mapping", true
			}
			pending = append(pending, named[name])
		}
	}
	for i := 0; i < len(pending) && i <= maxGroupEntries; i++ {
		entry := asMap(pending[i])
		if odd := otherEntry(entry); odd != "" {
			return odd, true
		}
		if group := asMap(entry["group"]); group != nil {
			pending = append(pending, group)
		}
		pending = append(pending, listOf(entry["jobs"])...)
	}
	return "", len(pending) <= maxGroupEntries
}

// otherEntry is otherForm for the keys of one mapping.
func otherEntry(entry map[string]any) string {
	for _, name := range slices.Sorted(maps.Keys(entry)) {
		if !plainKey.MatchString(name) {
			return "the key " + Shown(name) + ", which is no spelling lefthook documents"
		}
	}
	if _, listed := entry["jobs"].([]any); entry["jobs"] != nil && !listed {
		return "jobs that are no list"
	}
	if entry["group"] != nil && asMap(entry["group"]) == nil {
		return "a group that is no mapping"
	}
	return ""
}

func listOf(value any) []any {
	if entries, listed := value.([]any); listed {
		return entries
	}
	return nil
}
