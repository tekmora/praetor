package lefthookconfig

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
)

// MainFile is the configuration Praetor writes. Lefthook takes it before every other name of a
// main configuration.
const MainFile = "lefthook.yml"

// Release is the lefthook release this package follows: the one tools/lefthook pins and the source
// of every rule here.
const Release = "2.2.2"

// maxFiles bounds the files one configuration is read from, maxJSONDepth the nesting of a JSON
// one (HISS-02).
const maxFiles, maxJSONDepth = 64, 64

// mainBases and localBases are the names lefthook looks for its main and its local
// configuration under; the first found, by extension and then by name, is the one it loads
// (MainConfigNames, LocalConfigNames and Extensions in internal/config/loader.go of lefthook
// 2.2.2).
var (
	mainBases  = []string{"lefthook", ".lefthook", ".config/lefthook"}
	localBases = []string{"lefthook-local", ".lefthook-local", ".config/lefthook-local"}
	extensions = []string{".yml", ".yaml", ".json", ".jsonc", ".toml"}
)

// plainSettings are the top-level keys, hooks apart, that leave what a job runs as it is, whatever
// their value: every such key of lefthook 2.2.2's schema.json but lefthook (the command the hooks
// call), rc (a script they source first) and remotes, and skip_output, which lefthook 2 ignores.
// glob_matcher bears on filtered jobs only, min_version fails every hook of an older lefthook, a
// source_dir adds places a script is run from, and ai is read by lefthook install. templates, a
// mapping, changes a run line that names one of them. TestLoad_Boundary_EveryKeyOfTheSchema
// judges each key. A key not listed here is taken to change the jobs, a mapping excepted: it is a
// hook or another section.
var plainSettings = map[string]bool{
	"$schema": true, "ai": true, "assert_lefthook_installed": true, "colors": true, "extends": true,
	"glob_matcher": true, "install_non_git_hooks": true, "min_version": true, "no_auto_install": true,
	"no_tty": true, "output": true, "skip_lfs": true, "skip_output": true, "source_dir": true,
	"source_dir_local": true,
}

// MaxShown bounds the characters of one text from a configuration that a message repeats.
const MaxShown = 120

// Shown is a text from a configuration as a message repeats it: on one line, cut at MaxShown
// characters.
func Shown(text string) string {
	line := strings.Join(strings.Fields(text), " ")
	if runes := []rune(line); len(runes) > MaxShown {
		return fmt.Sprintf("%s... (cut at %d characters)", string(runes[:MaxShown]), MaxShown)
	}
	return line
}

// Part is one file lefthook reads, on its own.
type Part struct {
	// Name is the file, as a slash path below the root.
	Name string
	// Parsed is what the file holds, nil for a main configuration that is not there.
	Parsed map[string]any
	// Shared is set for a YAML file that may hold an anchor or a merge key (<<): text of it stands
	// in several places, and a key added beside a merge replaces the merged one.
	Shared bool
}

// Configuration is what lefthook reads for one repository, file by file. No file is laid over
// another: a reader asks which files set a hook (Setting) and judges what one of them says.
type Configuration struct {
	// Parts are the files read, the main configuration first.
	Parts []Part
	// Hidden says, one reason each, what can change the jobs of any hook and no file shows: a
	// remote configuration, a file outside the repository, a file that cannot be read, a setting
	// around every job.
	Hidden []string
	// SourceDirOpen says that one of Hidden can set a source_dir: a file or a remote that is not read, or the key in another letter case, which
	// lefthook takes all the same. Any other hidden setting changes what a job runs, never where its script is looked for.
	SourceDirOpen bool
	// Notes says what lefthook itself leaves out: a file the configuration names, or a second main
	// or local one.
	Notes []string
}

// Main is the main configuration.
func (c *Configuration) Main() Part {
	return c.Parts[0]
}

// Setting returns the files that hold something under the key hook.
func (c *Configuration) Setting(hook string) []Part {
	return slices.DeleteFunc(slices.Clone(c.Parts), func(p Part) bool { return p.Parsed[hook] == nil })
}

// Alone reports a configuration that is one file, so that an entry added to that file adds just
// this entry: no other file, read or left out, no extends key, nothing hidden and no text it shares.
func (c *Configuration) Alone() bool {
	main := c.Main()
	return len(c.Parts) == 1 && len(c.Hidden)+len(c.Notes) == 0 && main.Parsed["extends"] == nil && !main.Shared
}

// loader reads one repository's configuration.
type loader struct {
	root string
	read *Configuration
}

// Load reads every file lefthook reads for the repository at root: the main configuration, the
// files it extends, the local configuration and the files that one extends. Remote
// configurations live in clones lefthook makes under .git and are not read. Hidden says so, and
// names a file that cannot be read or parsed or that one extends list reaches twice. Lefthook
// runs a local configuration without a main one, so then the main part is MainFile with nothing
// parsed; without either there is nothing to read, which is an error.
func Load(ctx context.Context, root string) (*Configuration, error) {
	l := &loader{root: root, read: &Configuration{}}
	main, mainFound, err := l.first(mainBases)
	if err != nil {
		return nil, err
	}
	local, localFound, err := l.first(localBases)
	if err != nil {
		l.unread(Shown(err.Error()))
	}
	var shared []string
	switch {
	case mainFound:
		shared = l.withExtends(ctx, mainBases, main, nil)
	case localFound:
		l.read.Parts = []Part{{Name: MainFile}}
	default:
		return nil, errors.New("no lefthook configuration below " + root)
	}
	if localFound {
		l.withExtends(ctx, localBases, local, shared)
	}
	return l.read, ctx.Err()
}

// FindMain names the main configuration lefthook loads below root, when there is one.
func FindMain(root string) (name string, found bool, err error) {
	return (&loader{root: root}).first(mainBases)
}

// FindLocal names the local configuration lefthook loads below root, when there is one.
func FindLocal(root string) (name string, found bool, err error) {
	return (&loader{root: root}).first(localBases)
}

// fileNames lists the names of bases in the order lefthook looks for them.
func fileNames(bases []string) []string {
	names := make([]string, 0, len(extensions)*len(bases))
	for _, extension := range extensions {
		for _, base := range bases {
			names = append(names, base+extension)
		}
	}
	return names
}

// first names the file lefthook loads from bases, when the repository holds one.
func (l *loader) first(bases []string) (string, bool, error) {
	for _, name := range fileNames(bases) {
		_, err := os.Stat(filepath.Join(l.root, filepath.FromSlash(name)))
		if err == nil {
			return name, true, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", false, fmt.Errorf("inspect %s: %w", name, err)
		}
	}
	return "", false, nil
}

// withExtends reads the file name, the first of bases, and what its extends list reaches, and
// returns that list. followed is a list already read, which lefthook does not read a second
// time. Lefthook passes over every other file of bases, so they are noted.
func (l *loader) withExtends(ctx context.Context, bases []string, name string, followed []string) []string {
	for _, other := range fileNames(bases) {
		if _, err := os.Stat(filepath.Join(l.root, filepath.FromSlash(other))); err == nil && other != name {
			l.read.Notes = append(l.read.Notes, other+" is passed over for "+name)
		}
	}
	patterns := l.add(ctx, name)
	if !slices.Equal(patterns, followed) {
		l.extend(ctx, patterns)
	}
	return patterns
}

// add reads one file, records it with what it hides, and returns what it extends. A file that
// cannot be read is recorded as one that holds nothing.
func (l *loader) add(ctx context.Context, name string) []string {
	part, err := l.parse(ctx, name)
	l.read.Parts = append(l.read.Parts, part)
	if err != nil {
		l.unread(Shown(name) + " cannot be read: " + Shown(err.Error()))
	}
	l.read.Hidden = append(l.read.Hidden, hiddenSettings(name, part.Parsed)...)
	l.read.SourceDirOpen = l.read.SourceDirOpen || opensSourceDir(part.Parsed, len(l.read.Parts) == 1)
	return l.extendsList(name, part.Parsed)
}

// maxYAMLValues bounds the lists and mappings of one file that stringKeys visits (HISS-02).
const maxYAMLValues = contextopt.MaxSourceBytes

// stringKeys gives the mappings below doc text for keys, as lefthook does when it loads a file (IntfaceKeysToStrings of koanf): YAML reads
// one with a number or a date among its keys as another type, and the mapping would count as none. A list directly in a list stays as it is,
// as there.
func stringKeys(doc map[string]any, limit int) error {
	pending := []any{doc}
	for seen := 0; len(pending) > 0; seen++ {
		if seen >= limit {
			return fmt.Errorf("it holds more than %d lists and mappings", limit)
		}
		held := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		items, err := itemsWithTextKeys(held)
		if err != nil {
			return err
		}
		pending = append(pending, items...)
	}
	return nil
}

// itemsWithTextKeys puts each mapping that held holds into it with text for keys, and returns the mappings of held, and the lists of a mapping.
func itemsWithTextKeys(held any) ([]any, error) {
	if list, listed := held.([]any); listed {
		return mappingsWithTextKeys(list)
	}
	var items []any
	mapping := asMap(held)
	for key, item := range mapping {
		text, err := withTextKeys(item)
		if err != nil {
			return nil, err
		}
		mapping[key] = text
		if _, listed := text.([]any); listed || asMap(text) != nil {
			items = append(items, text)
		}
	}
	return items, nil
}

// mappingsWithTextKeys is itemsWithTextKeys for a list.
func mappingsWithTextKeys(list []any) ([]any, error) {
	var items []any
	for i, item := range list {
		text, err := withTextKeys(item)
		if err != nil {
			return nil, err
		}
		list[i] = text
		if asMap(text) != nil {
			items = append(items, text)
		}
	}
	return items, nil
}

// withTextKeys is value with text for its own keys when it is a mapping with others, and value itself when it is none.
func withTextKeys(value any) (any, error) {
	mapping, mixed := value.(map[any]any)
	if !mixed {
		return value, nil
	}
	text := make(map[string]any, len(mapping))
	for key, item := range mapping {
		name := fmt.Sprint(key)
		if _, twice := text[name]; twice {
			return nil, fmt.Errorf("the key %s stands there twice", Shown(name))
		}
		text[name] = item
	}
	return text, nil
}

// yamlShared matches where YAML can hold a merge key or an anchor. It also matches other text
// with that shape.
var yamlShared = regexp.MustCompile(`(?m)<<|(?:^|[\s\[{,:])&[^\s&]`)

// parse reads one file below the root in the format its extension names.
func (l *loader) parse(ctx context.Context, name string) (Part, error) {
	part, doc := Part{Name: name, Parsed: map[string]any{}}, map[string]any{}
	if err := ctx.Err(); err != nil {
		return part, err
	}
	data, err := util.ReadConfinedLimited(l.root, filepath.FromSlash(name), contextopt.MaxSourceBytes)
	if err != nil {
		return part, err
	}
	options := strictjson.Options{MaxBytes: contextopt.MaxSourceBytes, MaxDepth: maxJSONDepth, Names: strictjson.ExactNames}
	switch path.Ext(name) {
	case ".yml", ".yaml":
		part.Shared = yamlShared.Match(data)
		if err = util.DecodeYAMLDocument(data, &doc, util.YAMLDocumentOptions{AllowEmpty: true}); err == nil {
			err = stringKeys(doc, maxYAMLValues)
		}
	case ".toml":
		err = util.DecodeTOML(name, data, &doc)
	case ".jsonc":
		options.Dialect = strictjson.JSONC
		err = strictjson.Decode(data, &doc, options)
	case ".json":
		err = strictjson.Decode(data, &doc, options)
	default:
		err = errors.New("lefthook parses no file with this name")
	}
	if err == nil && doc != nil {
		part.Parsed = doc
	}
	return part, err
}

// hiddenSettings says which top-level keys of the file name can change the jobs without
// showing how, sorted by key.
func hiddenSettings(name string, doc map[string]any) []string {
	var hidden []string
	for _, key := range slices.Sorted(maps.Keys(doc)) {
		value := doc[key]
		_, section := value.(map[string]any)
		why := Shown(name) + ": setting " + Shown(key) + ": can change what every job runs"
		switch {
		case value == nil:
			continue
		case key == "remotes":
			why = Shown(name) + ": remote configuration (remotes:) is not read"
		case mergedSetting(key):
			why = Shown(name) + ": setting " + Shown(key) + ": lefthook fills its own settings from it as well"
		case section || plainSettings[key]:
			continue
		}
		hidden = append(hidden, why)
	}
	return hidden
}

// opensSourceDir reports whether a file sets a source_dir that the audit does not see, as lefthook 2.2.2 reads its files (measured): by the key in
// another letter case, or, in the main configuration alone, by remotes, whose files are not read.
func opensSourceDir(doc map[string]any, main bool) bool {
	if main && doc["remotes"] != nil {
		return true
	}
	for key, value := range doc {
		_, text := value.(string)
		folder := strings.EqualFold(key, "source_dir") || strings.EqualFold(key, "source_dir_local")
		if text && folder && key != "source_dir" && key != "source_dir_local" {
			return true
		}
	}
	return false
}

// mergedSetting reports a mapping that lefthook decodes beside the one the audit reads. It fills its settings by their field names in any letter
// case, and hooks, a field its schema does not show, holds jobs and conditions for any hook. Templates in another spelling holds templates.
func mergedSetting(key string) bool {
	return strings.EqualFold(key, "hooks") || key != "templates" && strings.EqualFold(key, "templates") ||
		key != "remotes" && strings.EqualFold(key, "remotes")
}

// extendsList is the extends list of doc, the file name. Lefthook reads the key as a list only (koanf
// Strings), so any other value extends nothing.
func (l *loader) extendsList(file string, doc map[string]any) []string {
	value, set := doc["extends"]
	if !set || value == nil {
		return nil
	}
	entries, ok := value.([]any)
	if !ok {
		l.read.Notes = append(l.read.Notes, "extends is followed by lefthook only as a list")
		return nil
	}
	names := make([]string, 0, len(entries))
	if len(entries) > maxFiles {
		l.hide(fmt.Sprintf("extends names more than %d files, and the rest is not read", maxFiles))
	}
	for i := 0; i < len(entries) && i < maxFiles; i++ {
		name, isString := entries[i].(string)
		if !isString { // lefthook makes a file name of it, in a spelling of its own
			l.hide(fmt.Sprintf("unread file: entry %d of extends in %s is no text", i+1, Shown(file)))
			continue
		}
		names = append(names, name)
	}
	return names
}

// extend reads every file patterns name, each followed by the files it extends itself, depth
// first and in order, as extendRecursive does.
func (l *loader) extend(ctx context.Context, patterns []string) {
	pending, seen := l.matches(ctx, patterns), map[string]bool{}
	for i := 0; i < maxFiles && len(pending) > 0; i++ {
		name := pending[0]
		pending = pending[1:]
		if seen[name] {
			l.unread("extends names " + Shown(name) + " more than once, which lefthook refuses as recursion")
			continue
		}
		seen[name] = true
		pending = append(l.matches(ctx, l.add(ctx, name)), pending...)
	}
	if len(pending) > 0 {
		l.unread(fmt.Sprintf("extends names more than %d files", maxFiles))
	}
}

// matches expands each extends pattern below the root, in order, and stops when ctx ends. A
// pattern that is absolute, leaves the repository or is malformed is not read; one that matches
// no file, which lefthook skips without a word, is noted.
func (l *loader) matches(ctx context.Context, patterns []string) []string {
	var names []string
	tree := boundedFS{ctx: ctx, tree: os.DirFS(l.root)}
	for _, pattern := range patterns {
		clean, entry := path.Clean(filepath.ToSlash(pattern)), "extends "+Shown(pattern)
		if filepath.IsAbs(pattern) || strings.HasPrefix(clean, "/") {
			l.unread(entry + " is an absolute path, which the audit does not read")
			continue
		}
		if clean == ".." || strings.HasPrefix(clean, "../") {
			l.unread(entry + " lies outside the repository")
			continue
		}
		found, err := fs.Glob(tree, clean)
		switch {
		case ctx.Err() != nil:
			return nil // Glob reads a directory that fails to open as an empty one
		case err != nil:
			l.unread(entry + ": " + err.Error())
		case len(found) == 0:
			l.read.Notes = append(l.read.Notes, entry+" matches no file")
		}
		names = append(names, found...)
	}
	return names
}

// hide records why a part of the configuration is not read. It can hold any setting, a source_dir among them.
func (l *loader) hide(why string) {
	l.read.Hidden, l.read.SourceDirOpen = append(l.read.Hidden, why), true
}

// unread records why a file or an extends entry is not read.
func (l *loader) unread(why string) {
	l.hide("unread file: " + why)
}

// boundedFS opens nothing once ctx has ended: fs.Glob takes no context, and one pattern can
// walk many directories (HISS-02).
type boundedFS struct {
	ctx  context.Context
	tree fs.FS
}

// Open opens name, as fs.FS asks.
func (b boundedFS) Open(name string) (fs.File, error) {
	if err := b.ctx.Err(); err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return b.tree.Open(name)
}
