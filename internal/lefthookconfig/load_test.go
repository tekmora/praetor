package lefthookconfig

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/cordanaLLM/praetor/internal/util"
)

// repository writes files (slash paths) below a new directory.
func repository(t *testing.T, files map[string]string) string {
	t.Helper()
	root, tree := t.TempDir(), fstest.MapFS{}
	for name, body := range files {
		tree[name] = &fstest.MapFile{Data: []byte(body)}
	}
	if err := os.CopyFS(root, tree); err != nil {
		t.Fatal(err)
	}
	return root
}

// load loads the configuration of files and names what was read.
func load(t *testing.T, files map[string]string) (*Configuration, []string) {
	t.Helper()
	read, err := Load(t.Context(), repository(t, files))
	if err != nil {
		t.Fatal(err)
	}
	return read, names(read.Parts)
}

// names returns the file names of parts.
func names(parts []Part) []string {
	var found []string
	for _, part := range parts {
		found = append(found, part.Name)
	}
	return found
}

// Positive: every file lefthook reads is a part of its own, the main one first and unchanged by
// the others, in each format lefthook parses; Setting names the files that set a hook.
func TestLoad_Positive_ReadsEveryFileOnItsOwn(t *testing.T) {
	read, got := load(t, map[string]string{
		MainFile:              "extends: [a.json]\npre-commit:\n  commands:\n    a:\n      run: main\n",
		"a.json":              `{"extends": ["b.jsonc"], "pre-push": {}}`,
		"b.jsonc":             "// mine\n{\"pre-commit\": {\"parallel\": true,},}\n",
		".lefthook-local.yml": "extends: [c.toml]\npre-commit:\n  commands:\n    a:\n      run: local {cmd}\n",
		"c.toml":              "[pre-push]\nparallel = true\n",
	})
	if want := []string{MainFile, "a.json", "b.jsonc", ".lefthook-local.yml", "c.toml"}; !slices.Equal(got, want) {
		t.Fatalf("parts %q, want %q", got, want)
	}
	jobs := Active(read.Main().Parsed, "pre-commit")
	if len(jobs) != 1 || jobs[0].Run != "main" || len(read.Hidden) != 0 || len(read.Notes) != 0 {
		t.Fatalf("jobs %+v, hidden %q, notes %q", jobs, read.Hidden, read.Notes)
	}
	setting := names(read.Setting("pre-commit"))
	if want := []string{MainFile, "b.jsonc", ".lefthook-local.yml"}; !slices.Equal(setting, want) {
		t.Fatalf("pre-commit set by %q, want %q", setting, want)
	}
}

// Boundary: the main configuration is the first by extension and then by name; a local file
// is none.
func TestFindMain_Boundary_OrderByExtensionThenName(t *testing.T) {
	for want, files := range map[string][]string{
		MainFile: {".lefthook.yml", MainFile, "lefthook.toml"}, ".config/lefthook.yml": {".config/lefthook.yml", "lefthook.yaml"},
		"lefthook.json": {"lefthook.json", "lefthook.jsonc"}, "": {"lefthook-local.yml"},
	} {
		tree := map[string]string{}
		for _, file := range files {
			tree[file] = "{}"
		}
		if got, found, err := FindMain(repository(t, tree)); err != nil || got != want || found != (want != "") {
			t.Errorf("%q: %q, %t, %v; want %q", files, got, found, err, want)
		}
	}
}

// Negative: a file that does not parse, an extends loop and two documents are hidden, and the
// file is a part like those read beside it. Boundary: without any file, or once the context has
// ended, nothing is judged.
func TestLoad_Negative_UnreadFiles(t *testing.T) {
	cases := map[string]struct {
		files map[string]string
		want  string
		parts []string
	}{
		"twice":     {map[string]string{MainFile: "extends: [a.json, b.yml]\n", "a.json": `{"a": 1, "a": 2}`, "b.yml": ""}, "a.json cannot be read", []string{MainFile, "a.json", "b.yml"}},
		"no format": {map[string]string{MainFile: "extends: [a.conf]\n", "a.conf": ""}, "lefthook parses no file", []string{MainFile, "a.conf"}},
		"unparsed":  {map[string]string{MainFile: "a: [\n", "lefthook-local.yml": ""}, "lefthook.yml cannot be read", []string{MainFile, "lefthook-local.yml"}},
		"loop":      {map[string]string{MainFile: "extends: [a.yml, b.yml]\n", "a.yml": "extends: [a.yml]\n", "b.yml": ""}, "more than once", []string{MainFile, "a.yml", "b.yml"}},
		"no text":   {map[string]string{MainFile: "extends: [true]\n"}, "entry 1 of extends in lefthook.yml is no text", []string{MainFile}},
		"bad glob":  {map[string]string{MainFile: "extends: ['[']\n"}, "syntax error in pattern", []string{MainFile}},
		"two docs":  {map[string]string{MainFile: "a: 1\n---\nb: 2\n"}, "cannot be read", []string{MainFile}},
		"bad toml":  {map[string]string{MainFile: "extends: [a.toml]\n", "a.toml": "[["}, "a.toml cannot be read", []string{MainFile, "a.toml"}},
		"bad local": {map[string]string{MainFile: "", "lefthook-local.yml": "a: [\n"}, "lefthook-local.yml cannot be read", []string{MainFile, "lefthook-local.yml"}},
	}
	for name, tc := range cases {
		read, parts := load(t, tc.files)
		if len(read.Hidden) != 1 || !read.SourceDirOpen || !strings.HasPrefix(read.Hidden[0], "unread file: ") || !strings.Contains(read.Hidden[0], tc.want) ||
			!slices.Equal(parts, tc.parts) {
			t.Errorf("%s: hidden %q, parts %q; want %q in %q", name, read.Hidden, parts, tc.want, tc.parts)
		}
	}
	if read, err := Load(t.Context(), t.TempDir()); err == nil || read != nil {
		t.Errorf("no file: %+v, %v", read, err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Load(ended, repository(t, map[string]string{MainFile: ""})); !errors.Is(err, context.Canceled) {
		t.Errorf("ended context: %v", err)
	}
}

// Both directions, as lefthook 2.2.2 was measured: source_dir in another letter case and a remote of the main configuration can set a folder the
// audit does not see. Another spelling, a mapping under that key, a remote in any other file, the hooks section and a setting that only changes
// what a job runs cannot, and neither can source_dir as the audit reads it.
func TestLoad_SourceDirOpen(t *testing.T) {
	for body, want := range map[string]bool{
		"remotes: [{git_url: x}]\n": true, "SOURCE_DIR: x\n": true, "Source_Dir: x\n": true, "source_dir_LOCAL: x\n": true,
		"": false, "rc: x\n": false, "lefthook: x\n": false, "x_owner: me\n": false, "source_dir: x\n": false, "source_dir_local: x\n": false, "remotes:\n": false,
		"Remotes: [{git_url: x}]\n": false, "hooks: {a: {source_dir: x}}\n": false, "SourceDir: x\n": false, "source-dir: x\n": false, "SOURCE_DIR: {a: x}\n": false,
		"pre-commit: {commands: {a: {run: x}}}\n": false,
	} {
		if read, _ := load(t, map[string]string{MainFile: body}); read.SourceDirOpen != want {
			t.Errorf("%q: %t, want %t, hidden %q", body, read.SourceDirOpen, want, read.Hidden)
		}
	}
	for name, main := range map[string]string{"lefthook-local.yml": "", "a.yml": "extends: [a.yml]\n"} {
		if read, _ := load(t, map[string]string{MainFile: main, name: "remotes: [{git_url: x}]\n"}); read.SourceDirOpen {
			t.Errorf("a remote in %s: %q", name, read.Hidden)
		}
		if read, _ := load(t, map[string]string{MainFile: main, name: "SOURCE_DIR: x\n"}); !read.SourceDirOpen {
			t.Errorf("a folder in %s: %q", name, read.Hidden)
		}
	}
}

// Positive: one plain file is the whole configuration. Negative: any other file, read, left out
// or not to be found, an extends key, a hidden setting, a YAML anchor and a merge key make it more than that.
// Boundary: an ampersand of a shell line is no anchor.
func TestAlone_3D(t *testing.T) {
	const jobs = "pre-commit:\n  commands:\n    a:\n      run: x 2>&1 && y & z\n"
	alone := func(files map[string]string) bool {
		read, _ := load(t, files)
		return read.Alone()
	}
	for _, body := range []string{"", jobs, "extends:\n" + jobs, "colors: false\n"} {
		if !alone(map[string]string{MainFile: body}) || !alone(map[string]string{".config/lefthook.yaml": body}) {
			t.Errorf("more than one file: %q", body)
		}
	}
	for _, body := range []string{"extends: []\n", "extends: a.yml\n", "extends: [gone.yml]\n", "extends: [../up.yml]\n", "rc: x\n",
		"remotes: []\n", "a: [\n", "x: &x {}\n", "x: [&x 1]\n", "x:\n  - &x\n", "&x a: 1\n", "x: {y: &x 1}\n",
		"x:\n  <<: {y: 1}\n"} {
		if alone(map[string]string{MainFile: body}) {
			t.Errorf("one file: %q", body)
		}
	}
	for _, name := range []string{"lefthook-local.yml", ".lefthook.yml", ".config/lefthook.toml", ".config/lefthook-local.json"} {
		if alone(map[string]string{MainFile: jobs, name: ""}) {
			t.Errorf("one file beside %s", name)
		}
	}
	if alone(map[string]string{"lefthook-local.yml": jobs}) {
		t.Error("a local file alone is the main configuration")
	}
}

// Boundary: an empty file holds nothing and the first local file by extension and then name is
// the only one read, the other noted.
func TestLoad_Boundary_EmptyAndLocalOrder(t *testing.T) {
	read, got := load(t, map[string]string{
		MainFile:              "# nothing\n",
		"lefthook-local.yaml": "pre-commit:\n  commands:\n    b:\n      run: yaml\n",
		".lefthook-local.yml": "pre-commit:\n  # only a comment\n",
	})
	if !slices.Equal(got, []string{MainFile, ".lefthook-local.yml"}) || len(read.Setting("pre-commit")) != 0 ||
		!slices.Equal(read.Notes, []string{"lefthook-local.yaml is passed over for .lefthook-local.yml"}) {
		t.Fatalf("%q, %+v", got, read)
	}
}

// Negative: what can change the jobs without showing how is hidden: a remote configuration, a
// path outside the repository and a setting around every job. Boundary: what lefthook leaves
// out too is only noted, and settings that change no job are neither.
func TestLoad_NegativeAndBoundary_HiddenAndNotes(t *testing.T) {
	read, err := Load(t.Context(), repository(t, map[string]string{
		MainFile: "extends: [gone.yml, ../up.yml, /abs.yml, 'none/*.yml']\nremotes:\n  - git_url: https://example.com/h\n" +
			"rc: hook.rc\nlefthook: 'true'\nfuture_setting: 1\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	hidden := []string{"lefthook.yml: setting future_setting: can change what every job runs",
		"lefthook.yml: setting lefthook: can change what every job runs",
		"lefthook.yml: setting rc: can change what every job runs",
		"lefthook.yml: remote configuration (remotes:) is not read",
		"unread file: extends ../up.yml lies outside the repository", "unread file: extends /abs.yml is an absolute path, which the audit does not read"}
	notes := []string{"extends gone.yml matches no file", "extends none/*.yml matches no file"}
	if !slices.Equal(read.Hidden, hidden) || !slices.Equal(read.Notes, notes) {
		t.Fatalf("hidden %q, notes %q", read.Hidden, read.Notes)
	}
	read, err = Load(t.Context(), repository(t, map[string]string{
		MainFile: "min_version: 2.1.14\nassert_lefthook_installed: true\noutput: [failure]\ncolors: false\n" +
			"skip_lfs: true\nsource_dir: hooks\ntemplates:\n  a: b\npre-commit:\nextends: single.yml\n",
	}))
	if err != nil || len(read.Hidden) != 0 || !slices.Equal(read.Notes,
		[]string{"extends is followed by lefthook only as a list"}) {
		t.Fatalf("%+v, %v", read, err)
	}
}

// Negative: hooks and jobs no git state starts are left out; Boundary: every other key of a
// hook, group or job that can keep it from running or move it is named as a limit of each job
// under it, and keys that cannot are not.
func TestActive_NegativeAndBoundary_OffAndLimited(t *testing.T) {
	parsed := parse(t, "pre-commit:\n  exclude_tags: slow\n  parallel: true\n  commands:\n"+
		"    off:\n      skip: true\n      run: x1\n    never:\n      only: false\n      run: x2\n"+
		"    tagged:\n      tags: [slow]\n      run: x3\n    merge:\n      skip: [merge]\n      run: cond\n"+
		"    plain:\n      skip: false\n      only: true\n      env: {A: b}\n      fail_text: no\n      priority: 1\n      tags: [fast]\n      run: plain\n"+
		"    narrow:\n      glob: '*.go'\n      root: sub/\n      newkey: 1\n      stage_fixed: true\n      run: narrow\n"+
		"  jobs:\n    - group:\n        piped: true\n        jobs:\n          - run: grouped\n          - run: x4\n            tags: slow\n"+
		"    - glob: '*.md'\n      group:\n        jobs:\n          - run: inherited\n"+
		"    - skip: true\n      group:\n        jobs:\n          - run: x5\n"+
		"    - run: held\n      group:\n        jobs:\n          - run: x7\n"+
		"    - script: s.sh\n      runner: sh\n      group:\n        jobs:\n          - run: x8\n"+
		"pre-push:\n  skip: true\n  commands:\n    a:\n      run: x6\n"+
		"commit-msg:\n  only:\n    - ref: release/*\n  files: git ls-files\n  commands:\n    a:\n      run: hooked\n")
	got := map[string][]string{}
	for _, hook := range []string{"pre-commit", "commit-msg"} {
		for _, job := range Active(parsed, hook) {
			got[job.Run] = job.Limits
		}
	}
	want := map[string][]string{
		"cond":  {"conditional on skip"},
		"plain": {"key env the audit does not read"},
		"narrow": {"filtered by glob", "key newkey the audit does not read", "run in another directory (root)",
			"key stage_fixed the audit does not read"},
		"grouped":   nil,
		"inherited": {"filtered by glob"},
		"held":      {"group beside run or script"},
		"":          {"group beside run or script"},
		"hooked":    {"filtered by files", "conditional on only"},
	}
	if len(got) != len(want) {
		t.Fatalf("started %v", got)
	}
	for run, limits := range want {
		if found, ok := got[run]; !ok || !slices.Equal(found, limits) {
			t.Errorf("%s: limits %q, want %q", run, found, limits)
		}
	}
	if got := Active(parsed, "pre-push"); len(got) != 0 {
		t.Fatalf("a skipped hook starts %v", got)
	}
	if got := Active(parsed, "post-merge"); len(got) != 0 {
		t.Fatalf("an absent hook starts %v", got)
	}
}

// Boundary: a local configuration without a main one is read under a main part that holds
// nothing (Positive: FindLocal names it, and nothing in an empty directory).
func TestLoad_Boundary_LocalFileAlone(t *testing.T) {
	read, got := load(t, map[string]string{".lefthook-local.yml": "pre-commit:\n  commands:\n    a:\n      run: x\n"})
	if !slices.Equal(got, []string{MainFile, ".lefthook-local.yml"}) || read.Main().Parsed != nil ||
		!slices.Equal(names(read.Setting("pre-commit")), []string{".lefthook-local.yml"}) {
		t.Fatalf("%q, %+v", got, read)
	}
	root := repository(t, map[string]string{"lefthook-local.toml": ""})
	if name, found, err := FindLocal(root); err != nil || !found || name != "lefthook-local.toml" {
		t.Fatalf("%q, %t, %v", name, found, err)
	}
	if _, found, err := FindLocal(t.TempDir()); err != nil || found {
		t.Fatalf("found in an empty directory: %v", err)
	}
}

// Negative: an empty run line beside a group leaves the group to run, with the line as a limit,
// and a name or tag that is not text limits a job only beside exclude_tags.
func TestActive_Boundary_EmptyRunAndValuesThatAreNotText(t *testing.T) {
	parsed := parse(t, "pre-commit:\n  exclude_tags: [1]\n  jobs:\n    - run: \"\"\n      group:\n        jobs:\n"+
		"          - run: held\n    - run: tagged\n      tags: [1]\n    - name: 7\n      run: numbered\n"+
		"    - run: text\n      tags: [a]\npre-push:\n  commands:\n    a:\n      tags: [1]\n      run: free\n")
	got := map[string][]string{}
	for _, hook := range []string{"pre-commit", "pre-push"} {
		for _, job := range Active(parsed, hook) {
			got[job.Run] = job.Limits
		}
	}
	const unread = "a name or tag that is not text beside exclude_tags"
	want := map[string][]string{
		"held": {"key run the audit does not read", unread}, "tagged": {unread}, "numbered": {unread},
		"text": {unread}, "free": nil,
	}
	for run, limits := range want {
		if found, ok := got[run]; !ok || !slices.Equal(found, limits) {
			t.Errorf("%s: limits %q, want %q", run, found, limits)
		}
	}
}

// Positive: a hook of plain job lines is not opaque, switched off or absent ones included.
// Negative: a key, a condition command, a group, a job that is no mapping and a section of
// another shape are named. Boundary: more jobs than Active reads are named too.
func TestOpaque_3D(t *testing.T) {
	plain := parse(t, "pre-commit:\n  parallel: true\n  skip: [merge]\n  commands:\n    a:\n      glob: '*.go'\n"+
		"      only: true\n      run: x\n    off:\n      skip: true\n      env: {A: b}\n      run: y\n"+
		"pre-push:\n  only: false\n  setup: []\n")
	for _, hook := range []string{"pre-commit", "pre-push", "post-merge"} {
		if got := Opaque(plain, hook); len(got) != 0 {
			t.Errorf("%s: opaque %q", hook, got)
		}
	}
	parsed := parse(t, "pre-commit:\n  setup:\n    - run: x\n  commands:\n    a:\n      env: {A: b}\n      run: x\n"+
		"    b:\n      skip:\n        - run: z\n      run: x\n    c: x\n  scripts: [s]\n  jobs:\n    - group:\n        jobs: []\n"+
		"pre-push: x\ncommit-msg:\n  jobs:\n    a: b\n")
	want := []string{"pre-commit/scripts", "pre-commit/setup", "pre-commit/jobs/[0]", "pre-commit/commands/a",
		"pre-commit/commands/b", "pre-commit/commands/c"}
	if got := Opaque(parsed, "pre-commit"); !slices.Equal(got, want) {
		t.Errorf("opaque %q, want %q", got, want)
	}
	if got := Opaque(parsed, "pre-push"); !slices.Equal(got, []string{"pre-push"}) {
		t.Errorf("no mapping: %q", got)
	}
	if got := Opaque(parsed, "commit-msg"); !slices.Equal(got, []string{"commit-msg/jobs"}) {
		t.Errorf("jobs no list: %q", got)
	}
	many := map[string]any{"pre-commit": map[string]any{"jobs": make([]any, MaxJobs+1)}}
	if got := Opaque(many, "pre-commit"); len(got) == 0 || got[0] != "pre-commit/jobs beyond the first 512" {
		t.Errorf("unread jobs: %q", got[:min(len(got), 1)])
	}
}

// schemaKey is one top-level key of lefthook's schema that is no hook, with a value of its type,
// and whether the key changes what a job runs.
type schemaKey struct {
	value   string
	changes bool
}

// schemaKeys judges every such key of Release's schema.json.
var schemaKeys = map[string]schemaKey{
	"$schema": {value: "https://json.schemastore.org/lefthook.json"},
	// lefthook install writes agent settings from it; git hooks run as before.
	"ai":                        {value: "{claude: {Stop: pre-commit}}"},
	"assert_lefthook_installed": {value: "true"},
	"colors":                    {value: "false"},
	// The files it names are read.
	"extends": {value: "[]"},
	// It bears on filtered jobs, and no filtered job is verified.
	"glob_matcher":          {value: "doublestar"},
	"install_non_git_hooks": {value: "true"},
	// The hooks call this command instead of lefthook.
	"lefthook": {value: "'true'", changes: true},
	// An older lefthook fails every hook, which the audit reads by itself (versionDoubts).
	"min_version":     {value: "2.2.2"},
	"no_auto_install": {value: "true"},
	"no_tty":          {value: "true"},
	"output":          {value: "[failure]"},
	// The hooks source this script first.
	"rc":       {value: "hook.rc", changes: true},
	"remotes":  {value: "[{git_url: https://example.com/h}]", changes: true},
	"skip_lfs": {value: "true"},
	// A script is run from every directory that holds it; no script job is verified but the
	// canonical one, whose directory is always searched.
	"source_dir":       {value: "hooks"},
	"source_dir_local": {value: "hooks-local"},
	// A run line naming a template is not read (TestAuditLefthook_Negative_Templates).
	"templates": {value: "{gov: make gate}"},
}

// Positive: a key that leaves what jobs run hides nothing, skip_output of lefthook 1 included.
// Negative: the keys that change it, and a key no schema knows, are hidden.
func TestLoad_Boundary_EveryKeyOfTheSchema(t *testing.T) {
	keys := maps.Clone(schemaKeys)
	keys["skip_output"] = schemaKey{value: "[meta]"}
	keys["unknown_setting"] = schemaKey{value: "1", changes: true}
	// Planted (#2399): lefthook decodes these mappings into its hooks and templates, whatever their letter case.
	keys["hooks"] = schemaKey{value: "{pre-commit: {skip: true}}", changes: true}
	keys["HOOKS"] = schemaKey{value: "{pre-commit: {commands: {gov: {run: make gate}}}}", changes: true}
	keys["Templates"] = schemaKey{value: "{gov: make gate}", changes: true}
	keys["Remotes"] = schemaKey{value: "{git_url: https://example.com/h}", changes: true}
	keys["post-hooks"] = schemaKey{value: "{commands: {lint: {run: make lint}}}"}
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		read, _ := load(t, map[string]string{MainFile: key + ": " + keys[key].value + "\npre-commit:\n"})
		if hidden := len(read.Hidden) > 0; hidden != keys[key].changes {
			t.Errorf("%s: hidden %q, want it %t", key, read.Hidden, keys[key].changes)
		}
	}
}

// Boundary: the table above holds the keys of the pinned release's schema, no more and no fewer.
func TestSchemaKeys_Boundary_MatchThePinnedSchema(t *testing.T) {
	schema := pinnedSchema(t)
	var found, hooks []string
	for key, property := range schema.Properties {
		if property.Ref == "#/$defs/Hook" {
			hooks = append(hooks, key)
		} else {
			found = append(found, key)
		}
	}
	slices.Sort(found)
	slices.Sort(hooks)
	if want := slices.Sorted(maps.Keys(gitHooks)); !slices.Equal(hooks, want) {
		t.Errorf("schema hooks %q, judged %q", hooks, want)
	}
	if want := slices.Sorted(maps.Keys(schemaKeys)); !slices.Equal(found, want) {
		t.Fatalf("schema keys %q, judged %q", found, want)
	}
}

// Negative: a context that has ended stops the expansion of an extends pattern, never as a
// pattern without a match. Boundary: the same pattern matches while the context lives.
func TestMatches_Negative_EndedContext(t *testing.T) {
	l := &loader{root: repository(t, map[string]string{"hooks/a.yml": ""}), read: &Configuration{}}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for _, pattern := range []string{"hooks/*.yml", "hooks/a.yml", "*/*.yml"} {
		if found := l.matches(ended, []string{pattern}); found != nil {
			t.Errorf("%s: %q", pattern, found)
		}
		if found := l.matches(t.Context(), []string{pattern}); !slices.Equal(found, []string{"hooks/a.yml"}) {
			t.Errorf("%s: %q", pattern, found)
		}
	}
	if len(l.read.Notes)+len(l.read.Hidden) != 0 {
		t.Errorf("an ended context is noted as no match: %+v", l.read)
	}
	// A walk under way stops too: the next directory is not opened.
	if _, err := (boundedFS{ctx: ended, tree: os.DirFS(l.root)}).Open("hooks"); !errors.Is(err, context.Canceled) {
		t.Errorf("opened after the context ended: %v", err)
	}
}

// Positive: jobs go beside those of the hook, whose section and commands are made where there are
// none. Negative: a name that is taken, one without a body too, and a hook or commands that is no
// mapping are refused. Boundary: the document given stays as it is.
func TestWithCommands_3D(t *testing.T) {
	added := map[string]string{"new": "y"}
	for body, want := range map[string]string{
		"h:\n  piped: true\n  commands:\n    a: {run: x}\n": "h:\n  piped: true\n  commands:\n    a: {run: x}\n    new: {run: y}\n",
		"h:\n  commands:\n": "h:\n  commands:\n    new: {run: y}\n", "h:\n": "h:\n  commands:\n    new: {run: y}\n",
		"t: 1\n": "t: 1\nh:\n  commands:\n    new: {run: y}\n",
	} {
		doc, untouched := parse(t, body), parse(t, body)
		got, ok := WithCommands(doc, "h", added)
		if !ok || !reflect.DeepEqual(got, parse(t, want)) || !reflect.DeepEqual(doc, untouched) {
			t.Errorf("%q: %v, %t; given %v", body, got, ok, doc)
		}
	}
	for _, body := range []string{"h: text\n", "h: []\n", "h:\n  commands: [a]\n", "h:\n  commands:\n    new:\n"} {
		if got, ok := WithCommands(parse(t, body), "h", added); ok || got != nil {
			t.Errorf("%q: %v", body, got)
		}
	}
}

// Negative: what lefthook refuses is named: a job, a skipped one too, that is not one run line,
// script or group with jobs, and a hook that is parallel and piped. Positive: complete jobs are
// not, a key in another case included. Boundary: a hook that is off, a group that does not start,
// a list entry lefthook drops and a hook two files set say nothing.
func TestRefused_3D(t *testing.T) {
	refused := func(files map[string]string) []string {
		read, _ := load(t, files)
		return read.Refused("h")
	}
	const why = " is not one run line, script or group with jobs, so lefthook fails the hook"
	for body, want := range map[string]string{
		"commands: {a: {skip: true}}": "h/commands/a" + why, "commands: {a: }": "h/commands/a" + why, "commands: {a: {run: ''}}": "h/commands/a" + why,
		"scripts: {s.sh: }": "h/scripts/s.sh" + why, "jobs: [{name: a}]": "h/commands/a" + why, "commands: {a: x}": "h/commands/a" + why,
		"jobs: [{run: x, script: s}]": "h/scripts/s" + why, "jobs: [{group: {}}]": "h/jobs/[0]" + why,
		"jobs: [{group: {jobs: [{run: x}, {tags: [a]}]}}]": "h/jobs/[2]" + why, "{parallel: true, piped: true}": "h is parallel and piped, so lefthook fails it",
	} {
		if !strings.HasPrefix(body, "{") {
			body = "{" + body + "}"
		}
		if got := refused(map[string]string{MainFile: "h: " + body + "\n"}); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
	for _, body := range []string{"{commands: {a: {run: x}, b: {Run: 1}}, scripts: {s.sh: {}}}", "{jobs: [{script: s}, {group: {jobs: [{run: x}]}}]}",
		"{skip: true, commands: {a: }}", "{jobs: [{skip: true, group: {}}]}", "{exclude_tags: [g], jobs: [{name: g, group: {jobs: [{}]}}]}",
		"{parallel: true, piped: false}", "{jobs: [make, {run: x}]}"} {
		if got := refused(map[string]string{MainFile: "h: " + body + "\n"}); len(got) != 0 {
			t.Errorf("%s: %q", body, got)
		}
	}
	if got := refused(map[string]string{MainFile: "h: {commands: {a: }}\n", "lefthook-local.yml": "h: {commands: {a: {run: x}}}\n"}); len(got) != 0 {
		t.Errorf("two files: %q", got)
	}
}

// Boundary: a text of MaxShown characters stands as it is, one more is cut, and a text of many
// lines is one line.
func TestShown_Boundary(t *testing.T) {
	exact := strings.Repeat("é", MaxShown)
	if got := Shown(exact); got != exact {
		t.Errorf("cut at the bound: %q", got)
	}
	if got := Shown(exact + "é"); got != exact+"... (cut at 120 characters)" {
		t.Errorf("one over: %q", got)
	}
	if got := Shown("a\n  b\tc"); got != "a b c" {
		t.Errorf("lines: %q", got)
	}
}

// lefthookSchema is the part of a release's schema.json that names keys.
type lefthookSchema struct {
	Properties map[string]struct {
		Ref string `json:"$ref"`
	} `json:"properties"`
	Defs map[string]struct {
		Properties map[string]any `json:"properties"`
	} `json:"$defs"`
}

// pinnedLefthook is the version tools/lefthook pins and the folder of its source, and skips where that is not in the module cache.
func pinnedLefthook(t *testing.T) (version, dir string) {
	t.Helper()
	out, err := util.RunCommand(t.Context(), filepath.Join("..", "..", "tools", "lefthook"), "go", "list", "-m",
		"-f", "{{.Version}}|{{.Dir}}", "github.com/evilmartians/lefthook/v2")
	if err != nil {
		t.Fatalf("go list: %v: %s", err, out)
	}
	version, dir, _ = strings.Cut(strings.TrimSpace(out), "|")
	if version != "v"+Release {
		t.Fatalf("tools/lefthook pins %s: judge the keys of its schema again (Release, schemaKeys, plainSettings)", version)
	}
	if dir == "" {
		t.Skip("lefthook " + version + " is not in the module cache; " +
			"go install -C tools/lefthook github.com/evilmartians/lefthook/v2 fetches it")
	}
	return version, dir
}

// pinnedSchema reads the schema of the pinned release.
func pinnedSchema(t *testing.T) lefthookSchema {
	t.Helper()
	_, dir := pinnedLefthook(t)
	data, err := os.ReadFile(filepath.Join(dir, "schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema lefthookSchema
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

// Boundary: the types Misread decodes into hold the keys of the pinned release's schema, no more and no fewer.
func TestDecoded_Boundary_MatchThePinnedSchema(t *testing.T) {
	schema := pinnedSchema(t)
	for name, value := range map[string]any{
		"Hook": decodedHook{}, "Job": decodedJob{}, "Group": decodedGroup{}, "Command": decodedCommand{}, "Script": decodedScript{},
		"SetupInstruction": decodedSetup{}, "Remote": decodedRemote{}, "AI": decodedAI{},
	} {
		want := slices.Sorted(maps.Keys(schema.Defs[name].Properties))
		if got := decodedKeys(reflect.TypeOf(value)); !slices.Equal(got, want) {
			t.Errorf("%s: decoded %q, schema %q", name, got, want)
		}
	}
	settings := decodedKeys(reflect.TypeOf(decodedSettings{}))
	for _, key := range slices.Sorted(maps.Keys(schemaKeys)) {
		if key != "$schema" && !slices.Contains(settings, key) {
			t.Errorf("setting %s is not decoded", key)
		}
	}
}

// decodedKeys lists the keys of a type, those of the types it takes in included. A field without a tag has its name in small letters.
func decodedKeys(of reflect.Type) []string {
	var keys []string
	for _, field := range reflect.VisibleFields(of) {
		if !field.Anonymous {
			keys = append(keys, cmp.Or(field.Tag.Get("koanf"), strings.ToLower(field.Name)))
		}
	}
	slices.Sort(keys)
	return keys
}
