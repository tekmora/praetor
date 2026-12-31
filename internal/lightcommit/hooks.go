// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lightcommit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// lefthookConfig is the configuration of Lefthook with everything it extends, as `lefthook dump` prints it: a hook or a setting by name.
type lefthookConfig map[string]json.RawMessage

// assertInstalled is the setting that changes the hook files (compareInstalled).
const assertInstalled = "assert_lefthook_installed"

// lefthookSettings are the keys beside the hooks that change neither which commands a hook runs nor how. Others, such as rc, templates and
// lefthook, can run something of their own, and a run fetches remotes after this check has read the hooks.
var lefthookSettings = []string{
	"min_version", assertInstalled, "colors", "output", "skip_output", "no_tty", "skip_lfs", "extends", "no_auto_install", "glob_matcher",
	"source_dir", "source_dir_local",
}

// readLefthook reads the merged configuration, or says why it cannot be judged.
func readLefthook(ctx context.Context, dir string) (lefthookConfig, string) {
	dump, err := util.RunCommandBytes(ctx, dir, "lefthook", maxOutput, "dump", "--format", "json")
	if err != nil {
		return nil, "lefthook dump failed: " + util.FailureText(err)
	}
	var config lefthookConfig
	if err := json.Unmarshal(dump.Stdout, &config); err != nil {
		return nil, "lefthook dump is no JSON object: " + err.Error()
	}
	for name, raw := range config {
		if !slices.Contains(lefthookSettings, name) && !isHookSection(raw) {
			return nil, fmt.Sprintf("the setting %q of lefthook is not on the list", name)
		}
	}
	return config, ""
}

// isHookSection tells a hook from a setting: it holds jobs, commands or scripts as a list or an object.
func isHookSection(raw json.RawMessage) bool {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return false
	}
	return slices.ContainsFunc([]string{"jobs", "commands", "scripts"}, func(key string) bool {
		value := bytes.TrimSpace(keys[key])
		return len(value) > 0 && (value[0] == '{' || value[0] == '[')
	})
}

// hookSection and hookJob hold the keys this package knows. Any other key, such as skip, files or env, can start a command or change
// one, so a section that has it is not judged.
type hookSection struct {
	Parallel    bool               `json:"parallel"`
	Piped       bool               `json:"piped"`
	Follow      bool               `json:"follow"`
	ExcludeTags []string           `json:"exclude_tags"`
	Scripts     map[string]hookJob `json:"scripts"`
	Commands    map[string]hookJob `json:"commands"`
	Jobs        []hookJob          `json:"jobs"`
}

type hookJob struct {
	Script     string          `json:"script"`
	Runner     string          `json:"runner"`
	Name       string          `json:"name"`
	Run        string          `json:"run"`
	Glob       globs           `json:"glob"`
	Exclude    json.RawMessage `json:"exclude"`
	Tags       json.RawMessage `json:"tags"`
	StageFixed bool            `json:"stage_fixed"`
	UseStdin   bool            `json:"use_stdin"`
	Priority   int             `json:"priority"`
	FailText   string          `json:"fail_text"`
}

// globs is one pattern or a list of them.
type globs []string

// UnmarshalJSON reads both spellings.
func (g *globs) UnmarshalJSON(data []byte) error {
	var one string
	if json.Unmarshal(data, &one) == nil {
		*g = globs{one}
		return nil
	}
	return json.Unmarshal(data, (*[]string)(g))
}

// jobsReason names the first job of the hooks of a step that would start a command which is not on the list.
func (c lefthookConfig) jobsReason(ctx context.Context, called step) string {
	launched := false
	for _, hook := range util.SortedKeys(c) {
		if hook == omittedHook || slices.Contains(lefthookSettings, hook) {
			continue
		}
		jobs, err := c.jobs(hook)
		if err != nil {
			return "hook " + hook + ": " + err.Error()
		}
		for _, job := range jobs {
			engine, why := c.jobReason(ctx, called, hook, job)
			if why != "" {
				return "hook " + hook + ": " + why
			}
			launched = launched || engine
		}
	}
	if launched {
		return launcherReason(ctx, called)
	}
	return ""
}

// jobReason checks scripts before glob matching. Lefthook can run a script without a staged-file template.
func (c lefthookConfig) jobReason(ctx context.Context, called step, hook string, job hookJob) (bool, string) {
	if job.Script != "" {
		return true, c.scriptReason(ctx, called, hook, job)
	}
	if job.Runner != "" {
		return false, "a runner without a script"
	}
	if hook == "pre-commit" && job.idle(called.files) {
		return false, ""
	}
	light, launched := adopt.LightHookCommand(job.Run)
	if !light && !adopt.LightCheckpointCommand(ctx, called.root, hook, job.Run) {
		return false, fmt.Sprintf("the command of job %q is not on the list", job.Name)
	}
	return launched, ""
}

// scriptReason checks every copy, since Lefthook builds a command for each source directory that holds the script.
func (c lefthookConfig) scriptReason(ctx context.Context, called step, hook string, job hookJob) string {
	if job.Run != "" || !adopt.LightHookScript(hook, job.Script, job.Runner) {
		return "invalid script job"
	}
	dirs, why := c.scriptFolders()
	if why != "" {
		return why
	}
	var paths []string
	found := false
	for _, dir := range dirs {
		rel := filepath.Join(dir, hook, job.Script)
		paths = append(paths, filepath.ToSlash(rel))
		data, err := util.ReadConfinedLimited(called.root, rel, maxHookFile)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !adopt.MessageScriptWritten(data) {
			return "unlisted script or runner: " + rel
		}
		found = true
	}
	if !found {
		return "script not found: " + job.Script
	}
	return partialReason(ctx, called, paths...)
}

// scriptFolders mirrors Lefthook's getSourceDirs for configurations without remotes.
func (c lefthookConfig) scriptFolders() ([]string, string) {
	source, local := adopt.LefthookSourceDir, ".lefthook-local"
	for key, dir := range map[string]*string{"source_dir": &source, "source_dir_local": &local} {
		if raw, ok := c[key]; ok && (json.Unmarshal(raw, dir) != nil || !filepath.IsLocal(*dir)) {
			return nil, "invalid script folder " + key
		}
	}
	return []string{source, local, ".config/lefthook", ".config/lefthook-local"}, ""
}

// jobs returns the jobs of one hook by name, those of the commands map under their key, and an error for a key that is not known.
func (c lefthookConfig) jobs(hook string) ([]hookJob, error) {
	var section hookSection
	decoder := json.NewDecoder(bytes.NewReader(c[hook]))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&section); err != nil {
		return nil, err
	}
	jobs := slices.Clone(section.Jobs)
	for name, job := range section.Scripts {
		if name == "" || job.Script != "" {
			return nil, errors.New("invalid scripts entry")
		}
		job.Script, job.Name = name, name
		jobs = append(jobs, job)
	}
	for name, job := range section.Commands {
		job.Name = name
		jobs = append(jobs, job)
	}
	slices.SortFunc(jobs, func(a, b hookJob) int { return strings.Compare(a.Name, b.Name) })
	return jobs, nil
}

// extensionGlob is a pattern that names files by their extension alone, in any folder.
var extensionGlob = regexp.MustCompile(`^\*(\.[A-Za-z0-9]+)$`)

// otherFiles are the templates by which a command asks for files that are not the changed ones.
var otherFiles = []string{"{files}", "{all_files}", "{push_files}"}

// idle tells whether Lefthook passes over a job of the pre-commit hook: every pattern names an extension, no changed file has one of them, and
// the command asks for no other list of files. Lefthook compares without regard to case and counts a deleted file. For a command without a
// template it takes the staged files where none of the given ones fits, so files holds both.
func (j hookJob) idle(files []string) bool {
	if len(j.Glob) == 0 || slices.ContainsFunc(otherFiles, func(name string) bool { return strings.Contains(j.Run, name) }) {
		return false
	}
	for _, pattern := range j.Glob {
		found := extensionGlob.FindStringSubmatch(pattern)
		if found == nil || slices.ContainsFunc(files, func(file string) bool {
			return strings.HasSuffix(strings.ToLower(file), strings.ToLower(found[1]))
		}) {
			return false
		}
	}
	return true
}

// launcherReason says why the engine launcher of the hooks could start more than the engine: its text is not one the engine wrote, or the
// engine it would run is not installed, and installing it compiles. The launcher itself answers that, with a Go command that finds no source.
func launcherReason(ctx context.Context, called step) string {
	root := called.root
	data, err := util.ReadConfinedLimited(root, adopt.EngineLauncherFile, maxHookFile)
	if err != nil {
		return "the engine launcher cannot be read: " + err.Error()
	}
	if !adopt.EngineLauncherWritten(data) {
		return "the engine launcher holds a text that no release wrote"
	}
	if why := partialReason(ctx, called, adopt.EngineLauncherFile, ".github/workflows"); why != "" {
		return why
	}
	empty, err := os.MkdirTemp("", "praetor-light-commit-")
	if err != nil {
		return "no temporary folder: " + err.Error()
	}
	offline, err := withEntries(ctx, "GOPROXY=off", "GONOPROXY=none", "GOVCS=*:off", "GOENV=off",
		"GOFLAGS=", "GOTOOLCHAIN=local", "GOMODCACHE="+empty)
	if err == nil {
		_, err = util.RunCommandBytes(offline, root, "sh", maxOutput, adopt.EngineLauncherFile, "--print-path")
	}
	if err = errors.Join(err, os.RemoveAll(empty)); err != nil {
		return "the engine of the hooks is not installed yet: " + util.FailureText(err)
	}
	return ""
}

// partialReason refuses a file whose staged text Lefthook can restore over the copy just checked, and one behind a link, of which Git would
// not tell that.
func partialReason(ctx context.Context, called step, paths ...string) string {
	if why := linkReason(called.root, paths...); why != "" {
		return why
	}
	args := append([]string{"--literal-pathspecs", "diff", "--no-renames", "--name-only", "-z", "--"}, paths...)
	changed, err := util.RunGitBytes(ctx, called.root, maxOutput, args...)
	if err != nil {
		return "the changes of the hook files are not known: " + util.FailureText(err)
	}
	for name := range strings.SplitSeq(string(changed.Stdout), "\x00") {
		if slices.Contains(called.staged, name) {
			return "a hook file or workflow is staged in part: " + name
		}
	}
	return ""
}
