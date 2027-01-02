// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// commitMessageScriptName is the script of the commit-msg job of the generated lefthook.yml.
const commitMessageScriptName = "praetor-message.sh"

// lefthookDefaultSourceDir is the folder lefthook reads scripts from where no source_dir is set.
const lefthookDefaultSourceDir = ".lefthook"

// commitMessageScriptFile is where adoption writes that script: below lefthook's default source folder, in the folder named after the
// hook. The generated lefthook.yml sets no source_dir, so one a repository set for its own scripts is not touched
// (Order: engine-adoption-commit-msg-render-20261229).
const commitMessageScriptFile = ".lefthook/commit-msg/praetor-message.sh"

// commitMessageScript is the text of commitMessageScriptFile. Lefthook hands a script job the arguments git hands the hook, so $1 is
// the file of the message being committed, whatever its name: git commit, git merge and git gui each use their own. An engine of every
// release takes that one file. Every line is or ends in a comment sign, so a CRLF checkout still runs.
const commitMessageScript = `#!/bin/sh
# SPDX-License-Identifier: EUPL-1.2
# The commit-msg job of lefthook.yml. Lefthook hands this script what git hands the hook: $1 is
# the file of the message being committed. The engine the repository pins judges that file
# (.config/lefthook/engine.sh). praetorctl adopt writes this file and refreshes an unedited one.
# Lefthook before 2.2.4 cuts a path at its blanks: parts that name a file together are that file.
set -eu                                                     #
[ "$#" -lt 2 ] || [ ! -f "$*" ] || set -- "$*"              #
exec sh .config/lefthook/engine.sh forge check-message "$1" #
`

// priorCommitMessageScriptDigests are the digests (priorRendering) of every text a Praetor release wrote at
// commitMessageScriptFile, the current one included, as priorEngineLauncherDigests are for the launcher.
// TestPriorCommitMessageScriptDigests_Boundary_CurrentTextRecorded fails until a changed script is recorded here.
var priorCommitMessageScriptDigests = map[string]string{
	"606a76a222700952a0602554f48052fa73f7307babbfab01ba4c5c82d4c946bb": "script handing git's message file to forge check-message",
}

// reconcileCommitMessageScript scaffolds the script beside the launcher it runs, executable: lefthook sets the mode of a script
// without it at the first commit, which changes a tracked file. An unedited earlier text is refreshed, an edited one is the
// repository's and is kept, --force included. A source_dir under which lefthook would not find the script is named.
func reconcileCommitMessageScript(ctx context.Context, s *adoptSession) error {
	_, err := s.scaffoldFile(ctx, scaffold{
		rel:                commitMessageScriptFile,
		perm:               execPerm,
		verifiedExecutable: runtime.GOOS != "windows",
		content:            []byte(commitMessageScript),
		created:            "Installed the script of the commit-msg job: it hands git's message file to the pinned engine",
		verified:           "Existing commit-msg script verified present",
		refreshed:          "Refreshed an unedited earlier Praetor commit-msg script to the current text",
		prior:              priorCommitMessageScriptDigests,
	})
	if err != nil {
		return err
	}
	s.warnCommitMessageSourceDir()
	return nil
}

// warnCommitMessageSourceDir names a source_dir of the repository's own under which lefthook does not find the commit-msg script.
func (s *adoptSession) warnCommitMessageSourceDir() {
	folders := lefthookScriptFolders(s.repoPath)
	if folders.source == lefthookDefaultSourceDir || folders.holdsCommitMessageScript(s.repoPath) {
		return
	}
	s.report.addWarning("%s sets source_dir: %q, so lefthook does not look for scripts in %s, and a commit-msg job that runs "+
		"%s refuses every commit. Copy %s to %s, or drop source_dir.", folders.from, folders.source, lefthookDefaultSourceDir,
		commitMessageScriptName, commitMessageScriptFile, path.Join(folders.source, "commit-msg", commitMessageScriptName))
}

// auditCommitMessageScript fails when a file of the lefthook configuration of rootDir, whose main file is there, runs the commit-msg
// script and lefthook would find none: it then refuses every commit. Where a part of the configuration is not read, a source_dir can stand
// there (SourceDirOpen), so a script that is not found is no proof: the governance audit does not count such a configuration as verified.
func auditCommitMessageScript(ctx context.Context, rootDir string) error {
	read, err := lefthookconfig.Load(ctx, rootDir)
	if err != nil {
		return err
	}
	holder := commitMessageScriptHolder(read)
	if holder == "" || read.SourceDirOpen {
		return nil
	}
	folders := lefthookScriptFolders(rootDir)
	if folders.holdsCommitMessageScript(rootDir) {
		return nil
	}
	return fmt.Errorf("%s runs the commit-msg script %s, and lefthook finds none at %s, so it refuses every commit; "+
		"run `%s adopt`, and where a source_dir of your own is set, copy %s there", holder, commitMessageScriptName,
		path.Join(folders.source, "commit-msg", commitMessageScriptName), util.PraetorCLI, commitMessageScriptFile)
}

// commitMessageScriptHolder returns the first file with a job below commit-msg that runs the commit-msg script, at any depth, and "" where none
// has one or the job is proven off. It is proven off where one file alone sets commit-msg and does not start the job: by skip: true, only: false
// or a tag excluded as text. A second file can switch it on again, in more ways than the audit could follow, so the script is needed then.
func commitMessageScriptHolder(read *lefthookconfig.Configuration) string {
	setters, names := read.Setting("commit-msg"), map[string]bool{}
	for _, part := range setters {
		names[part.Name] = true // one file can be read twice, and says the same both times
	}
	for _, part := range setters {
		if !hasCommitMessageScriptJob(part.Parsed["commit-msg"]) {
			continue
		}
		starts := slices.ContainsFunc(lefthookconfig.Active(part.Parsed, "commit-msg"), func(started lefthookconfig.Started) bool {
			name, script := strings.CutPrefix(started.Path(), "commit-msg/scripts/")
			return script && isCommitMessageScript(name)
		})
		if starts || len(names) > 1 {
			return part.Name
		}
	}
	return ""
}

// isCommitMessageScript reports whether lefthook, which joins the name of a script with the folder of the hook, runs the commit-msg script for name.
func isCommitMessageScript(name string) bool {
	return path.Join("commit-msg", name) == path.Join("commit-msg", commitMessageScriptName)
}

// maxHookJobs bounds the jobs and groups of one hook that hasCommitMessageScriptJob reads (HISS-02).
const maxHookJobs = 1 << 16

// hasCommitMessageScriptJob reports whether what a file sets for the hook names the script as a key of its scripts: or as the script: of a job, in
// a group at any depth too. Only the places lefthook reads count.
func hasCommitMessageScriptJob(section any) bool {
	hook := valueAs[map[string]any](section)
	for name := range valueAs[map[string]any](hook["scripts"]) {
		if isCommitMessageScript(name) {
			return true
		}
	}
	pending := slices.Clone(valueAs[[]any](hook["jobs"]))
	for i := 0; i < len(pending) && i < maxHookJobs; i++ {
		job := valueAs[map[string]any](pending[i])
		if isCommitMessageScript(valueAs[string](job["script"])) {
			return true
		}
		group := valueAs[map[string]any](job["group"])
		pending = append(pending, valueAs[[]any](group["jobs"])...)
	}
	return false
}

// valueAs returns value when it is a T, and the zero T otherwise.
func valueAs[T any](value any) T {
	if typed, ok := value.(T); ok {
		return typed
	}
	var none T
	return none
}

// lefthookFolders are the folders lefthook reads scripts from: the source_dir and source_dir_local in effect, and from, the
// configuration file that set source, "" for the default.
type lefthookFolders struct {
	source, local, from string
}

// holdsCommitMessageScript reports whether one of the folders lefthook searches under root holds the commit-msg script as a
// regular file (getSourceDirs and buildScript in lefthook 2.1.14).
func (f lefthookFolders) holdsCommitMessageScript(root string) bool {
	for _, dir := range []string{f.source, f.local, ".config/lefthook", ".config/lefthook-local"} {
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(dir), "commit-msg", commitMessageScriptName))
		if err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// lefthookScriptFolders reads the source folders of the repository at root in the order in which lefthook lets one setting win over
// another: its main configuration, the files that one extends, the local configuration and the files that one extends, unless both
// extend the same list (LoadSecondary and extendRecursive in internal/config/loader.go of lefthook 2.2.4). What remotes bring in is
// not read.
func lefthookScriptFolders(root string) lefthookFolders {
	folders := lefthookFolders{source: lefthookDefaultSourceDir, local: ".lefthook-local"}
	if absolute, err := filepath.Abs(root); err == nil {
		root = absolute // an extended file can stand outside root, by an absolute path
	}
	var extended []string
	for _, names := range [][]string{
		{"lefthook", ".lefthook", ".config/lefthook"},
		{"lefthook-local", ".lefthook-local", ".config/lefthook-local"},
	} {
		name, settings := firstLefthookConfig(root, names)
		if name == "" {
			continue
		}
		folders.take(name, settings)
		if files := extendedLefthookFiles(root, settings); !slices.Equal(files, extended) {
			folders.readExtended(root, files)
			extended = files
		}
	}
	return folders
}

// maxExtendedLefthookFiles bounds the files that one configuration is read with (HISS-02), far above what one names.
const maxExtendedLefthookFiles = 1024

// readExtended takes the folders of the files a configuration extends, each file before the ones it extends itself, so the last one
// read wins. A file that comes up twice is read once: lefthook refuses such a configuration.
func (f *lefthookFolders) readExtended(root string, pending []string) {
	seen := map[string]bool{}
	for read := 0; read < maxExtendedLefthookFiles && len(pending) > 0; read++ {
		next := pending[0]
		pending = pending[1:]
		if seen[next] {
			continue
		}
		seen[next] = true
		name, err := filepath.Rel(root, next)
		if err != nil {
			name = next // on another drive
		}
		settings := map[string]any{}
		if target, err := filepath.EvalSymlinks(next); err == nil { // lefthook follows a link
			settings = readLefthookSettings(target)
		}
		f.take(filepath.ToSlash(name), settings)
		pending = append(extendedLefthookFiles(root, settings), pending...)
	}
}

// take keeps the folders that settings of the file name set.
func (f *lefthookFolders) take(name string, settings map[string]any) {
	if dir, ok := settings["source_dir"].(string); ok && strings.TrimSpace(dir) != "" {
		f.source, f.from = path.Clean(filepath.ToSlash(dir)), name
	}
	if dir, ok := settings["source_dir_local"].(string); ok && strings.TrimSpace(dir) != "" {
		f.local = path.Clean(filepath.ToSlash(dir))
	}
}

// extendedLefthookFiles returns the files that the extends list of settings names, each a path or a pattern below root.
func extendedLefthookFiles(root string, settings map[string]any) []string {
	entries, ok := settings["extends"].([]any)
	if !ok {
		return nil
	}
	var files []string
	for _, entry := range entries[:min(len(entries), maxExtendedLefthookFiles)] {
		pattern, ok := entry.(string)
		if !ok {
			continue
		}
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(root, filepath.FromSlash(pattern))
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue // lefthook itself refuses the pattern
		}
		files = append(files, matches...)
	}
	return files
}

// firstLefthookConfig returns the first configuration file of names that exists under root, in lefthook's order (every name per
// extension, internal/config/loader.go of lefthook 2.1.14), with its settings.
func firstLefthookConfig(root string, names []string) (string, map[string]any) {
	for _, extension := range []string{".yml", ".yaml", ".json", ".jsonc", ".toml"} {
		for _, name := range names {
			rel := name + extension
			if full := filepath.Join(root, filepath.FromSlash(rel)); fileExists(full) {
				return rel, readLefthookSettings(full)
			}
		}
	}
	return "", nil
}

// maxLefthookJSONDepth bounds the nesting of a JSON configuration, far above what lefthook reads.
const maxLefthookJSONDepth = 64

// readLefthookSettings parses the lefthook configuration at full by its extension, as lefthookconfig.Load does. A file it cannot read or parse has no settings: lefthook itself reports it.
func readLefthookSettings(full string) map[string]any {
	data, err := readRepoFile(full)
	if err != nil {
		return nil
	}
	var parsed map[string]any
	switch filepath.Ext(full) {
	case ".toml":
		err = util.DecodeTOML(full, data, &parsed)
	case ".json", ".jsonc":
		options := strictjson.Options{MaxBytes: contextopt.MaxSourceBytes, MaxDepth: maxLefthookJSONDepth, Names: strictjson.ExactNames}
		if filepath.Ext(full) == ".jsonc" {
			options.Dialect = strictjson.JSONC
		}
		err = strictjson.Decode(data, &parsed, options)
	default:
		err = yaml.Unmarshal(data, &parsed)
	}
	if err != nil {
		return nil
	}
	return parsed
}
