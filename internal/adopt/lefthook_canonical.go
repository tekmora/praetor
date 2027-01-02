// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"bytes"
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
	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
	"github.com/cordanaLLM/praetor/internal/util"
)

// prePushHook is the hook the canonical policy runs governance from.
const prePushHook = "pre-push"

// canonicalPushScript is the pre-push script of the canonical hook policy
// (canonicalLefthookPolicy), which runs governance for it.
const canonicalPushScript = "pushed-checks.sh"

// canonicalScripts is the folder that holds canonicalPushScript, in a folder named after its hook.
const canonicalScripts = ".config/lefthook"

// canonicalPolicyDigests are the digests (util.CanonicalTextDigest) of the scripts the canonical
// policy's pre-push job runs, as this release ships them: the launcher, the script, the hook
// entry and every module it imports. Those the checkpoint bundle holds too are recorded there.
// TestCanonicalPolicyDigests_Boundary_MatchShippedScripts fails until a changed script is
// recorded here.
var canonicalPolicyDigests = map[string]string{
	checkpointLauncher: currentCheckpointDigests[checkpointLauncher],
	checkpointCommon:   currentCheckpointDigests[checkpointCommon],
	".config/lefthook/pre-push/" + canonicalPushScript: "7fa13d33bedff6c8533b5bce980339a79711df5b21314f1e2bf047c079baed0c",
	".config/lefthook/scripts/checks.py":               "cb5f3eb8e5b47e7da622a673a0bc1504744c403d5dacfe6c9f9bc0b0be48f594",
	checkpointCommonGitenv:                             currentCheckpointDigests[checkpointCommonGitenv],
	checkpointCommonProcess:                            currentCheckpointDigests[checkpointCommonProcess],
	checkpointCommonSession:                            currentCheckpointDigests[checkpointCommonSession],
	checkpointCommonTools:                              currentCheckpointDigests[checkpointCommonTools],
	".config/lefthook/scripts/hooks.py":                "60436fe342c82ef806aa7d9ee771da80fd868ae1164852d4a53317e8f6284864",
	".config/lefthook/scripts/privacy.py":              "4b40be139b3370a3e568722e0a7b909ef5fbe155c32a83a8c3d91f8a8c0f2692",
	".config/lefthook/scripts/toolchain.py":            "dbfd23cfe97708854d2d33b7ee25517572b79f680b38c24e95b987ba364df0fa",
}

// canonicalScope is what a verdict says the canonical policy runs, as
// .config/lefthook/scripts/checks.py decides it (governance_commands and file_checks).
const canonicalScope = "; canonical Praetor hook policy with this release's scripts, which follow the diff at pre-push: " +
	"audit runs when the push touches Go packages or governance files of a repository with .standards.yaml, never for " +
	"a checkpoint/ branch; compile-context --verify runs when the push touches agent context"

// canonicalPush returns the job that runs the canonical policy's pre-push script and the file
// holding it, if a file lefthook reads does.
func canonicalPush(read *lefthookconfig.Configuration) (lefthookconfig.Started, lefthookconfig.Part, bool) {
	for _, part := range read.Setting(prePushHook) {
		for _, job := range lefthookconfig.Active(part.Parsed, prePushHook) {
			if job.Name == "scripts/"+canonicalPushScript {
				return job, part, true
			}
		}
	}
	return lefthookconfig.Started{}, lefthookconfig.Part{}, false
}

// canonicalDoubts says why the pre-push job cannot be shown to run the canonical governance:
// what leaves its file open (openReasons) or limits it, a launch other than the policy's, or a
// script that is not this release's text or that lefthook drops. No doubt means it runs it.
func canonicalDoubts(ctx context.Context, at checkout, read *lefthookconfig.Configuration, open []string, push lefthookconfig.Started) ([]string, error) {
	doubts := slices.Concat(open, push.Limits, irregularScripts(at.root, read))
	if push.Keys["runner"] != "sh" || push.Keys["use_stdin"] != true {
		doubts = append(doubts, "started other than with runner: sh and use_stdin: true")
	}
	paths := slices.Sorted(maps.Keys(canonicalPolicyDigests))
	var differing []string
	for _, path := range paths {
		digests, err := checkoutDigests(ctx, at.root, []string{path})
		if ended := ctx.Err(); ended != nil {
			return nil, ended
		}
		if err != nil { // a folder in its place, or no right to read it
			doubts = append(doubts, path+" cannot be read as a file")
		} else if digests[path] != canonicalPolicyDigests[path] {
			differing = append(differing, path)
		}
	}
	if len(differing) > 0 {
		doubts = append(doubts, "own script: "+strings.Join(differing, ", ")+" is not this release's text")
	}
	if guard := commandGuardDoubt(ctx, at.root); guard != "" {
		doubts = append(doubts, guard)
	}
	return doubts, ctx.Err()
}

// evasionWordsLoad matches the statement with which a guard of Praetor loads its part (evasionWordsLoader). The same words in a comment are
// no such line.
var evasionWordsLoad = regexp.MustCompile(`(?m)^[ \t]*\w+ = spec_from_file_location\("shell_words"`)

// evasionWordsName matches the name of the part as a module, which an import has without .py.
var evasionWordsName = regexp.MustCompile(`\bshell_words\b`)

// evasionNumberName is the name by which the guard asks for the number of its part. Guards before the one of this release asked for PART,
// which every later part answers.
const evasionNumberName = "REVISION"

// commandGuardDoubt says why the command guard ends each push before governance runs, or may do so, and "" where nothing says that. pre_push of
// hooks.py starts it first (guard), and a missing guard file fails there. A guard with the statement that loads shell_words.py
// (evasionWordsLoad) refuses everything without that part. One that names it in another way, as in a comment, may need it, and one that
// does not name it needs none. What the text of a guard decides otherwise is not judged.
func commandGuardDoubt(ctx context.Context, rootDir string) string {
	const stops, may = "the command guard stops each push: ", "the command guard may stop each push: "
	guard, err := guardText(ctx, rootDir, evasionHookFile)
	switch {
	case err != nil:
		return may + err.Error()
	case guard == nil:
		return stops + evasionHookFile + " is missing"
	case !evasionWordsName.Match(guard):
		return ""
	}
	part, err := guardText(ctx, rootDir, evasionWordsFile)
	if err != nil {
		return may + err.Error()
	}
	why, certain := guardPartDoubt(guard, part)
	switch {
	case why == "":
		return ""
	case certain:
		return stops + why
	}
	return may + why
}

// guardPartDoubt says what is wrong with the part beside a guard that names it, "" for nothing, and whether that is certain to end each push.
func guardPartDoubt(guard, part []byte) (why string, certain bool) {
	loads := evasionWordsLoad.Match(guard)
	if part == nil {
		return evasionWordsFile + " is missing", loads
	}
	if loads && bytes.Contains(guard, []byte(evasionNumberName)) && !holdsCurrentNumber(part) {
		return evasionWordsFile + " is cut short or of another release than " + evasionHookFile, true
	}
	digest, _ := util.CheckoutTextDigest(part)
	if _, known := priorEvasionWordsDigests[digest]; !known {
		return evasionWordsFile + " holds no text a Praetor release wrote", false
	}
	return "", false
}

// guardText returns the text of the guard file rel, nil when there is none.
func guardText(ctx context.Context, rootDir, rel string) ([]byte, error) {
	full, err := repoFile(rootDir, rel)
	if err != nil {
		return nil, err
	}
	data, exists, err := contextopt.ObserveSnapshot(ctx, full)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", rel, err)
	}
	if !exists {
		return nil, nil
	}
	return append([]byte{}, data...), nil
}

// irregularScripts names each place of the canonical script that is no regular file. lefthook runs the script of every folder it reads, one
// after the other, drops the whole job where one of them is a folder, and may fail the hook where one cannot be looked at. It reads
// source_dir and source_dir_local, .lefthook and .lefthook-local where these have no value, and .config/lefthook and .config/lefthook-local
// (getSourceDirs in internal/command/run.go of lefthook 2.2.2). The standard folders are looked at whatever is set: a key without a value
// leaves them in force, and which file's key wins is lefthook's to say.
func irregularScripts(rootDir string, read *lefthookconfig.Configuration) []string {
	folders := []string{canonicalScripts, canonicalScripts + "-local", ".lefthook", ".lefthook-local"}
	folders = append(folders, append(scriptFolders(read, "source_dir"), scriptFolders(read, "source_dir_local")...)...)
	slices.Sort(folders)
	var found []string
	for _, folder := range slices.Compact(folders) {
		name := path.Join(folder, prePushHook, canonicalPushScript)
		info, err := os.Stat(filepath.Join(rootDir, filepath.FromSlash(name)))
		if errors.Is(err, fs.ErrNotExist) || err == nil && info.Mode().IsRegular() {
			continue
		}
		found = append(found, lefthookconfig.Shown(name)+" is no regular file, so lefthook does not run the script")
	}
	return found
}

// scriptFolders are the folders that key names in any file lefthook reads.
func scriptFolders(read *lefthookconfig.Configuration, key string) []string {
	var folders []string
	for _, part := range read.Parts {
		if value := part.Parsed[key]; value != nil {
			folders = append(folders, path.Clean(filepath.ToSlash(fmt.Sprint(value))))
		}
	}
	return folders
}
