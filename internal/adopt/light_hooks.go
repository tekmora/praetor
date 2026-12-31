// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"slices"
	"strings"
)

// lightHookCommands are the commands of the commit hooks adoption writes that start no compiler, no test and no container. Go vet and cargo
// clippy compile, and cargo fmt can: an alias in any Cargo configuration gives that name to a build. It runs for the files that start
// clippy, so no commit loses the lane by it. A new command is none until it is listed (TestLightHookCommands_CoverEveryCommitJob).
func lightHookCommands() []string {
	return []string{
		"gofmt -w {staged_files}",
		reuseLintCommand(),
		lefthookGovernedCommand("compile-context --verify"),
		lefthookGovernedCommand("audit --offline"),
		lefthookGovernedCommand("state sync ."),
		lefthookGovernedCommand("dedupe cadence --threshold=20 --record ."),
	}
}

// LightHookCommand reports whether run, the run line of a commit hook, is a command adoption writes that starts no compiler, no test and no
// container, and whether it goes through the engine launcher, whose text and pin decide what then runs.
func LightHookCommand(run string) (light, launched bool) {
	words := strings.TrimSpace(run)
	return slices.Contains(lightHookCommands(), words), strings.HasPrefix(words, "sh "+engineLauncherFile)
}

// EngineLauncherFile is the repository path of the launcher that the hooks start the engine with.
const EngineLauncherFile = engineLauncherFile

// EngineLauncherWritten reports whether data is a text of the engine launcher that a Praetor release wrote.
func EngineLauncherWritten(data []byte) bool {
	return isPriorRendering(data, priorEngineLauncherDigests)
}

// LightCheckpointCommand recognises the two read-only planners only in their agent sections. Check the launcher and
// imported modules too, since an adopted checkout can keep edited copies.
func LightCheckpointCommand(ctx context.Context, root, hook, run string) bool {
	event, ok := strings.CutPrefix(hook, "agent-checkpoint-")
	if !ok || (event != "tool" && event != "stop") || run != lefthookPythonCommand("-B "+checkpointScript+" --event "+event+" --json --marker") {
		return false
	}
	digests, err := checkpointBundleDigests(ctx, root)
	return err == nil && editedCheckpointFile(digests, currentCheckpointDigests) == ""
}

// LightHookScript reports whether the job names the message checker and a permitted interpreter. Its only exec passes the message file
// to the same sh launcher as the engine commands, so the caller must check that launcher and its pin too.
func LightHookScript(hook, script, runner string) bool {
	return hook == "commit-msg" && script == commitMessageScriptName && (runner == "sh" || runner == "bash")
}

// MessageScriptWritten checks each copy of the message checker against the texts adoption released.
func MessageScriptWritten(data []byte) bool {
	return isPriorRendering(data, priorCommitMessageScriptDigests)
}

// LefthookSourceDir is the script folder of the generated configuration.
const LefthookSourceDir = lefthookDefaultSourceDir
