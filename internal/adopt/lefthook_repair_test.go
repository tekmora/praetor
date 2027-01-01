// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	localLefthook = "lefthook-local.yml"
	// lintOnly is a pre-commit hook with one job of a tool that names no praetorctl call.
	lintOnly = "pre-commit:\n  commands:\n    lint:\n      run: golangci-lint run\n"
	// ownJob is a hook with a job of the operator's, and listJobs both calls and a lint job as a
	// jobs list.
	ownJob   = "pre-commit:\n  commands:\n    mine:\n      run: make mine\n"
	listJobs = "pre-commit:\n  jobs:\n    - {name: ctx, run: " + contextCall + "}\n    - {name: aud, run: " + auditCall + "}\n" +
		"    - {name: lint, run: make lint}\n"
	groupJobs = "pre-commit:\n  jobs:\n    - name: gate\n" + groupedCalls + "          - {name: lint, run: make lint}\n"
	// taggedJobs is governance beside a job exclude_tags keeps off.
	taggedJobs = "pre-commit:\n  exclude_tags: [slow]\n  commands:\n" + contextJob + auditJob +
		"    slowtest: {tags: [slow], run: make slowtest}\n"
	pushScript = "pre-push:\n  scripts:\n    " + canonicalPushScript + ":\n      "
	pushLaunch = pushScript + "runner: sh\n      use_stdin: true\n"
	pushToml   = "[pre-push.scripts.\"" + canonicalPushScript + "\"]\nrunner = \"sh\"\nuse_stdin = true\n"
	pushJSONC  = "// ours\n{\"pre-push\":{\"scripts\":{\"" + canonicalPushScript + "\":{\"runner\":\"sh\",\"use_stdin\":true}}}}"
)

// guideState is a configuration whose line names the hook, the files in play and the guide.
type guideState struct {
	name  string
	files map[string]string
	play  string
}

// mainFile is a configuration of one lefthook.yml, and mainAnd one with a second file.
func mainFile(body string) map[string]string { return map[string]string{lefthookFile: body} }

func mainAnd(body, name, other string) map[string]string {
	return map[string]string{lefthookFile: body, name: other}
}

// hookKeys is lintOnly with keys on the hook.
func hookKeys(keys string) map[string]string {
	return mainFile(strings.Replace(lintOnly, "pre-commit:\n", "pre-commit:\n"+keys, 1))
}

// localList is governance with a list job, and a local file whose list holds entry.
func localList(entry string) map[string]string {
	return mainAnd(listJobs, localLefthook, "pre-commit:\n  jobs:\n    - "+entry+"\n")
}

const (
	oneFile   = "pre-commit: lefthook.yml"
	withLocal = oneFile + "; " + localLefthook
)

// combinedStates are several files that lefthook combines.
var combinedStates = []guideState{
	// One job named in two files: jobs lists are merged by name.
	{"list job filtered", localList("{name: lint, glob: '*.txt'}"), withLocal},
	{"list job tagged", localList("{name: lint, tags: [mine]}"), withLocal},
	{"list job skipped", localList("{name: lint, skip: true}"), withLocal},
	{"list job skipped on merge", localList("{name: lint, skip: [merge]}"), withLocal},
	{"list job unskipped", localList("{name: lint, skip: false}"), withLocal},
	{"list job replaced", localList("{name: lint, run: make lintfast}"), withLocal},
	{"list job first", localList("{name: aud, priority: 1}"), withLocal},
	{"list job unnamed", localList("{run: make mine}"), withLocal},
	{"list group beside", localList("{name: more, group: {jobs: [{name: g, run: make g}]}}"), withLocal},
	{"list group merged", mainAnd(groupJobs, localLefthook, "pre-commit:\n  jobs:\n    - {name: gate, group: {jobs: [{name: lint, glob: '*.txt'}]}}\n"), withLocal},
	// exclude_tags of a later file replaces the first.
	{"tags of another name", mainAnd(taggedJobs, localLefthook, "pre-commit:\n  exclude_tags: [none]\n"), withLocal},
	{"tags emptied", mainAnd(taggedJobs, localLefthook, "pre-commit:\n  exclude_tags: []\n"), withLocal},
	{"tags of an extended file", mainAnd("extends: [hooks/all.yml]\n"+taggedJobs, "hooks/all.yml", "pre-commit:\n  exclude_tags: [none]\n"),
		oneFile + "; hooks/all.yml"},
	// A pattern that would reach a new main file too.
	{"toml main with a pattern", map[string]string{"lefthook.toml": "extends = [\"*.yml\"]\n" + tomlCalls,
		"hooks.yml": "pre-push:\n  commands:\n    t: {run: make test}\n"}, "pre-commit: lefthook.toml; hooks.yml"},
	{"local lint job", mainAnd(governanceJobs, localLefthook, lintOnly), withLocal},
	{"local own job", mainAnd(governanceJobs, localLefthook, ownJob), withLocal},
	{"local job beside lint", mainAnd(lintOnly, localLefthook, ownJob), withLocal},
	{"local job, main pre-push", mainAnd("pre-push:\n  commands:\n    t:\n      run: make test\n", localLefthook, ownJob), withLocal},
	{"local job of the name", mainAnd(lintOnly, localLefthook, "pre-commit:\n  commands:\n    lint:\n      run: make lint\n"), withLocal},
	{"local own job, hook off", mainAnd(governanceJobs, localLefthook, "pre-commit:\n  skip: true\n  commands:\n    mine: {run: make mine}\n"), withLocal},
	{"local unskips a job", mainAnd(governanceJobs+"    lint: {run: make lint, skip: true}\n", localLefthook,
		"pre-commit:\n  commands:\n    lint: {skip: false}\n"), withLocal},
	{"local unskips the hook", mainAnd(strings.Replace(governanceJobs, "commit:\n", "commit:\n  skip: true\n", 1), localLefthook,
		"pre-commit:\n  skip: false\n"), withLocal},
	{"local skips a job", mainAnd(governanceJobs, localLefthook, "pre-commit:\n  commands:\n    hiss-audit:\n      skip: true\n"), withLocal},
	{"local skips the hook", mainAnd(governanceJobs, localLefthook, "pre-commit:\n  skip: true\n"), withLocal},
	{"local sets a switch only", mainAnd(governanceJobs, localLefthook, "pre-commit:\n  parallel: true\n"), withLocal},
	{"local env of a job", mainAnd(governanceJobs, localLefthook, "pre-commit:\n  commands:\n    hiss-audit:\n      env: {A: b}\n"), withLocal},
	{"local hook is a text", mainAnd(governanceJobs, localLefthook, "pre-commit: make gate\n"), withLocal},
	{"local job of a template", mainAnd(governanceJobs, localLefthook, "templates:\n  t: make x\npre-commit:\n  commands:\n    x: {run: '{t}'}\n"), withLocal},
	{"local script", mainAnd(governanceJobs, localLefthook, "pre-commit:\n  scripts:\n    mine.sh: {runner: sh}\n"), withLocal},
	{"local file beside a lint job", mainAnd(lintOnly, localLefthook, ""), withLocal},
	{"toml local with a job", mainAnd(governanceJobs, "lefthook-local.toml", "[pre-commit.commands.mine]\nrun = \"make mine\"\n"),
		oneFile + "; lefthook-local.toml"},
	{"local file alone", map[string]string{localLefthook: lintOnly}, "pre-commit: lefthook.yml (missing); " + localLefthook},
	{"local jobs alone", map[string]string{localLefthook: governanceJobs}, "pre-commit: lefthook.yml (missing); " + localLefthook},
	{"extended file with a job", mainAnd("extends: [mine.yml]\n"+governanceJobs, "mine.yml", ownJob), oneFile + "; mine.yml"},
	{"extended file skips a job", mainAnd("extends: [off.yml]\n"+governanceJobs, "off.yml", "pre-commit:\n  commands:\n    hiss-audit: {skip: true}\n"),
		oneFile + "; off.yml"},
	{"extended file holds one call", mainAnd("extends: [g.yml]\npre-commit:\n  commands:\n"+contextJob, "g.yml", "pre-commit:\n  commands:\n"+auditJob),
		oneFile + "; g.yml"},
	{"extended lint job", mainAnd("extends: [x.yml]\n"+lintOnly, "x.yml", ownJob), oneFile + "; x.yml"},
	{"extended file of another hook", mainAnd("extends: [x.yml]\n"+lintOnly, "x.yml", "pre-push:\n  parallel: true\n"), oneFile + "; x.yml"},
	{"jsonc file with a job", mainAnd("extends: [mine.jsonc]\n"+governanceJobs, "mine.jsonc", `{"pre-commit":{"commands":{"mine":{"run":"make"}}}}`),
		oneFile + "; mine.jsonc"},
	{"extended twice", map[string]string{lefthookFile: "extends: [a.yml]\n" + governanceJobs, "a.yml": ownJob,
		localLefthook: "extends: [a.yml, b.yml]\n", "b.yml": "colors: false\n"}, oneFile + "; a.yml; " + localLefthook + "; b.yml"},
	{"second main file", mainAnd(lintOnly, ".lefthook.yml", governanceJobs), oneFile + "; .lefthook.yml is passed over for lefthook.yml"},
	{"failing framework file", mainAnd(lintOnly, preCommitConfigFile, "repos: []\n"), oneFile + "; " + preCommitConfigFile},
	{"unread files", map[string]string{lefthookFile: "remotes:\n  - git_url: https://example.com/h\nextends: [/etc/x.yml, ../y.yml, x.yml]\n" + lintOnly,
		"x.yml": "lefthook: ./wrapper\npre-commit:\n  root: sub\n", localLefthook: "pre-commit:\n  skip: true\n"},
		oneFile + "; x.yml; " + localLefthook},
	{"unreadable extended file", map[string]string{lefthookFile: "extends: [a.yml, b.yml]\n" + lintOnly, "a.yml": "a: [\n", "b.yml": ownJob, localLefthook: ""},
		oneFile + "; a.yml; b.yml; " + localLefthook},
}

// singleStates are one file that jobs added to it would not repair, or would change in another
// place too.
var singleStates = []guideState{
	{"rc setting", mainFile("rc: hook.rc\n" + governanceJobs), oneFile},
	{"lefthook setting", mainFile("lefthook: ./wrapper.sh\n" + governanceJobs), oneFile},
	{"unknown setting", mainFile("future_setting: 1\n" + governanceJobs), oneFile},
	{"remotes", mainFile("remotes:\n  - git_url: https://example.com/h\n" + governanceJobs), oneFile},
	{"extends outside", mainFile("extends: [../up.yml]\n" + governanceJobs), oneFile},
	{"extends absolute", mainFile("extends: [/abs.yml]\n" + governanceJobs), oneFile},
	{"extends a text", mainFile("extends: x.yml\n" + lintOnly), oneFile + "; extends is followed by lefthook only as a list"},
	{"extends nothing found", mainFile("extends: [x.yml]\n" + lintOnly), oneFile + "; extends x.yml matches no file"},
	{"extends list too long", mainFile("extends:\n" + strings.Repeat("  - x.yml\n", 65) + governanceJobs),
		oneFile + strings.Repeat("; extends x.yml matches no file", 4) + "; and 60 more"},
	{"hook is a text", mainFile("pre-commit: make gate\n"), oneFile},
	{"hook is a list", mainFile("pre-commit:\n  - gofmt\n"), oneFile},
	{"commands are a list", mainFile("pre-commit:\n  commands:\n    - run: make gate\n"), oneFile},
	{"unreadable file", mainFile("pre-commit: [unterminated\n"), oneFile},
	{"setup step in the hook", hookKeys("  setup:\n    - run: make prepare\n"), oneFile},
	{"files command in the hook", hookKeys("  files: git ls-files\n"), oneFile},
	{"hook exclude", hookKeys("  exclude: ['*.md']\n"), oneFile},
	{"hook skipped", hookKeys("  skip: true\n"), oneFile},
	{"hook skipped on merge", hookKeys("  skip: [merge, rebase]\n"), oneFile},
	{"hook never only", hookKeys("  only: false\n  exclude: ['*']\n"), oneFile},
	{"job names excluded", hookKeys("  exclude_tags: [praetor-audit]\n"), oneFile},
	{"job name held", mainFile("pre-commit:\n  commands:\n    praetor-audit:\n      run: golangci-lint run\n"), oneFile},
	{"job without a run line", mainFile(governanceJobs + "    lint:\n      skip: true\n"), oneFile},
	{"list job named twice", mainFile(listJobs + "    - {name: aud, skip: true}\n"), oneFile},
	{"parallel and piped", mainFile(strings.Replace(governanceJobs, "commit:\n", "commit:\n  parallel: true\n  piped: true\n", 1)), oneFile},
	{"later lefthook asked for", mainFile("min_version: 99.0.0\n" + governanceJobs), oneFile},
	{"commands merged from an anchor", mainFile("x: &x\n  commands:\n    lint: {run: make lint}\npre-commit:\n  <<: *x\n"), oneFile},
	{"commands merged in place", mainFile("pre-commit:\n  <<: {commands: {lint: {run: make lint}}}\n"), oneFile},
	{"hook shared by an anchor", mainFile(strings.Replace(lintOnly, "commit:", "commit: &x", 1) + "pre-push: *x\n"), oneFile},
	{"toml main without the hook", map[string]string{"lefthook.toml": "[pre-push.commands.t]\nrun = \"make test\"\n"}, "pre-commit: lefthook.toml"},
	{"toml main with jobs", map[string]string{"lefthook.toml": tomlCalls}, "pre-commit: lefthook.toml"},
	{"toml main with rc", map[string]string{"lefthook.toml": "rc = \"./env.sh\"\n[pre-commit]\nskip = [\"merge\"]\n"}, "pre-commit: lefthook.toml"},
	{"jsonc main with jobs", map[string]string{"lefthook.jsonc": "// mine\n" + jsonCalls}, "pre-commit: lefthook.jsonc"},
}

// olderPolicy is the canonical bundle as an earlier release shipped it: every script differs,
// and the policy file too.
func olderPolicy(t *testing.T) map[string]string {
	t.Helper()
	files := canonicalPolicyBundle(t)
	for _, name := range append(slices.Collect(maps.Keys(canonicalPolicyDigests)), canonicalLefthookPolicy) {
		files[name] += "# an earlier release\n"
	}
	return files
}

// canonicalStates are configurations running the canonical policy's script, and the unedited
// file of an earlier release.
func canonicalStates(t *testing.T) []guideState {
	t.Helper()
	const vendored = "pre-push: lefthook.yml; " + canonicalLefthookPolicy
	policy := canonicalPolicyBundle(t)[canonicalLefthookPolicy]
	with := func(files map[string]string) map[string]string {
		all := canonicalPolicyBundle(t)
		maps.Copy(all, files)
		return all
	}
	without := func(files map[string]string) map[string]string {
		all := with(files)
		maps.DeleteFunc(all, func(name, _ string) bool {
			_, given := files[name]
			return !given && (name == lefthookFile || name == canonicalLefthookPolicy)
		})
		return all
	}
	withJobs := olderPolicy(t)
	withJobs[lefthookFile] += lintOnly
	return []guideState{
		{"older policy", olderPolicy(t), vendored}, {"older policy with a job", withJobs, vendored},
		{"local skips the script", with(map[string]string{localLefthook: pushScript + "skip: true\n"}), vendored + "; " + localLefthook},
		{"local job beside the policy", with(map[string]string{localLefthook: "pre-push:\n  commands:\n    mine: {run: make mine}\n"}), vendored + "; " + localLefthook},
		{"local pre-push is a text", with(map[string]string{localLefthook: "pre-push: make gate\n"}), vendored + "; " + localLefthook},
		{"main and local change it", with(map[string]string{lefthookFile: canonicalPolicyBundle(t)[lefthookFile] + pushScript + "runner: bash\n",
			localLefthook: "pre-push:\n  skip: true\n"}), vendored + "; " + localLefthook},
		{"policy names a runner", with(map[string]string{canonicalLefthookPolicy: strings.Replace(policy, "      runner: sh\n", "      runner: 'true'\n", 1)}), vendored},
		{"rc beside the policy", with(map[string]string{lefthookFile: "rc: hook.rc\n" + canonicalPolicyBundle(t)[lefthookFile]}), vendored},
		{"policy asks for a later lefthook", with(map[string]string{lefthookFile: "min_version: 99.0.0\nextends: [" + canonicalLefthookPolicy + "]\n"}), vendored},
		{"policy, no main file", without(map[string]string{localLefthook: "extends: [" + canonicalLefthookPolicy + "]\n", canonicalLefthookPolicy: policy}),
			"pre-push: lefthook.yml (missing); " + localLefthook + "; " + canonicalLefthookPolicy},
		{"script in a toml extended", without(mainAnd("extends: [hooks/push.toml]\n", "hooks/push.toml", pushToml)), "pre-push: lefthook.yml; hooks/push.toml"},
		{"script in a jsonc extended", without(mainAnd("extends: [hooks/push.jsonc]\n", "hooks/push.jsonc", pushJSONC)), "pre-push: lefthook.yml; hooks/push.jsonc"},
		{"script extended, local skips", without(map[string]string{lefthookFile: "extends: [hooks/push.yml]\n", "hooks/push.yml": pushLaunch,
			localLefthook: pushScript + "skip: true\n"}), "pre-push: lefthook.yml; hooks/push.yml; " + localLefthook},
		{"script in a toml local", without(mainAnd("colors: false\n", "lefthook-local.toml", pushToml)), "pre-push: lefthook.yml; lefthook-local.toml"},
		{"script in a local file only", without(map[string]string{localLefthook: pushLaunch}), "pre-push: lefthook.yml (missing); " + localLefthook},
		{"script in a toml main", without(map[string]string{"lefthook.toml": pushToml}), "pre-push: lefthook.toml"},
		{"script in a jsonc main", without(map[string]string{"lefthook.jsonc": pushJSONC}), "pre-push: lefthook.jsonc"},
		{"earlier rendering", mainFile(string(readPriorLefthookFixtures(t)["hiss16.lefthook.yml"])), oneFile},
	}
}

// gateLine is what the hook gate says of root, its refusal included.
func gateLine(t *testing.T, root string) string {
	t.Helper()
	got, err := AuditGitHookConfig(t.Context(), nil, root)
	if err != nil {
		return err.Error()
	}
	return got.Line
}

// toldStep matches what would tell the reader to change something.
var toldStep = regexp.MustCompile(`(?i)to be verified|adoption\.decline|\b(?:add|copy|delete|move|put|remove|rename|write) `)

// Negative: where more than one file is in play, or jobs added to the one file would not be
// verified, the line names a command, the hook, every file in play and the guide, and no step.
func TestAuditLefthook_Negative_GuideAndNoStep(t *testing.T) {
	inputs := map[string]bool{}
	states := slices.Concat(combinedStates, singleStates, canonicalStates(t))
	for _, state := range states {
		inputs[fmt.Sprint(state.files)] = true
		t.Run(state.name, func(t *testing.T) {
			line := gateLine(t, lefthookRepo(t, state.files))
			mustHold(t, line, []string{"'praetorctl ", "Files in play for " + state.play + ". See " + lefthookGuide})
			if step := toldStep.FindString(line); step != "" || strings.HasPrefix(line, "[PASS]") {
				t.Errorf("tells %q: %s", step, line)
			}
		})
	}
	if len(inputs) != len(states) {
		t.Errorf("%d states, %d distinct", len(states), len(inputs))
	}
}

// stepState is one file the audit names jobs for. A mark in body stands where a reader puts them.
type stepState struct {
	name, file, body string
	beside           map[string]string
}

// stepStates hold one configuration file each. <jobs>, <commands>, <hook> and <json> are marks.
var stepStates = []stepState{
	{"lint job", lefthookFile, lintOnly + "<jobs>", nil},
	{"without a launcher", lefthookFile, lintOnly + "<jobs>", map[string]string{engineLauncherFile: "exit 0\n"}},
	{"jobs list", lefthookFile, "pre-commit:\n  jobs:\n    - {run: golangci-lint run}\n<commands>", nil},
	{"group", lefthookFile, "pre-commit:\n  jobs:\n    - group:\n        jobs:\n          - run: make lint\n<commands>", nil},
	{"script", lefthookFile, "pre-commit:\n  scripts:\n    own.sh:\n      runner: sh\n<commands>", map[string]string{".lefthook/pre-commit/own.sh": "make own\n"}},
	{"empty file", lefthookFile, "<hook>", nil},
	{"comment only", lefthookFile, "# praetorctl audit\n<hook>", nil},
	{"schema key", lefthookFile, "$schema: https://json.schemastore.org/lefthook.json\n<hook>", nil},
	{"settings", lefthookFile, "min_version: 2.0.0\nskip_output: [meta]\n" + lintOnly + "<jobs>", nil},
	{"commands without one", lefthookFile, "pre-commit:\n  commands:\n<jobs>", nil},
	{"pre-push only", lefthookFile, "pre-push:\n  commands:\n    t:\n      run: make test\n<hook>", nil},
	{"dotted key", lefthookFile, "\"pre-commit.commands\":\n  lint:\n    run: make lint\n<hook>", nil},
	{"hidden name", ".lefthook.yml", lintOnly + "<jobs>", nil},
	{"long extension", "lefthook.yaml", lintOnly + "<jobs>", nil},
	{"in the config folder", ".config/lefthook.yml", lintOnly + "<jobs>", nil},
	{"json", "lefthook.json", `{"pre-commit":{"commands":{"lint":{"run":"golangci-lint run"}<json>}}}`, nil},
	{"one call missing", lefthookFile, "pre-commit:\n  commands:\n" + contextJob + "<jobs>", nil},
	{"filtered call", lefthookFile, governanceJobs + "      glob: '*.none'\n<jobs>", nil},
	{"call that cannot fail", lefthookFile, auditWith("praetorctl audit || true") + "<jobs>", nil},
	{"both calls in a line", lefthookFile, onlyJob("praetorctl compile-context --verify && praetorctl audit", "") + "<jobs>", nil},
	{"other tool", lefthookFile, onlyJob("make gate", "") + "<jobs>", nil},
	{"template", lefthookFile, "templates:\n  '1': '; make own'\n" + onlyJob("golangci-lint {1}", "") + "<jobs>", nil},
	{"tags excluded", lefthookFile, "pre-commit:\n  parallel: true\n  exclude_tags: [slow]\n  commands:\n    slow:\n      tags: [slow]\n      run: make slow\n<jobs>", nil},
	{"piped", lefthookFile, "pre-commit:\n  piped: true\n  commands:\n    lint:\n      priority: 1\n      run: make lint\n<jobs>", nil},
	{"failing job", lefthookFile, "pre-commit:\n  commands:\n    lint:\n      run: make lint && false\n<jobs>", nil},
	{"canonical script in the file", lefthookFile, pushLaunch + "      env: {A: b}\n<hook>", nil},
}

// namedJob matches one job a line names.
var namedJob = regexp.MustCompile(`the job ([a-z-]+) with run '([^']+)'`)

// files are the files of state, the jobs a line names written at its mark.
func (s stepState) files(line string) map[string]string {
	var jobs, object strings.Builder
	for _, job := range namedJob.FindAllStringSubmatch(line, -1) {
		fmt.Fprintf(&jobs, "    %s:\n      run: %s\n", job[1], job[2])
		fmt.Fprintf(&object, ",%q:{\"run\":%q}", job[1], job[2])
	}
	commands := jobs.String()
	if commands != "" {
		commands = "  commands:\n" + commands
	}
	hook := commands
	if hook != "" {
		hook = "pre-commit:\n" + hook
	}
	files := map[string]string{s.file: strings.NewReplacer("<jobs>", jobs.String(), "<commands>", commands, "<hook>", hook,
		"<json>", object.String()).Replace(s.body)}
	maps.Copy(files, s.beside)
	return files
}

// runPreCommit runs the pre-commit hook of files with the lefthook on PATH and returns the
// calls of the programs it starts, all stubs, and its exit code.
func runPreCommit(t *testing.T, files map[string]string) ([]string, int) {
	t.Helper()
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell stubs required")
	}
	stubs, log := linkTools(t, "git", "lefthook"), filepath.Join(t.TempDir(), "calls.log")
	for _, name := range []string{"praetorctl", "make", "golangci-lint"} {
		recordingStub(t, stubs, name, log, 0)
	}
	files = maps.Clone(files)
	files["staged.txt"] = "x\n"
	mustWrite(t, log, "")
	out, code := runHookLine(t, "sh", "git init -q . && git add -A && lefthook run pre-commit --no-auto-install", stubs, lefthookRepo(t, files))
	t.Logf("exit %d: %s", code, out)
	return strings.Split(strings.TrimSpace(mustRead(t, log)), "\n"), code
}

// Positive: where one file is the whole configuration, the line names the jobs that are missing
// and that file; with them written in, the audit verifies it. Boundary: the lefthook on PATH
// then starts both commands and every program it started before, and exits as before.
func TestAuditLefthook_Positive_StepIsVerified(t *testing.T) {
	for _, state := range stepStates {
		t.Run(state.name, func(t *testing.T) {
			before := state.files("")
			line := gateLine(t, lefthookRepo(t, before))
			mustHold(t, line, []string{"To be verified, add to pre-commit.commands of " + state.file + " the job praetor-"})
			if missing := strings.HasPrefix(line, "[FAIL]"); strings.Contains(line, "Files in play") || strings.Contains(line, "adoption.decline") != missing {
				t.Errorf("a step and the guide, or a refusal without the decline: %s", line)
			}
			after := state.files(line)
			mustVerify(t, lefthookRepo(t, after))
			calls, code := runPreCommit(t, before)
			now, codeNow := runPreCommit(t, after)
			lost := slices.DeleteFunc(calls, func(call string) bool { return call == "" || slices.Contains(now, call) })
			if code != codeNow || len(lost) > 0 {
				t.Errorf("exit %d, before %d; no longer started: %q", codeNow, code, lost)
			}
			mustHold(t, strings.Join(now, "\n"), []string{"praetorctl compile-context --verify", "praetorctl audit"})
		})
	}
}

// Negative: a hook lefthook refuses is never verified, and the line says why. Boundary: the
// lefthook on PATH fails each of them, whose programs all return 0.
func TestAuditLefthook_Negative_RefusedHook(t *testing.T) {
	const job = " is not one run line, script or group with jobs, so lefthook fails the hook"
	for name, tc := range map[string]struct{ body, want string }{
		"job without a run line": {governanceJobs + "    lint:\n      tags: [a]\n", "pre-commit/commands/lint" + job},
		"skipped job":            {governanceJobs + "    lint:\n      skip: true\n", "pre-commit/commands/lint" + job},
		"empty job":              {governanceJobs + "    lint:\n", "pre-commit/commands/lint" + job},
		"empty script":           {governanceJobs + "  scripts:\n    own.sh:\n", "pre-commit/scripts/own.sh" + job},
		"name given twice":       {listJobs + "    - {name: aud}\n", "pre-commit/commands/aud" + job},
		"run beside script":      {listJobs + "    - {run: make, script: own.sh}\n", "pre-commit/scripts/own.sh" + job},
		"group without jobs":     {listJobs + "    - {name: more, group: {parallel: true}}\n", "pre-commit/jobs/more" + job},
		"entry of a group":       {listJobs + "    - {name: more, group: {jobs: [{name: x}]}}\n", "pre-commit/commands/x" + job},
		"job is a text":          {governanceJobs + "    lint: make lint\n", "pre-commit/commands/lint" + job},
		"parallel and piped":     {strings.Replace(governanceJobs, "commit:\n", "commit:\n  parallel: true\n  piped: true\n", 1), "pre-commit is parallel and piped"},
		"later lefthook":         {"min_version: 99.0.0\n" + governanceJobs, "min_version 99.0.0 of lefthook.yml is not met by lefthook "},
		"no version":             {"min_version: latest\n" + governanceJobs, "min_version latest of lefthook.yml is not met by lefthook "},
	} {
		t.Run(name, func(t *testing.T) {
			mustWarn(t, lefthookRepo(t, mainFile(tc.body)), tc.want)
			if _, code := runPreCommit(t, mainFile(tc.body)); code == 0 {
				t.Error("lefthook runs the hook")
			}
		})
	}
	for name, body := range map[string]string{
		"skipped group":   listJobs + "    - {name: more, skip: true, group: {jobs: [{name: x}]}}\n",
		"entry is a text": listJobs + "    - make\n",
	} {
		t.Run(name, func(t *testing.T) {
			mustVerify(t, lefthookRepo(t, mainFile(body)))
			if _, code := runPreCommit(t, mainFile(body)); code != 0 {
				t.Errorf("lefthook fails the hook: %d", code)
			}
		})
	}
}

// Negative: a min_version above the lefthook on PATH is never verified. Positive: one up to it
// is, however short. Boundary: where none on PATH tells its version, the release the audit
// follows decides, and a refusal stays one.
func TestAuditLefthook_MinVersion_3D(t *testing.T) {
	stubs := t.TempDir()
	hermeticPath(t, stubs)
	for _, tc := range []struct{ stub, wanted, refused string }{
		{"echo 2.1.0\n", "2.1.14", "min_version 2.1.14 of lefthook.yml is not met by lefthook 2.1.0 on PATH"},
		{"echo 2.1.0\n", "3", "min_version 3 of lefthook.yml is not met by lefthook 2.1.0 on PATH"},
		{"echo 2.1.0\n", "' 2.0.0'", "min_version 2.0.0 of lefthook.yml is not met by lefthook 2.1.0 on PATH"},
		{"echo 2.1.0\n", "2.1.0", ""}, {"echo 2.1.0\n", "v2.1", ""}, {"echo 2.1.0\n", "''", ""}, {"echo 9.0.0\n", "8.1", ""},
		{"exit 1\n", "99.0.0", "min_version 99.0.0 of lefthook.yml is not met by lefthook 2.2.2 (the release the audit follows"}, {"exit 1\n", "2.1.14", ""},
		{"echo unknown\n", "99.0.0", "min_version 99.0.0 of lefthook.yml is not met by lefthook 2.2.2 (the release the audit follows"},
	} {
		writeStub(t, stubs, "lefthook", tc.stub)
		root := lefthookRepo(t, mainFile("min_version: "+tc.wanted+"\n"+governanceJobs))
		if tc.refused == "" {
			mustVerify(t, root)
		} else {
			mustWarn(t, root, tc.refused, "Files in play for "+oneFile+". See ")
		}
		mustMiss(t, lefthookRepo(t, mainFile("min_version: "+tc.wanted+"\n"+lintOnly)))
	}
}

// Negative: a tool's own test may call praetorctl, so the refusal says only that no job names
// the call.
func TestAuditLefthook_Negative_TestRunnerNamesNoCall(t *testing.T) {
	root := lefthookRepo(t, map[string]string{lefthookFile: onlyJob("go test ./...", "")})
	mustMiss(t, root, "no praetorctl call in pre-commit/commands/gov")
	if line := gateLine(t, root); strings.Contains(line, "runs praetorctl") {
		t.Errorf("claims what a test runs: %s", line)
	}
}

// Negative: a line naming a template of any file read may run anything, in the part a closing
// "git add" drops too. Boundary: without the template the same line is proven free.
func TestAuditLefthook_Negative_Templates(t *testing.T) {
	for run, templates := range map[string]string{
		"shellcheck {1}": "'1': x", "gofmt -w . && git add {gov}": "gov: x", "prettier --check {files}": "files: x",
	} {
		defined := "templates:\n  " + templates + "\n"
		mustMiss(t, lefthookRepo(t, map[string]string{lefthookFile: onlyJob(run, "")}), "pre-commit/commands/gov")
		mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: defined + onlyJob(run, "")}), "pre-commit/commands/gov may run it")
		mustWarn(t, lefthookRepo(t, map[string]string{lefthookFile: "extends: [t.yml]\n" + onlyJob(run, ""), "t.yml": defined}),
			"pre-commit/commands/gov may run it")
	}
	mustMiss(t, lefthookRepo(t, map[string]string{lefthookFile: "templates:\n  other: x\n" + onlyJob("shellcheck {1}", "")}))
}

// Boundary: every text of a configuration a line repeats is cut, and every list it names is
// bounded: a run line, a setting, a job's key, an extends entry, many keys and many files.
func TestAuditLefthook_Boundary_LongConfigurationText(t *testing.T) {
	long := strings.Repeat("a", 900_000)
	var keys, files strings.Builder
	extra := map[string]string{}
	for i := range 40 {
		fmt.Fprintf(&keys, "      key%d%s: 1\n", i, long[:200])
		fmt.Fprintf(&files, "  - x%d.yml\n", i)
		extra[fmt.Sprintf("x%d.yml", i)] = "pre-commit:\n  parallel: true\n"
	}
	extra[lefthookFile] = "extends:\n" + files.String() + governanceJobs
	for name, state := range map[string]map[string]string{
		"run line":    {lefthookFile: "pre-commit:\n  jobs:\n    - run: gofmt " + long + "\n"},
		"two lines":   {lefthookFile: "pre-commit:\n  jobs:\n    - run: |\n        make gate\n        " + long + "\n"},
		"setting":     {lefthookFile: "? " + long + "\n: 1\n" + governanceJobs},
		"job key":     {lefthookFile: governanceJobs + "      ? " + long + "\n      : 1\n"},
		"many keys":   {lefthookFile: governanceJobs + keys.String()},
		"extends":     {lefthookFile: "extends: ['../" + long + "']\n" + governanceJobs},
		"no match":    {lefthookFile: "extends: ['" + long + ".yml']\n" + lintOnly},
		"parse error": {lefthookFile: "? " + long[:400_000] + "\n: 1\n? " + long[:400_000] + "\n: 2\n"},
		"many files":  extra,
	} {
		line := gateLine(t, lefthookRepo(t, state))
		if len(line) > 4096 || strings.Contains(line, "\n") {
			t.Errorf("%s: %d bytes: %.300s", name, len(line), line)
		}
	}
}
