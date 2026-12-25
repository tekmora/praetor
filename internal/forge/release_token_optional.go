// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"go.yaml.in/yaml/v3"
)

// optionalToken is the only token expression with a fallback that can pass: the token of a step, or the workflow token.
var optionalToken = regexp.MustCompile(`^steps\.([\w-]+)\.outputs\.token\s*\|\|\s*github\.token$`)

// presentKey is the value of the job variable that says whether the caller passed the secret.
var presentKey = regexp.MustCompile(`^\$\{\{ *secrets\.([\w-]+) *!= *'' *\}\}$`)

// presentKeyCondition is the condition of a token step that runs exactly when that variable is true.
var presentKeyCondition = regexp.MustCompile(`^(?:env\.(\w+) *== *'true'|\$\{\{ *env\.(\w+) *== *'true' *\}\})$`)

// statusFunction is a call in a condition that lets a step run although an earlier one failed. success() counts too: a condition that names it
// has no other check of the steps before it (GitHub adds one only to a condition without a status function).
var statusFunction = regexp.MustCompile(`(?i)(?:success|always|failure|cancelled)\s*\(`)

// tokenSetVariable and keyPassedVariable are the variables of the step that names the token path: whether the token step gave a token, which is
// what the release-please step gets, and whether the caller passed the key. Both are read where they are used, so nothing an earlier step did to
// the job variable or to the token step changes them.
const (
	tokenSetVariable  = "RELEASE_APP_TOKEN_SET"  // #nosec G101 -- the name of a variable that holds true or false, no credential
	keyPassedVariable = "RELEASE_APP_KEY_PASSED" // #nosec G101 -- the name of a variable that holds true or false, no credential
)

// tokenPathScript is the whole script of that step. It is compared as text: a script that is read for what it may print can be written to
// print something else. A key that gave no token ends the run here, whatever kept the token step from saying so.
//
// #nosec G101 -- the text of a public workflow step, no credential
const tokenPathScript = `if [ "$RELEASE_APP_TOKEN_SET" = "true" ]; then
  echo "release token: GitHub App installation token"
elif [ "$RELEASE_APP_KEY_PASSED" = "true" ]; then
  echo "::error title=release token::the app key was passed and gave no token"
  exit 1
else
  echo "release token: GITHUB_TOKEN fallback, release pull request checks do not start by themselves"
fi`

// shellVariables change what a shell does with a script before its first line, so none of them may be the variable of the job.
var shellVariables = []string{"BASH_ENV", "ENV", "SHELLOPTS"}

// The keys the workflow, the job and the two steps may have. Any other is refused, for a key nobody checks can take the shape apart: env, defaults
// and container change the shell of a step, and background: true takes a step out of the order the shape relies on.
var (
	workflowKeys = []string{"name", "run-name", "on", "permissions", "concurrency", "jobs"}
	jobKeys      = []string{"name", "needs", "if", "permissions", "runs-on", "environment", "concurrency", "outputs", "env", "strategy", "timeout-minutes",
		"continue-on-error", "services", "steps"}
	tokenStepKeys = []string{"name", "id", "if", "uses", "with", "env", "timeout-minutes", "continue-on-error"}
	pathStepKeys  = []string{"name", "id", "env", "run", "shell", "timeout-minutes"}
)

// optionalKey is a release-please step whose token falls back to the workflow token, with the token step it names.
type optionalKey struct {
	tokenWorkflow
	jobID         string
	job           *ghworkflow.Job
	release, mint *ghworkflow.Step
	// mintIndex and releaseIndex are the places of the two steps in the job.
	mintIndex, releaseIndex int
	// flag is the job variable the condition of the token step reads.
	flag string
}

// optionalKeyRules is the one shape in which a fallback passes: a reusable workflow whose caller may pass no app key. A caller without a key
// gets a release on the workflow token and reads so in the run log; a key that is passed and cannot be used still stops the run. The first two
// rules make the text of the file what GitHub reads, and the others rely on them.
var optionalKeyRules = []struct {
	needs string
	holds func(optionalKey) bool
}{
	{"every key in the file as a text of its own: no YAML anchor, alias or merge key, and no expression as the name of an input or variable of the token step or the release-please step", optionalKey.keysAreWritten},
	{"no other key in the workflow than " + strings.Join(workflowKeys, ", ") + ", and none in the job than " + strings.Join(jobKeys, ", "), optionalKey.keysAreKnown},
	{"workflow_call as the only trigger, with the secret of private-key declared required: false", optionalKey.secretIsOptional},
	{"a client-id or app-id in the token step", func(k optionalKey) bool { return hasAppOrClientID(k.mint.With) }},
	{"the condition env.<FLAG> == 'true' alone on the token step, where the env of the job holds <FLAG> alone, set to ${{ secrets.<NAME> != '' }}, and <FLAG> is none of " +
		strings.Join(shellVariables, ", "), optionalKey.runsWithKey},
	{"no other key on the token step than " + strings.Join(tokenStepKeys, ", "), func(k optionalKey) bool {
		return onlyKeys(jobStepNode(k.doc, k.jobID, k.mintIndex), tokenStepKeys)
	}},
	{"no continue-on-error other than false on the job or the token step, and no success(), always(), failure() or cancelled() in the condition of the release-please step", optionalKey.stopsOnFailedMint},
	{"a step in bash or sh between the two that names the token path in the log and is exactly the one in docs/guides/release-token.md, with the secret and the id of the token step", optionalKey.namesTokenPath},
}

// optionalTokenStep is the id of the step whose token with.token takes when it falls back to github.token and to nothing else.
func optionalTokenStep(with map[string]any) (string, bool) {
	body, ok := expressionBody(with["token"])
	match := optionalToken.FindStringSubmatch(strings.Join(strings.Fields(body), " "))
	if !ok || match == nil {
		return "", false
	}
	return match[1], true
}

// optionalKeyProblem is what the release-please step at index idx of job lacks to fall back to the workflow token, "" when it lacks nothing.
func optionalKeyProblem(workflow tokenWorkflow, jobID string, job *ghworkflow.Job, idx int, stepID string) string {
	mint, problem := findAppTokenStep(job.Steps, idx, stepID)
	if problem != "" {
		return problem
	}
	key := optionalKey{tokenWorkflow: workflow, jobID: jobID, job: job, release: &job.Steps[idx], releaseIndex: idx, mint: mint,
		mintIndex: slices.IndexFunc(job.Steps, func(step ghworkflow.Step) bool { return step.ID == stepID })}
	if match := presentKeyCondition.FindStringSubmatch(mint.If); match != nil {
		key.flag = match[1] + match[2]
	}
	for _, rule := range optionalKeyRules {
		if !rule.holds(key) {
			return problemFallback + ". Only a reusable workflow whose caller may pass no app key may fall back, and this one lacks for it: " + rule.needs
		}
	}
	return ""
}

// onlyKeys reports whether node is a mapping with none but the allowed keys.
func onlyKeys(node *yaml.Node, allowed []string) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !slices.Contains(allowed, node.Content[i].Value) {
			return false
		}
	}
	return true
}

// keysAreWritten reports whether GitHub reads the same keys as the gate: an anchor, an alias, a merge key or an expression stands for another text.
func (k optionalKey) keysAreWritten() bool {
	for _, step := range []*ghworkflow.Step{k.mint, k.release} {
		for name := range step.With {
			if strings.Contains(name, "${{") {
				return false
			}
		}
		for i := 0; i+1 < len(step.Env.Content); i += 2 {
			if strings.Contains(step.Env.Content[i].Value, "${{") {
				return false
			}
		}
	}
	return k.written
}

// keysAreKnown reports whether the workflow and the job have none but the keys the shape was judged with.
func (k optionalKey) keysAreKnown() bool {
	return onlyKeys(k.doc.Content[0], workflowKeys) && onlyKeys(stepJobNode(k.doc, k.jobID), jobKeys)
}

// secretIsOptional reports whether only a caller starts the workflow and may leave out the secret the token step reads.
func (k optionalKey) secretIsOptional() bool {
	secret := privateKeySecret(k.mint.With)
	return secret != "" && k.spec.OptionalCallSecret(secret)
}

// runsWithKey reports whether the token step runs exactly when the caller passed the secret that step reads, and the job sets no variable but the one
// that says so. A blank or a line end behind the expression belongs to the value, which is then never 'true'.
func (k optionalKey) runsWithKey() bool {
	if k.flag == "" || slices.Contains(shellVariables, k.flag) || len(k.job.Env.Content) != 2 {
		return false
	}
	value, set, known := ghworkflow.EnvValue(k.flag, &k.job.Env)
	match := presentKey.FindStringSubmatch(value)
	if !set || !known || match == nil || privateKeySecret(k.mint.With) != match[1] {
		return false
	}
	_, own, readable := ghworkflow.EnvValue(k.flag, &k.mint.Env)
	return !own && readable
}

// stopsOnFailedMint reports whether a key that is passed and cannot be used ends the run before the release.
func (k optionalKey) stopsOnFailedMint() bool {
	return !advisoryJob(k.job.ContinueOnError) && !advisoryJob(k.mint.ContinueOnError) && !statusFunction.MatchString(k.release.If)
}

// namesTokenPath reports whether a step between the token step and the release says in the log which token the release gets, and ends the run when a
// passed key gave none.
func (k optionalKey) namesTokenPath() bool {
	for i := k.mintIndex + 1; i < k.releaseIndex; i++ {
		if onlyKeys(jobStepNode(k.doc, k.jobID, i), pathStepKeys) && k.isPathStep(&k.job.Steps[i]) {
			return true
		}
	}
	return false
}

// isPathStep reports whether step is the one the guide shows, with the secret and the id of the token step. Nothing in it is free but its name,
// its id, a time limit, and whether its shell is bash or sh, named or known to be the default of its runner.
func (k optionalKey) isPathStep(step *ghworkflow.Step) bool {
	if len(step.Env.Content) != 4 || strings.TrimSpace(step.Run) != tokenPathScript || !absentOrBounded(&step.TimeoutMinutes) {
		return false
	}
	shell := ghworkflow.StepShellValue(k.spec, k.job, step)
	if shell == "" {
		shell = ghworkflow.StepShell(k.spec, k.job, step)
	}
	return (shell == "bash" || shell == "sh") && asksWhetherSet(step, tokenSetVariable, "steps."+k.mint.ID+".outputs.token") &&
		asksWhetherSet(step, keyPassedVariable, "secrets."+privateKeySecret(k.mint.With))
}

// asksWhetherSet reports whether the variable name of step is the answer whether source is empty.
func asksWhetherSet(step *ghworkflow.Step, name, source string) bool {
	value, set, known := ghworkflow.EnvValue(name, &step.Env)
	return set && known && regexp.MustCompile(`^\$\{\{ *`+regexp.QuoteMeta(source)+` *!= *'' *\}\}$`).MatchString(value)
}

// absentOrBounded reports whether timeout-minutes is missing or a whole number of minutes from 1 to staticCeilingMinutes, written out. A step without
// time ends before it says anything, and an expression may give any value.
func absentOrBounded(timeout *yaml.Node) bool {
	if timeout.Kind == 0 {
		return true
	}
	minutes, err := strconv.Atoi(timeout.Value)
	return err == nil && timeout.Tag == "!!int" && minutes > 0 && minutes <= staticCeilingMinutes
}
