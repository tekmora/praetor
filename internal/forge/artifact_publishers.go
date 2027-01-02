// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

// harmlessWriteScopes are the token scopes that publish nothing when they are writable. Every other writable scope may: contents makes a
// release, packages an image, id-token signs in at a registry, and a scope this list does not know is no proof.
var harmlessWriteScopes = []string{
	"actions", "checks", "discussions", "issues", "pull-requests", "repository-projects", "security-events", "statuses",
}

// tokenSafeActions read the repository, a tool or the run's own storage, whatever their token may do. A job whose token has no declared limit
// may use these alone, since every action is given the token, and checkout only when it does not keep the token in the repository for the scripts
// behind it (ghworkflow.CheckoutPersistsCredentials).
var tokenSafeActions = []string{
	"actions/cache", "actions/cache/restore", "actions/cache/save", "actions/checkout", "actions/download-artifact", "actions/setup-dotnet",
	"actions/setup-go", "actions/setup-java", "actions/setup-node", "actions/setup-python", "actions/upload-artifact",
}

// registryActions sign in at a registry or publish to one.
var registryActions = []string{"docker/login-action", "pypa/gh-action-pypi-publish", "rubygems/release-gem", "js-devtools/npm-publish"}

// registryCommands publish to a registry with a sign-in the workflow file need not show, such as one a self-hosted runner keeps.
var registryCommands = [][]string{
	{"docker", "push"}, {"docker", "login"}, {"podman", "push"}, {"podman", "login"}, {"buildah", "push"}, {"skopeo", "copy"}, {"crane", "push"},
	{"oras", "push"}, {"helm", "push"}, {"npm", "publish"}, {"pnpm", "publish"}, {"yarn", "publish"}, {"cargo", "publish"}, {"uv", "publish"},
	{"poetry", "publish"}, {"twine", "upload"}, {"gem", "push"}, {"goreleaser", "release"}, {"goreleaser", "publish"},
}

// otherPipelines are the files and directories of CI systems whose jobs this measurement does not read.
var otherPipelines = []string{
	".gitlab-ci.yml", ".forgejo/workflows", ".gitea/workflows", ".circleci", ".buildkite", ".woodpecker", ".woodpecker.yml", ".woodpecker.yaml",
	".drone.yml", ".travis.yml", "azure-pipelines.yml", "azure-pipelines.yaml", "bitbucket-pipelines.yml", "Jenkinsfile", "cloudbuild.yaml",
	"cloudbuild.yml", "codemagic.yaml", ".cirrus.yml", "appveyor.yml", ".appveyor.yml", ".tekton", ".semaphore", "bitrise.yml",
	".teamcity", ".teamcity.yml", "buildspec.yml", "buildspec.yaml", "bamboo-specs", "buddy.yml", ".buddy", "codefresh.yml", ".codefresh", ".harness",
	"screwdriver.yaml", "wercker.yml", ".vela.yml", ".vela.yaml", ".build.yml", ".builds", ".zuul.yaml", "zuul.yaml", ".zuul.d", "zuul.d", "cloudbuild.json", ".prow.yaml", ".prow",
	".onedev-buildspec.yml", "jenkins-x.yml", ".lighthouse", ".shippable.yml", "shippable.yml", "ci_scripts", ".azure-pipelines",
}

var (
	releaseName = regexp.MustCompile(`(?i)release|releasing|publish`)
	// workflowExpression is one ${{ }} expression, a quoted text in it included.
	workflowExpression = regexp.MustCompile(`\$\{\{((?:'[^']*'|[^'}]|\}[^}])*)\}\}`)
	expressionText     = regexp.MustCompile(`'[^']*'`)
	// tokenIndex is secrets['GITHUB_TOKEN'], another form of secrets.GITHUB_TOKEN. Every other index stays one that could name any secret.
	tokenIndex = regexp.MustCompile(`(?i)\bsecrets\s*\[\s*'github_token'\s*\]`)
	// anySecret is a use of the secrets context, its group set for secrets.GITHUB_TOKEN, which is the token of the job. The token is in the
	// github context too: as github.token, and in the whole context.
	anySecret      = regexp.MustCompile(`(?i)\bsecrets\b(\s*\.\s*github_token\b)?`)
	githubContext  = regexp.MustCompile(`(?i)(?:^|[^.\w-])github\b(\s*\.\s*[\w-]+)?`)
	tokenInContext = regexp.MustCompile(`(?i)^\s*\.\s*token$`)
)

// MeasureArtifactPublishers returns what in the repository could publish an artifact: a release, a package or an image. None means that it is
// proven for every job of every workflow that the job has nothing to publish with. Each of these is a reason, one it cannot decide included:
//
//   - a token that may write another scope than harmlessWriteScopes
//   - a token without a declared limit that an action, a called workflow, an expression or a checkout that keeps it is given
//   - a secret other than the token
//   - a step that publishes a release or signs in at a registry, and a workflow that a release starts
//   - a workflow or a job that is called a release or a publication, whatever its steps show
//   - a GoReleaser configuration, and the pipeline of another CI system
//
// It reads files alone. What a self-hosted runner keeps itself, what a person publishes by hand and a credential somebody keeps in a variable
// that is no secret is not in them.
func MeasureArtifactPublishers(ctx context.Context, repoPath string) ([]string, error) {
	if ctx == nil {
		return nil, errors.New("artifact publisher measurement requires a context")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	reasons, err := publishingFiles(ctx, repoPath)
	if err != nil {
		return nil, err
	}
	files, err := readWorkflowFiles(ctx, repoPath)
	if err != nil {
		return nil, fmt.Errorf("read artifact publishers: %w", err)
	}
	for i := 0; i < len(files) && i < ghworkflow.MaxFiles; i++ {
		found, err := workflowPublishers(files[i].Name, files[i].Data)
		if err != nil {
			return nil, fmt.Errorf("workflow %s/%s: %w", ghworkflow.Dir, files[i].Name, err)
		}
		for _, reason := range found {
			reasons = append(reasons, files[i].Name+reason)
		}
	}
	return reasons, nil
}

// publishingFiles names the release configuration and the pipelines of other CI systems at the root of the repository. It stops between two files
// when ctx ends.
func publishingFiles(ctx context.Context, repoPath string) ([]string, error) {
	var found []string
	for _, rel := range slices.Concat(goreleaserConfigNames[:], otherPipelines) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("look for %s: %w", rel, err)
		}
		_, err := os.Lstat(filepath.Join(repoPath, filepath.FromSlash(rel)))
		switch {
		case err == nil:
			found = append(found, rel+" can publish and is not read")
		case !errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("look for %s: %w", rel, err)
		}
	}
	return found, nil
}

// workflowPublishers returns the reasons of one workflow document, each ready to stand behind its file name.
func workflowPublishers(name string, data []byte) ([]string, error) {
	spec, err := ghworkflow.Parse(data)
	if err != nil {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	reasons := releaseSigns(name, &spec, &document)
	shared := readCredentials(withoutKey(&document, "jobs"), false)
	jobs := util.YAMLMappingValue(mappingOf(&document), "jobs")
	for _, id := range ghworkflow.SortedJobIDs(spec.Jobs) {
		used := credentialUse{secret: true, token: true} // for a job the document names in a form that is not found here, such as an alias
		if node := util.YAMLMappingValue(mappingOf(jobs), id); node != nil {
			used = readCredentials(withoutSkippedSteps(node), true)
		}
		reason, err := jobPublisher(&spec, id, credentialUse{secret: shared.secret || used.secret, token: shared.token || used.token})
		if err != nil {
			return nil, fmt.Errorf("job %s: %w", id, err)
		}
		if reason != "" {
			reasons = append(reasons, ", job "+id+": "+reason)
		}
	}
	return reasons, nil
}

// releaseSigns returns what the name and the trigger of a workflow say about releases.
func releaseSigns(name string, spec *workflowSpec, document *yaml.Node) (signs []string) {
	if slices.Contains(triggerNames(&spec.On), "release") {
		signs = append(signs, " starts on a release")
	}
	title := util.YAMLMappingValue(mappingOf(document), "name")
	if releaseName.MatchString(name) || title != nil && releaseName.MatchString(title.Value) {
		signs = append(signs, " is called a release")
	}
	return signs
}

// credentialUse says what expressions hand out: a secret other than the token, and the token of the job.
type credentialUse struct{ secret, token bool }

// maxWorkflowNodes bounds the nodes read from one workflow document (HISS-02).
const maxWorkflowNodes = 1 << 17

// skippedWhole reports a step that never runs and leaves nothing behind that does: its condition is the literal false, and it runs a script or an
// action of tokenSafeActions. An action of a repository can have a part that runs at the start of the job whatever the step says (pre:, which has
// a condition of its own: ActionManager.cs of actions/runner), and that part is given the inputs of the step and the token. A local action and
// an image have none, and count all the same.
func skippedWhole(condition, uses string) bool {
	return ghworkflow.NeverRuns(condition) && (uses == "" || slices.Contains(tokenSafeActions, actionPath(uses)))
}

// withoutSkippedSteps returns the job without the steps that leave nothing behind (skippedWhole), so what they name counts for nothing. An anchor
// in one of them is still read where another step uses it.
func withoutSkippedSteps(job *yaml.Node) *yaml.Node {
	steps := util.YAMLMappingValue(mappingOf(job), "steps")
	if steps == nil || resolved(steps).Kind != yaml.SequenceNode {
		return job
	}
	kept := &yaml.Node{Kind: yaml.SequenceNode}
	for _, step := range resolved(steps).Content {
		condition, uses := util.YAMLMappingValue(mappingOf(step), "if"), util.YAMLMappingValue(mappingOf(step), "uses")
		action := ""
		if uses != nil {
			action = resolved(uses).Value
		}
		if condition == nil || !skippedWhole(resolved(condition).Value, action) {
			kept.Content = append(kept.Content, step)
		}
	}
	rest := withoutKey(job, "steps")
	rest.Content = append(rest.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "steps"}, kept)
	return rest
}

// readCredentials reads every expression below node, aliases included; inJob says that node is a job. A secrets: key of a job hands a secret to a
// called workflow. A text that opens an expression this reader cannot delimit counts as both.
func readCredentials(node *yaml.Node, inJob bool) credentialUse {
	var use credentialUse
	pending := []*yaml.Node{node}
	for read := 0; len(pending) > 0; read++ {
		if read >= maxWorkflowNodes {
			return credentialUse{secret: true, token: true}
		}
		node := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if node == nil {
			continue
		}
		if node.Kind == yaml.ScalarNode {
			use.readText(node.Value)
		}
		use.secret = use.secret || handsSecrets(node, inJob)
		pending = append(append(pending, node.Alias), node.Content...)
	}
	return use
}

// handsSecrets reports a mapping whose secrets: key has a value that is a word, such as inherit, or in a job one that lists anything. The called
// workflow may be out of reach, a text written out can be a credential, and a token under another name is no safe case either: an environment of
// the called job can hold a secret of that name, which wins (GitHub, reusing workflows). Outside the jobs, below workflow_call, a list only says
// what a caller may pass.
func handsSecrets(node *yaml.Node, inJob bool) bool {
	if node.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		value := resolved(node.Content[i+1])
		if resolved(node.Content[i]).Value != "secrets" || value.Tag == "!!null" {
			continue
		}
		if value.Kind != yaml.MappingNode || inJob && len(value.Content) > 0 {
			return true
		}
	}
	return false
}

// resolved returns the node an alias names, and any other node as it is.
func resolved(node *yaml.Node) *yaml.Node {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		return node.Alias
	}
	return node
}

// readText records what the expressions in text use.
func (u *credentialUse) readText(text string) {
	expressions := workflowExpression.FindAllStringSubmatch(text, -1)
	if strings.Count(text, "${{") != len(expressions) {
		u.secret, u.token = true, true
	}
	for _, expression := range expressions {
		code := expressionText.ReplaceAllString(tokenIndex.ReplaceAllString(expression[1], "secrets.github_token"), "''")
		for _, match := range anySecret.FindAllStringSubmatch(code, -1) {
			u.secret, u.token = u.secret || match[1] == "", true
		}
		for _, match := range githubContext.FindAllStringSubmatch(code, -1) {
			u.token = u.token || match[1] == "" || tokenInContext.MatchString(match[1])
		}
	}
}

// jobPublisher returns what the job could publish with, or "".
func jobPublisher(spec *workflowSpec, id string, used credentialUse) (string, error) {
	job := spec.Jobs[id]
	if ghworkflow.NeverRuns(job.If) {
		return "", nil
	}
	if releaseName.MatchString(id) || releaseName.MatchString(job.Name) {
		return "its name is that of a release", nil
	}
	if used.secret {
		return "a secret other than GITHUB_TOKEN, or one given to a called workflow", nil
	}
	permissions := &job.Permissions
	if permissions.IsZero() {
		permissions = &spec.Permissions
	}
	if scope, limited := publishingScope(permissions); scope != "" {
		return "permissions " + scope, nil
	} else if !limited {
		if reason := tokenGiven(job, used); reason != "" {
			return "no permissions: key limits its token, and " + reason, nil
		}
	}
	return stepPublisher(job)
}

// publishingScope returns the first writable scope that is not harmless, and whether the node limits the token at all: an absent or empty key does
// not. A value that is not written out, such as an expression, counts as writable.
func publishingScope(permissions *yaml.Node) (scope string, limited bool) {
	permissions = resolved(permissions)
	switch permissions.Kind {
	case yaml.ScalarNode:
		if permissions.Value == "read-all" {
			return "", true
		}
		return permissions.Value, false // write-all among them
	case yaml.MappingNode:
		for i := 0; i+1 < len(permissions.Content); i += 2 {
			name, level := resolved(permissions.Content[i]).Value, resolved(permissions.Content[i+1]).Value
			if level != "read" && level != "none" && !slices.Contains(harmlessWriteScopes, name) {
				return name + ": " + level, true
			}
		}
		return "", true
	}
	return "", false
}

// tokenGiven names what is given the token of a job, or "". An action always gets it, and a script through an expression or through a checkout that
// keeps it.
func tokenGiven(job ghworkflow.Job, used credentialUse) string {
	if used.token {
		return "an expression reads it"
	}
	if job.Uses != "" {
		return "the workflow " + job.Uses + " gets it"
	}
	for i := 0; i < len(job.Steps) && i < ghworkflow.MaxStepsPerJob; i++ {
		step := job.Steps[i]
		if skippedWhole(step.If, step.Uses) {
			continue
		}
		if action := actionPath(step.Uses); action != "" && !slices.Contains(tokenSafeActions, action) {
			return "the action " + action + " gets it"
		}
		step.Uses = strings.ToLower(step.Uses) // as GitHub reads the name of an action
		if ghworkflow.CheckoutPersistsCredentials(step) {
			return "actions/checkout keeps it for the scripts behind it (" + ghworkflow.CheckoutPersistInput + " is not false)"
		}
	}
	return ""
}

// stepPublisher names the step that publishes whatever the workflow file shows of its rights: a self-hosted runner may be signed in itself.
func stepPublisher(job ghworkflow.Job) (string, error) {
	if publishes, err := (&publisherScope{}).jobPublishesRelease(job); err != nil || publishes {
		return "a step publishes a release", err
	}
	for i := 0; i < len(job.Steps) && i < ghworkflow.MaxStepsPerJob; i++ {
		step := job.Steps[i]
		if ghworkflow.NeverRuns(step.If) {
			continue
		}
		if action := actionPath(step.Uses); slices.Contains(registryActions, action) || pushesImage(action, step) {
			return "the action " + action + " publishes to a registry", nil
		}
		fields, err := scriptFields(step.Run)
		if err != nil {
			return "", err
		}
		if command := registryCommand(fields); command != "" {
			return "a step runs " + command, nil
		}
	}
	return "", nil
}

// fileOutput is one line of the outputs input that writes files on the runner and nothing else, as buildx reads it (util/buildflags/export.go): a
// later type= would win, so only keys that are known to be harmless stand behind the type. An expression is no such line.
var fileOutput = regexp.MustCompile(`^type=(?:local|tar)(?:,(?:dest|mode|platform-split)=[^,"'#${}\s]+)*$`)

// pushesImage reports a build-push-action whose push input is set to anything but false, or whose outputs do more than write files.
func pushesImage(action string, step ghworkflow.Step) bool {
	if action != dockerBuildPushAction {
		return false
	}
	if push := stepInput(step, "push"); push != "" && push != "false" {
		return true
	}
	for line := range strings.Lines(stepInput(step, "outputs")) {
		if line = strings.TrimSpace(line); line != "" && !fileOutput.MatchString(line) {
			return true
		}
	}
	return false
}

// registryCommand returns the first of registryCommands that a script runs, options between the words of the command aside.
func registryCommand(fields []string) string {
	for _, command := range registryCommands {
		for _, args := range invocations(fields, command[0]) {
			if slices.Contains(args, command[1]) {
				return strings.Join(command, " ")
			}
		}
	}
	for _, program := range []string{"docker", "podman"} {
		for _, args := range invocations(fields, program) {
			if slices.ContainsFunc(args, func(arg string) bool {
				return arg == "--push" || arg == "--push=true" || strings.Contains(arg, "type=registry")
			}) {
				return program + " build --push"
			}
		}
	}
	return ""
}

// withoutKey returns a mapping of the other keys of a document's mapping.
func withoutKey(node *yaml.Node, key string) *yaml.Node {
	rest := &yaml.Node{Kind: yaml.MappingNode}
	if mapping := mappingOf(node); mapping != nil {
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			if mapping.Content[i].Value != key {
				rest.Content = append(rest.Content, mapping.Content[i], mapping.Content[i+1])
			}
		}
	}
	return rest
}

// mappingOf returns the mapping that node is, holds as a document or names as an alias, or nil.
func mappingOf(node *yaml.Node) *yaml.Node {
	if node != nil && node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		node = node.Content[0]
	}
	if node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	return node
}
