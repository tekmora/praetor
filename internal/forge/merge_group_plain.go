// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// A required check is proven reported by a merge group only through the plain forms below. Nothing is evaluated: no
// condition, no needs chain, no called workflow, no expression. Whatever stands outside the plain forms is unknown,
// with one word for it, and so is a job of a workflow GitHub does not report as active. Missing is a check no
// workflow names, or only workflows without the merge_group trigger do. A queue that is declared or active is judged
// on the checkout. Turning a queue on takes the default branch of the forge remote (refs/remotes/origin/<branch>) at
// the commit GitHub reports for it, never the working tree.

// The plain forms are closed lists of keys: every other key leaves a check unknown, under the key's name.
var (
	plainWorkflowKeys = []string{"name", "run-name", "on", "permissions", "env", "defaults", "jobs"}
	plainJobKeys      = []string{"name", "runs-on", "steps", "permissions", "timeout-minutes", "env", "defaults", "outputs", "container", "services"}
)

// The words for what keeps a check unknown where no key names it.
const (
	wordFilter    = "filter"
	wordName      = "name"
	wordRunsOn    = "runs-on"
	wordShape     = "shape"
	wordUnfetched = "unfetched"
	wordStale     = "stale"
	wordHead      = "head"
	wordAlias     = "alias"
	wordDisabled  = "disabled"
	wordUnread    = "unread"
)

// scalarLiteral is an expression that is a number or a boolean.
var scalarLiteral = regexp.MustCompile(`^(true|false|-?[0-9]+(\.[0-9]+)?)$`)

// defaultBranchRef is where a checkout records branch of the forge remote.
func defaultBranchRef(branch string) string { return "refs/remotes/origin/" + branch }

// proofJob is one job of a workflow of the judged tree.
type proofJob struct {
	workflow, id string
	job          workflowJob
	// triggered says that the workflow declares merge_group.
	triggered bool
	// word names what keeps the job from being plain, "" for a plain one.
	word string
}

// mergeGroupProof is what one tree of workflows shows about the checks of a merge group.
type mergeGroupProof struct {
	// where says which tree was read: "on origin/<branch>" or "in this checkout".
	where string
	// states is the state of each workflow on GitHub by its path (ForgeState).
	states map[string]string
	// app is the GitHub App the jobs report as.
	app int
	// vouched are checks somebody else reports, by the operator's word. It does not stand against a workflow of this
	// repository that names the check and lacks the trigger.
	vouched []string
	jobs    []proofJob
	// unread is the word for why the branch was not read, "" when it was.
	unread string
}

// readMergeGroupProof reads the workflows a judgement rests on: those of the checkout for a queue that is declared
// or active (tree), as a change under review would leave them, and otherwise those of the default branch of the forge
// remote. A checkout that does not hold that branch at the commit GitHub reports proves nothing about any check.
func readMergeGroupProof(ctx context.Context, repoPath, branch string, tree bool, state ForgeState) (mergeGroupProof, error) {
	proof := mergeGroupProof{where: "on origin/" + branch, states: state.Workflows}
	if ctx == nil {
		return proof, errors.New("merge group contexts require a context")
	}
	ctx, cancel := context.WithTimeout(ctx, workflowDiscoveryTimeout)
	defer cancel()
	var files []workflowFile
	var err error
	if tree {
		proof.where = "in this checkout"
		files, err = readWorkflowFiles(ctx, repoPath)
	} else {
		files, proof.unread, err = defaultBranchWorkflows(ctx, repoPath, branch, state.Head)
	}
	if err != nil {
		return proof, err
	}
	for i := 0; i < len(files) && i < maxWorkflowFiles; i++ {
		if err := proof.read(files[i]); err != nil {
			return mergeGroupProof{}, fmt.Errorf("workflow %s %s: %w", files[i].Name, proof.where, err)
		}
	}
	return proof, nil
}

// defaultBranchWorkflows returns the workflows of origin/<branch>, or the word for why they prove nothing: the checkout
// does not hold that branch or its documents, GitHub did not report its head, or the two differ. Nothing is fetched,
// and the working tree never stands in.
func defaultBranchWorkflows(ctx context.Context, repoPath, branch, head string) ([]workflowFile, string, error) {
	probe, err := util.RunGitProbe(ctx, repoPath, 256, "rev-parse", "--verify", "--quiet", "--end-of-options", defaultBranchRef(branch)+"^{commit}")
	if err != nil {
		return nil, wordUnfetched, ctx.Err()
	}
	commit := strings.TrimSpace(string(probe.Stdout))
	switch {
	case head == "":
		return nil, wordHead, nil
	case !strings.EqualFold(commit, head):
		return nil, wordStale, nil
	}
	files, err := readCommittedWorkflowFiles(ctx, repoPath, commit)
	if errors.Is(err, ErrCommittedWorkflowAbsent) {
		return nil, wordUnfetched, nil
	}
	return files, "", err
}

// aliased reports whether document holds a YAML alias or a merge key: what such a file says is not read as it stands,
// so no job of it is proven, and no lack of a trigger in it is. A document past the scan bound counts as aliased.
func aliased(document *yaml.Node) bool {
	pending := []*yaml.Node{document}
	for visited := 0; visited < maxExpressionScanNodes && len(pending) > 0; visited++ {
		node := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if node.Kind == yaml.AliasNode || node.Tag == yamlMergeTag {
			return true
		}
		pending = append(pending, node.Content...)
	}
	return len(pending) > 0
}

// read adds the jobs of one workflow.
func (p *mergeGroupProof) read(file workflowFile) error {
	var document yaml.Node
	var spec workflowSpec
	if err := errors.Join(yaml.Unmarshal(file.Data, &document), yaml.Unmarshal(file.Data, &spec)); err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	if len(document.Content) == 0 {
		return nil
	}
	top := document.Content[0]
	triggered, filtered := mergeGroupTrigger(&spec.On)
	word := unlistedKey(top, plainWorkflowKeys)
	if filtered {
		word = wordFilter
	}
	if aliased(&document) {
		word = wordAlias
	}
	jobs := util.YAMLMappingValue(top, "jobs")
	ids := sortedJobIDs(spec.Jobs)
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		job := spec.Jobs[ids[i]]
		p.jobs = append(p.jobs, proofJob{workflow: file.Name, id: ids[i], job: job, triggered: triggered,
			word: cmp.Or(word, jobWord(util.YAMLMappingValue(jobs, ids[i]), job))})
	}
	return nil
}

// mergeGroupTrigger reports whether on declares merge_group, and whether something filters it. The activity type a
// merge group raises, checks_requested, is no filter.
func mergeGroupTrigger(on *yaml.Node) (declared, filtered bool) {
	value, declared := eventTrigger(on, mergeGroupEvent)
	if !declared || value == nil || value.ShortTag() == "!!null" {
		return declared, false
	}
	if value.Kind != yaml.MappingNode || len(value.Content) != 2 || value.Content[0].Value != "types" {
		return true, true
	}
	types := value.Content[1]
	if types.Kind == yaml.SequenceNode && len(types.Content) == 1 {
		types = types.Content[0]
	}
	return true, types.Value != "checks_requested"
}

// unlistedKey returns the first key of mapping that is not listed, wordShape when it is no mapping, "" otherwise.
func unlistedKey(mapping *yaml.Node, listed []string) string {
	node, err := resolveAlias(mapping)
	if err != nil || node.Kind != yaml.MappingNode {
		return wordShape
	}
	for i := 0; i+1 < len(node.Content) && i < 2*maxJobsPerFile; i += 2 {
		if key := node.Content[i].Value; !slices.Contains(listed, key) {
			return key
		}
	}
	return ""
}

// jobWord is the word for what keeps the job written as node from being plain, "" for a plain one.
func jobWord(node *yaml.Node, job workflowJob) string {
	switch {
	case strings.TrimSpace(job.Uses) != "":
		return "uses"
	case job.Strategy.Matrix.ShortTag() != "!!null":
		return "matrix"
	}
	if key := unlistedKey(node, plainJobKeys); key != "" {
		return key
	}
	switch {
	case strings.Contains(job.Name, expressionOpen):
		return wordName
	case !literalRunsOn(util.YAMLMappingValue(node, "runs-on")):
		return wordRunsOn
	}
	return ""
}

// literalRunsOn reports whether runs-on names its runner labels literally.
func literalRunsOn(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	labels := []*yaml.Node{node}
	if node.Kind == yaml.SequenceNode {
		labels = node.Content
	}
	return len(labels) > 0 && !slices.ContainsFunc(labels, func(label *yaml.Node) bool {
		return label.Kind != yaml.ScalarNode || label.ShortTag() == "!!null" || strings.Contains(label.Value, expressionOpen)
	})
}

// constantName is what a job name of constant expressions alone spells. Such a job is never proven by it (its word
// stays "name"); it is only kept from counting as absent.
func constantName(name string) (string, bool) {
	if !strings.Contains(name, expressionOpen) {
		return "", false
	}
	if body, closed := ghworkflow.UnwrapExpression(name); closed && scalarLiteral.MatchString(body) {
		return body, true
	}
	value, err := evaluateCalledJobName(name, nil)
	return value, err == nil && value != ""
}

// names reports whether the workflow text names check for this job: a name sync would require from it, what a name of
// constant expressions spells, the literal parts around the expressions of a name only a run knows, "<job> / ..." for
// a call of a workflow, or the job's own name for a matrix or a call, which GitHub reports when it skips one. A name
// that is a run-time expression alone names nothing, so it hides no check.
func (j proofJob) names(check string) bool {
	if constant, fixed := constantName(j.job.Name); fixed {
		j.job.Name = constant
	}
	own := cmp.Or(j.job.Name, j.id)
	call := strings.TrimSpace(j.job.Uses) != ""
	matrix := j.job.Strategy.Matrix.ShortTag() != "!!null"
	if (call || matrix) && check == own {
		return true
	}
	contexts, err := jobCheckContexts(j.id, j.job)
	if err != nil {
		return j.namedAround(check, call)
	}
	if !call {
		return slices.Contains(contexts, check)
	}
	return slices.ContainsFunc(contexts, func(caller string) bool { return strings.HasPrefix(check, caller+reusableContextSeparator) })
}

// namedAround matches check against what stands around the expressions of a job name the file does not settle.
func (j proofJob) namedAround(check string, call bool) bool {
	name := cmp.Or(j.job.Name, j.id)
	before, rest, expression := strings.Cut(name, expressionOpen)
	after := ""
	switch {
	case !expression:
		before, after = name+" (", ")"
	case strings.Contains(rest, expressionClose):
		after = rest[strings.LastIndex(rest, expressionClose)+len(expressionClose):]
	}
	if call {
		return before != "" && strings.HasPrefix(check, before) && strings.Contains(check[len(before):], reusableContextSeparator)
	}
	return before+after != "" && len(check) > len(before)+len(after) && strings.HasPrefix(check, before) && strings.HasSuffix(check, after)
}

// judge says how check stands: reported, unknown with one word, or missing. without are the workflows that name a
// missing check and lack the merge_group trigger.
func (p mergeGroupProof) judge(check StatusCheckRef) (state checkState, word string, without []string) {
	vouched := slices.Contains(p.vouched, check.Context)
	if foreign := check.IntegrationID != 0 && check.IntegrationID != p.app; foreign || p.unread != "" {
		state, word = p.judgeUnread(vouched, foreign)
		return state, word, nil
	}
	reported, word, without := p.judgeJobs(check.Context)
	switch {
	case reported || (vouched && (word != "" || len(without) == 0)):
		return checkReported, "", nil
	case word != "":
		return checkHidden, word, nil
	}
	return checkStalled, "", without
}

// judgeUnread judges a check no job here can prove: one another App reports, and any one while the files are not read.
func (p mergeGroupProof) judgeUnread(vouched, foreign bool) (state checkState, word string) {
	switch {
	case vouched:
		return checkReported, ""
	case foreign:
		return checkStalled, ""
	}
	return checkHidden, p.unread
}

// judgeJobs looks for a job that names check: one plain job of a running workflow with the trigger proves it, any
// other job that may report it leaves it unknown under its word, and a job of a workflow without the trigger does
// neither.
func (p mergeGroupProof) judgeJobs(check string) (reported bool, word string, without []string) {
	for i := 0; i < len(p.jobs); i++ {
		job := p.jobs[i]
		if !job.names(check) {
			continue
		}
		unplain := job.word
		if unplain == "" {
			unplain = p.stateWord(job.workflow)
		}
		switch {
		case job.word == wordAlias:
			word = wordAlias
		case !job.triggered:
			without = appendMissing(without, []string{plannedWorkflowDir + job.workflow})
		case unplain == "":
			return true, "", nil
		case word == "":
			word = unplain
		}
	}
	return false, word, without
}

// stateWord is the word for a workflow GitHub does not report as active, "" for one it does.
func (p mergeGroupProof) stateWord(workflow string) string {
	switch state, listed := p.states[plannedWorkflowDir+workflow]; {
	case !listed:
		return wordUnread
	case state != workflowActive:
		return wordDisabled
	}
	return ""
}
