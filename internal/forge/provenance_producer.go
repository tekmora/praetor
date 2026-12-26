// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// The typed workflow model intentionally omits unknown keys. Retain the source
// mappings as well so a new runner feature cannot silently enter the producer.
type producerNodes struct {
	Jobs map[string]yaml.Node `yaml:"jobs"`
}

var (
	producerJobKeys  = []string{"name", "runs-on", "needs", "permissions", "timeout-minutes", "steps", "outputs"}
	producerStepKeys = []string{"name", "id", "uses", "with", "run"}
)

// producerMapping checks the original keys, including keys with null or false values.
func producerMapping(raw *yaml.Node, scope string, keys []string) (*yaml.Node, string) {
	node, err := resolveAlias(raw)
	if err != nil || node.Kind != yaml.MappingNode || len(node.Content) > 2*maxRunScriptFields {
		return nil, scope + " requires a readable mapping"
	}
	resolved := *node
	resolved.Content = slices.Clone(node.Content)
	for i := 0; i+1 < len(node.Content) && i < 2*maxRunScriptFields; i += 2 {
		key, err := resolveAlias(node.Content[i])
		if err != nil || key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
			return nil, scope + " has an unreadable key"
		}
		resolved.Content[i] = key
		if !slices.Contains(keys, key.Value) {
			return nil, fmt.Sprintf("%s declares %q. Remove this key", scope, key.Value)
		}
	}
	return &resolved, ""
}

// producerSchemaGap checks every step, even one after the upload or marked as skipped.
func producerSchemaGap(raw *yaml.Node, spec *workflowSpec, job *workflowJob) string {
	node, gap := producerMapping(raw, "upload job", producerJobKeys)
	if gap != "" {
		return gap
	}
	if outputs := util.YAMLMappingValue(node, "outputs"); outputs != nil && !literalOutputs(outputs) {
		return "upload job outputs must be literal"
	}
	steps, err := resolveAlias(util.YAMLMappingValue(node, "steps"))
	if err != nil || steps.Kind != yaml.SequenceNode || len(steps.Content) != len(job.Steps) {
		return "upload job steps must be a readable list"
	}
	for i := 0; i < len(job.Steps) && i < maxStepsPerJob; i++ {
		if gap := producerStepGap(steps.Content[i], spec, job, &job.Steps[i]); gap != "" {
			return gap
		}
	}
	return ""
}

// literalOutputs allows metadata that cannot select build files through expressions.
func literalOutputs(raw *yaml.Node) bool {
	node, err := resolveAlias(raw)
	if err != nil || node.Kind != yaml.MappingNode || len(node.Content) > 2*maxRunScriptFields {
		return false
	}
	for i := 0; i < len(node.Content) && i < 2*maxRunScriptFields; i++ {
		value, err := resolveAlias(node.Content[i])
		if err != nil || value.Kind != yaml.ScalarNode || strings.Contains(value.Value, "${{") || value.ShortTag() == yamlMergeTag {
			return false
		}
	}
	return true
}

// producerStepGap requires exactly one action or one default Bash script.
func producerStepGap(raw *yaml.Node, spec *workflowSpec, job *workflowJob, step *workflowStep) string {
	node, gap := producerMapping(raw, "upload job step", producerStepKeys)
	if gap != "" {
		return gap
	}
	with := util.YAMLMappingValue(node, "with")
	if step.Uses != "" {
		if util.YAMLMappingValue(node, "run") != nil {
			return "upload job step mixes uses and run"
		}
		return buildActionGap(step, with)
	}
	if with != nil || step.RunLine == 0 || strings.TrimSpace(step.Run) == "" {
		return "upload job step requires run without with"
	}
	return producerScriptGap(spec, job, step)
}

// producerScriptGap checks the runner defaults before trusting the Bash grammar.
func producerScriptGap(spec *workflowSpec, job *workflowJob, step *workflowStep) string {
	if ghworkflow.StepShellValue(spec, job, step) != "" || ghworkflow.StepShell(spec, job, step) != "bash" {
		return "upload job requires the default bash shell"
	}
	if dir := spec.Defaults.Run.WorkingDirectory; dir != "" && !checkoutPath(dir) {
		return "upload job working directory must stay inside the checkout"
	}
	return rawBuildGap(step.Run)
}

// buildAction lists every accepted input. A required key must also match its value rule.
type buildAction struct {
	required string
	inputs   map[string]string
}

var buildActions = map[string]buildAction{
	"actions/checkout":           {"", map[string]string{"repository": "${{ github.repository }}", "fetch-depth": "count"}},
	"actions/setup-go":           {"cache", map[string]string{"cache": "false", "go-version": "version", "go-version-file": "path"}},
	"actions/setup-node":         {"package-manager-cache", map[string]string{"package-manager-cache": "false", "node-version": "version", "node-version-file": "path"}},
	"docker/setup-qemu-action":   {"cache-image", map[string]string{"cache-image": "false"}},
	"docker/setup-buildx-action": {"cache-binary", map[string]string{"cache-binary": "false"}},
	uploadArtifactAction:         {"path", map[string]string{"path": "path", "name": "name", "if-no-files-found": "error"}},
}

// buildActionGap checks the original mapping and the values decoded by the shared reader.
func buildActionGap(step *workflowStep, with *yaml.Node) string {
	action := actionPath(step.Uses)
	rule, known := buildActions[action]
	reason := fmt.Sprintf("build job imports cannot be ruled out for %q", action)
	if !known || strings.Contains(step.Uses, "${{") {
		return reason + ". Remove this action or use the SLSA generator"
	}
	if with != nil {
		if _, gap := producerMapping(with, reason+" input", util.SortedKeys(rule.inputs)); gap != "" {
			return gap
		}
	}
	key := rule.invalidInput(step)
	if key != "" {
		if _, known := rule.inputs[key]; !known {
			return fmt.Sprintf("%s. Remove input %q", reason, key)
		}
		if key == rule.required {
			return fmt.Sprintf("%s. Set required input %q to %q", reason, key, rule.inputs[key])
		}
		return fmt.Sprintf("%s. Remove input %q or use the listed value %q", reason, key, rule.inputs[key])
	}
	return ""
}

// invalidInput also guards competing uploads, where an unknown input can change the name.
func (rule buildAction) invalidInput(step *workflowStep) string {
	if len(step.With) > maxRunScriptFields {
		return "with"
	}
	if _, ok := step.With[rule.required]; rule.required != "" && !ok {
		return rule.required
	}
	keys := util.SortedKeys(step.With)
	for i := 0; i < len(keys) && i < maxRunScriptFields; i++ {
		key := keys[i]
		form, listed := rule.inputs[key]
		if !listed || !inputMatches(form, stepInput(*step, key)) {
			return key
		}
	}
	return ""
}

// inputMatches recognises explicit literals and the sole repository expression.
func inputMatches(form, value string) bool {
	switch form {
	case "count":
		return isCount(value)
	case "version", "name":
		return literalArtifactName.MatchString(value)
	case "path":
		return checkoutPath(value)
	default:
		return value == form
	}
}

const (
	stampPattern  = `\$\{\{ github\.sha \}\}`
	stampVariable = `\$(GITHUB_(REF_NAME|SHA)|\{GITHUB_(REF_NAME|SHA)\})`
	linkerFlag    = `(-s|-w|-X([ \t]+|=)[a-zA-Z0-9_./-]+\.[a-zA-Z0-9_]+=([a-zA-Z0-9_./+-]+|` + stampPattern + `|` + stampVariable + `))`
)

var (
	stampValue        = regexp.MustCompile(stampPattern)
	linkerList        = regexp.MustCompile(`^` + linkerFlag + `([ \t]+` + linkerFlag + `)*$`)
	invalidRunControl = regexp.MustCompile(`[\x00-\x08\x0b-\x1f\x7f]`)
)

// rawBuildGap checks characters before shell field splitting can erase them.
// Actions substitutes expressions before Bash parses the script. Only the
// hexadecimal commit SHA can safely enter the script this way.
func rawBuildGap(script string) string {
	if invalidRunControl.MatchString(script) || strings.Contains(script, "<<") {
		return "build job contains a control character or here-document"
	}
	joined := strings.ReplaceAll(script, "\\\n", "")
	if strings.Contains(joined, `\`) {
		return "build job allows a backslash only for line continuation"
	}
	// Remove real SHA expressions before joining lines. A split opener only
	// looks like an Actions expression after the shell reader joins it.
	remaining := strings.ReplaceAll(stampValue.ReplaceAllString(script, ""), "\\\n", "")
	if strings.Contains(remaining, "${{") {
		return `build job risks script injection from an expression. For a ref name use -ldflags "-X main.version=$GITHUB_REF_NAME"`
	}
	if strings.Count(remaining, "$") > 1 {
		return "build job permits only one shell variable per script"
	}
	if invalidComment.MatchString(joined) || continuedComment.MatchString(script) {
		return "build job comments require a separate line without expressions or continuations"
	}
	return ""
}

var (
	invalidComment   = regexp.MustCompile(`(?m)^[ \t]*([^ \t\n][^\n]*#|#[^\n]*\$)`)
	continuedComment = regexp.MustCompile(`(?m)(^[ \t]*#[^\n]*\\$|\\\n[ \t]*#)`)
)

// linkerFlags requires double quotes around the full list for shell expansion.
// The anchored grammar then checks that the variable fills one entire -X value.
func linkerFlags(value string) bool {
	if !strings.HasPrefix(value, `"`) && strings.Contains(stampValue.ReplaceAllString(value, ""), "$") {
		return false
	}
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
		value = value[1 : len(value)-1]
	}
	return linkerList.MatchString(value)
}
