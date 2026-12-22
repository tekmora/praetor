// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"fmt"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// labelWrite contains only additions. Opaque additions need a literal command.
type labelWrite struct {
	target ghPRTitleCall
	names  []string
	opaque bool
}

// addList checks the bound before SplitCSV can truncate an operand.
func (w *labelWrite) addList(value string) {
	if strings.Count(value, ",") >= util.MaxCSVFields {
		w.opaque = true
		return
	}
	w.names = append(w.names, util.SplitCSV(value)...)
	if len(w.names) > maxForgeTextWords {
		w.opaque = true
	}
}

// evaluateRefusedLabels checks operator rules even when ordinary workspace policy would skip.
func evaluateRefusedLabels(ctx context.Context, c Canonical, root string, in Invocation) Verdict {
	writes := commandLabelWrites(c.Command, commandBase(c, in.WorkDir))
	if tool := toolLabelWrite(c); tool.opaque || len(tool.names) > 0 {
		writes = append(writes, tool)
	}
	if len(writes) == 0 {
		return Verdict{Outcome: Allow}
	}
	ctx, cancel := context.WithTimeout(ctx, forgeTextReadTimeout)
	defer cancel()
	settings, err := loadOperatorForgeSettings(ctx, in)
	if err != nil {
		return refusedLabelDeny("operator settings unavailable")
	}
	rules, err := repositoryLabelRules(ctx, root, settings.RefusedLabels)
	if err != nil {
		return refusedLabelDeny("cannot validate repository hook settings")
	}
	for i := 0; i < len(writes) && i <= maxForgeTextSegments; i++ {
		if verdict := writes[i].judge(ctx, rules, in); verdict.Outcome == Deny {
			return verdict
		}
	}
	return Verdict{Outcome: Allow}
}

// repositoryLabelRules adds manifest refusals without changing the operator slice.
func repositoryLabelRules(ctx context.Context, root string, rules []config.RefusedLabel) ([]config.RefusedLabel, error) {
	if root == "" {
		return rules, nil
	}
	m, err := config.LoadRepositoryManifest(ctx, root)
	if err != nil || m == nil || m.Hooks == nil {
		return rules, err
	}
	return append(rules[:len(rules):len(rules)], m.Hooks.RefusedLabels...), nil
}

// judge resolves a repository at most once, only for matching scoped rules.
// Uncertain targets retain every applicable refusal, like the strictest title cap.
func (w labelWrite) judge(ctx context.Context, rules []config.RefusedLabel, in Invocation) Verdict {
	target, resolved := "", false
	for i := 0; i < len(rules) && i < 2*config.MaxRefusedLabels; i++ {
		rule := rules[i]
		if !w.opaque && !w.contains(rule.Name) {
			continue
		}
		if rule.Repo != "" && !resolved {
			repo, err := resolvePRTitleRepository(ctx, w.target, in.Getenv, util.RunGit)
			if err == nil {
				target = repo
			}
			resolved = true
		}
		if outsideLabelScope(rule.Repo, target) {
			continue
		}
		detail := fmt.Sprintf("label %q refused. %s", rule.Name, rule.Reason)
		if w.opaque {
			detail = "Cannot verify label names. Use literal names, e.g. gh issue edit NUMBER --add-label 'NAME'. " + detail
		}
		return refusedLabelDeny(detail)
	}
	return Verdict{Outcome: Allow}
}

// outsideLabelScope exempts only a known, different repository.
func outsideLabelScope(scope, target string) bool {
	return scope != "" && target != "" && !strings.EqualFold(scope, target)
}

// contains matches a whole label, preserving similar names.
func (w labelWrite) contains(name string) bool {
	for i := 0; i < len(w.names) && i < maxForgeTextWords; i++ {
		if strings.EqualFold(w.names[i], name) {
			return true
		}
	}
	return false
}

// refusedLabelDeny identifies the setting without echoing untrusted tool input.
func refusedLabelDeny(detail string) Verdict {
	return Verdict{Outcome: Deny, Reason: refusal("HISS", "hooks.refused_labels: "+detail)}
}
