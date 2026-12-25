// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package clientsetup

import (
	"slices"
	"strings"
)

// The parts of the compaction defence a client's events can carry. A part is "adapter-defined"
// where the engine has a row for it and "unenforced" where the client gives it nothing to act
// on; Reason says why, and for a client with rows how often the operator line goes out (order
// engine-pre-compact-hook-20261225, docs/guides/agent-hooks.md#compaction).
const (
	compactionDefined    = "adapter-defined"
	compactionUnenforced = "unenforced"
)

// CompactionCapability reports what happens at one client's context compaction.
type CompactionCapability struct {
	State           string   `json:"state"`
	DefinitionPaths []string `json:"definition_paths"`
	Activation      string   `json:"activation"`
	Checkpoint      string   `json:"checkpoint"`
	Instructions    string   `json:"instructions"`
	Restore         string   `json:"restore"`
	SummaryBudget   string   `json:"summary_budget"`
	StartFill       string   `json:"start_fill"`
	Reason          string   `json:"reason,omitempty"`
}

// compactionLineRule is how often the operator line goes out, for every client with rows.
const compactionLineRule = "the operator line goes out once in a normal run; a hook killed after delivery, " +
	"a clock stepped back or a lost outcome write repeats it, three tries at most"

// compactionSupport is one client's row: the parts in the order checkpoint, instructions,
// restore, summary budget, start fill, and the reason for every part that is unenforced.
type compactionSupport struct {
	parts  [5]bool
	paths  []string
	reason string
}

var compactionSupports = map[Client]compactionSupport{
	Claude: {parts: [5]bool{true, true, true, true, true}, paths: []string{".claude/settings.json"}},
	Codex: {parts: [5]bool{true, false, true, false, false}, paths: []string{".codex/hooks.json"},
		reason: "no hook sets summary instructions, PostCompact carries no summary and the rollout format is internal; " +
			"new hooks run only after the user trusts them"},
	Gemini: {parts: [5]bool{true, false, false, false, false}, paths: []string{".gemini/settings.json"},
		reason: "PreCompress runs before every turn's compression check and no event follows a compression: " +
			"tasks return only after a manual /compress, and not at all while the state folder takes no write"},
	OpenCodeV1: {parts: [5]bool{true, true, true, true, false},
		reason: "the rendered plugin carries the handlers, but no command installs it and adoption installs none; " +
			"the start fill is not read"},
	ClaudeLocal: {reason: "an MCP configuration scope of Claude Code, whose hooks are registered under claude"},
	AGY:         {reason: "no compaction event (SessionStart, Pre/PostToolUse, Pre/PostInvocation and Stop only)"},
	Cline:       {reason: "no compaction hook (run, model, tool and event hooks only)"},
	Continue:    {reason: "its PreCompact and compact session source are not verified, and the engine registers no row"},
	Kilo:        {reason: "it shares the OpenCode plugin interface, not verified; the engine renders no Kilo plugin"},
}

func compactionCapability(client Client) CompactionCapability {
	support := compactionSupports[client]
	state := func(part bool) string {
		if part {
			return compactionDefined
		}
		return compactionUnenforced
	}
	capability := CompactionCapability{State: "unsupported", DefinitionPaths: []string{}, Activation: "unverified",
		Checkpoint: state(support.parts[0]), Instructions: state(support.parts[1]), Restore: state(support.parts[2]),
		SummaryBudget: state(support.parts[3]), StartFill: state(support.parts[4]), Reason: support.reason}
	if support.parts[0] {
		capability.State = compactionDefined
		capability.Reason = strings.TrimPrefix(support.reason+"; "+compactionLineRule, "; ")
		capability.DefinitionPaths = append(capability.DefinitionPaths, slices.Clone(support.paths)...)
	}
	return capability
}
