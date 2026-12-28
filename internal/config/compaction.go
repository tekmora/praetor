// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// CompactionSettings configures the compaction events of `praetorctl hook`
// (hooks.compaction, order engine-pre-compact-hook-20261225). Every zero value selects the
// built-in one (Effective), so a policy without the section keeps its previous digest.
type CompactionSettings struct {
	// InstructionsFile replaces the built-in summary instructions of a client that takes
	// them. A relative path is read below the file that sets it.
	InstructionsFile string `json:"instructions_file,omitzero"`
	// SummaryMaxChars is the summary budget in Unicode code points.
	SummaryMaxChars int `json:"summary_max_chars,omitzero"`
	// StartFillPercent is the fill of the compaction window above which a start counts.
	StartFillPercent int `json:"start_fill_percent,omitzero"`
	// Consecutive is how many such starts in a row raise the line.
	Consecutive int `json:"consecutive,omitzero"`
	// WindowTokens is the compaction window. Zero takes the token count the client
	// reports before that compaction.
	WindowTokens int `json:"window_tokens,omitzero"`
	// RestoreMaxRows bounds the task rows returned after a compaction.
	RestoreMaxRows int `json:"restore_max_rows,omitzero"`
	// EscalateCommand is run with no shell when a budget is broken; EscalateLinePlaceholder
	// in an argument is replaced by the line. Empty runs nothing.
	EscalateCommand []string `json:"escalate_command,omitzero"`
}

// Built-in compaction values and bounds.
const (
	DefaultSummaryMaxChars  = 16000
	DefaultStartFillPercent = 60
	DefaultCompactionRun    = 3
	DefaultRestoreMaxRows   = 10
	// MaxRestoreRows is also the number of task rows one checkpoint keeps.
	MaxRestoreRows = 25
	// EscalateLinePlaceholder is replaced by the line inside each escalate_command argument.
	EscalateLinePlaceholder = "{line}"

	maxEscalateArgs     = 16
	maxEscalateArgBytes = 1024
)

// Effective returns the settings with every unset value replaced by the built-in one.
func (c CompactionSettings) Effective() CompactionSettings {
	orElse := func(value, fallback int) int {
		if value <= 0 {
			return fallback
		}
		return value
	}
	c.SummaryMaxChars = orElse(c.SummaryMaxChars, DefaultSummaryMaxChars)
	c.StartFillPercent = orElse(c.StartFillPercent, DefaultStartFillPercent)
	c.Consecutive = orElse(c.Consecutive, DefaultCompactionRun)
	c.RestoreMaxRows = min(orElse(c.RestoreMaxRows, DefaultRestoreMaxRows), MaxRestoreRows)
	c.EscalateCommand = slices.Clone(c.EscalateCommand)
	return c
}

// intWithin accepts an integer from low to high.
func intWithin(low, high int) settingCheck {
	return func(_ string, setting OperatorSetting) error {
		value, err := strconv.Atoi(setting.Value)
		if err != nil || value < low || value > high {
			return fmt.Errorf("%s must be an integer from %d to %d", setting.Path, low, high)
		}
		return nil
	}
}

// escalateCommand accepts an empty list, or a command (a bare name or a clean absolute path)
// followed by literal arguments, one of which carries EscalateLinePlaceholder. An absolute
// path anywhere in the list is host data, accepted in the workstation layer only.
func escalateCommand(layer string, setting OperatorSetting) error {
	if len(setting.List) == 0 {
		return nil
	}
	command := setting.List[0]
	if util.IsBatchFile(command) {
		return fmt.Errorf("%s: a batch file needs a command shell", setting.Path)
	}
	if !util.CleanAbsoluteLiteral(command, maxEscalateArgBytes) && !bareCommand.MatchString(command) {
		return fmt.Errorf("%s: the command must be a bare name or a clean absolute path", setting.Path)
	}
	for _, arg := range setting.List {
		if arg == "" || !util.LiteralString(arg, maxEscalateArgBytes) {
			return fmt.Errorf("%s arguments must be literals of 1..%d bytes", setting.Path, maxEscalateArgBytes)
		}
		if filepath.IsAbs(arg) && layer != workstationLayer {
			return fmt.Errorf("%s: an absolute path is host data; set it in the workstation layer, not %s", setting.Path, layer)
		}
	}
	if !slices.ContainsFunc(setting.List[1:], func(arg string) bool { return strings.Contains(arg, EscalateLinePlaceholder) }) {
		return fmt.Errorf("%s needs one argument containing %s", setting.Path, EscalateLinePlaceholder)
	}
	return nil
}
