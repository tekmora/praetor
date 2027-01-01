// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mutantrun

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/sandbox"
)

// Status classifies the outcome of one mutation case.
type Status string

const (
	// StatusKilled means the mutated tree caused the case command to exit non-zero within timeout.
	StatusKilled Status = "killed"
	// StatusSurvived means the mutated tree exited zero.
	StatusSurvived Status = "survived"
	// StatusTimeout means the case command exceeded timeout_seconds (never counted as killed).
	StatusTimeout Status = "timeout"
	// StatusInvalid means the case mutation could not be applied uniquely.
	StatusInvalid Status = "invalid"
	// StatusLimit means the box stopped the command at a resource or signal limit.
	StatusLimit Status = "limit"
	// StatusBoxFailure means the box did not prove that this case started.
	StatusBoxFailure Status = "box_failure"
)

// CaseResult records the verdict of one mutation case.
type CaseResult struct {
	Name     string   `json:"name"`
	File     string   `json:"file"`
	Command  []string `json:"command"`
	Status   Status   `json:"status"`
	ExitCode int      `json:"exit_code,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}

// Summary aggregates per-status counts across all cases of one run.
type Summary struct {
	Total      int `json:"total"`
	Killed     int `json:"killed"`
	Survived   int `json:"survived"`
	Timeout    int `json:"timeout"`
	Invalid    int `json:"invalid"`
	Limit      int `json:"limit"`
	BoxFailure int `json:"box_failure"`
}

// Report is the complete result of a boxed mutation run. Devices are the nodes of the host that every command had.
type Report struct {
	ExitCode int          `json:"exit_code"`
	Devices  []string     `json:"devices,omitempty"`
	Summary  Summary      `json:"summary"`
	Cases    []CaseResult `json:"cases"`
}

// summarizeCases counts the results by status. The exit code is ExitOK only when at least one case exists and every case is killed.
func summarizeCases(results []CaseResult) Report {
	summary := Summary{Total: len(results)}
	for i := 0; i < len(results) && i < MaxCases; i++ {
		switch results[i].Status {
		case StatusKilled:
			summary.Killed++
		case StatusSurvived:
			summary.Survived++
		case StatusTimeout:
			summary.Timeout++
		case StatusInvalid:
			summary.Invalid++
		case StatusLimit:
			summary.Limit++
		case StatusBoxFailure:
			summary.BoxFailure++
		}
	}
	code := ExitFailed
	if summary.Total > 0 && summary.Killed == summary.Total {
		code = ExitOK
	}
	return Report{ExitCode: code, Summary: summary, Cases: results}
}

// WriteReport renders report either as JSON or as one line per case followed by a summary line.
func WriteReport(w io.Writer, report Report, asJSON bool) error {
	if asJSON {
		if err := json.NewEncoder(w).Encode(report); err != nil {
			return fmt.Errorf("encode mutant report JSON: %w", err)
		}
		return nil
	}
	for i := 0; i < len(report.Devices) && i < sandbox.MaxDevices; i++ {
		if _, err := fmt.Fprintln(w, "device", printedPath(report.Devices[i])); err != nil {
			return fmt.Errorf("write mutant device line: %w", err)
		}
	}
	for i := 0; i < len(report.Cases) && i < MaxCases; i++ {
		if _, err := fmt.Fprintln(w, formatCaseLine(report.Cases[i])); err != nil {
			return fmt.Errorf("write mutant case line: %w", err)
		}
	}
	s := report.Summary
	_, err := fmt.Fprintf(w, "summary: total=%d killed=%d survived=%d timeout=%d invalid=%d limit=%d box_failure=%d\n",
		s.Total, s.Killed, s.Survived, s.Timeout, s.Invalid, s.Limit, s.BoxFailure)
	if err != nil {
		return fmt.Errorf("write mutant summary line: %w", err)
	}
	return nil
}

// formatCaseLine renders one case for the text report: status, name, file, the exit code where the status has one and the reason.
func formatCaseLine(c CaseResult) string {
	switch c.Status {
	case StatusKilled:
		return formatReasonLine("killed", c, fmt.Sprintf("rc=%d", c.ExitCode))
	case StatusSurvived:
		return formatReasonLine("survived", c, "rc=0")
	case StatusTimeout:
		return formatReasonLine("timeout", c, "")
	case StatusLimit:
		return formatReasonLine("limit", c, fmt.Sprintf("rc=%d", c.ExitCode))
	case StatusBoxFailure:
		return formatReasonLine("box_failure", c, "")
	default:
		return formatReasonLine("invalid", c, "")
	}
}

// formatReasonLine joins status, case name, file and an optional suffix, and appends the reason flattened to one line.
func formatReasonLine(status string, c CaseResult, suffix string) string {
	line := fmt.Sprintf("%s %s %s", status, c.Name, printedPath(c.File))
	if suffix != "" {
		line += " " + suffix
	}
	if reason := singleLine(c.Reason); reason != "" {
		line += ": " + reason
	}
	return line
}

// printedPath returns path as it is, or quoted when a sign in it does not print, such as a line break. The JSON report keeps the path.
func printedPath(path string) string {
	if strings.ContainsFunc(path, func(r rune) bool { return r == utf8.RuneError || !unicode.IsPrint(r) }) {
		return strconv.Quote(path)
	}
	return path
}

// singleLine replaces line breaks and tabs with blanks and trims the result.
func singleLine(text string) string {
	replacer := strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ")
	return strings.TrimSpace(replacer.Replace(text))
}
