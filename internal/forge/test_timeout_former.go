// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
)

// The scan every engine ran before the arrival rule test-timeout-verifiable (c295f14d8 holds it):
// each line naming go test, and each -timeout on it that passes the bound or cannot be read. It
// judges for that rule's window: what it refuses, the former engine pin refused too
// (docs/adr/0023-dated-arrival-of-new-rules.md).
var (
	formerTestCommand = regexp.MustCompile(`\bgo(?:\.exe)?\s+[^;&|]*\btest\b|\$\(GO_TEST\)`)
	formerTimeoutFlag = regexp.MustCompile(`(?:^|[\s;&|])--?timeout(?:=|\s+)["']?(\$\{\{[^}]*\}\}|[^"'\s;&|]+)["']?`)
)

// formerLine is one line the former scan read, under the number of its first physical line.
type formerLine struct {
	number int
	text   string
}

// formerTimeoutFindings are the former scan's findings in file, one per refused flag.
func formerTimeoutFindings(file workflowFile) []string {
	var defaults map[string]exprValue
	if spec, err := ghworkflow.Parse(file.Data); err == nil {
		defaults = workflowCallDefaults(&spec)
	}
	var out []string
	for _, line := range formerLines(file) {
		if !formerTestCommand.MatchString(line.text) {
			continue
		}
		for _, match := range formerTimeoutFlag.FindAllStringSubmatch(line.text, maxTimeoutFlagsPerCommand) {
			if finding := formerTimeoutFinding(fmt.Sprintf("%s:%d", file.Name, line.number), match[1], defaults); finding != "" {
				out = append(out, finding)
			}
		}
	}
	return out
}

// formerTimeoutFinding judges one value as the former scan did: a switched-off deadline passed it.
func formerTimeoutFinding(where, raw string, defaults map[string]exprValue) string {
	if _, _, unreadable := parseTimeoutDuration(raw, defaults); unreadable != "" {
		return fmt.Sprintf("[FAIL] %s: %s: %s", testTimeoutGate, where, unreadable)
	}
	finding, _ := judgeTimeout(where, raw, defaults)
	return finding
}

// formerLines are the lines the former scan read: a Makefile's continued lines joined under the
// first of them, a workflow's as they stand.
func formerLines(file workflowFile) []formerLine {
	var lines []formerLine
	continued := false
	for i, text := range strings.Split(string(file.Data), "\n") {
		text = strings.TrimSuffix(text, "\r")
		if !continued {
			lines = append(lines, formerLine{number: i + 1})
		}
		continued = file.Name == "Makefile" && strings.HasSuffix(text, "\\")
		if continued {
			text = strings.TrimSuffix(text, "\\") + " "
		}
		lines[len(lines)-1].text += text
	}
	return lines
}
