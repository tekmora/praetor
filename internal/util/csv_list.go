// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"fmt"
	"strings"
)

// MaxCSVFields bounds the fields of one list (HISS-02). It is the bound of a change set, since --touched is the longest list read
// here and the commit hook sends up to that many names.
const MaxCSVFields = MaxChangedFiles

// SplitCSV splits a comma-separated list into its trimmed, non-empty fields, or nil for a blank list. A list of more than
// MaxCSVFields fields is refused with both numbers, never cut: a name left out would pass every rule that reads the list. The
// standardsctl list flags, the standards-mcp -allowed-origins flag and the allowed-failures and allowed-skips inputs of an
// alls-green step (internal/forge) read a list through it.
func SplitCSV(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	fields := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			fields = append(fields, trimmed)
		}
	}
	if len(fields) > MaxCSVFields {
		return nil, fmt.Errorf("the list holds %d names, more than the bound of %d, and it is never read in part", len(fields),
			MaxCSVFields)
	}
	return fields, nil
}
