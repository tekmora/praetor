// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

// AnySlice returns value as a []any slice, or nil when value is nil or holds another type.
// Decoded JSON and YAML mappings in internal/editor and internal/lefthookconfig read optional
// list fields through it (HISS-19).
func AnySlice(value any) []any {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	return items
}
