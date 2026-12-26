// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor

import (
	"context"
	"slices"
	"testing"

	"github.com/cordanaLLM/praetor/templates"
)

// TestTemplateRenderings_3D: a withheld body without variants renders nothing and one with variants renders them; as many fact sets as the
// bound are rendered, and one more is an error instead of a shortened list.
func TestTemplateRenderings_3D(t *testing.T) {
	item := TemplateItem{
		Path:        "planted.txt",
		ContentFunc: func(string, string) string { return "planted\n" },
		Resolve: func(context.Context, string) (templates.Context, string) {
			return templates.Context{}, "planted requirement"
		},
	}
	for _, tc := range []struct {
		name     string
		variants int
		want     []string
	}{
		{"withheld without variants", 0, nil},
		{"withheld with variants", 2, []string{"planted\n"}},
		{"as many as the bound", maxTemplateFacts, []string{"planted\n"}},
	} {
		item.Variants = make([]templates.Context, tc.variants)
		got, err := templateRenderings(t.Context(), t.TempDir(), item, templateRun{})
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q (%v), want %q", tc.name, got, err, tc.want)
		}
	}
	item.Variants = make([]templates.Context, maxTemplateFacts+1)
	if got, err := templateRenderings(t.Context(), t.TempDir(), item, templateRun{}); err == nil {
		t.Errorf("more fact sets than the bound rendered %d bodies without an error", len(got))
	}
}
