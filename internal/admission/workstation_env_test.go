// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// guideNames reads the names in backquotes of one part of the guide's section on variables: the table, or
// the list below it.
func guideNames(t *testing.T) (table, list []string) {
	t.Helper()
	guide, err := os.ReadFile("../../docs/guides/admission.md")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(guide), "\r\n", "\n") // a Windows checkout has these line ends
	_, section, found := strings.Cut(text, "\n### Variables that keep a step local\n")
	section, _, ended := strings.Cut(section, "\n### ")
	rows, below, split := strings.Cut(section, "\nThese do not count")
	_, rows, head := strings.Cut(rows, "\n| :--- |")
	if !found || !ended || !split || !head {
		t.Fatal("the guide has no list of the variables")
	}
	return backquoted(rows), backquoted(below)
}

// backquoted returns the words in backquotes, sorted.
func backquoted(text string) (words []string) {
	for _, hit := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(text, -1) {
		words = append(words, hit[1])
	}
	slices.Sort(words)
	return words
}

// TestToolVariable_GuideHoldsTheNames compares the names of the code with those of the guide, both ways.
func TestToolVariable_GuideHoldsTheNames(t *testing.T) {
	table, list := guideNames(t)
	tools := slices.Sorted(slices.Values(slices.Concat(toolNames, makeNames, buildPrograms)))
	places := slices.Sorted(slices.Values(append(slices.Clone(placeNames), "GOFLAGS=-p=N", "MAKEFLAGS=-jN")))
	if !slices.Equal(table, tools) {
		t.Errorf("the table of the guide has\n%v\nthe code\n%v", table, tools)
	}
	if !slices.Equal(list, places) {
		t.Errorf("the list of the guide has\n%v\nthe code\n%v", list, places)
	}
	if len(tools) != len(slices.Compact(slices.Clone(tools))) || len(places) != len(slices.Compact(slices.Clone(places))) {
		t.Error("a name stands twice")
	}
}

// TestToolVariable_EveryName: each name counts, with a value and empty, and no place does. A star is tried with
// letters of both cases, digits, underscores and nothing.
func TestToolVariable_EveryName(t *testing.T) {
	for _, pattern := range slices.Concat(toolNames, makeNames, buildPrograms) {
		for _, rest := range []string{"X", "libX3_y", "9", ""} {
			name := strings.NewReplacer("*", rest, "[A-Z0-9]", "Q").Replace(pattern)
			empty := name
			if slices.Contains(makeNames, name) {
				empty = ""
			}
			if got := toolVariable([]string{name + "=x"}); got != name {
				t.Errorf("%s=x: %q", name, got)
			}
			if got := toolVariable([]string{name + "="}); got != empty {
				t.Errorf("%s empty: %q", name, got)
			}
		}
	}
	for _, pattern := range placeNames {
		if got := toolVariable([]string{strings.ReplaceAll(pattern, "*", "X") + "=x"}); got != "" {
			t.Errorf("the place %s counts", got)
		}
	}
}

// TestToolVariable_Neighbours covers names beside the patterns, the forms the cc crate reads, case, and the
// first of several.
func TestToolVariable_Neighbours(t *testing.T) {
	for entry, want := range map[string]bool{
		"": false, "=x": false, "GO_CANARY=1": false, "CIRCLE=1": false, "CCACHE_DIR=/x": false, "FLAGSHIP=1": false, "ARCH=x": false, "LDAP=x": false,
		"PATH=/x": false, "LANG=C": false, "INCLUDE_PATHS=x": false, "MAKELEVEL=1": false, "CLAUDECODE=1": false, "NVCC_CCBIN=x": false, "cc=x": false, "HOST_NAME=x": false,
		"GOFLAGS=-p=4": false, "GOFLAGS=-p=4 -tags=x": true, "MAKEFLAGS=-j4": false, "MAKEFLAGS=-j4 -k": true, "MAKEFLAGS=-j": true,
		"LIBSQLITE3_FLAGS=x": true, "GO_LDFLAGS=x": true, "GO_TEST_FLAGS=x": true, "GO_INCLUDE_PATH=x": true, "GO=x": false, "GTK4_CFLAGS=x": true, "HDF5_INCLUDE_PATH=x": true, "libfoo_CFLAGS=x": true, "a/b_FLAGS=x": true,
		"FC_FONTATIONS=1": false, "FC_DEBUG=4": false, "FC_LANG=de": false, "FC_x86_64=gfortran": true, "FC=gfortran": true, "HOST_FC=x": true, "TARGET_FC=x": true, "FC_FONTATIONSX=1": true,
		"CC_x86_64_unknown_linux_gnu=x": true, "HOST_CC=x": true, "TARGET_AR=x": true, "HOST_CFLAGS=": true, "CFLAGS_aarch64=x": true,
		"NPM_CONFIG_REGISTRY=x": true, "Npm_Config_Cache=x": false, "pnpm_config_x=1": true, "pnpm_home=x": false, "RUSTC_WRAPPER=x": true, "PYTHONHASHSEED=1": true, "GOENV=off": true, "GO_EXTLINK_ENABLED=0": true,
	} {
		if got := toolVariable([]string{entry}); (got != "") != want {
			t.Errorf("%q: %q, want it to count: %v", entry, got, want)
		}
	}
	if got := toolVariable([]string{"PATH=/x", "HOST_CFLAGS=", "CC=x"}); got != "HOST_CFLAGS" {
		t.Errorf("first: %q", got)
	}
}

// TestToolVariable_GuideNamesTheSSHException keeps the guide from saying that no variable can reach an
// executor: the user's ssh settings can send one, and no option on the command line takes that back.
func TestToolVariable_GuideNamesTheSSHException(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "admission.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(data), "### Variables that keep a step local")
	section, _, ended := strings.Cut(section, "| For |")
	for _, word := range []string{"`SendEnv`", "`SetEnv`", "`AcceptEnv`"} {
		if !found || !ended || !strings.Contains(section, word) {
			t.Errorf("the guide does not name %s before the table: %q", word, section)
		}
	}
}
