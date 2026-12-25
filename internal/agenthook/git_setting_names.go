// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The names of Git's settings for the git config write guard (git_config.go). The installed
// git prints them for git help --config (git help -c): whole names such as commit.gpgSign,
// and forms with a placeholder. A form that ends in a variable, such as remote.<name>.url,
// is filled by any name with that variable. A form with a free end behind a subsection, such
// as http.<url>.*, is filled only by a variable Git lists for the section, so that a host
// name such as http.corp.example is none. A free end without a subsection, such as alias.*,
// stands for names a user makes up and adds nothing to the listed names.

// gitSettingListBytes bounds the output of git help --config, about 30 KiB today.
const gitSettingListBytes = 1 << 20

var (
	// gitVariableName is the last part of the name of a setting (git-config(1), "Syntax").
	gitVariableName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)
	// installedSettings holds the names the installed git lists, for the life of the process.
	installedSettings = &settingNameCache{read: readGitSettingNames}
)

// settingNames are the listed names of Git's settings, in lower case.
type settingNames struct {
	whole map[string]bool
	forms []settingForm
	// variables are the variables of the whole names, as section.variable.
	variables map[string]bool
}

// settingForm is a listed name with a placeholder or *: what stands in front of the first one and behind the last one, empty for a free
// end, and its parts.
type settingForm struct {
	head, tail string
	parts      int
}

// settingShaped reports whether value has the form of a setting name: a dot and a variable name behind the last one. A text with blanks,
// an address with @ or a colon and a path with a slash have not that form.
func settingShaped(value string) bool {
	_, rest, dotted := strings.Cut(value, ".")
	return dotted && !strings.ContainsAny(value, "@:/\\ \t\r\n") && gitVariableName.MatchString(rest[strings.LastIndexByte(rest, '.')+1:])
}

// has reports whether value names a setting: a listed name, or a listed form that value fills. A free end is filled by a listed variable
// of the section only.
func (n *settingNames) has(value string) bool {
	name := strings.ToLower(value)
	if n.whole[name] {
		return true
	}
	parts := strings.Split(name, ".")
	listed := n.variables[parts[0]+"."+parts[len(parts)-1]]
	return slices.ContainsFunc(n.forms, func(form settingForm) bool {
		if len(parts) < form.parts || !strings.HasPrefix(name, form.head) {
			return false
		}
		return form.tail == "" && listed || form.tail != "" && strings.HasSuffix(name, form.tail)
	})
}

// add takes one listed name.
func (n *settingNames) add(name string) {
	parts := strings.Split(strings.ToLower(name), ".")
	first := slices.IndexFunc(parts, isPlaceholder)
	if first < 0 {
		n.whole[strings.Join(parts, ".")] = true
		n.variables[parts[0]+"."+parts[len(parts)-1]] = true
		return
	}
	last := len(parts) - 1
	for last > first && !isPlaceholder(parts[last]) {
		last--
	}
	form := settingForm{head: strings.Join(parts[:first], ".") + ".", parts: len(parts)}
	if last+1 < len(parts) {
		form.tail = "." + strings.Join(parts[last+1:], ".")
	} else if len(parts) < 3 {
		return
	}
	n.forms = append(n.forms, form)
}

// isPlaceholder reports whether a part of a listed name stands for any text.
func isPlaceholder(part string) bool { return strings.ContainsAny(part, "<*") }

// parseSettingNames reads the output of git help --config: one name in a line, then a hint in words.
func parseSettingNames(list string) (*settingNames, error) {
	names := &settingNames{whole: map[string]bool{}, variables: map[string]bool{}}
	for line := range strings.SplitSeq(list, "\n") {
		if line = strings.TrimSpace(line); strings.Contains(line, ".") && !strings.ContainsAny(line, " \t") {
			names.add(line)
		}
	}
	if len(names.whole) == 0 {
		return nil, errors.New("git help --config lists no setting")
	}
	return names, nil
}

// readGitSettingNames asks the installed git. The list is compiled into git and needs no repository.
func readGitSettingNames(ctx context.Context) (*settingNames, error) {
	result, err := util.RunGitProbe(ctx, "", gitSettingListBytes, "help", "--config")
	if err != nil {
		return nil, fmt.Errorf("git help --config: %w", err)
	}
	return parseSettingNames(string(result.Stdout))
}

// settingNameCache reads the names once and keeps them; a failed read is tried again at the next value.
type settingNameCache struct {
	read  func(context.Context) (*settingNames, error)
	names atomic.Pointer[settingNames]
}

// get returns the kept names, or reads them.
func (c *settingNameCache) get(ctx context.Context) (*settingNames, error) {
	if names := c.names.Load(); names != nil {
		return names, nil
	}
	names, err := c.read(ctx)
	if err != nil {
		return nil, err
	}
	c.names.Store(names)
	return names, nil
}
