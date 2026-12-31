// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
)

// The audit reads no shell. It fails a command only where no job names it: the main file's
// pre-commit hook runs nothing but job lines (lefthookconfig.Opaque), each one command of a tool
// in engineFreeTools that names no template of the configuration. What such a tool runs itself,
// a test or a build script that calls praetorctl, is not looked at. Everything else warns (#1077).

// engineFreeTools are those tools, each with the subcommands it is taken with, none meaning any.
// A tool stands here because it formats, lints, type-checks, builds or tests what it is pointed
// at, so a run line starting it names no praetorctl call. A script, a task runner, a wrapper, a
// variable or any tool that is not listed may be one.
var engineFreeTools = map[string][]string{
	"actionlint": nil, "biome": nil, "black": nil, "cargo": {"clippy", "fmt", "test"}, "codespell": nil,
	"eslint": nil, "gitleaks": nil, "go": {"build", "fmt", "mod", "test", "vet"}, "gofmt": nil, "goimports": nil,
	"golangci-lint": nil, "markdownlint": nil, "mypy": nil, "prettier": nil, "pytest": nil, "ruff": nil,
	"shellcheck": nil, "shfmt": nil, "tsc": nil, "typos": nil, "yamllint": nil,
}

var (
	// filePlaceholders are lefthook's placeholders for file names and hook arguments.
	filePlaceholders = regexp.MustCompile(`\{(?:staged_files|push_files|all_files|files|[0-9])\}`)
	// restage adds again what a formatter changed, the one second command a line may hold.
	restage = regexp.MustCompile(`&& *git add(?: +[A-Za-z0-9_./*{}-]+)* *$`)
	// programFlags hand go, actionlint or mypy a program of the caller's to run, cargoSettings cargo a setting that can name one. An empty value
	// behind = switches a check of actionlint off. mypy takes its option shortened too.
	programFlags  = regexp.MustCompile(`^--?(?:exec|toolexec|vettool|python-e[a-z]*)(?:=|$)|^--?(?:shellcheck|pyflakes)(?:=.|$)|-(?:extld|extar)(?:=|$)`)
	cargoSettings = regexp.MustCompile(`^--config(?:=|$)`)
	// quotes go before the words are looked at, as the shell takes them off.
	quotes = strings.NewReplacer("'", "", `"`, "")
)

// engineFree reports a run text that is one command of a tool in engineFreeTools: one line with
// no operator, substitution or template, restage apart. Lefthook puts the text of a template in
// the place of {name}, so a line naming one of templates is none, a name such as 1 included,
// which the line would else read as a hook argument.
func engineFree(run string, templates []string) bool {
	lines := runLines(run)
	if len(lines) != 1 || slices.ContainsFunc(templates, func(name string) bool { return strings.Contains(run, "{"+name+"}") }) {
		return false
	}
	command := quotes.Replace(filePlaceholders.ReplaceAllString(restage.ReplaceAllString(lines[0], ""), ""))
	words := strings.FieldsFunc(command, shellBlank)
	if len(words) == 0 || strings.ContainsAny(command, ";&|<>$`(){}\\") || slices.ContainsFunc(words, programFlags.MatchString) {
		return false
	}
	if words[0] == "cargo" && slices.ContainsFunc(cargoOwn(words), cargoSettings.MatchString) {
		return false
	}
	subcommands, listed := engineFreeTools[words[0]]
	return listed && (len(subcommands) == 0 || len(words) > 1 && slices.Contains(subcommands, words[1]))
}

// cargoOwn are the words cargo reads itself. The ones behind -- belong to the program it starts, such as rustfmt with a --config of its own.
func cargoOwn(words []string) []string {
	if end := slices.Index(words, "--"); end >= 0 {
		return words[:end]
	}
	return words
}

// templateNames are the names under templates in the files read.
func templateNames(read *lefthookconfig.Configuration) []string {
	var names []string
	for _, part := range read.Parts {
		if templates, ok := part.Parsed["templates"].(map[string]any); ok {
			names = slices.AppendSeq(names, maps.Keys(templates))
		}
	}
	return names
}

// unprovenAbsence lists where the main file's pre-commit hook may run praetorctl, as reasons of
// a warning; none means no job of it names the call.
func unprovenAbsence(read *lefthookconfig.Configuration) []string {
	main, templates := read.Main().Parsed, templateNames(read)
	places := lefthookconfig.Opaque(main, preCommitHook)
	for _, job := range lefthookconfig.Active(main, preCommitHook) {
		if !engineFree(job.Run, templates) {
			places = append(places, job.Path())
		}
	}
	slices.Sort(places)
	places = slices.Compact(places)
	for i := range places {
		places[i] = lefthookconfig.Shown(places[i]) + " may run it"
	}
	return places
}
