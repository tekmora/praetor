// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The variables an executor would miss, by name. A star stands for any rest, brackets for one of them, and case does not matter for the
// names of npm and pnpm. docs/guides/admission.md holds the same names, and a test compares the two.
var (
	// buildPrograms name a program of the C toolchain. Each counts also with an underscore and more behind it,
	// or with HOST_ or TARGET_ in front, as the cc crate of Rust reads them.
	buildPrograms = strings.Fields("CC CPP CXX AR AS LD NM FC RANLIB STRIP")
	// makeNames count only when they are not empty: Make takes an empty one for unset. An empty value of any
	// other name counts, since it hides the default of a recipe (PYTHON ?=) or a configuration file (RUSTFLAGS).
	makeNames = strings.Fields("MAKEFLAGS GNUMAKEFLAGS MAKEFILES")
	toolNames = strings.Fields(`GO[A-Z0-9]* GO_EXTLINK_ENABLED CGO_* CARGO_* RUST* PYTHON* NODE_* npm_config_* PNPM_* CI
		GCC* *FLAGS *FLAGS_* LDLIBS LOADLIBES CPATH COMPILER_PATH *INCLUDE_PATH *LIBRARY_PATH LD_* DYLD_* PKG_CONFIG*`)
	// The names below count for nothing in the environment, sorted by the kind of value env may take along for them: a place for tools and
	// caches, a switch or bound of how much runs or what is printed, a proxy, or a list of hosts and modules. The FC_ names belong to
	// fontconfig and not to FC, the Fortran compiler. Chromium sets FC_FONTATIONS (content/app/content_main_runner_impl.cc), and an
	// Electron program such as an editor hands it to its children.
	folderNames = strings.Fields(`GOPATH GOROOT GOBIN GOCACHE GOMODCACHE GOTMPDIR GOTELEMETRYDIR GOLANGCI_LINT_CACHE CARGO_HOME
		CARGO_TARGET_DIR RUSTUP_HOME PYTHONPYCACHEPREFIX NODE_EXTRA_CA_CERTS npm_config_cache PNPM_HOME`)
	switchNames = strings.Fields(`GOMAXPROCS GOMEMLIMIT GOGC GOSUMDB GOTELEMETRY GOTOOLCHAIN_INTERNAL_* CARGO_BUILD_JOBS
		CARGO_INCREMENTAL CARGO_TERM_* RUST_BACKTRACE PYTHONDONTWRITEBYTECODE PYTHONUNBUFFERED FC_DBG_MATCH_FILTER FC_DEBUG
		FC_FONTATIONS FC_LANG`)
	proxyNames = strings.Fields(`GOPROXY CARGO_HTTP_PROXY npm_config_proxy npm_config_https_proxy`)
	hostNames  = strings.Fields(`GOPRIVATE GONOPROXY GONOSUMDB npm_config_noproxy`)
	placeNames = slices.Concat(folderNames, switchNames, proxyNames, hostNames)
)

// parallelOnly finds a GOFLAGS or MAKEFLAGS that only bounds how much runs at once. Admission itself sets
// such a MAKEFLAGS on an executor.
var parallelOnly = regexp.MustCompile(`^(GOFLAGS=-p=|MAKEFLAGS=-j)[0-9]+$`)

// toolVariable returns the first variable in environ that sets up a tool, or "". The program of the step
// does not matter: a test, a recipe or a package script can start any of these tools.
func toolVariable(environ []string) string {
	for _, entry := range environ {
		name, value, _ := strings.Cut(entry, "=")
		switch {
		case named(placeNames, name) || parallelOnly.MatchString(entry):
		case named(makeNames, name) && value == "":
		case named(makeNames, name), named(toolNames, name), buildProgram(name):
			return name
		}
	}
	return ""
}

// outsideGoSettings names a `go env -w` setting that keeps a step here, as a variable of its name does. Go
// reads these like variables, and no executor gets them.
func outsideGoSettings(context.Context) string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "" // Go finds no such file either
	}
	data, err := util.ReadFileLimited(filepath.Join(dir, "go", "env"), maxOutsideFileBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ""
	case err != nil:
		return "the settings of go env -w cannot be read"
	}
	lines := strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' || r == '\r' })
	if name := toolVariable(lines); name != "" {
		return "go env -w sets " + name + ", which an executor does not get"
	}
	return ""
}

// named reports whether one of the patterns stands for name.
func named(patterns []string, name string) bool {
	if lower := strings.ToLower(name); strings.HasPrefix(lower, "npm_config_") || strings.HasPrefix(lower, "pnpm_") {
		name = lower
	}
	name = strings.ReplaceAll(name, "/", "_") // a star matches everything but a slash
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		if strings.HasPrefix(name, "pnpm_") {
			pattern = strings.ToLower(pattern)
		}
		found, err := path.Match(pattern, name)
		return found && err == nil
	})
}

// buildProgram reports whether name names a program of the C toolchain.
func buildProgram(name string) bool {
	for _, prefix := range []string{"HOST_", "TARGET_"} {
		name = strings.TrimPrefix(name, prefix)
	}
	program, _, _ := strings.Cut(name, "_")
	return slices.Contains(buildPrograms, program)
}
