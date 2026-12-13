// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The Lua part of the test stage (order engine-gate-lua-stage-20261213) runs what a repository declares in the Lua
// ecosystem's own files and nothing else: luacheck when a .luacheckrc sits at the root (luacheck reads it itself), and
// busted when a .busted does. A .busted is a Lua file returning a table of tasks (lunarmodules/busted,
// configuration_loader.lua); a task's lua key names the interpreter busted re-runs itself under. Each task that names
// an interpreter runs as busted -r <task>, so a repository that tests under Lua 5.1 and LuaJIT declares two tasks;
// a .busted naming none runs plain busted once. A declared tool or interpreter absent from PATH fails the stage by
// name: a missing interpreter is a missing test run, never a pass.

const (
	// BustedConfigFile and LuacheckConfigFile are the root files that declare the Lua checks.
	BustedConfigFile   = ".busted"
	LuacheckConfigFile = ".luacheckrc"
	// maxLuaOutputBytes bounds the command output quoted in a failed check's reason.
	maxLuaOutputBytes = 4096
	// maxBustedTasks bounds the tasks read from one .busted (HISS-02).
	maxBustedTasks = 64
)

// luaReaders are the interpreters tried, in order, to read the task table of a .busted; the first on PATH reads it.
var luaReaders = []string{"lua", "lua5.4", "lua5.3", "lua5.2", "lua5.1", "luajit"}

// bustedTaskName is the form of a task name the stage passes to busted -r.
var bustedTaskName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

// bustedTaskReader prints one line per task of .busted (every table entry but _all): the task name, a tab, and the
// interpreter its lua key names, the task's own else _all's, or nothing. It runs under Lua 5.1 to 5.4 and LuaJIT.
const bustedTaskReader = `local ok, conf = pcall(dofile, ".busted")
if not ok then io.stderr:write(tostring(conf), "\n") os.exit(3) end
if type(conf) ~= "table" then io.stderr:write(".busted does not return a table\n") os.exit(3) end
local all = type(conf._all) == "table" and conf._all.lua or nil
for name, task in pairs(conf) do
  if name ~= "_all" and type(name) == "string" and type(task) == "table" then
    local lua = task.lua
    if lua == nil then lua = all end
    io.write(name, "\t", type(lua) == "string" and lua or "", "\n")
  end
end
`

// bustedTask is one .busted task and the interpreter it names, empty when none.
type bustedTask struct {
	name, lua string
}

// hasLua reports whether the repository root declares Lua checks.
func hasLua(repoDir string) bool {
	return util.FileExists(filepath.Join(repoDir, BustedConfigFile)) || util.FileExists(filepath.Join(repoDir, LuacheckConfigFile))
}

// runLuaTests runs the declared Lua checks against HEAD in the isolated test worktree.
func runLuaTests(ctx context.Context, cfg *stageConfig) (string, error) {
	busted := util.FileExists(filepath.Join(cfg.repoDir, BustedConfigFile))
	luacheck := util.FileExists(filepath.Join(cfg.repoDir, LuacheckConfigFile))
	if cfg.dryRun {
		return "", skipped("dry run: Lua checks not run")
	}
	if err := requireLuaTools(cfg, busted, luacheck); err != nil {
		return "", err
	}
	budget, err := stageBudget(ctx, cfg.repoDir)
	if err != nil {
		return "", err
	}
	var ran []string
	err = inStageWorktree(ctx, cfg, budget.StageBound, "", func(tCtx context.Context, dir string) error {
		var runErr error
		ran, runErr = runLuaWorktree(tCtx, cfg, budget.StageBound, dir, busted, luacheck)
		return runErr
	})
	if err != nil {
		return "", err
	}
	return strings.Join(ran, ", ") + " passed" + budget.Note, nil
}

// requireLuaTools fails by name when a tool a root file declares is not on PATH.
func requireLuaTools(cfg *stageConfig, busted, luacheck bool) error {
	if luacheck {
		if _, err := cfg.lookPath("luacheck"); err != nil {
			return fmt.Errorf("%s declares luacheck, which is not on PATH (install it: luarocks install luacheck)", LuacheckConfigFile)
		}
	}
	if busted {
		if _, err := cfg.lookPath("busted"); err != nil {
			return fmt.Errorf("%s declares busted, which is not on PATH (install it: luarocks install busted)", BustedConfigFile)
		}
	}
	return nil
}

// runLuaWorktree runs luacheck, then each busted task, in dir; it returns what ran, in order.
func runLuaWorktree(tCtx context.Context, cfg *stageConfig, bound time.Duration, dir string, busted, luacheck bool) ([]string, error) {
	var ran []string
	if luacheck {
		if err := runLuaCommand(tCtx, cfg, bound, dir, "luacheck", "."); err != nil {
			return nil, err
		}
		ran = append(ran, "luacheck .")
	}
	if !busted {
		return ran, nil
	}
	tasks, err := readBustedTasks(tCtx, cfg, bound, dir)
	if err != nil {
		return nil, err
	}
	named := slices.DeleteFunc(tasks, func(task bustedTask) bool { return task.lua == "" })
	if len(named) == 0 {
		if err := runLuaCommand(tCtx, cfg, bound, dir, "busted"); err != nil {
			return nil, err
		}
		return append(ran, "busted"), nil
	}
	for i := 0; i < len(named); i++ {
		task := named[i]
		if _, err := cfg.lookPath(task.lua); err != nil {
			return nil, fmt.Errorf("%s task %s names interpreter %s, which is not on PATH", BustedConfigFile, task.name, task.lua)
		}
		if err := runLuaCommand(tCtx, cfg, bound, dir, "busted", "-r", task.name); err != nil {
			return nil, err
		}
		ran = append(ran, fmt.Sprintf("busted -r %s (%s)", task.name, task.lua))
	}
	return ran, nil
}

// readBustedTasks lists the tasks of dir's .busted, sorted by name, through the first Lua interpreter on PATH.
func readBustedTasks(tCtx context.Context, cfg *stageConfig, bound time.Duration, dir string) ([]bustedTask, error) {
	reader := ""
	for i := 0; i < len(luaReaders) && reader == ""; i++ {
		if _, err := cfg.lookPath(luaReaders[i]); err == nil {
			reader = luaReaders[i]
		}
	}
	if reader == "" {
		return nil, fmt.Errorf("%s needs a Lua interpreter to read its tasks, and none of %s is on PATH",
			BustedConfigFile, strings.Join(luaReaders, ", "))
	}
	out, err := cfg.run(tCtx, dir, reader, "-e", bustedTaskReader)
	if err != nil {
		what := "reading " + BustedConfigFile + " with " + reader
		excerpt := util.TruncateExcerpt(out, maxLuaOutputBytes)
		if cutErr := cutError(tCtx, what, bound, "", dir, fmt.Sprintf("%s [%v]", excerpt, err)); cutErr != nil {
			return nil, cutErr
		}
		return nil, fmt.Errorf("%s failed: %s (%w)", what, excerpt, err)
	}
	return parseBustedTasks(out)
}

// parseBustedTasks reads the task reader's lines into tasks sorted by name; a task name busted -r could not take, or
// more than maxBustedTasks tasks, fails.
func parseBustedTasks(out string) ([]bustedTask, error) {
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	tasks := make([]bustedTask, 0, min(len(lines), maxBustedTasks))
	for i := 0; i < len(lines); i++ {
		if lines[i] == "" {
			continue
		}
		if len(tasks) == maxBustedTasks {
			return nil, fmt.Errorf("%s declares more than %d tasks", BustedConfigFile, maxBustedTasks)
		}
		name, lua, _ := strings.Cut(lines[i], "\t")
		if !bustedTaskName.MatchString(name) || strings.ContainsAny(lua, "\t\n") {
			return nil, fmt.Errorf("%s task %q cannot be run as busted -r <task>", BustedConfigFile, name)
		}
		tasks = append(tasks, bustedTask{name: name, lua: lua})
	}
	slices.SortFunc(tasks, func(a, b bustedTask) int { return strings.Compare(a.name, b.name) })
	return tasks, nil
}

// runLuaCommand runs one Lua check in dir and names it when it fails.
func runLuaCommand(tCtx context.Context, cfg *stageConfig, bound time.Duration, dir, name string, args ...string) error {
	what := strings.TrimSpace(name + " " + strings.Join(args, " "))
	out, err := cfg.run(tCtx, dir, name, args...)
	if err == nil {
		return nil
	}
	excerpt := util.TruncateExcerpt(out, maxLuaOutputBytes)
	if cutErr := cutError(tCtx, what, bound, "", dir, fmt.Sprintf("%s [%v]", excerpt, err)); cutErr != nil {
		return cutErr
	}
	return fmt.Errorf("%s failed in %s: %s (%w)", what, dir, excerpt, err)
}
