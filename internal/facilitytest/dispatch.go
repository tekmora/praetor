// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/cordanaLLM/praetor/internal/facilityverify"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	dispatchRepairPkg  = facilityverify.RepairPackage
	dispatchSandboxPkg = facilityverify.SandboxPackage
)

type dispatchOptions struct {
	selectors []string
	profile   string
}

// RunIfSelected returns handled=false for a selection that should use the caller's ordinary Go test path.
func RunIfSelected(ctx context.Context, runner, goExe, wrap string, requireFixtures bool, args []string, stdout, stderr io.Writer) (bool, error) {
	ctx, err := util.WithCommandEnvironment(ctx, ChildEnvironment())
	if err != nil {
		return true, err
	}
	opts, err := parseDispatchArgs(args)
	if err != nil {
		return true, err
	}
	ordinary, selected, err := planPackages(ctx, goExe, opts.selectors, requireFixtures, stderr)
	if err != nil || !selected {
		return selected, err
	}
	if strings.TrimSpace(wrap) == "" {
		return true, fmt.Errorf("a loopback test wrapper is required")
	}
	if err := checkDispatchRunner(runner); err != nil {
		return true, err
	}
	if opts.profile != "" {
		if err := validateCoveragePaths(opts.profile); err != nil {
			return true, err
		}
	}
	if err := checkOrdinary(ctx, goExe, wrap, stderr); err != nil {
		return true, fmt.Errorf("ordinary wrapper verification: %w", err)
	}
	if err := runDispatchFacility(ctx, runner, goExe, wrap, opts.profile, ordinary, stdout, stderr); err != nil {
		return true, err
	}
	_, err = fmt.Fprintf(stderr, "Offline runner %s passed all four required namespace fixtures; ordinary loopback control passed.\n", runner)
	return true, err
}

type dispatchParser struct {
	opts dispatchOptions

	verbose, race, timeout, atomic bool
}

func parseDispatchArgs(args []string) (dispatchOptions, error) {
	var p dispatchParser
	for i := 0; i < len(args); i++ {
		next, err := p.consume(args, i)
		if err != nil {
			return dispatchOptions{}, err
		}
		i = next
	}
	return p.finish()
}

// consume handles args[i] and returns the index of the last argument it used.
func (p *dispatchParser) consume(args []string, i int) (int, error) {
	arg := args[i]
	switch {
	case p.setFlag(arg):
	case arg == "-timeout" && !p.timeout:
		return p.setTimeout(args, i)
	case strings.HasPrefix(arg, "-coverprofile=") && p.opts.profile == "":
		return i, p.setProfile(arg)
	case arg == "" || strings.HasPrefix(arg, "-") || strings.ContainsRune(arg, 0):
		return i, fmt.Errorf("unsupported or repeated gate argument %q", arg)
	default:
		p.opts.selectors = append(p.opts.selectors, arg)
	}
	return i, nil
}

func (p *dispatchParser) setFlag(arg string) bool {
	flags := map[string]*bool{"-v": &p.verbose, "-race": &p.race, "-covermode=atomic": &p.atomic}
	flag := flags[arg]
	if flag == nil || *flag {
		return false
	}
	*flag = true
	return true
}

func (p *dispatchParser) setTimeout(args []string, i int) (int, error) {
	if i+1 >= len(args) || args[i+1] != "30m" {
		return i, fmt.Errorf("the gate requires -timeout 30m")
	}
	p.timeout = true
	return i + 1, nil
}

func (p *dispatchParser) setProfile(arg string) error {
	profile := strings.TrimPrefix(arg, "-coverprofile=")
	if profile == "" || strings.ContainsRune(profile, 0) {
		return fmt.Errorf("-coverprofile requires a valid nonempty path")
	}
	p.opts.profile = profile
	return nil
}

func (p *dispatchParser) finish() (dispatchOptions, error) {
	if !p.verbose || !p.race || !p.timeout || len(p.opts.selectors) == 0 {
		return dispatchOptions{}, fmt.Errorf("the gate requires -v -race -timeout 30m and package selectors")
	}
	if p.atomic != (p.opts.profile != "") {
		return dispatchOptions{}, fmt.Errorf("-covermode=atomic and -coverprofile=PATH must be used together")
	}
	return p.opts, nil
}

func checkDispatchRunner(runner string) error {
	if !filepath.IsAbs(runner) {
		return fmt.Errorf("offline fixture runner required: set PRAETOR_GO_TEST_FACILITY_RUNNER to an absolute operator-authorized executable")
	}
	info, err := os.Stat(runner)
	if err != nil {
		return fmt.Errorf("stat facility runner: %w", err)
	}
	if !util.ExecutableFile(runner, info, runtime.GOOS) {
		return fmt.Errorf("facility runner %q is not an executable regular file", runner)
	}
	return nil
}

func checkDispatchGoFlags(ctx context.Context, goExe string, stderr io.Writer) error {
	if os.Getenv("GOFLAGS") != "" {
		return fmt.Errorf("inherited GOFLAGS is not supported by the facility gate")
	}
	var value bytes.Buffer
	if err := dispatchCommand(ctx, goExe, []string{"env", "GOFLAGS"}, &value, stderr); err != nil {
		return err
	}
	if strings.TrimSpace(value.String()) != "" {
		return fmt.Errorf("GOFLAGS configured through GOENV is not supported by the facility gate")
	}
	return nil
}

func listDispatchPackages(ctx context.Context, goExe string, selectors []string, stderr io.Writer) ([]string, error) {
	var data bytes.Buffer
	if err := dispatchCommand(ctx, goExe, append([]string{"list"}, selectors...), &data, stderr); err != nil {
		return nil, err
	}
	text := strings.TrimSpace(data.String())
	if text == "" {
		return nil, fmt.Errorf("go list selected no test packages")
	}
	pkgs := strings.Split(text, "\n")
	for i, line := range pkgs {
		pkg := strings.TrimSuffix(line, "\r")
		if pkg == "" || pkg == "command-line-arguments" || strings.HasPrefix(pkg, "-") || strings.ContainsAny(pkg, " \t\r\x00") {
			return nil, fmt.Errorf("go list returned an unsupported package %q", pkg)
		}
		pkgs[i] = pkg
	}
	return pkgs, nil
}

func runDispatchFacility(ctx context.Context, runner, goExe, wrap, profile string, ordinary []string, stdout, stderr io.Writer) (err error) {
	base, err := filepath.Abs(os.TempDir())
	if err != nil {
		return fmt.Errorf("resolve temporary directory: %w", err)
	}
	root, err := os.MkdirTemp(base, "facilitytest-")
	if err != nil {
		return fmt.Errorf("create facility work directory: %w", err)
	}
	defer func() { err = removeDispatchRoot(root, err) }()
	return runDispatchInRoot(ctx, runner, goExe, wrap, profile, root, ordinary, stdout, stderr)
}

// removeDispatchRoot keeps the original error and adds any real cleanup failure.
func removeDispatchRoot(root string, err error) error {
	rerr := os.RemoveAll(root)
	if rerr == nil || errors.Is(rerr, fs.ErrNotExist) {
		return err
	}
	return errors.Join(err, fmt.Errorf("remove facility work directory: %w", rerr))
}

func runDispatchInRoot(ctx context.Context, runner, goExe, wrap, profile, root string, ordinary []string, stdout, stderr io.Writer) error {
	input := filepath.Join(root, "input")
	output := filepath.Join(root, "output")
	var ordinaryProfile string
	if profile != "" && len(ordinary) > 0 {
		ordinaryProfile = filepath.Join(root, "unaffected.out")
	}
	if err := runDispatchOrdinary(ctx, goExe, wrap, "", ordinaryProfile, "", ordinary, stdout, stderr); err != nil {
		return err
	}
	covDirs, err := prepareTargetPackages(ctx, goExe, wrap, profile, root, input, output, stdout, stderr)
	if err != nil {
		return err
	}
	if err := runDispatchRunner(ctx, runner, profile, input, output, stdout, stderr); err != nil {
		return err
	}
	if profile == "" {
		return nil
	}
	return publishDispatchCoverage(ctx, goExe, profile, root, ordinaryProfile, covDirs, stderr)
}

func runDispatchRunner(ctx context.Context, runner, profile, input, output string, stdout, stderr io.Writer) error {
	if err := os.Mkdir(output, 0700); err != nil {
		return fmt.Errorf("create fresh offline output: %w", err)
	}
	runnerArgs := []string{input, output}
	if profile != "" {
		runnerArgs = append(runnerArgs, "coverage")
	}
	if err := dispatchCommand(ctx, runner, runnerArgs, stdout, stderr); err != nil {
		return err
	}
	if err := checkFacility(output); err != nil {
		return fmt.Errorf("facility verification: %w", err)
	}
	return nil
}

func publishDispatchCoverage(ctx context.Context, goExe, profile, root, ordinaryProfile string, covDirs []string, stderr io.Writer) error {
	targetProfile := filepath.Join(root, "target.out")
	for i := 0; i < len(covDirs); i += 2 {
		if err := checkMatchingBuild(covDirs[i], covDirs[i+1]); err != nil {
			return err
		}
	}
	if err := mergeCoverage(ctx, goExe, targetProfile, covDirs, stderr); err != nil {
		return fmt.Errorf("merge facility coverage: %w", err)
	}
	return stitchProfiles(profile, targetProfile, ordinaryProfile)
}

func prepareTargetPackages(ctx context.Context, goExe, wrap, profile, root, input, output string, stdout, stderr io.Writer) ([]string, error) {
	targets := []struct{ pkg, name string }{
		{dispatchRepairPkg, "repairrun"},
		{dispatchSandboxPkg, "sandbox"},
	}
	var covDirs []string
	for _, t := range targets {
		skip, err := facilityverify.FixtureFilter(t.pkg)
		if err != nil {
			return nil, err
		}
		var covDir string
		if profile != "" {
			covDir = filepath.Join(root, t.name+".ordinary")
			if err := os.Mkdir(covDir, 0700); err != nil {
				return nil, err
			}
			covDirs = append(covDirs, covDir, filepath.Join(output, t.name+".cov"))
		}
		if err := runDispatchOrdinary(ctx, goExe, wrap, covDir, "", skip, []string{t.pkg}, stdout, stderr); err != nil {
			return nil, err
		}
	}
	if err := os.Mkdir(input, 0700); err != nil {
		return nil, fmt.Errorf("create fresh offline input: %w", err)
	}
	for _, t := range targets {
		build := []string{"test", "-c", "-race"}
		if profile != "" {
			build = append(build, "-cover", "-covermode=atomic")
		}
		build = append(build, "-o", filepath.Join(input, t.name+".test"), t.pkg)
		if err := dispatchCommand(ctx, goExe, build, stdout, stderr); err != nil {
			return nil, err
		}
	}

	return covDirs, nil
}

func runDispatchOrdinary(ctx context.Context, goExe, wrap, covDir, profile, skip string, pkgs []string, stdout, stderr io.Writer) error {
	if len(pkgs) == 0 {
		return nil
	}
	args := []string{"test", "-count=1", "-exec", wrap, "-v", "-race", "-timeout", "30m"}
	if skip != "" {
		args = append(args, "-skip", skip)
	}
	if covDir != "" {
		args = append(args, "-cover", "-covermode=atomic")
	}
	if profile != "" {
		args = append(args, "-covermode=atomic", "-coverprofile="+profile)
	}
	args = append(args, pkgs...)
	if covDir != "" {
		args = append(args, "-args", "-test.gocoverdir="+covDir)
	}
	return dispatchCommand(ctx, goExe, args, stdout, stderr)
}

func dispatchCommand(ctx context.Context, exe string, args []string, stdout, stderr io.Writer) error {
	if err := util.RunCommandPassthrough(ctx, "", exe, nil, stdout, stderr, args...); err != nil {
		return fmt.Errorf("%s: %w", exe, err)
	}
	return nil
}

// ChildEnvironment supplies child processes the normal command environment without the gate selection or runner setting.
func ChildEnvironment() []string {
	environment := util.InheritedEnvironment(nil)
	if pwd, ok := os.LookupEnv("PWD"); ok {
		environment = append(environment, "PWD="+pwd)
	}
	return util.FilterEnvironment(environment, func(key string) bool {
		return key == "PRAETOR_NATIVE_FIXTURE_GATE" || key == "PRAETOR_GO_TEST_FACILITY_RUNNER"
	})
}

func validateCoveragePaths(profile string) error {
	base, err := filepath.Abs(os.TempDir())
	if err != nil {
		return err
	}
	if strings.Contains(base, ",") {
		return fmt.Errorf("coverage work directory contains a comma")
	}
	parent, err := filepath.Abs(filepath.Dir(profile))
	if err != nil {
		return err
	}
	if strings.Contains(parent, ",") {
		return fmt.Errorf("coverage destination directory contains a comma")
	}
	info, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("coverage destination: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("coverage destination parent %q is not a directory", parent)
	}
	return nil
}
