package adopt

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/buildid"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/gomanifest"
)

// toolsModuleFile is the module an adopter pins its audit engine in, the one CI runs with
// `go tool -modfile=tools/go/go.mod standardsctl`.
const toolsModuleFile = "tools/go/go.mod"

// engineToolPackage is the tool directive that makes toolsModuleFile pin the audit engine.
const engineToolPackage = gomanifest.EngineModulePath + "/cmd/standardsctl"

// reportStaleEnginePin advances an ancestor workflow pin, then warns when the tools module
// pins an audit engine other than the one running the adoption (#1054). The files this run
// refreshes are that engine's texts; an older
// pinned engine does not know them, so CI's audit refuses them ("differs from the locked Praetor
// asset") until the pin moves. The warning names the file, the pinned version, the running
// engine and the command that moves the pin with its go.sum. The tools-module warning is
// skipped without such a module or tool pin, or when either version identifies no build.
func reportStaleEnginePin(ctx context.Context, s *adoptSession) error {
	if err := reconcileWorkflowEnginePin(ctx, s); err != nil {
		return err
	}
	data, exists, err := contextopt.ObserveSnapshotIn(ctx, s.repoPath, toolsModuleFile)
	if err != nil {
		return fmt.Errorf("read %s: %w", toolsModuleFile, err)
	}
	if !exists {
		return nil
	}
	pinned, ok := pinnedEngineVersion(data)
	if !ok {
		return nil
	}
	if target, stale := staleEnginePin(pinned, s.opts.Engine); stale {
		s.report.addWarning("%s pins the audit engine %s at %s, but this adoption ran engine %s and refreshed its "+
			"files: CI's audit with the pinned engine refuses them as differing from its locked assets. Move the pin in "+
			"the same change: go get -modfile=%s %s@%s", toolsModuleFile, gomanifest.EngineModulePath, pinned,
			s.opts.Engine, toolsModuleFile, gomanifest.EngineModulePath, target)
	}
	return nil
}

// declaredPinPattern is a pin line the hook engine launcher reads: a commit id or a release tag (declared_pins in
// engineLauncherTemplate).
var declaredPinPattern = regexp.MustCompile(fmt.Sprintf(workflowPinPattern, "PRAETOR_COMMIT|PRAETOR_REF",
	`[0-9a-fA-F]{7,40}|v[0-9]+\.[0-9]+\.[0-9]+[-+._0-9A-Za-z]*`))

// usesPinPattern is a ref of the engine's action or reusable workflows, which the launcher reads as the pin where no
// line declares one (uses_pins in engineLauncherTemplate).
var usesPinPattern = regexp.MustCompile(`(?m)^[\t ]*(?:-[\t ]*)?uses:[\t ]*["']?` + engineUsesRepositoryPattern() +
	`/\.github/(?:actions/praetor-adopt|workflows/[^@\s"']*)@(?<currentDigest>[^\s"'#]+)`)

// declaredEngineBuilds returns the engine builds the repository says its checks run: the workflow pins the hook engine
// launcher reads and the tools module requirement; without either, the lock's pinned_version. A value that identifies no
// build, as a branch or a catalog lock, is left out.
func declaredEngineBuilds(ctx context.Context, s *adoptSession) ([]buildid.Identity, error) {
	declared, uses := []buildid.Identity{}, []buildid.Identity{}
	err := eachWorkflow(ctx, s, func(_ string, data []byte) error {
		declared = append(declared, engineRefs(declaredPinPattern, data)...)
		uses = append(uses, engineRefs(usesPinPattern, data)...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(declared) == 0 {
		declared = uses
	}
	data, exists, err := contextopt.ObserveSnapshotIn(ctx, s.repoPath, toolsModuleFile)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", toolsModuleFile, err)
	}
	if version, ok := pinnedEngineVersion(data); exists && ok && buildid.FromModuleVersion(version).Identified() {
		declared = append(declared, buildid.FromModuleVersion(version))
	}
	if len(declared) > 0 {
		return declared, nil
	}
	version, ok := config.ReadLockPinnedVersion(ctx, s.repoPath)
	if locked := buildid.FromLockVersion(version); ok && locked.Identified() {
		return []buildid.Identity{locked}, nil
	}
	return nil, nil
}

// engineRefs returns the builds the currentDigest captures of pattern in data name.
func engineRefs(pattern *regexp.Regexp, data []byte) []buildid.Identity {
	builds := []buildid.Identity{}
	for _, match := range pattern.FindAllSubmatch(data, contextopt.MaxSourceBytes) {
		ref := string(match[pattern.SubexpIndex("currentDigest")])
		if pattern == declaredPinPattern && !launcherReadsPin(string(match[1]), ref) {
			continue
		}
		if fullOrShortCommit.MatchString(ref) {
			ref = strings.ToLower(ref)
		}
		if build := buildid.FromLockVersion(ref); build.Identified() {
			builds = append(builds, build)
		}
	}
	return builds
}

// fullOrShortCommit is a commit id as a pin may write it.
var fullOrShortCommit = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)

// pinnedEngineVersion returns the engine version a tools module requires, when it declares the
// engine tool (engineToolPackage) and requires the engine module.
func pinnedEngineVersion(data []byte) (string, bool) {
	if !declaresEngineTool(data) {
		return "", false
	}
	for _, requirement := range gomanifest.ParseManifest(data).Requires {
		if requirement.Path == gomanifest.EngineModulePath {
			return requirement.Version, true
		}
	}
	return "", false
}

// declaresEngineTool reports whether data, a go.mod, carries a tool directive for the engine.
func declaresEngineTool(data []byte) bool {
	lines := strings.Split(string(gomanifest.TrimBOM(data)), "\n")
	inBlock := false
	for i := 0; i < len(lines) && i < maxGoModLines; i++ {
		tool, ok := gomanifest.ToolLine(lines[i], &inBlock)
		if code, _, _ := strings.Cut(tool, "//"); ok && strings.TrimSpace(code) == engineToolPackage {
			return true
		}
	}
	return false
}

// maxGoModLines bounds the lines declaresEngineTool reads (HISS-02).
const maxGoModLines = 1 << 16

// staleEnginePin returns the version the pin should move to and whether pinned, a module version
// a tools module requires, names another build than running. A release is compared as a
// release and a revision as a revision; a pin or engine that identifies no build is never stale.
func staleEnginePin(pinned string, running buildid.Identity) (string, bool) {
	pin := buildid.FromModuleVersion(pinned)
	switch {
	case running.Release != "" && pin.Release != "":
		return running.Release, pin.Release != running.Release
	case running.Revision != "" && pin.Revision != "":
		return running.Revision, pin.Revision != running.Revision
	case running.Release != "" && pin.Revision != "":
		return running.Release, true
	case running.Revision != "" && pin.Release != "":
		return running.Revision, true
	}
	return "", false
}
