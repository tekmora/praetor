// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/toolpins"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/templates"
)

const (
	govulnModule        = "golang.org/x/vuln"
	govulnToolPackage   = govulnModule + "/cmd/govulncheck"
	gosecModule         = "github.com/securego/gosec/v2"
	gosecToolPackage    = gosecModule + "/cmd/gosec"
	gitleaksModule      = "github.com/zricethezav/gitleaks/v8"
	gitleaksToolPackage = gitleaksModule
)

// GosecInstallGuide and GovulnInstallGuide are the one install command each for a missing
// scanner (flavor tool lists, the gate's security stage, `security govuln`). Each runs in any
// folder, outside a checkout with a tools module too, and installs the version toolpins holds.
// The pinned gosec's own go.mod names a golang.org/x/tools at or above toolpins.XToolsFloor, so
// no tools module has to raise it; an older gosec, or @latest of one, may build an x/tools that
// cannot read current export data. TestScannerInstallHints_Positive_RunInAnEmptyFolder runs both
// commands and reads the versions back.
const (
	GosecInstallGuide  = "go install " + gosecToolPackage + "@" + toolpins.GosecVersion
	GovulnInstallGuide = "go install " + govulnToolPackage + "@" + toolpins.GovulnVersion
)

// ScannerInstallGuide uses the tools module only when it declares the selected scanner.
func ScannerInstallGuide(repoPath, binary, fallback string) string {
	module, pkg := ScannerTool(binary)
	data, err := util.ReadConfinedLimited(repoPath, gomanifest.ToolModuleFile, maxSettingBytes)
	if err != nil || module == "" {
		return fallback
	}
	// A tool directive without the requirement selects no version.
	if !slices.ContainsFunc(gomanifest.ParseManifest(data).Requires, func(req gomanifest.Requirement) bool { return req.Path == module }) {
		return fallback
	}
	toolsDir := filepath.Join(repoPath, filepath.Dir(gomanifest.ToolModuleFile))
	return scannerInstallCommand(toolsDir, pkg, runtime.GOOS)
}

// ScannerTool returns the module that selects the version of a Go scanner and the package that is the scanner, both empty
// for a name that is neither.
func ScannerTool(binary string) (module, pkg string) {
	switch binary {
	case "govulncheck":
		return govulnModule, govulnToolPackage
	case "gosec":
		return gosecModule, gosecToolPackage
	}
	return "", ""
}

// scannerInstallCommand renders restore advice for the selected platform's shells.
func scannerInstallCommand(toolsDir, pkg, goos string) string {
	if goos == "windows" {
		powershell := fmt.Sprintf("PowerShell: $env:GOWORK='off'; go -C '%s' install %s",
			strings.ReplaceAll(toolsDir, "'", "''"), pkg)
		if strings.ContainsAny(toolsDir, "%!") {
			return powershell + "\nThe checkout path contains % or !, which cmd.exe expands; only the PowerShell form is given."
		}
		return fmt.Sprintf("Command Prompt: set \"GOWORK=off\" && go -C \"%s\" install %s\n%s",
			toolsDir, pkg, powershell)
	}
	return fmt.Sprintf("GOWORK=off go -C %s install %s", util.QuotePOSIXShellArg(toolsDir), pkg)
}

// securityWorkflowFacts selects the install form for the Security Scan workflow. A tools
// module that declares all scanners remains the adopter's version source; every other repository
// gets the template's pinned throwaway module, including the common case with no tools module.
func securityWorkflowFacts(ctx context.Context, repoPath string) (templates.Context, string) {
	facts := templates.Context{}
	if err := ctx.Err(); err != nil {
		return facts, fmt.Sprintf("cannot inspect %s: %v", gomanifest.ToolModuleFile, err)
	}
	data, err := util.ReadConfinedLimited(repoPath, gomanifest.ToolModuleFile, maxSettingBytes)
	if err == nil {
		facts.GoSecurity.DeclaredScanners = declaresSecurityScanners(data)
	}
	return facts, ""
}

// securityWorkflowVariants lists the two scanner installs the Security Scan body branches between (securityWorkflowFacts).
func securityWorkflowVariants() []templates.Context {
	return []templates.Context{{}, {GoSecurity: templates.GoSecurityContext{DeclaredScanners: true}}}
}

// declaresSecurityScanners reports whether the go.mod in data declares all three scanners as tools.
func declaresSecurityScanners(data []byte) bool {
	return gomanifest.DeclaresTool(data, govulnModule, govulnToolPackage) &&
		gomanifest.DeclaresTool(data, gosecModule, gosecToolPackage) &&
		gomanifest.DeclaresTool(data, gitleaksModule, gitleaksToolPackage)
}
