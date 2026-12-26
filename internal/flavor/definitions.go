package flavor

import (
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/classify"
	"github.com/cordanaLLM/praetor/internal/util"
)

// builtinFlavorList returns every built-in flavor in detection precedence order, most specific
// first. This slice is the single source of that order.
//
// It used to be stated twice: once here as registration order, and again inside detection as a
// hardcoded list of the same eleven names. The two disagreed, and a flavor registered but left
// out of the second list fell through to map iteration order, so its precedence was whatever the
// runtime happened to produce that execution.
//
// The ordering principle is specificity. An agent harness manifest or a Helm chart says what a
// repository is for. A dependency on a machine-learning framework is likewise a positive
// statement, which is why python-ml sits high now that it requires one rather than firing on any
// Python project at all. Language build files come next, and the two Go entries are ordered
// service before library because the service detector is the stricter of the two.
func builtinFlavorList() []Flavor {
	return []Flavor{
		// Ahead of the language flavors: an image forge carries a go.mod for its CLI and a
		// pyproject.toml for its verification suite, and either would otherwise claim it.
		&OSImageFlavor{},
		&InfraK8sFlavor{},
		&PythonMLFlavor{},
		&NativeGPUSystemsFlavor{},
		&RustLibraryFlavor{},
		&RustSystemsFlavor{},
		&FrontendSvelteFlavor{},
		&TypeScriptNodeFlavor{},
		&MobileFlutterFlavor{},
		&JVMServiceFlavor{},
		&GoServiceFlavor{},
		&GoLibraryFlavor{},
		// Never auto-detects; listed last so its position does not imply precedence.
		&AgenticAutonomousFlavor{},
	}
}

// The commands that produce the templates and settings flavor apply defers
// (TemplateItem.Producer, SettingItem.Producer). Adoption writes the manifest, the lockfile,
// the agent harness, the Paperclip harness and lefthook.yml; compile-context projects CLAUDE.md
// from AGENTS.md; editors generate writes the editor settings for the editors the manifest
// selects.
const (
	producerAdopt          = "praetorctl adopt"
	producerCompileContext = "praetorctl compile-context"
	producerEditors        = "praetorctl editors generate"
)

func builtinFlavors() map[string]Flavor {
	flavors := builtinFlavorList()
	result := make(map[string]Flavor, len(flavors))
	for _, flavor := range flavors {
		result[flavor.Name()] = flavor
	}
	return result
}

// --- 1. Go Service Flavor ---

type GoServiceFlavor struct{}

func (f *GoServiceFlavor) Name() string        { return "go-service" }
func (f *GoServiceFlavor) Description() string { return "Go Microservice, Daemon, or HTTP/gRPC API" }
func (f *GoServiceFlavor) HISSProfile() string { return "framework" }

// AlsoImplements lists app-service: a Go service is the commonest application backend, and
// its profile could not reach this flavor, so a conforming Go service failed auto detection
// (#1103). There is no rust-service flavor; rust-systems implements native-gpu-systems.
func (f *GoServiceFlavor) AlsoImplements() []string { return []string{"app-service"} }

func (f *GoServiceFlavor) Detect(repoPath string) bool {
	hasMod := CheckFileExists(filepath.Join(repoPath, "go.mod"))
	hasCmd := CheckFileExists(filepath.Join(repoPath, "cmd"))
	hasDocker := CheckFileExists(filepath.Join(repoPath, "Dockerfile")) || CheckFileExists(filepath.Join(repoPath, "docker"))
	return hasMod && (hasCmd || hasDocker)
}

// GosecTemplate returns the pinned gosec configuration template item.
func GosecTemplate() TemplateItem {
	return TemplateItem{
		Path:        ".gosec.json",
		Description: "Go security analyzer configuration",
		Source:      "go/.gosec.json.tmpl",
		Validator:   validJSONObject,
	}
}

func (f *GoServiceFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{Path: ".golangci.yml", Description: "Unified Go linter configuration", Source: "go/.golangci.yml.tmpl", Validator: validYAMLMapping},
		GosecTemplate(),
		{Path: ".github/workflows/ci.yml", Description: "Continuous integration matrix", Source: "go/ci-go.yml.tmpl", Validator: validWorkflow, Prior: priorGoCIDigests},
		{
			Path:        ".github/workflows/security.yml",
			Description: "Automated vulnerability scan",
			Source:      "go/security-go.yml.tmpl",
			Validator:   validWorkflow,
			Resolve:     securityWorkflowFacts,
			Variants:    securityWorkflowVariants(),
			Prior:       priorGoSecurityDigests,
		},
		// Multi-stage: a golang builder compiles the binary a distroless runtime copies, so
		// `docker build .` works from source. The single-stage body this replaced copied a
		// prebuilt binary that nothing had put in the build context (BUG-581).
		{Path: "Dockerfile", Description: "Distroless container definition", Source: "go/Dockerfile.distroless.tmpl", Validator: validDockerfile},
	}
}

func (f *GoServiceFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "Lefthook Git Hooks", Path: "lefthook.yml", Description: "Pre-commit and pre-push gating", Producer: producerAdopt, Validator: validYAMLMapping},
		{Name: "VSCode Go Settings", Path: ".vscode/settings.json", Description: "Editor workspace settings", Producer: producerEditors, Validator: validJSONCObject},
		{Name: "Branch Protection Ruleset", Path: ".github/rulesets/main.json", Description: "Main branch merge restrictions", Validator: validJSONObject},
	}
}

// RequiredToolchains lists the binaries a Go service needs on PATH, each with the way to install it.
func (f *GoServiceFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "go", Purpose: "Go Compiler & Toolchain", InstallGuide: "https://golang.org/dl/"},
		{Binary: "govulncheck", Purpose: "Go vulnerability detection", InstallGuide: GovulnInstallGuide},
		{Binary: "gosec", Purpose: "Go AST security scanner", InstallGuide: GosecInstallGuide},
		{Binary: "golangci-lint", Purpose: "Go unified linter", InstallGuide: "go tool -modfile=tools/lint/go.mod golangci-lint run --allow-serial-runners"},
	}
}

// --- 2. Go Library Flavor ---

type GoLibraryFlavor struct{}

func (f *GoLibraryFlavor) Name() string             { return "go-library" }
func (f *GoLibraryFlavor) Description() string      { return "Go Core Library, SDK, or Engine" }
func (f *GoLibraryFlavor) HISSProfile() string      { return "framework" }
func (f *GoLibraryFlavor) AlsoImplements() []string { return []string{"library-client"} }

func (f *GoLibraryFlavor) Detect(repoPath string) bool {
	hasMod := CheckFileExists(filepath.Join(repoPath, "go.mod"))
	hasPkg := CheckFileExists(filepath.Join(repoPath, "pkg")) || CheckFileExists(filepath.Join(repoPath, "internal"))
	return hasMod && hasPkg
}

func (f *GoLibraryFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{Path: ".standards.yaml", Description: "Praetor standards declaration", Producer: producerAdopt, Validator: validYAMLMapping},
		{Path: ".standards.lock", Description: "SemVer lockfile", Producer: producerAdopt, Validator: validYAMLMapping},
		{Path: ".golangci.yml", Description: "Unified Go linter configuration", Source: "go/.golangci.yml.tmpl", Validator: validYAMLMapping},
		{Path: ".github/workflows/ci.yml", Description: "CI cross-platform build matrix", Source: "go/ci-go.yml.tmpl", Validator: validWorkflow, Prior: priorGoCIDigests},
	}
}

func (f *GoLibraryFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "Lefthook Git Hooks", Path: "lefthook.yml", Description: "Pre-commit and pre-push gating", Producer: producerAdopt, Validator: validYAMLMapping},
		{Name: "Branch Protection Ruleset", Path: ".github/rulesets/main.json", Description: "Main branch merge restrictions", Validator: validJSONObject},
	}
}

// RequiredToolchains lists the binaries a Go library needs on PATH, each with the way to install it.
func (f *GoLibraryFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "go", Purpose: "Go Compiler & Toolchain", InstallGuide: "https://golang.org/dl/"},
		{Binary: "govulncheck", Purpose: "Go vulnerability detection", InstallGuide: GovulnInstallGuide},
		{Binary: "gosec", Purpose: "Go AST security scanner", InstallGuide: GosecInstallGuide},
	}
}

// --- 3. Native GPU Systems Flavor ---

type NativeGPUSystemsFlavor struct{}

func (f *NativeGPUSystemsFlavor) Name() string { return "native-gpu-systems" }
func (f *NativeGPUSystemsFlavor) Description() string {
	return "C/C++/CUDA/Vulkan High-Performance Engine"
}
func (f *NativeGPUSystemsFlavor) HISSProfile() string { return "native-gpu-systems" }

func (f *NativeGPUSystemsFlavor) Detect(repoPath string) bool {
	return CheckFileExists(filepath.Join(repoPath, "meson.build")) ||
		CheckFileExists(filepath.Join(repoPath, "core", "meson.build")) ||
		CheckFileExists(filepath.Join(repoPath, "libvmaf", "meson.build")) ||
		CheckFileExists(filepath.Join(repoPath, "CMakeLists.txt"))
}

func (f *NativeGPUSystemsFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{Path: ".clang-tidy", Description: "Clang-tidy AST static analyzer config", Source: "native/.clang-tidy.tmpl", Validator: validClangTidyConfig},
		{Path: ".clang-format", Description: "C/C++ code formatting rules", Source: "native/.clang-format.tmpl", Validator: validYAMLMapping},
		{Path: ".gitleaks.toml", Description: "Secret leak detection policy", Source: "native/.gitleaks.toml.tmpl", Validator: validGitleaksConfig},
	}
}

func (f *NativeGPUSystemsFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "VSCode C/C++ Settings", Path: ".vscode/settings.json", Description: "Editor workspace config", Producer: producerEditors, Validator: validJSONCObject},
		{Name: "Branch Protection Ruleset", Path: ".github/rulesets/main.json", Description: "Main branch merge restrictions", Validator: validJSONObject},
	}
}

func (f *NativeGPUSystemsFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "clang-tidy", Purpose: "C/C++ AST analyzer", InstallGuide: "sudo apt-get install clang-tidy"},
		{Binary: "clang-format", Purpose: "C/C++ formatter", InstallGuide: "sudo apt-get install clang-format"},
		{Binary: "meson", Purpose: "Meson build system", InstallGuide: "pip install meson"},
		{Binary: "ninja", Purpose: "Ninja build backend", InstallGuide: "sudo apt-get install ninja-build"},
	}
}

// --- 4. Frontend Svelte Flavor ---

type FrontendSvelteFlavor struct{}

func (f *FrontendSvelteFlavor) Name() string { return "frontend-svelte" }
func (f *FrontendSvelteFlavor) Description() string {
	return "Svelte 5 / TypeScript Modern Web Application"
}
func (f *FrontendSvelteFlavor) HISSProfile() string { return "app-service" }

func (f *FrontendSvelteFlavor) Detect(repoPath string) bool {
	hasPackage := CheckFileExists(filepath.Join(repoPath, "package.json"))
	hasSvelte := CheckFileExists(filepath.Join(repoPath, "svelte.config.js")) ||
		CheckFileExists(filepath.Join(repoPath, "src", "routes")) ||
		CheckFileExists(filepath.Join(repoPath, "vite.config.ts"))
	return hasPackage && hasSvelte
}

func (f *FrontendSvelteFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{Path: "playwright.config.ts", Description: "E2E testing configuration", Source: "svelte/playwright.config.ts.tmpl", Validator: carriesCode},
		// Order engine-fr-rule-checks-20261027: WCAG 2.2 AA accessibility and input-latency responsiveness gates.
		{Path: UIA11ySpecPath, Description: "WCAG 2.2 AA accessibility gate over configured UI routes", Source: UIA11ySpecTemplate, Resolve: resolveUISpecContext, Validator: validUIA11ySpec},
		{Path: UIResponsivenessSpecPath, Description: "Input-to-next-frame responsiveness gate over configured UI routes", Source: UIResponsivenessSpecTemplate, Resolve: resolveUISpecContext, Validator: validUIResponsivenessSpec},
		eslintTemplate("ECMAScript & Svelte linter"),
	}
}

func (f *FrontendSvelteFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "VSCode Svelte Settings", Path: ".vscode/settings.json", Description: "Editor workspace config", Producer: producerEditors, Validator: validJSONCObject},
		{Name: "Branch Protection Ruleset", Path: ".github/rulesets/main.json", Description: "Main branch merge restrictions", Validator: validJSONObject},
	}
}

func (f *FrontendSvelteFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "pnpm", Purpose: "Fast, disk space efficient package manager", InstallGuide: "npm install -g pnpm"},
		{Binary: "node", Purpose: "Node.js JavaScript runtime", InstallGuide: "https://nodejs.org/"},
	}
}

// --- 5. Python ML Flavor ---

type PythonMLFlavor struct{}

func (f *PythonMLFlavor) Name() string        { return "python-ml" }
func (f *PythonMLFlavor) Description() string { return "Python / PyTorch / OpenVINO ML Pipeline" }
func (f *PythonMLFlavor) HISSProfile() string { return "app-service" }

// Detect requires evidence that this is a machine-learning pipeline, not merely that Python is
// present. The previous predicate fired on any pyproject.toml or requirements.txt, so every
// Python repository in the fleet was reported as a PyTorch/OpenVINO pipeline and was then audited
// against ML tooling it had no reason to install. Measured on an adopter's Linux kernel
// build forge and an adopter's OS image forge that is majority Go.
//
// A Python project with no ML dependency now matches nothing here, which is the honest answer:
// no Python library or Python service flavor exists yet, and reporting one that does exist but
// does not fit is worse than reporting none.
func (f *PythonMLFlavor) Detect(repoPath string) bool {
	for _, name := range []string{"pyproject.toml", "requirements.txt"} {
		if declaresMLDependency(filepath.Join(repoPath, name)) {
			return true
		}
	}
	return false
}

// mlDependencyMarkers name the frameworks that make a Python project an ML pipeline. They are
// matched as substrings of the lower-cased dependency declaration, which deliberately accepts
// the family around each name -- torch also matches pytorch-lightning and torchvision, which are
// the same signal -- at the cost of a false positive on any unrelated package whose name happens
// to contain one. No package in common use does.
var mlDependencyMarkers = []string{
	"torch", "tensorflow", "openvino", "scikit-learn", "sklearn",
	"transformers", "onnx", "keras", "lightgbm", "xgboost", "jax",
}

// maxDependencyFileBytes bounds the dependency read (HISS-02).
const maxDependencyFileBytes = 256 * 1024

// declaresMLDependency reports whether a dependency file names a machine-learning framework.
// An unreadable or absent file is not evidence, so it reports false rather than guessing.
func declaresMLDependency(path string) bool {
	// ReadFileNoFollow is reused rather than reimplemented: it already refuses symlinks and
	// non-regular files, which matters here because this reads a path inside a repository the
	// engine does not own. The scan is then bounded independently of the file's size.
	data, err := util.ReadFileNoFollow(path)
	if err != nil {
		return false
	}
	if len(data) > maxDependencyFileBytes {
		data = data[:maxDependencyFileBytes]
	}
	lowered := strings.ToLower(string(data))
	for i := 0; i < len(mlDependencyMarkers) && i < maxMLMarkers; i++ {
		if strings.Contains(lowered, mlDependencyMarkers[i]) {
			return true
		}
	}
	return false
}

// maxMLMarkers bounds the marker scan (HISS-02).
const maxMLMarkers = 32

// RequiredTemplates lists ruff.toml, which ruff's own configuration names satisfy (ruffSearch).
func (f *PythonMLFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{Path: ruffConfigFile, Description: "Fast Python linter and formatter config", Source: "python/ruff.toml.tmpl",
			Validator: assignsRuffKey, Search: ruffSearch(), Prior: priorRuffDigests, Resolve: ruffFacts, Notes: ruffNotes},
	}
}

func (f *PythonMLFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "VSCode Python Settings", Path: ".vscode/settings.json", Description: "Python interpreter and test runner", Producer: producerEditors, Validator: validJSONCObject},
	}
}

func (f *PythonMLFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "uv", Purpose: "Extremely fast Python package installer and resolver", InstallGuide: "curl -LsSf https://astral.sh/uv/install.sh | sh"},
		{Binary: "ruff", Purpose: "Fast Python linter and code formatter", InstallGuide: "pip install ruff"},
	}
}

// --- OS Image Forge Flavor ---

type OSImageFlavor struct{}

func (f *OSImageFlavor) Name() string { return "os-image" }
func (f *OSImageFlavor) Description() string {
	return "OS & Boot Artifact Forge: Packer, mkosi, UKI and kernel pipelines"
}
func (f *OSImageFlavor) HISSProfile() string { return "os-image" }

// Detect matches an image forge by what it builds: a Packer template, an mkosi definition or
// Kconfig fragments, exactly the os-image rule of the classification table, which it reads
// rather than restates (classify.HasMarkerOf). The markers are deliberately not go.mod or
// pyproject.toml: such a repository usually has both, for the CLI that drives the build and
// the suite that verifies the result, and being classified by them describes the tooling
// rather than the product.
func (f *OSImageFlavor) Detect(repoPath string) bool {
	return classify.HasMarkerOf(repoPath, f.HISSProfile())
}

// yamllintScaffoldName is the yamllint configuration os-image scaffolds when a repository has
// none (templates/osimage/.yamllint.yml.tmpl).
const yamllintScaffoldName = ".yamllint.yml"

// yamllintConfigNames returns every project configuration name yamllint looks for, in its
// order: it reads the first that is a file and ignores the rest (find_project_config_filepath
// in yamllint's cli.py, checked on 1.38.0 with all three present). The audit accepts each name
// and flavor apply writes none beside one, both from this list. A fresh slice per call, so no
// caller can edit the order another sees.
func yamllintConfigNames() []string {
	return []string{".yamllint", ".yamllint.yaml", yamllintScaffoldName}
}

func (f *OSImageFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{
			Path:        yamllintScaffoldName,
			Description: "YAML lint policy for image and workflow definitions",
			Source:      "osimage/.yamllint.yml.tmpl",
			Search:      &ConfigSearch{Tool: "yamllint", Names: yamllintConfigNames()},
			Validator:   validYAMLMapping,
		},
	}
}

func (f *OSImageFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "Lefthook Git Hooks", Path: "lefthook.yml", Description: "Pre-commit and pre-push gating", Producer: producerAdopt, Validator: validYAMLMapping},
		{Name: "Branch Protection Ruleset", Path: ".github/rulesets/main.json", Description: "Main branch merge restrictions", Validator: validJSONObject},
	}
}

// RequiredToolchains asks for packer only where a Packer template tree is: a kernel forge or an
// mkosi image builds without it (#615). The marker is the os-image rule's own, which
// TestOSImageToolchainMarkersAreForgeMarkers checks against internal/classify.
func (f *OSImageFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "packer", Purpose: "Image template build engine", InstallGuide: "https://developer.hashicorp.com/packer/install", Markers: []string{"packer/*.pkr.hcl"}},
		{Binary: "shellcheck", Purpose: "Shell provisioner static analysis", InstallGuide: "https://github.com/koalaman/shellcheck#installing"},
		{Binary: "yamllint", Purpose: "YAML definition lint", InstallGuide: "pip install yamllint"},
	}
}

// --- 6. Infra K8s Flavor ---

type InfraK8sFlavor struct{}

func (f *InfraK8sFlavor) Name() string        { return "infra-k8s" }
func (f *InfraK8sFlavor) Description() string { return "Kubernetes, GitOps, and Helm Infrastructure" }
func (f *InfraK8sFlavor) HISSProfile() string { return "container-image" }

func (f *InfraK8sFlavor) Detect(repoPath string) bool {
	return CheckFileExists(filepath.Join(repoPath, "Chart.yaml")) ||
		CheckFileExists(filepath.Join(repoPath, "kustomization.yaml")) ||
		CheckFileExists(filepath.Join(repoPath, "helmfile.yaml"))
}

// RequiredTemplates is empty: the infra-k8s verdict rests on its settings. The session
// ledger under .workingdir/ is a template of no flavor, because it is git-ignored and a
// fresh clone or linked worktree never carries it; `state audit` owns it.
func (f *InfraK8sFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{}
}

func (f *InfraK8sFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "Branch Protection Ruleset", Path: ".github/rulesets/main.json", Description: "Main branch merge restrictions", Validator: validJSONObject},
	}
}

func (f *InfraK8sFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "kubectl", Purpose: "Kubernetes CLI", InstallGuide: "https://kubernetes.io/docs/tasks/tools/"},
		{Binary: "helm", Purpose: "Kubernetes package manager", InstallGuide: "https://helm.sh/docs/intro/install/"},
	}
}

// --- 7. Agentic Autonomous Flavor ---

type AgenticAutonomousFlavor struct{}

func (f *AgenticAutonomousFlavor) Name() string { return "agentic-autonomous" }
func (f *AgenticAutonomousFlavor) Description() string {
	return "Paperclip / Antigravity Agent Runtime Harness"
}
func (f *AgenticAutonomousFlavor) HISSProfile() string { return "framework" }

// Detect never matches. This flavor has to be selected explicitly.
//
// It had two markers and adoption writes both of them. A bare .agents directory is scaffolded
// into every governed repository, and so is .paperclip/harness.json, so every adopted repository
// looked like an agent runtime harness. That was masked only because this flavor sat last in a
// hardcoded precedence list that disagreed with the registry; ordering the two consistently
// exposed it immediately, and an adopter's OS image forge audited as an agent
// runtime at 100%.
//
// A flavor whose only evidence is produced by the governance tool itself cannot be detected from
// that evidence. Reporting so is the honest contract: `--flavor=agentic-autonomous` still works,
// and the repository is left unmatched rather than confidently misdescribed.
func (f *AgenticAutonomousFlavor) Detect(_ string) bool {
	return false
}

func (f *AgenticAutonomousFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{Path: ".paperclip/harness.json", Description: "Agent runtime operating contract and invariants", Producer: producerAdopt, Validator: validJSONObject},
		{Path: "AGENTS.md", Description: "Canonical agent operating harness", Producer: producerAdopt, Validator: validMarkdownDocument},
		{Path: "CLAUDE.md", Description: "Compiled Claude instructions", Producer: producerCompileContext, Validator: validMarkdownDocument},
	}
}

func (f *AgenticAutonomousFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "Lefthook Git Hooks", Path: "lefthook.yml", Description: "Anti-evasion and verification hooks", Producer: producerAdopt, Validator: validYAMLMapping},
	}
}

func (f *AgenticAutonomousFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "praetorctl", Purpose: "Universal Fleet Governance CLI", InstallGuide: "make build && cp bin/praetorctl ~/.local/bin/"},
		{Binary: "git", Purpose: "Distributed version control system", InstallGuide: "sudo apt-get install git"},
	}
}

// rustLibraryFlavorName is the flavor's public identifier, held in one place so a rename is a
// one-line change (#67).
const rustLibraryFlavorName = "rust-library"

// rustSystemsFlavorName is the identifier of the flavor the library one is built on.
const rustSystemsFlavorName = "rust-systems"

// --- Rust Library Flavor ---

// RustLibraryFlavor implements library-client for Cargo workspaces of library crates. A Cargo
// repository reaches it by declaring library-client: classification by markers maps Cargo.toml to
// native-gpu-systems, whose repositories keep rust-systems, so no existing adopter changes flavor.
type RustLibraryFlavor struct{}

func (f *RustLibraryFlavor) Name() string        { return rustLibraryFlavorName }
func (f *RustLibraryFlavor) Description() string { return "Rust Library Crates and Workspaces" }
func (f *RustLibraryFlavor) HISSProfile() string { return "library-client" }

func (f *RustLibraryFlavor) Detect(repoPath string) bool {
	return rustLibraryOnly(repoPath)
}

func (f *RustLibraryFlavor) RequiredTemplates() []TemplateItem {
	return rustLibraryTemplates()
}

func (f *RustLibraryFlavor) RequiredSettings() []SettingItem {
	return rustLibrarySettings()
}

func (f *RustLibraryFlavor) RequiredToolchains() []ToolchainItem {
	return rustLibraryToolchains()
}

// --- Rust Systems Flavor ---

type RustSystemsFlavor struct{}

func (f *RustSystemsFlavor) Name() string        { return rustSystemsFlavorName }
func (f *RustSystemsFlavor) Description() string { return "Rust CLI, Systems Engine, or Daemon" }
func (f *RustSystemsFlavor) HISSProfile() string { return "native-gpu-systems" }

func (f *RustSystemsFlavor) Detect(repoPath string) bool {
	return CheckFileExists(filepath.Join(repoPath, "Cargo.toml"))
}

func (f *RustSystemsFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{
			Path:        "rustfmt.toml",
			Description: "Rust formatting and style guidelines",
			Source:      "rust/rustfmt.toml.tmpl",
			Validator:   assignsTOMLKey,
			// The edition is the one every crate of the workspace is on, so rustfmt run directly
			// agrees with cargo fmt (#567).
			Resolve:  rustfmtFacts,
			Variants: rustfmtVariants(),
			Prior:    priorRustfmtDigests,
		},
		{Path: "clippy.toml", Description: "Rust AST and idiomatic static linting configuration", Source: "rust/clippy.toml.tmpl", Validator: assignsTOMLKey},
		{
			Path: ".github/workflows/ci.yml", Description: "Continuous integration cargo build, test, and clippy",
			Source: "rust/ci-rust.yml.tmpl", Validator: validWorkflow, Prior: priorRustCIDigests,
			Sibling: SiblingTexts{Flavor: rustLibraryFlavorName, Prior: priorRustLibraryCIDigests},
		},
	}
}

func (f *RustSystemsFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "Lefthook Git Hooks", Path: "lefthook.yml", Description: "Pre-commit clippy and rustfmt enforcement", Producer: producerAdopt, Validator: validRustLefthook},
		{Name: "VSCode Rust Settings", Path: ".vscode/settings.json", Description: "Rust-analyzer and clippy editor configuration", Producer: producerEditors, Validator: validJSONCObject},
		{Name: "Branch Protection Ruleset", Path: ".github/rulesets/main.json", Description: "Main branch merge restrictions", Validator: validJSONObject},
	}
}

func (f *RustSystemsFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "cargo", Purpose: "Rust package manager & compiler frontend", InstallGuide: "https://rustup.rs/"},
		{Binary: "rustc", Purpose: "Rust compiler", InstallGuide: "https://rustup.rs/"},
		{Binary: "cargo-clippy", Purpose: "Rust compiler linting harness", InstallGuide: "rustup component add clippy"},
		{Binary: "cargo-audit", Purpose: "Rust security vulnerability scanner", InstallGuide: "cargo install cargo-audit"},
	}
}

// --- 9. TypeScript Node Flavor ---

type TypeScriptNodeFlavor struct{}

func (f *TypeScriptNodeFlavor) Name() string { return "typescript-node" }
func (f *TypeScriptNodeFlavor) Description() string {
	return "Node.js / TypeScript Backend API, CLI, or Service"
}
func (f *TypeScriptNodeFlavor) HISSProfile() string { return "app-service" }

func (f *TypeScriptNodeFlavor) Detect(repoPath string) bool {
	hasPackage := CheckFileExists(filepath.Join(repoPath, "package.json"))
	hasSvelte := CheckFileExists(filepath.Join(repoPath, "svelte.config.js")) ||
		CheckFileExists(filepath.Join(repoPath, "src", "routes"))
	return hasPackage && !hasSvelte
}

func (f *TypeScriptNodeFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{
			Path:        "tsconfig.json",
			Description: "TypeScript compiler options and strict type checking",
			Source:      "node/tsconfig.json.tmpl",
			AltPaths:    []string{"tsconfig.base.json", "jsconfig.json"},
			// Not validJSONObject: tsc reads tsconfig.json as JSON with comments and trailing
			// commas, and `tsc --init` writes one full of comments.
			Validator: carriesCode,
		},
		eslintTemplate("TypeScript / Node.js static analysis rules"),
		{
			Path:        ".github/workflows/ci.yml",
			Description: "Node.js CI test and build matrix",
			Source:      "node/ci-node.yml.tmpl",
			// The body installs from the committed lockfile with the manager packageManager names
			// or the lockfile implies, and runs the test script; without both that job fails on
			// every run.
			Resolve:   nodeCIRequirement,
			Variants:  nodeCIVariants(),
			Validator: validWorkflow,
			Prior:     priorNodeCIDigests,
		},
	}
}

func (f *TypeScriptNodeFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "VSCode TypeScript Settings", Path: ".vscode/settings.json", Description: "TypeScript language server and formatter configuration", Producer: producerEditors, Validator: validJSONCObject},
		{Name: "Branch Protection Ruleset", Path: ".github/rulesets/main.json", Description: "Main branch merge restrictions", Validator: validJSONObject},
	}
}

func (f *TypeScriptNodeFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "node", Purpose: "Node.js JavaScript runtime", InstallGuide: "https://nodejs.org/"},
		{
			Binary:       "npm",
			Purpose:      "Node package manager",
			InstallGuide: "https://nodejs.org/",
			AltBinaries:  []string{"pnpm", "yarn", "bun"},
		},
		{
			Binary:       "tsc",
			Purpose:      "TypeScript compiler",
			InstallGuide: "npm install -g typescript",
			ProjectLocal: true,
		},
	}
}

// --- 10. JVM Service Flavor ---

type JVMServiceFlavor struct{}

func (f *JVMServiceFlavor) Name() string        { return "jvm-service" }
func (f *JVMServiceFlavor) Description() string { return "Java / Kotlin Maven or Gradle Microservice" }
func (f *JVMServiceFlavor) HISSProfile() string { return "app-service" }

func (f *JVMServiceFlavor) Detect(repoPath string) bool {
	return CheckFileExists(filepath.Join(repoPath, "pom.xml")) ||
		CheckFileExists(filepath.Join(repoPath, "build.gradle")) ||
		CheckFileExists(filepath.Join(repoPath, "build.gradle.kts")) ||
		CheckFileExists(filepath.Join(repoPath, "mvnw")) ||
		CheckFileExists(filepath.Join(repoPath, "gradlew"))
}

func (f *JVMServiceFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{Path: "checkstyle.xml", Description: "JVM code style and static analysis rules", Source: "jvm/checkstyle.xml.tmpl", Validator: validXMLDocument},
		{Path: ".github/workflows/ci.yml", Description: "Java / Kotlin build, test, and verification matrix", Source: "jvm/ci-jvm.yml.tmpl", Validator: validWorkflow, Prior: priorJVMCIDigests},
	}
}

func (f *JVMServiceFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "VSCode Java Settings", Path: ".vscode/settings.json", Description: "Java language server and build tool config", Producer: producerEditors, Validator: validJSONCObject},
		{Name: "Branch Protection Ruleset", Path: ".github/rulesets/main.json", Description: "Main branch merge restrictions", Validator: validJSONObject},
	}
}

func (f *JVMServiceFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "java", Purpose: "Java Virtual Machine & Development Kit", InstallGuide: "https://adoptium.net/"},
		{Binary: "mvn", Purpose: "Apache Maven build tool", InstallGuide: "sudo apt-get install maven"},
	}
}

// --- 11. Mobile Flutter Flavor ---

type MobileFlutterFlavor struct{}

func (f *MobileFlutterFlavor) Name() string { return "mobile-flutter" }
func (f *MobileFlutterFlavor) Description() string {
	return "Flutter / Dart Multiplatform Mobile and Desktop Application"
}
func (f *MobileFlutterFlavor) HISSProfile() string { return "app-service" }

func (f *MobileFlutterFlavor) Detect(repoPath string) bool {
	return CheckFileExists(filepath.Join(repoPath, "pubspec.yaml"))
}

func (f *MobileFlutterFlavor) RequiredTemplates() []TemplateItem {
	return []TemplateItem{
		{
			Path:        "analysis_options.yaml",
			Description: "Dart and Flutter analyzer linter configuration",
			Source:      "flutter/analysis_options.yaml.tmpl",
			// The body includes a lint package's rule set only where pubspec.yaml declares that
			// package; flutter analyze fails on an include pub cannot resolve.
			Resolve:   dartAnalysisFacts,
			Variants:  dartAnalysisVariants(),
			Validator: validYAMLMapping,
		},
		{Path: ".github/workflows/ci.yml", Description: "Flutter test and build validation matrix", Source: "flutter/ci-flutter.yml.tmpl", Validator: validWorkflow, Prior: priorFlutterCIDigests},
	}
}

func (f *MobileFlutterFlavor) RequiredSettings() []SettingItem {
	return []SettingItem{
		{Name: "VSCode Dart Settings", Path: ".vscode/settings.json", Description: "Dart and Flutter editor workspace configuration", Producer: producerEditors, Validator: validJSONCObject},
		{Name: "Branch Protection Ruleset", Path: ".github/rulesets/main.json", Description: "Main branch merge restrictions", Validator: validJSONObject},
	}
}

func (f *MobileFlutterFlavor) RequiredToolchains() []ToolchainItem {
	return []ToolchainItem{
		{Binary: "flutter", Purpose: "Flutter SDK & build tool", InstallGuide: "https://docs.flutter.dev/get-started/install"},
		{Binary: "dart", Purpose: "Dart language SDK", InstallGuide: "https://dart.dev/get-dart"},
	}
}
