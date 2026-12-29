package needs

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

func TestPythonAnalyzerManifestSyntaxForms(t *testing.T) {
	tempDir := t.TempDir()
	pyproject := "[project]\nname = \"svc\"\n" +
		"dependencies = [\"fastapi>=0.111\", \"pydantic>=2\"]\n\n" +
		"[project.optional-dependencies]\ndev = [\"httpx~=0.27\"]\n\n" +
		"[tool.poetry.dependencies]\npython = \"^3.12\"\nredis = \"^5.0\"\n\n" +
		"[tool.poetry.dev-dependencies]\nclick = \"^8.0\"\n"
	writeFixture(t, tempDir, "pyproject.toml", pyproject)

	repoNeeds, err := acmeRegistry(t).AnalyzePolyglot(context.Background(), tempDir)
	if err != nil {
		t.Fatalf("python analysis failed: %v", err)
	}

	found := make(map[string]CapabilityStatus, len(repoNeeds.Dependencies))
	for _, dep := range repoNeeds.Dependencies {
		found[dep.Package] = dep.Status
	}
	for _, want := range []string{"fastapi", "pydantic", "httpx", "redis", "click"} {
		if _, ok := found[want]; !ok {
			t.Errorf("expected %q to be discovered, got %v", want, found)
		}
	}
	if _, ok := found["python"]; ok {
		t.Error("the poetry python constraint must not be reported as a dependency")
	}
	if repoNeeds.Readiness.Score != 100.0 {
		t.Errorf("expected every catalogued dependency to be covered, got %.1f", repoNeeds.Readiness.Score)
	}
}

func TestPythonReqLineDecorations3D(t *testing.T) {
	deps := make(map[string]string)
	// Positive: a fully decorated PEP 508 specifier.
	parsePythonReqLine(`requests[security]>=2.31 ; python_version<"3.12"  # pinned`, deps)
	// Boundary: a bare, capitalised name with no version at all.
	parsePythonReqLine("Click", deps)
	// Boundary: a direct reference names its distribution and pins no version.
	parsePythonReqLine("Pkg @ https://example.com/pkg-1.0.whl", deps)
	// Negative: an empty specifier and an option line contribute nothing.
	parsePythonReqLine("", deps)
	parsePythonReqLine("-r base.in", deps)

	if deps["requests"] != "2.31" {
		t.Errorf("expected extras and markers to be stripped, got %v", deps)
	}
	if _, ok := deps["click"]; !ok {
		t.Errorf("expected a bare, case-folded requirement, got %v", deps)
	}
	if version, ok := deps["pkg"]; !ok || version != "" {
		t.Errorf("expected a direct reference to record its name only, got %v", deps)
	}
	if len(deps) != 3 {
		t.Errorf("expected exactly 3 requirements, got %v", deps)
	}
}

func TestPythonAnalyzerSetupPyOnly(t *testing.T) {
	tempDir := t.TempDir()
	setupPy := "from setuptools import setup\n\nsetup(\n    name=\"svc\",\n" +
		"    install_requires=[\n        \"fastapi>=0.111\",\n        \"unknown-ml-lib==1.0.0\",\n    ],\n)\n"
	writeFixture(t, tempDir, "setup.py", setupPy)

	repoNeeds, err := acmeRegistry(t).AnalyzePolyglot(context.Background(), tempDir)
	if err != nil {
		t.Fatalf("python analysis failed: %v", err)
	}
	if len(repoNeeds.Dependencies) != 2 {
		t.Fatalf("expected 2 setup.py dependencies, got %+v", repoNeeds.Dependencies)
	}
	if repoNeeds.Readiness.Score != 50.0 {
		t.Errorf("expected 50%% readiness (1 covered, 1 gap), got %.1f", repoNeeds.Readiness.Score)
	}
}

func TestRustAnalyzerTableForms(t *testing.T) {
	tempDir := t.TempDir()
	cargo := "[package]\nname = \"svc\"\n\n" +
		"[workspace.dependencies]\nserde = \"1.0\"\n\n" +
		"[dependencies]\ntokio = { version = \"1.38\", features = [\"full\"] }\n\n" +
		"[dependencies.axum]\nversion = \"0.7\"\n\n" +
		"[dev-dependencies]\nclap = \"4.5\"\n"
	writeFixture(t, tempDir, "Cargo.toml", cargo)

	repoNeeds, err := NewRustAnalyzer().Analyze(context.Background(), tempDir, acmeTargets()["rust"])
	if err != nil {
		t.Fatalf("rust analysis failed: %v", err)
	}

	versions := make(map[string]string, len(repoNeeds.Dependencies))
	for _, dep := range repoNeeds.Dependencies {
		versions[dep.Package] = dep.Version
	}
	for _, want := range []string{"serde", "tokio", "axum", "clap"} {
		if _, ok := versions[want]; !ok {
			t.Errorf("expected crate %q to be discovered, got %v", want, versions)
		}
	}
	if versions["tokio"] != "1.38" {
		t.Errorf("expected the inline table version to be extracted, got %q", versions["tokio"])
	}
	if versions["axum"] != "0.7" {
		t.Errorf("expected the sub-table version to be extracted, got %q", versions["axum"])
	}
}

func TestRustAnalyzerNegativeMissingManifest(t *testing.T) {
	if _, err := parseCargoToml("/nonexistent/Cargo.toml"); err == nil {
		t.Fatal("expected an error for a missing Cargo.toml")
	}
}

func TestRustAnalyzerRejectsMalformedTOMLWithFileContext(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "Cargo.toml", "[package]\nname = \"svc\"\nname = \"duplicate\"\n")
	if _, err := NewRustAnalyzer().Analyze(context.Background(), root, acmeTargets()["rust"]); err == nil || !strings.Contains(err.Error(), "Cargo.toml") {
		t.Fatalf("malformed Cargo.toml error = %v, want file context", err)
	}
}

func TestPythonAnalyzerRejectsMalformedTOMLWithFileContext(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "pyproject.toml", "[project]\ndependencies = [\"fastapi\"\n")
	if _, err := NewPythonAnalyzer().Analyze(context.Background(), root, acmeTargets()["python"]); err == nil || !strings.Contains(err.Error(), "pyproject.toml") {
		t.Fatalf("malformed pyproject.toml error = %v, want file context", err)
	}
}

func TestNativeAnalyzerCMakeIsCaseInsensitive(t *testing.T) {
	tempDir := t.TempDir()
	cmake := "cmake_minimum_required(VERSION 3.28)\nproject(accel)\n" +
		"find_package(CUDA REQUIRED)\nfind_package(Vulkan REQUIRED)\nfind_package(CustomDsp)\n"
	writeFixture(t, tempDir, "CMakeLists.txt", cmake)

	repoNeeds, err := acmeRegistry(t).AnalyzePolyglot(context.Background(), tempDir)
	if err != nil {
		t.Fatalf("native analysis failed: %v", err)
	}

	status := make(map[string]CapabilityStatus, len(repoNeeds.Dependencies))
	for _, dep := range repoNeeds.Dependencies {
		status[dep.Package] = dep.Status
	}
	if status["CUDA"] != StatusCovered {
		t.Errorf("expected find_package(CUDA) to be covered, got %q", status["CUDA"])
	}
	if status["Vulkan"] != StatusCovered {
		t.Errorf("expected find_package(Vulkan) to be covered, got %q", status["Vulkan"])
	}
	if status["CustomDsp"] != StatusGap {
		t.Errorf("expected an unknown package to stay a gap, got %q", status["CustomDsp"])
	}
}

func TestNativeAnalyzerDeduplicatesAcrossManifests(t *testing.T) {
	tempDir := t.TempDir()
	writeFixture(t, tempDir, "meson.build", "dep_cuda = dependency('cuda')\n")
	writeFixture(t, tempDir, "CMakeLists.txt", "find_package(CUDA REQUIRED)\n")

	repoNeeds, err := NewNativeAnalyzer().Analyze(context.Background(), tempDir, acmeTargets()["native"])
	if err != nil {
		t.Fatalf("native analysis failed: %v", err)
	}
	if len(repoNeeds.Dependencies) != 1 {
		t.Fatalf("expected cuda to be counted once across both manifests, got %+v", repoNeeds.Dependencies)
	}
}

func TestPythonAnalyzer_FIFO(t *testing.T) {
	tempDir := t.TempDir()
	testsupport.MakeFIFO(t, filepath.Join(tempDir, "requirements.txt"))
	err := testsupport.RunWithin(t, 10*time.Second, func() error {
		_, analyzeErr := NewPythonAnalyzer().Analyze(context.Background(), tempDir, acmeTargets()["python"])
		return analyzeErr
	})
	if err == nil {
		t.Fatal("expected an error reading a FIFO manifest, got nil")
	}
}

func TestNodeAnalyzer_FIFO(t *testing.T) {
	tempDir := t.TempDir()
	testsupport.MakeFIFO(t, filepath.Join(tempDir, "package.json"))
	err := testsupport.RunWithin(t, 10*time.Second, func() error {
		_, analyzeErr := NewNodeAnalyzer().Analyze(context.Background(), tempDir, acmeTargets()["typescript"])
		return analyzeErr
	})
	if err == nil {
		t.Fatal("expected an error reading a FIFO manifest, got nil")
	}
}

// readCatalogFixture reads a package.json that names a pnpm catalog, beside the given lockfile text.
func readCatalogFixture(t *testing.T, lock string) (string, error) {
	t.Helper()
	tempDir := t.TempDir()
	writeFixture(t, tempDir, "package.json", `{"dependencies":{"svelte":"catalog:shared"}}`)
	if lock != "" {
		writeFixture(t, tempDir, "pnpm-lock.yaml", lock)
	}
	manifest, err := readPackageJSON(filepath.Join(tempDir, "package.json"))
	return manifest.Dependencies["svelte"], err
}

// A range that names a pnpm catalog is read from the lockfile beside package.json. Without that
// file the range stays as declared.
func TestNodeAnalyzerReadsCatalogRanges(t *testing.T) {
	const entry = "catalogs:\n  shared:\n    svelte: {specifier: 5.63.0, version: 5.63.0}\n"
	for name, tc := range map[string]struct{ lock, want string }{
		"from the lock": {lock: entry, want: "5.63.0"},
		"no lock":       {want: "catalog:shared"},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := readCatalogFixture(t, tc.lock); err != nil || got != tc.want {
				t.Fatalf("svelte = %q, err = %v; want %q", got, err, tc.want)
			}
		})
	}
}

// A lockfile that lacks the catalog entry is an error, never a guess.
func TestNodeAnalyzerRefusesAnUnknownCatalogEntry(t *testing.T) {
	const want = `no entry for svelte in catalog "shared"`
	if _, err := readCatalogFixture(t, "catalogs: {}\n"); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

// Boundary: pnpm may leave out the catalog entry of a package only peerDependencies names. The
// analyzer does not read that group, so the manifest stays readable.
func TestNodeAnalyzerSkipsPeerCatalogRanges(t *testing.T) {
	tempDir := t.TempDir()
	writeFixture(t, tempDir, "package.json", `{"dependencies":{"svelte":"5.63.0"},"peerDependencies":{"vite":"catalog:shared"}}`)
	writeFixture(t, tempDir, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
	manifest, err := readPackageJSON(filepath.Join(tempDir, "package.json"))
	if err != nil || manifest.Dependencies["svelte"] != "5.63.0" {
		t.Fatalf("manifest = %+v, err = %v; want svelte 5.63.0", manifest, err)
	}
}
