// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package buildid_test

import (
	"context"
	"debug/buildinfo"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Bounds on the release checkout copy (HISS-02).
const (
	maxTreeFiles     = 20000
	maxTreeFileBytes = 64 << 20
	maxBeforeHooks   = 16
	pluginManifest   = ".agents/plugins/praetor/plugin.json"
)

// releaseCheckout is a scratch repository holding the engine's tracked and unignored files.
type releaseCheckout struct {
	dir string
	env []string
}

// run runs one command in the scratch checkout and returns both output streams.
func (c releaseCheckout) run(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), binariesBuildTimeout)
	defer cancel()
	ctx, err := util.WithCommandEnvironment(ctx, c.env)
	if err != nil {
		t.Fatal(err)
	}
	result, err := util.RunCommandBytes(ctx, c.dir, name, util.MaxCommandOutputBytes, args...)
	return string(result.Stdout) + string(result.Stderr), err
}

// must is run failing the test on a command that fails.
func (c releaseCheckout) must(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := c.run(t, name, args...)
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return out
}

// copyFile copies one regular file of the engine checkout.
func copyFile(t *testing.T, source, target string) {
	t.Helper()
	info, err := os.Lstat(source)
	if os.IsNotExist(err) || (err == nil && !info.Mode().IsRegular()) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	data, err := util.ReadFileLimited(source, maxTreeFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, data, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
}

// newReleaseCheckout copies the engine checkout into a scratch repository with no commit yet.
func newReleaseCheckout(t *testing.T) releaseCheckout {
	t.Helper()
	root := moduleRoot(t)
	listing, err := util.RunCommand(t.Context(), root, "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		t.Skipf("the engine checkout cannot be listed by git: %v", err)
	}
	files := strings.Split(strings.TrimSuffix(listing, "\x00"), "\x00")
	if len(files) > maxTreeFiles {
		t.Fatalf("the checkout holds %d files, more than %d", len(files), maxTreeFiles)
	}
	checkout := releaseCheckout{dir: t.TempDir(), env: append(append(testsupport.HermeticGitEnv(t), testsupport.GoCacheEnv()...), "GOFLAGS=-p=1", "GOWORK=off", "CGO_ENABLED=0")}
	for i := 0; i < len(files) && i < maxTreeFiles; i++ {
		copyFile(t, filepath.Join(root, filepath.FromSlash(files[i])), filepath.Join(checkout.dir, filepath.FromSlash(files[i])))
	}
	checkout.must(t, "git", "init", "-q", "-b", "main")
	return checkout
}

// commit records the copy as the release commit and tags it.
func (c releaseCheckout) commit(t *testing.T, tag string) {
	t.Helper()
	c.must(t, "git", "add", "-A")
	c.must(t, "git", "-c", "user.name=release-test", "-c", "user.email=release@example.invalid", "commit", "-q", "-m", "release")
	c.must(t, "git", "tag", tag)
}

// runBeforeHooks runs .goreleaser.yaml's before hooks as GoReleaser does for version, with or
// without its --snapshot, and returns the first failure.
func (c releaseCheckout) runBeforeHooks(t *testing.T, version string, snapshot bool) (string, error) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(c.dir, ".goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Before struct {
			Hooks []string `yaml:"hooks"`
		} `yaml:"before"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	hooks := config.Before.Hooks
	if len(hooks) == 0 || len(hooks) > maxBeforeHooks {
		t.Fatalf(".goreleaser.yaml before.hooks = %d entries", len(hooks))
	}
	template := strings.NewReplacer("{{.Version}}", version, "{{.IsSnapshot}}", strconv.FormatBool(snapshot))
	for i := 0; i < len(hooks) && i < maxBeforeHooks; i++ {
		fields := strings.Fields(template.Replace(hooks[i]))
		if out, err := c.run(t, fields[0], fields[1:]...); err != nil {
			return out, err
		}
	}
	return "", nil
}

// pluginRelease is the release the copy's development manifest line leads to. On a release commit the
// manifest holds a release or a candidate such as 0.1.0-rc.1, so the copy gets its development line back.
func pluginRelease(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(pluginManifest))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	release, prerelease, _ := strings.Cut(manifest.Version, "-")
	if prerelease != "dev" {
		line := strings.Replace(string(data), `"`+manifest.Version+`"`, `"`+release+`-dev"`, 1)
		if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return release
}

// requireGo skips where the release hooks cannot run.
func requireGo(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the release runs on Linux")
	}
	for _, tool := range []string{"go", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is required: %v", tool, err)
		}
	}
}

// Positive (#2252): the release commit prepared as docs/guides/releasing.md says survives every
// before hook unchanged, and the binary built after them carries a clean VCS stamp.
func TestReleaseBeforeHooks_Positive_BuildFromAnUnchangedCheckout(t *testing.T) {
	requireGo(t)
	checkout := newReleaseCheckout(t)
	version := pluginRelease(t, checkout.dir)
	checkout.must(t, "go", "run", "./cmd/standardsctl", "release", "plugin-version", "--version="+version)
	checkout.commit(t, "v"+version)

	if out, err := checkout.runBeforeHooks(t, version, false); err != nil {
		t.Fatalf("before hooks: %v\n%s", err, out)
	}
	if status := checkout.must(t, "git", "status", "--porcelain", "--untracked-files=all"); status != "" {
		t.Errorf("the before hooks changed the checkout:\n%s", status)
	}
	binary := filepath.Join(t.TempDir(), "praetorctl")
	checkout.must(t, "go", "build", "-ldflags=-s -w -X main.version="+version, "-o", binary, "./cmd/standardsctl")
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	modified := ""
	for _, setting := range info.Settings {
		if setting.Key == "vcs.modified" {
			modified = setting.Value
		}
	}
	if modified != "false" || strings.Contains(info.Main.Version, "+dirty") {
		t.Errorf("binary stamped %q, vcs.modified=%q; want a clean stamp", info.Main.Version, modified)
	}
}

// Negative and Boundary (#2252): a release commit that still holds the development manifest is
// refused by a hook that writes nothing, also under a tag that ends like a snapshot, while a
// snapshot of it passes.
func TestReleaseBeforeHooks_NegativeBoundary_DevelopmentManifest(t *testing.T) {
	requireGo(t)
	checkout := newReleaseCheckout(t)
	version := pluginRelease(t, checkout.dir)
	checkout.commit(t, "v"+version)
	for label, tc := range map[string]struct {
		version           string
		snapshot, refused bool
	}{
		"release": {version, false, true}, "release tagged like a snapshot": {version + "-snapshot", false, true},
		"snapshot": {version + "-snapshot", true, false},
	} {
		out, err := checkout.runBeforeHooks(t, tc.version, tc.snapshot)
		if refused := err != nil; refused != tc.refused {
			t.Errorf("%s: refused = %v, want %v\n%s", label, refused, tc.refused, out)
		}
		if status := checkout.must(t, "git", "status", "--porcelain", "--untracked-files=all"); status != "" {
			t.Errorf("%s: the before hooks changed the checkout:\n%s", label, status)
		}
	}
}
