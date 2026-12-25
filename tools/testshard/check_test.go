// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const shardCount = 3

// shardFixture is a module with the two sharded packages a and b and one other package c.
var shardFixture = map[string]string{
	"go.mod":      "module fixture\n\ngo 1.26\n",
	"a/a.go":      "package a\n\nfunc Double(n int) int { return 2 * n }\n",
	"b/b.go":      "package b\n\nfunc Triple(n int) int { return 3 * n }\n",
	"c/c.go":      "package c\n\nfunc One() int { return 1 }\n",
	"c/c_test.go": "package c\n\nimport \"testing\"\n\nfunc TestOne(t *testing.T) { One() }\n",
	"a/a_test.go": `package a

import (
	"fmt"
	"testing"
)

func TestDouble(t *testing.T)      { t.Run("sub", func(t *testing.T) { Double(1) }) }
func TestDoubleTwice(t *testing.T) { t.Parallel() }
func TestSkipped(t *testing.T)     { t.Skip("fixture") }
func TestShared(t *testing.T)      {}
func FuzzDouble(f *testing.F)      { f.Add(1); f.Fuzz(func(t *testing.T, n int) { Double(n) }) }
func BenchmarkDouble(b *testing.B) {}
func Example_double()              { fmt.Println(Double(2)); // Output: 4
}
`,
	"b/b_test.go": "package b\n\nimport \"testing\"\n\nfunc TestTriple(t *testing.T) { Triple(1) }\nfunc TestShared(t *testing.T) {}\n",
}

// fixtureRun is the module on disk, the context its go commands run under and the directory the
// shards write their results to.
type fixtureRun struct {
	ctx          context.Context
	module, dir  string
	patternEdits func(string) string
}

// newFixtureRun writes the fixture module and prepares a hermetic Go environment for it.
func newFixtureRun(t *testing.T, files map[string]string) fixtureRun {
	t.Helper()
	module := t.TempDir()
	tree := fstest.MapFS{}
	for name, body := range files {
		tree[name] = &fstest.MapFile{Data: []byte(body)}
	}
	if err := os.CopyFS(module, tree); err != nil {
		t.Fatal(err)
	}
	// Every go command here compiles; without a deadline each would get util's 30 seconds.
	bounded, cancel := context.WithTimeout(t.Context(), runTimeout)
	t.Cleanup(cancel)
	ctx, err := util.WithCommandEnvironment(bounded, testsupport.OfflineGoEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	return fixtureRun{ctx: ctx, module: module, dir: t.TempDir(), patternEdits: func(p string) string { return p }}
}

// runShards does what the Makefile target test-shard and the harness job do: one planned go test
// -json run per shard, and one run of the other packages for their profile.
func (f fixtureRun) runShards(t *testing.T) {
	t.Helper()
	for shard := 1; shard <= shardCount; shard++ {
		var planned bytes.Buffer
		n := strconv.Itoa(shard)
		err := run(f.ctx, f.module, []string{"plan", "-shard=" + n, "-shards=" + strconv.Itoa(shardCount), "./a", "./b"}, &planned, os.Stderr)
		if err != nil {
			t.Fatal(err)
		}
		out, err := util.RunCommandBytes(f.ctx, f.module, "go", util.MaxCommandOutputBytes, "test", "-json", "-covermode=atomic",
			"-coverprofile="+filepath.Join(f.dir, "coverage-shard-"+n+".out"),
			"-run", f.patternEdits(strings.TrimSpace(planned.String())), "./a", "./b")
		if err != nil && !strings.Contains(string(out.Stdout), `"Action":"fail"`) {
			t.Fatalf("shard %d: %v\n%s%s", shard, err, out.Stdout, out.Stderr)
		}
		if err := os.WriteFile(filepath.Join(f.dir, "events-shard-"+n+".json"), out.Stdout, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := util.RunCommand(f.ctx, f.module, "go", "test", "-covermode=atomic",
		"-coverprofile="+filepath.Join(f.dir, "coverage-harness.out"), "./c"); err != nil {
		t.Fatal(err)
	}
}

// checkShards runs the check command over the results and returns its report and verdict.
func (f fixtureRun) checkShards(t *testing.T) (string, string, error) {
	t.Helper()
	var out bytes.Buffer
	merged := filepath.Join(t.TempDir(), "merged.out")
	err := run(f.ctx, f.module, []string{"check", "-dir=" + f.dir, "-profile=" + merged, "./a", "./b"}, &out, os.Stderr)
	profile, readErr := os.ReadFile(merged)
	if (err == nil) != (readErr == nil) {
		t.Fatalf("check = %v, but reading the merged profile = %v", err, readErr)
	}
	return out.String(), string(profile), err
}

// Positive: the planned shards run every listed test once, fuzz tests, examples and skips
// included, and the merged profile holds the three packages. Negative: a shard that did not
// report, and a missing harness profile, fail the check.
func TestShardsRunEveryTestOnce(t *testing.T) {
	f := newFixtureRun(t, shardFixture)
	f.runShards(t)
	report, profile, err := f.checkShards(t)
	if err != nil || !strings.HasPrefix(report, "8 listed tests, each ran once in 3 shards; merged 4 coverage profiles") {
		t.Fatalf("check = %q, %v", report, err)
	}
	for _, block := range []string{"fixture/a/a.go:", "fixture/b/b.go:", "fixture/c/c.go:"} {
		if strings.Count(profile, block) != 1 {
			t.Errorf("merged profile holds %s %d times, want once:\n%s", block, strings.Count(profile, block), profile)
		}
	}
	if err := os.Rename(filepath.Join(f.dir, "coverage-harness.out"), filepath.Join(f.dir, "gone")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.checkShards(t); err == nil || !strings.Contains(err.Error(), "coverage-harness.out") {
		t.Errorf("check without the harness profile = %v", err)
	}
	if err := os.Remove(filepath.Join(f.dir, "events-shard-2.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.checkShards(t); err == nil || !strings.Contains(err.Error(), "ran in no shard") {
		t.Errorf("check without the results of shard 2 = %v", err)
	}
}

// Negative, planted: a partition that drops one name from every shard, and a failing test in one
// shard, each fail the check.
func TestCheckRefusesPlantedShards(t *testing.T) {
	dropped := newFixtureRun(t, shardFixture)
	dropped.patternEdits = func(pattern string) string { return strings.ReplaceAll(pattern, "TestDoubleTwice", "TestNothing") }
	dropped.runShards(t)
	if _, _, err := dropped.checkShards(t); err == nil || !strings.Contains(err.Error(), "1 tests ran in no shard, such as: fixture/a TestDoubleTwice") {
		t.Errorf("check with one test in no shard = %v", err)
	}
	failing := map[string]string{}
	for name, body := range shardFixture {
		failing[name] = body
	}
	failing["b/b_test.go"] = strings.Replace(failing["b/b_test.go"], "Triple(1)", "t.Fatal(\"planted\")", 1)
	broken := newFixtureRun(t, failing)
	broken.runShards(t)
	if _, _, err := broken.checkShards(t); err == nil || !strings.Contains(err.Error(), "1 tests failed, such as: fixture/b TestTriple") {
		t.Errorf("check with a failing test = %v", err)
	}
}
