// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// named lists names as tests of pkg.
func named(pkg string, names ...string) []testID {
	listed := make([]testID, 0, len(names))
	for _, name := range names {
		listed = append(listed, testID{pkg, name})
	}
	return listed
}

// requireOneShardEach fails unless every name of listed is selected by the pattern of exactly one
// of the shards, and no pattern selects anything else.
func requireOneShardEach(t *testing.T, listed []testID, shards int) {
	t.Helper()
	hits := map[string]int{}
	for shard := 1; shard <= shards; shard++ {
		own := shardNames(listed, shard, shards)
		text, err := runPattern(own)
		if err != nil {
			t.Fatal(err)
		}
		pattern := regexp.MustCompile(text)
		for _, id := range listed {
			if pattern.MatchString(id.name) != slices.Contains(own, id.name) {
				t.Fatalf("shard %d of %d: pattern %q and its names %v disagree on %s", shard, shards, text, own, id.name)
			}
		}
		for _, name := range own {
			hits[name]++
		}
	}
	for _, id := range listed {
		if hits[id.name] != 1 {
			t.Fatalf("%d shards: %s is in %d shards, want 1", shards, id.name, hits[id.name])
		}
	}
}

// Positive: many names, fuzz tests and examples among them, are each in exactly one shard.
// Negative: a name that is a prefix of another does not select it, so the anchored pattern keeps
// them apart. Boundary: no name, one name, fewer names than shards, one shard, and a name two
// packages share.
func TestShardNamesPartitionEveryName(t *testing.T) {
	var many []string
	for i := range 257 {
		many = append(many, fmt.Sprintf("TestCase%d", i))
	}
	for _, tc := range []struct {
		name   string
		listed []testID
	}{
		{"boundary empty", nil},
		{"boundary one", named("m/a", "TestOnly")},
		{"positive many", named("m/a", many...)},
		{"negative prefixes", named("m/a", "Test", "TestA", "TestAB", "TestABC", "TestA_B", "TestAB2")},
		{"positive fuzz and example", named("m/a", "TestParse", "FuzzParse", "Example", "Example_parse", "ExampleParse_two")},
		{"boundary shared name", append(named("m/a", "TestShared", "TestA"), named("m/b", "TestShared", "TestB")...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for shards := 1; shards <= 5; shards++ {
				requireOneShardEach(t, tc.listed, shards)
			}
		})
	}
	if pattern, err := runPattern(shardNames(nil, 1, 4)); err != nil || pattern != "^$" {
		t.Fatalf("pattern of no name = %q, %v; want one that selects nothing", pattern, err)
	}
}

// Boundary: a pattern over the argument bound is refused with the way out, one under it is not.
func TestRunPatternBoundsTheArgument(t *testing.T) {
	name := "Test" + strings.Repeat("x", 1020)
	if _, err := runPattern([]string{name}); err != nil {
		t.Fatalf("one long name: %v", err)
	}
	if _, err := runPattern(slices.Repeat([]string{name}, 121)); err == nil || !strings.Contains(err.Error(), "raise the number of shards") {
		t.Fatalf("pattern over the bound: %v", err)
	}
}

// listEvents is the go test -json -list output of pkg printing lines.
func listEvents(pkg string, lines ...string) string {
	var b strings.Builder
	for _, line := range lines {
		fmt.Fprintf(&b, "{\"Action\":\"output\",\"Package\":%q,\"Output\":%q}\n", pkg, line+"\n")
	}
	return b.String()
}

// Positive: tests, fuzz tests and examples are listed, sorted. Negative: a benchmark, the closing
// ok line and a printed message are not names. Boundary: a package that lists nothing and a
// cut-off event are refused.
func TestListedTests(t *testing.T) {
	stream := "go: downloading x\n" + listEvents("m/a", "TestZ", "BenchmarkA", "Testing the fixture", "ok  \tm/a\t0.1s") +
		listEvents("m/b", "FuzzA", "Example_b")
	listed, err := listedTests([]byte(stream), 2)
	want := []testID{{"m/b", "Example_b"}, {"m/b", "FuzzA"}, {"m/a", "TestZ"}}
	if err != nil || !slices.Equal(listed, want) {
		t.Fatalf("listedTests = %v, %v; want %v", listed, err, want)
	}
	if _, err := listedTests([]byte(listEvents("m/a", "TestZ")), 2); err == nil {
		t.Error("a package without a listed test was accepted")
	}
	if _, err := listedTests([]byte(listEvents("m/a", "TestZ")+`{"Action":"out`), 1); err == nil {
		t.Error("a cut-off stream was accepted")
	}
}

// Positive: every listed test passed or skipped once. Negative: one in no shard, one in two, a
// failed one and one the list does not name are each reported. Boundary: the same name in two
// packages counts per package.
func TestJudge(t *testing.T) {
	listed := append(named("m/a", "TestA", "TestShared"), named("m/b", "TestShared")...)
	for _, tc := range []struct {
		name string
		edit func(map[testID][]string)
		want string
	}{
		{"positive", func(map[testID][]string) {}, ""},
		{"negative missing", func(r map[testID][]string) { delete(r, testID{"m/a", "TestA"}) }, "1 tests ran in no shard, such as: m/a TestA"},
		{"negative twice", func(r map[testID][]string) { r[testID{"m/a", "TestA"}] = []string{"pass", "pass"} }, "ran more than once"},
		{"negative failed", func(r map[testID][]string) { r[testID{"m/a", "TestA"}] = []string{"fail"} }, "1 tests failed"},
		{"negative unlisted", func(r map[testID][]string) { r[testID{"m/c", "TestNew"}] = []string{"pass"} }, "does not name, such as: m/c TestNew"},
		{"boundary one package of a shared name", func(r map[testID][]string) { delete(r, testID{"m/b", "TestShared"}) }, "ran in no shard, such as: m/b TestShared"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ran := map[testID][]string{{"m/a", "TestA"}: {"skip"}, {"m/a", "TestShared"}: {"pass"}, {"m/b", "TestShared"}: {"pass"}}
			tc.edit(ran)
			err := judge(listed, ran)
			if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("judge = %v, want %q", err, tc.want)
			}
		})
	}
}

// Negative: a command line that could select less than it names is refused. Boundary: the last
// shard of the largest count is accepted.
func TestParseOptions(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"run", "./a"},
		{"plan", "-shard=1", "-shards=2"},
		{"plan", "-shard=0", "-shards=2", "./a"},
		{"plan", "-shard=3", "-shards=2", "./a"},
		{"plan", "-shard=1", "-shards=65", "./a"},
		{"plan", "-dir=x", "./a"},
		{"check", "-dir=x", "./a"},
		{"check", "-profile=x", "./a"},
	} {
		if opts, err := parseOptions(args, io.Discard); err == nil {
			t.Errorf("parseOptions(%q) = %+v, want a refusal", args, opts)
		}
	}
	opts, err := parseOptions([]string{"plan", "-race", "-shard=64", "-shards=64", "./a", "./b"}, io.Discard)
	if err != nil || !opts.race || opts.shard != 64 || !slices.Equal(opts.packages, []string{"./a", "./b"}) {
		t.Fatalf("parseOptions = %+v, %v", opts, err)
	}
}
