// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// maxEvents and maxEventBytes bound one go test -json stream (HISS-02).
	maxEvents     = 4 << 20
	maxEventBytes = 4 << 20
	// maxPatternBytes bounds the -run pattern. Linux refuses one argument over 128 KiB
	// (MAX_ARG_STRLEN), and the pattern is one argument.
	maxPatternBytes = 120 << 10
	// maxErrorBytes bounds the go output quoted when go test -list fails.
	maxErrorBytes = 8 << 10
)

// testName matches a top-level name that go test -run selects. go test -list also names
// benchmarks, which -run does not run.
var testName = regexp.MustCompile(`^(Test|Fuzz|Example)[\p{L}\p{N}_]*$`)

// testID names one top-level test of one package.
type testID struct{ pkg, name string }

// compareTests orders tests by name, then package.
func compareTests(a, b testID) int {
	return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.pkg, b.pkg))
}

// event is the part of a go test -json event (go doc test2json) this program reads.
type event struct {
	Action, Package, Test, Output string
}

// decodeEvents calls visit for every event of a go test -json stream. A line that is no JSON
// object is a message of the go command and is passed over; a cut-off event is an error.
func decodeEvents(stream io.Reader, visit func(event)) error {
	scanner := bufio.NewScanner(stream)
	scanner.Buffer(make([]byte, 64<<10), maxEventBytes)
	for line := 1; line <= maxEvents+1 && scanner.Scan(); line++ {
		if line > maxEvents {
			return fmt.Errorf("more than %d events", maxEvents)
		}
		if !bytes.HasPrefix(scanner.Bytes(), []byte("{")) {
			continue
		}
		var e event
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		visit(e)
	}
	return scanner.Err()
}

// listTests returns the tests of packages as go test -list names them in dir.
func listTests(ctx context.Context, dir string, race bool, packages []string) ([]testID, error) {
	args := []string{"test", "-json"}
	if race {
		args = append(args, "-race")
	}
	args = append(append(args, "-list", "."), packages...)
	out, err := util.RunCommandBytes(ctx, dir, "go", util.MaxCommandOutputBytes, args...)
	if err != nil {
		said := slices.Concat(out.Stdout, out.Stderr)
		return nil, fmt.Errorf("go test -list: %w\n%s", err, said[max(0, len(said)-maxErrorBytes):])
	}
	return listedTests(out.Stdout, len(packages))
}

// listedTests reads the names of a go test -json -list stream. Each of the packages must list a
// test, so that a package the stream lost cannot drop out unseen.
func listedTests(stream []byte, packages int) ([]testID, error) {
	found := map[testID]bool{}
	listing := map[string]bool{}
	err := decodeEvents(bytes.NewReader(stream), func(e event) {
		name := strings.TrimSuffix(e.Output, "\n")
		if e.Action == "output" && testName.MatchString(name) {
			found[testID{e.Package, name}] = true
			listing[e.Package] = true
		}
	})
	if err != nil {
		return nil, fmt.Errorf("go test -list: %w", err)
	}
	if len(listing) != packages {
		return nil, fmt.Errorf("go test -list named tests of %d packages, want %d", len(listing), packages)
	}
	return slices.SortedFunc(maps.Keys(found), compareTests), nil
}

// shardNames returns the names of shard (1 to shards): the distinct names of listed, sorted,
// dealt out one by one.
func shardNames(listed []testID, shard, shards int) []string {
	names := make([]string, 0, len(listed))
	for i := 0; i < len(listed); i++ {
		names = append(names, listed[i].name)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	mine := make([]string, 0, len(names)/shards+1)
	for i := shard - 1; i < len(names); i += shards {
		mine = append(mine, names[i])
	}
	return mine
}

// runPattern is the -run pattern that selects exactly names; no name selects no test.
func runPattern(names []string) (string, error) {
	if len(names) == 0 {
		return "^$", nil
	}
	quoted := make([]string, len(names))
	for i := 0; i < len(names); i++ {
		quoted[i] = regexp.QuoteMeta(names[i])
	}
	pattern := "^(" + strings.Join(quoted, "|") + ")$"
	if len(pattern) > maxPatternBytes {
		return "", fmt.Errorf("the -run pattern of %d names is %d bytes, over %d: raise the number of shards",
			len(names), len(pattern), maxPatternBytes)
	}
	return pattern, nil
}
