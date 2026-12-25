// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/facilitytest"
)

// The files the shards and the harness leave in the result directory.
const (
	eventsPrefix   = "events-shard-"
	eventsSuffix   = ".json"
	profilePrefix  = "coverage-shard-"
	profileSuffix  = ".out"
	harnessProfile = "coverage-harness.out"
	// maxResultFiles bounds the entries of the result directory, maxExamples the tests one
	// finding names.
	maxResultFiles = 4 * maxShards
	maxExamples    = 10
)

// check fails unless the shards in dir ran every listed test once, then merges their coverage
// profiles with the harness profile into profile.
func check(stdout io.Writer, listed []testID, dir, profile string) error {
	shards, err := resultShards(dir)
	if err != nil {
		return err
	}
	ran := map[testID][]string{}
	profiles := []string{filepath.Join(dir, harnessProfile)}
	for i := 0; i < len(shards) && i < maxResultFiles; i++ {
		if err := addResults(dir, eventsPrefix+shards[i]+eventsSuffix, ran); err != nil {
			return err
		}
		profiles = append(profiles, filepath.Join(dir, profilePrefix+shards[i]+profileSuffix))
	}
	if err := judge(listed, ran); err != nil {
		return err
	}
	if err := facilitytest.MergeProfiles(profile, profiles); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%d listed tests, each ran once in %d shards; merged %d coverage profiles\n",
		len(listed), len(shards), len(profiles))
	return err
}

// resultShards returns the shard numbers, as written, of the event files in dir.
func resultShards(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("shard results: %w", err)
	}
	if len(entries) > maxResultFiles {
		return nil, fmt.Errorf("shard results: %s holds more than %d entries", dir, maxResultFiles)
	}
	var shards []string
	for i := 0; i < len(entries) && i < maxResultFiles; i++ {
		rest, events := strings.CutPrefix(entries[i].Name(), eventsPrefix)
		shard, complete := strings.CutSuffix(rest, eventsSuffix)
		if events && complete {
			shards = append(shards, shard)
		}
	}
	return shards, nil
}

// addResults records the result of each top-level test in the stream name of dir: pass, fail or
// skip. A subtest reports under its test and is not counted.
func addResults(dir, name string, ran map[testID][]string) (err error) {
	stream, err := os.OpenInRoot(dir, name)
	if err != nil {
		return fmt.Errorf("shard results: %w", err)
	}
	defer func() { err = errors.Join(err, stream.Close()) }()
	err = decodeEvents(stream, func(e event) {
		done := e.Action == "pass" || e.Action == "fail" || e.Action == "skip"
		if done && e.Test != "" && !strings.Contains(e.Test, "/") {
			id := testID{e.Package, e.Test}
			ran[id] = append(ran[id], e.Action)
		}
	})
	if err != nil {
		return fmt.Errorf("shard results %s: %w", name, err)
	}
	return nil
}

// judge fails unless each listed test has exactly one result, pass or skip, and no test outside
// the list has one.
func judge(listed []testID, ran map[testID][]string) error {
	var missing, repeated, failed, unlisted []testID
	known := make(map[testID]bool, len(listed))
	for i := 0; i < len(listed); i++ {
		known[listed[i]] = true
		switch results := ran[listed[i]]; {
		case len(results) == 0:
			missing = append(missing, listed[i])
		case len(results) > 1:
			repeated = append(repeated, listed[i])
		case results[0] == "fail":
			failed = append(failed, listed[i])
		}
	}
	for id := range ran {
		if !known[id] {
			unlisted = append(unlisted, id)
		}
	}
	slices.SortFunc(unlisted, compareTests)
	return errors.Join(
		finding("ran in no shard", missing),
		finding("ran more than once", repeated),
		finding("failed", failed),
		finding("ran that go test -list does not name", unlisted),
	)
}

// finding names the first tests of one failure, or is nil when there is none.
func finding(what string, tests []testID) error {
	if len(tests) == 0 {
		return nil
	}
	shown := make([]string, 0, maxExamples)
	for i := 0; i < len(tests) && i < maxExamples; i++ {
		shown = append(shown, tests[i].pkg+" "+tests[i].name)
	}
	return fmt.Errorf("%d tests %s, such as: %s", len(tests), what, strings.Join(shown, "; "))
}
