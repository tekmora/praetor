// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Command testshard splits the tests of the packages that outgrew one CI runner over shard jobs
// and proves that every one of those tests ran once (.github/workflows/ci.yml, Makefile targets
// test-shard and test-shard-check):
//
//	go run ./tools/testshard plan [-race] -shard=I -shards=N PACKAGE...
//	go run ./tools/testshard check [-race] -dir=DIR -profile=FILE PACKAGE...
//
// plan prints the go test -run pattern of shard I of N. The names are the tests, fuzz tests and
// examples go test -list reports for the packages at that moment, sorted over all packages and
// dealt out one by one: each name is in exactly one shard, and a name that two packages share
// runs for both in that shard. No list of names is written by hand. Each PACKAGE names one
// package.
//
// check reads the go test -json stream each shard left in DIR (events-shard-I.json) and fails
// unless every listed test of every package passed or skipped in exactly one of them. It then
// merges the shard coverage profiles (coverage-shard-I.out) with the profile of all other
// packages (coverage-harness.out) into FILE.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

const (
	commandPlan  = "plan"
	commandCheck = "check"
	// runTimeout bounds one command; go test -list builds the test binaries first (HISS-02).
	runTimeout = 15 * time.Minute
	// maxShards bounds the shard count.
	maxShards = 64
)

// options is one parsed command line.
type options struct {
	command       string
	race          bool
	shard, shards int
	dir, profile  string
	packages      []string
}

// main runs one testshard command and exits with its status.
func main() {
	os.Exit(exitStatus(os.Args[1:]))
}

// exitStatus runs one command in the working directory and reports its failure.
func exitStatus(args []string) int {
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	if err := run(ctx, ".", args, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "testshard:", err)
		return 1
	}
	return 0
}

// run lists the tests of the named packages in dir, then plans one shard or checks all.
func run(ctx context.Context, dir string, args []string, stdout, stderr io.Writer) error {
	opts, err := parseOptions(args, stderr)
	if err != nil {
		return err
	}
	listed, err := listTests(ctx, dir, opts.race, opts.packages)
	if err != nil {
		return err
	}
	if opts.command == commandCheck {
		return check(stdout, listed, opts.dir, opts.profile)
	}
	pattern, err := runPattern(shardNames(listed, opts.shard, opts.shards))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, pattern)
	return err
}

// parseOptions reads the command, its flags and the packages.
func parseOptions(args []string, stderr io.Writer) (options, error) {
	var opts options
	if len(args) == 0 || (args[0] != commandPlan && args[0] != commandCheck) {
		return opts, errors.New("usage: testshard plan|check [flags] PACKAGE [PACKAGE]")
	}
	opts.command = args[0]
	flags := flag.NewFlagSet(opts.command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.BoolVar(&opts.race, "race", false, "list the tests of the race build")
	if opts.command == commandPlan {
		flags.IntVar(&opts.shard, "shard", 0, "shard to print, 1 to -shards")
		flags.IntVar(&opts.shards, "shards", 0, "number of shards")
	} else {
		flags.StringVar(&opts.dir, "dir", "", "directory holding the results of every shard")
		flags.StringVar(&opts.profile, "profile", "", "merged coverage profile to write")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return opts, err
	}
	opts.packages = flags.Args()
	return opts, opts.validate()
}

// validate refuses a command line that could select less than it names.
func (o options) validate() error {
	switch {
	case len(o.packages) == 0:
		return errors.New("no package named")
	case o.command == commandPlan && (o.shards > maxShards || o.shard < 1 || o.shard > o.shards):
		return fmt.Errorf("shard %d of %d: want 1 <= shard <= shards <= %d", o.shard, o.shards, maxShards)
	case o.command == commandCheck && (o.dir == "" || o.profile == ""):
		return errors.New("check needs -dir and -profile")
	}
	return nil
}
