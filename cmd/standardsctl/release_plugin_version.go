// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/cordanaLLM/praetor/internal/compiler"
)

// runPluginReleaseVersion stamps the release version into the shipped plugin manifest, or with
// --check, the release hook's form, only compares it. The version is explicit; no environment or
// Git discovery is used.
func runPluginReleaseVersion(args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	fs := flag.NewFlagSet("plugin-version", flag.ContinueOnError)
	version := fs.String("version", "", "GoReleaser's tag-derived release version (required)")
	root := fs.String("root", ".", "Repository containing the shipped plugin")
	check := fs.Bool("check", false, "Write nothing; fail unless the manifest already carries the release version")
	snapshot := fs.Bool("snapshot", false, "With --check: GoReleaser builds a snapshot, which any development version may lead to")
	if _, err := parseInterspersed(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *version == "" || fs.NArg() != 0 {
		return fmt.Errorf("plugin-version requires --version and accepts no positional arguments")
	}
	if *snapshot && !*check {
		return fmt.Errorf("plugin-version takes --snapshot only with --check: a snapshot is never stamped")
	}
	if *check {
		return compiler.CheckPluginReleaseVersion(ctx, *root, *version, *snapshot)
	}
	return compiler.StampPluginReleaseVersion(ctx, *root, *version)
}
