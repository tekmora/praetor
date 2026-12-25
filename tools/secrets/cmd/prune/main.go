// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Command prune removes one reviewed HISS-12 allowance from a complete checkout.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cordanaLLM/praetor/internal/secretscan"
	"github.com/cordanaLLM/praetor/internal/util"
)

// main reports prune failures on stderr and exits 2 unless help was requested.
func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

// run validates a single fingerprint and reason, then reports the removal after recording succeeds.
func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("prune", flag.ContinueOnError)
	dir := fs.String("path", ".", "Repository root")
	reason := fs.String("reason", "", "Reason to report with the removal")
	var key string
	fs.Func("prune", "One HISS-12 fingerprint named in the recording refusal", func(value string) error {
		if key != "" || strings.TrimSpace(value) == "" {
			return errors.New("provide exactly one nonempty fingerprint")
		}
		key = value
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return err
	}
	if key == "" || strings.TrimSpace(*reason) == "" || fs.NArg() != 0 {
		return errors.New("usage: prune [--path=.] --prune=<fingerprint> --reason=<why>")
	}
	ctx, cancel := context.WithTimeout(context.Background(), secretscan.ScanTimeout)
	defer cancel()
	scanner, err := secretscan.ResolveScanner(ctx)
	if err != nil {
		return err
	}
	_, err = secretscan.RecordBaseline(ctx, secretscan.RecordOptions{
		Options: secretscan.Options{Dir: *dir, Run: util.RunCommand, Scanner: []string{scanner}}, Reason: *reason, Prune: key,
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "pruned HISS-12 %q for reason %q\n", key, *reason)
	return err
}
