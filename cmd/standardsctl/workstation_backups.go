package main

import (
	"context"
	"errors"
	"flag"

	"github.com/cordanaLLM/praetor/internal/workstation"
)

// runWorkstationBackups lists the backup folders beside the installed binaries and removes nothing
// unless --remove is given. The install manifest names the folder and the backup in use, so without
// a readable one the command fails.
func runWorkstationBackups(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("workstation backups", flag.ContinueOnError)
	manifestFlag := fs.String("manifest", "", "Install manifest path (default: the per-user configuration directory)")
	remove := fs.Bool("remove", false, "Remove the folders listed without a reason to keep them")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("workstation backups accepts no positional arguments")
	}
	path, err := refreshManifestPath(*manifestFlag)
	if err != nil {
		return err
	}
	act := workstation.ListBackups
	if *remove {
		act = workstation.PruneBackups
	}
	report, err := act(ctx, path)
	if report.BinDir == "" {
		return err
	}
	return errors.Join(err, printJSON(report))
}
