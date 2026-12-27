// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/cordanaLLM/praetor/internal/config"
)

// recordForge writes the forge kind $1 into the git configuration of the workspace and runs the step behind it. It is a
// setting of that one repository, not a variable: every process of the step would inherit a variable, and a test that
// makes a repository without an origin remote would read the kind there too. Nor is it an origin remote, whose readers
// take an owner and a name from the address.
const recordForge = `git config ` + config.WorkspaceForgeKey + ` "$1" || {
    echo 'executor: git cannot record the forge kind of the checkout' >&2
    exit 1
}
shift
exec "$@"`

// checkoutForge is the forge kind the origin remote of the checkout names, or "" when it names none: the workspace then has
// none either, and what needs one refuses there with config.ErrForgeUndeclared as it does here. A declared repository.forge
// is not read, since the manifest goes along with the snapshot and wins there.
func checkoutForge(ctx context.Context) (config.Forge, error) {
	ctx, cancel := context.WithTimeout(ctx, snapshotTimeout)
	defer cancel()
	forge, err := config.OriginForge(ctx, ".")
	switch {
	case err == nil:
		return forge, nil
	case errors.Is(err, config.ErrForgeUndeclared):
		return "", nil // the error names the host, which stays here
	case ctx.Err() != nil:
		return "", fmt.Errorf("read the forge kind of the checkout: %w", ctx.Err())
	}
	// What git says names files and settings of the user, so it is left out.
	return "", errors.New("read the forge kind of the checkout: git gives no answer about its origin remote")
}

// forgeWords puts recordForge in front of the words of a step. Nothing but a kind of config.Forges goes along.
func forgeWords(forge config.Forge, step []string) []string {
	if !slices.Contains(config.Forges(), forge) {
		return step
	}
	return append([]string{"sh", "-c", recordForge, "praetor-admit-forge", string(forge)}, step...)
}
