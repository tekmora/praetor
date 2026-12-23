// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package admission

import (
	"context"
	"os"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

const maxMainRecord = 8192

const mainSuffix = ".main"

// mainSidecar leaves the lease owner's PID and tick intact for nested and older clients.
func mainSidecar(name string) string {
	return strings.TrimSuffix(name, ".lock") + mainSuffix
}

// mainEnded discounts a held wrapper only on positive evidence that its command is gone.
// Missing, incomplete, unreadable and legacy records retain the reservation.
func mainEnded(ctx context.Context, root *os.Root, name string) bool {
	data, err := util.ReadLimitedIn(root, mainSidecar(name), maxMainRecord)
	if err != nil {
		return false
	}
	record, _, complete := strings.Cut(string(data), "\n")
	pidText, tickText, ok := strings.Cut(record, " ")
	pid, valid := localLeaseOwnerPID(pidText)
	if !complete || !ok || !valid {
		return false
	}
	tick, err := strconv.ParseUint(tickText, 10, 64)
	if err != nil || strconv.FormatUint(tick, 10) != tickText {
		return false
	}
	current, err := localProcessIdentity(ctx, pid)
	return processGone(err) || (err == nil && current != record)
}
