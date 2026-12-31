// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"fmt"
)

// lightExecutor names the lane of light commits in the lease folder. It counts for itself, so a light commit holds no builder slot, and no
// inventory may use the name. Its leases lie beside those of the builders, whatever XDG_RUNTIME_DIR and TMPDIR a caller has.
const lightExecutor = "local-light"

// LightLimits is the memory of a light step, whatever a caller asks for a builder.
func LightLimits() Limits {
	return Limits{MemoryHigh: "3G", MemoryMax: "4G", MemorySwapMax: "1G"}
}

// CheckLightLimit validates the number of light steps at a time; 0 closes the lane.
func CheckLightLimit(limit int) error {
	if limit < 0 || limit > maxExecutorLeaseFiles {
		return fmt.Errorf("the number of light commits must be 0 to %d", maxExecutorLeaseFiles)
	}
	return nil
}

// WaitLight waits for host headroom, by the same readings as a builder, and for one of limit places in the lane of light commits. The places
// go to whoever asks first when one is free. On success the caller owns release until its step ends.
func (w Waiter) WaitLight(ctx context.Context, label string, limit int) (Verdict, func() error, error) {
	if err := CheckLocalPlatform(); err != nil {
		return Verdict{}, nil, err
	}
	if err := CheckLocalBuilderLimit(limit); err != nil {
		return Verdict{}, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, w.MaxWait)
	defer cancel()
	var release func() error
	verdict, err := w.wait(ctx, label, func(waitCtx context.Context) (Verdict, error) {
		verdict, err := w.readHost(waitCtx)
		if err != nil || !verdict.Admit {
			return verdict, err
		}
		count, drop, err := AdmitExecutorLease(waitCtx, lightExecutor, limit)
		if err != nil || drop == nil {
			return Verdict{Reason: fmt.Sprintf("admit: light commits %d of %d busy", count, limit)}, err
		}
		release = drop
		return verdict, nil
	})
	if err != nil && release != nil {
		return Verdict{}, nil, errors.Join(err, release())
	}
	return verdict, release, err
}
