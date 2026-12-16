// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"context"
	"errors"
	"os"
)

// MissingCancellation injects a component walk's compound failure at a context check.
type MissingCancellation struct{ context.Context }

func (c MissingCancellation) Err() error {
	if err := c.Context.Err(); err != nil {
		return errors.Join(os.ErrNotExist, err)
	}
	return nil
}
