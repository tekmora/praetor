// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build !unix

package workstation

import "errors"

// makePipe creates no named pipe where a file name cannot be one.
func makePipe(string) error { return errors.ErrUnsupported }
