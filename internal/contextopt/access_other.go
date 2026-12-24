//go:build !linux

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package contextopt

import "os"

// comparesAccess says whether sameAccess can tell who may use a file on this platform. The Go standard library reads neither the access
// list of macOS nor that of Windows.
const comparesAccess = false

// sameAccess proves nothing here.
func sameAccess(_, _ *os.File) (bool, error) { return false, nil }
