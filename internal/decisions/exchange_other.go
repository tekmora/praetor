// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build !linux || (!amd64 && !arm64)

package decisions

import "os"

// exchangeNames has no call to make here; the export folder is replaced with two renames.
func exchangeNames(*os.Root, string, string) error { return errNoExchange }
