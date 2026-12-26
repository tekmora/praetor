// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build !unix

package workstation

import "os"

// ownedByUser is true where a file names no numeric owner. There the access rights of the folder decide.
func ownedByUser(os.FileInfo) bool { return true }
