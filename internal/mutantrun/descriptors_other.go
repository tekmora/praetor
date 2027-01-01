// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build !linux

package mutantrun

// closeDescriptorsOnExec has nothing to do here: the box needs Linux, and the start check refuses every other system.
func closeDescriptorsOnExec() error { return nil }
