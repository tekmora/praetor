// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build !race

package agenthook

import "time"

// shellLongCommandLimit bounds TestShellReaderLongCommandBound. The reader takes under a second for the command; a walk that
// rescans the words of a command takes over a minute.
const shellLongCommandLimit = 2 * time.Second
