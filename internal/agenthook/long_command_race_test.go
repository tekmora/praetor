// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build race

package agenthook

import "time"

// shellLongCommandLimit bounds TestShellReaderLongCommandBound. The race detector multiplies the reader's run time, measured at
// about fifteen times, so the limit is wider under it. A walk that rescans the words of a command takes minutes there.
const shellLongCommandLimit = time.Minute
