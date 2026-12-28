// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build race

package adopt

// matrixStride takes every thirty-first combination of the repair matrix (TestRenovateRepairMatrix): the race detector
// multiplies its run time about fifteen times, past the time limit of the test job. The stride shares no divisor with the
// sizes of the matrix, so each state, file kind and preset is still taken.
const matrixStride = 31
