// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package decisions

import "syscall"

// sysRenameat2 is __NR_renameat2 of linux/arm64.
const sysRenameat2 = syscall.SYS_RENAMEAT2
