// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import "strings"

// LocalCall returns the file under Dir a job's uses: calls when it calls a workflow of the repository the calling file
// stands in, written ./.github/workflows/<file> or $/.github/workflows/<file>. GitHub documents both for a call at the
// commit of the caller and recommends the second (Reuse workflows, read 2026-12-29). A call by owner and repository is
// none, whatever repository it names.
func LocalCall(uses string) (file string, local bool) {
	uses = strings.TrimSpace(uses)
	for _, root := range [...]string{"./", "$/"} {
		if file, local = strings.CutPrefix(uses, root+Dir+"/"); local {
			return file, true
		}
	}
	return "", false
}
