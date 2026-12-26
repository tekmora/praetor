// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"slices"

	"github.com/cordanaLLM/praetor/internal/util"
)

// commitNotVerified says of a call that nobody can tell its commit from one of a fork: no forge read was made and the engine does not list it.
const commitNotVerified = "commit not verified, needs token"

// reviewedWorkflowCommits names, for each shared workflow the engine mirrors, the commits whose file someone read on the default branch of its
// repository: the pin and the former pins. An audit without a forge token takes the checks of a call at one of them from the committed ruleset; a
// call at any other commit is a finding then. Each commit is written out: naming the pin constant would follow a raise nobody has read
// (TestPinnedWorkflowCommitsAreReviewed, which the Compliance job runs on the update bot's pull request too).
// #nosec G101 -- public commit ids of public workflows, no credential
var reviewedWorkflowCommits = map[string][]string{
	PluranoHoristesLicenceAction:       {"e429c986e0a0b9db975894f63936cb8e72fc2eed", "5a2700ef8898bc377f0f9d13d5c95abf54f0fa4c"},
	PluranoHoristesSecretScanAction:    {"c736fac69552061fb795ac49951c5284a3f5d041"},
	PluranoHoristesReleasePleaseAction: {"c9632c6f9a06ccd560ffe4e1637649bcf19221db"},
	PluranoHoristesHookCopyAction:      {"c9632c6f9a06ccd560ffe4e1637649bcf19221db"},
	PluranoHoristesWorkflowCheckAction: {"0cf1751b0a80090b6385098500fdacf377b3cdef"},
}

// reviewedWorkflowCommit reports whether the engine lists the commit pin calls its workflow at.
func reviewedWorkflowCommit(pin util.PinnedAction) bool {
	return slices.Contains(reviewedWorkflowCommits[pin.Action], pin.SHA)
}
