// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/supplychain"
)

// reuseGateScript is the run: script of the hosted gate's lint step, run by bash with
// REUSE_IMAGE naming supplychain.ReuseImageRef. praetor's own Compliance workflow runs the same
// text (TestComplianceRunsTheEmittedReuseGate).
//
// The pull is a command of its own, tried three times, so a registry that does not answer fails
// the step with a line saying the check did not run (#1128); nothing skips it. The container gets
// no network, no capability, no variable of the job, no Docker socket and the checkout read-only,
// so a pull request from a fork gets files read and nothing else. It runs as the owner of the
// checkout: git refuses a checkout of another user, and reuse then reads every file, the ones git
// ignores too, without saying so, which is why git is asked first. Its answer has to be true: in a
// bare repository git ends with 0 and answers false.
const reuseGateScript = `for attempt in 1 2 3; do
  docker pull --quiet "$REUSE_IMAGE" && break
  if [ "$attempt" -eq 3 ]; then
    echo "::error title=REUSE image not pulled::docker pull failed" \
      "3 times for $REUSE_IMAGE, so the licence check did not run."
    exit 1
  fi
  sleep "$((attempt * 10))"
done
sandbox=(--rm --pull never --network none --cap-drop all
  --security-opt no-new-privileges --user "$(id -u):$(id -g)"
  --volume "$GITHUB_WORKSPACE:/data:ro")
# Where git sees no work tree, reuse reads ignored files too and says
# nothing, so git is asked first. A bare repository answers false.
inside=$(docker run "${sandbox[@]}" --entrypoint git "$REUSE_IMAGE" \
  rev-parse --is-inside-work-tree)
if [ "$inside" != true ]; then
  echo "::error title=No work tree to check::git answered '$inside'" \
    "for the checkout, so the licence check did not run."
  exit 1
fi
docker run "${sandbox[@]}" "$REUSE_IMAGE" lint
`

// reuseLintStep renders the lint step of the hosted gate: reuseGateScript over the one image the
// engine pins. The version above the image names what the digest holds; no other line of an
// adopter's repository names a version of the tool.
func reuseLintStep() string {
	return "      - name: reuse lint" + ghworkflow.HostedGateStepIf + "\n" +
		"        shell: bash\n" +
		"        env:\n" +
		"          # reuse " + supplychain.ReuseImageVersion + "\n" +
		"          # yamllint disable-line rule:line-length\n" +
		"          REUSE_IMAGE: " + supplychain.ReuseImageRef() + "\n" +
		"        run: |\n" +
		ghworkflow.IndentRunScript(reuseGateScript)
}
