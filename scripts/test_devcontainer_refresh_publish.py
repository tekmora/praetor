#!/usr/bin/env python3
"""Hermetic regression tests for the devcontainer bundle refresh publisher (#338).

Every case builds a throwaway repository and a bare `origin` under a temporary directory and runs
scripts/devcontainer_refresh_publish.sh in it, so no forge is contacted. `gh` is a stub on PATH
that records its arguments, the token it was handed and whether it ran under `timeout`. Its
`pr list` filters the case's pull requests by --head, --base and --state as GitHub does and hands
them to jq with the script's own --jq expression. As on GitHub by default, it refuses to open a
pull request with the job token unless GH_STUB_ACTIONS_MAY_OPEN is 1. `timeout` and `git` are
shims that pass every call through, record which ran under a bound, and fail the one git command
GIT_STUB_FAIL names.

RefreshTextTests hold the whole text of each outcome. RefreshStateTests run every state the
refresh branch can be in against every way the job can be credentialed. RefreshGuardTests hold
what people put on that branch and on pull requests.
RefreshWiringTests reads .github/workflows/devcontainer-refresh.yml and pins the step that runs
the script. Without the token-less path, every scheduled run in a repository without the
PRAETOR_PR_TOKEN secret pushed the branch and then failed; a GITHUB_TOKEN fallback in the step
would hide the missing secret from the script and bring that failure back.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "devcontainer_refresh_publish.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "devcontainer-refresh.yml"
BASE_BRANCH = "main"
REFRESH_BRANCH = "chore/devcontainer-bundle-refresh"
BUNDLE_PART = ".devcontainer/praetor-source.000.b64"
REPOSITORY = "example/praetor"
SERVER = "https://forge.example.invalid"
PUSH_TOKEN = "push-token-value-0001"
PR_TOKEN = "pr-token-value-0002"
COMPARE_URL = f"{SERVER}/{REPOSITORY}/compare/{BASE_BRANCH}...{REFRESH_BRANCH}?expand=1"
REPORT = "[DRIFT WITHIN BOUNDS] 136 commits and 5.3 days behind\n"
# The PRAETOR_PR_TOKEN secret as the step hands it over. Spelled as one mapping so no call site
# reads like a credential assignment to the secret scanner (make secrets).
WITH_PR_PAT = {"PR_TOKEN": PR_TOKEN}
# The repository setting that lets GITHUB_TOKEN open pull requests, switched on.
ACTIONS_MAY_OPEN = {"GH_STUB_ACTIONS_MAY_OPEN": "1"}
SETTING_REFUSAL = "GitHub Actions is not permitted to create or approve pull requests"
NEW_PULL_URL = f"{SERVER}/{REPOSITORY}/pull/101"
# Every way the job can be credentialed, as the settings the publisher and the stub read.
CREDENTIALS = {
    "secret": WITH_PR_PAT,
    "job token, setting on": ACTIONS_MAY_OPEN,
    "job token, setting off": {},
}
# The job's commit identity, which the throwaway commits use unless a case names another one.
# Git localizes its diagnostics, and the developer's global configuration may sign commits;
# pin both so the throwaway commits behave the same on every workstation.
BASE_ENV = {
    "LC_ALL": "C",
    "LANGUAGE": "C",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Refresh Test",
    "GIT_AUTHOR_EMAIL": "refresh-test@example.invalid",
    "GIT_COMMITTER_NAME": "Refresh Test",
    "GIT_COMMITTER_EMAIL": "refresh-test@example.invalid",
}
# Someone who is not the job.
PERSON = {
    "GIT_AUTHOR_NAME": "A Person",
    "GIT_AUTHOR_EMAIL": "person@example.invalid",
    "GIT_COMMITTER_NAME": "A Person",
    "GIT_COMMITTER_EMAIL": "person@example.invalid",
}
GH_STUB = """#!/bin/sh
printf '%s\\n' "$*" >>"$GH_STUB_LOG"
printf '%s\\n' "${GH_TOKEN:-}" >>"$GH_STUB_TOKENS"
printf '%s\\n' "${UNDER_TIMEOUT:-unbounded}" >>"$GH_STUB_BOUNDS"
if [ "$2" = "${GH_STUB_FAIL:-}" ]; then
  echo "gh stub: refusing $1 $2" >&2
  exit 1
fi
previous=''
for argument in "$@"; do
  if [ "$previous" = --body-file ]; then
    cp "$argument" "$GH_STUB_BODY"
  fi
  previous=$argument
done
if [ "$2" = create ]; then
  if [ "${GH_TOKEN:-}" = "${PUSH_TOKEN:-}" ] && [ "${GH_STUB_ACTIONS_MAY_OPEN:-}" != 1 ]; then
    echo "pull request create failed: GraphQL: ${GH_STUB_REFUSAL:-@REFUSAL@} (create)" >&2
    exit 1
  fi
  echo "@NEW_PULL_URL@"
fi
if [ "$2" != list ]; then
  exit 0
fi
head='' base='' state=open query=. limit=30
while [ $# -gt 0 ]; do
  case $1 in
    --head) head=$2 ;;
    --base) base=$2 ;;
    --state) state=$2 ;;
    --jq) query=$2 ;;
    --limit) limit=$2 ;;
  esac
  shift
done
# Another writer, between the publisher's read of the branch and its push.
if [ -n "${GH_STUB_MOVE:-}" ]; then
  git -C "$GH_STUB_ORIGIN" update-ref $GH_STUB_MOVE || exit 1
fi
if [ -n "${GH_STUB_RAW_LIST:-}" ]; then
  printf '%s' "$GH_STUB_RAW_LIST"
  exit 0
fi
jq --arg head "$head" --arg base "$base" --arg state "$state" --argjson limit "$limit" '[.[] |
    select(($head == "" or .headRefName == $head) and ($base == "" or .baseRefName == $base)
    and ($state == "all" or .state == $state))] | .[:$limit]' "$GH_STUB_PULLS" | jq -r "$query"
""".replace("@REFUSAL@", SETTING_REFUSAL).replace("@NEW_PULL_URL@", NEW_PULL_URL)
TIMEOUT_SHIM = """#!/bin/sh
export UNDER_TIMEOUT=1
exec "$REAL_TIMEOUT" "$@"
"""
GIT_SHIM = """#!/bin/sh
if [ "$1" = "${GIT_STUB_FAIL:-}" ]; then
  echo "git stub: refusing $1" >&2
  exit 1
fi
case "$1" in
  ls-remote | fetch | push) printf '%s %s\\n' "$1" "${UNDER_TIMEOUT:-unbounded}" >>"$GIT_BOUNDS" ;;
esac
exec "$REAL_GIT" "$@"
"""


def git(*args: str, cwd: Path, identity: dict[str, str] | None = None) -> str:
    """Run one Git command in a throwaway repository and return its stdout."""
    result = subprocess.run(
        ("git", *args),
        cwd=cwd,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, **BASE_ENV, **(identity or {})},
        timeout=30,
    )
    return result.stdout.strip()


def pull(number: int, base: str = BASE_BRANCH, head: str = REFRESH_BRANCH,
         state: str = "open", fork: bool = False) -> dict[str, object]:
    """One pull request as the stub's `pr list` knows it."""
    return {"number": number, "baseRefName": base, "headRefName": head, "state": state,
            "isCrossRepository": fork}


def script_bound(name: str) -> int:
    """The value of one bound the publisher declares."""
    found = re.search(rf"^readonly {name}=(\d+)$", SCRIPT.read_text(encoding="utf-8"),
                      flags=re.MULTILINE)
    if found is None:
        raise AssertionError(f"the publisher no longer declares {name}")
    return int(found.group(1))


def gnu_timeout() -> bool:
    """Report whether the `timeout` on PATH is GNU coreutils' (Windows ships an unrelated one)."""
    path = shutil.which("timeout")
    if not path:
        return False
    try:
        result = subprocess.run(
            (path, "--version"),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return "GNU coreutils" in result.stdout


# The publisher is a bash script for a Linux runner that bounds every forge call with GNU
# timeout. Windows has no POSIX shell and its timeout.exe is a different program, and stock
# macOS has no `timeout`; the gh stub filters with jq. The suite says so where one is missing
# rather than reporting a pass it did not earn (HISS-21).
@unittest.skipUnless(
    shutil.which("bash") and gnu_timeout() and shutil.which("jq"),
    "the publisher is a bash script for a Linux runner: needs bash, GNU timeout and jq",
)
class PublisherCase(unittest.TestCase):
    """A throwaway repository, its origin and the stubs; the base of the publisher's tests."""

    def setUp(self) -> None:
        """Build a fresh origin, clone and stub directory."""
        self._directory = tempfile.TemporaryDirectory(prefix="praetor-refresh-test-")
        self.addCleanup(self._directory.cleanup)
        self.root = Path(self._directory.name)
        self.origin = self.root / "origin.git"
        self.work = self.root / "work"
        self.report = self.root / "freshness.txt"
        self.report.write_text(REPORT, encoding="utf-8")
        self.summary = self.root / "summary.md"
        self.gh_log = self.root / "gh.log"
        self.gh_tokens = self.root / "gh-tokens.log"
        self.gh_bounds = self.root / "gh-bounds.log"
        self.git_bounds = self.root / "git-bounds.log"
        self.pulls = self.root / "pulls.json"
        self.body = self.root / "body.md"
        self.stub_bin = self.root / "bin"
        self.stub_bin.mkdir()
        for name, text in (("gh", GH_STUB), ("timeout", TIMEOUT_SHIM), ("git", GIT_SHIM)):
            stub = self.stub_bin / name
            stub.write_text(text, encoding="utf-8")
            stub.chmod(0o755)
        self.seed()

    def seed(self) -> None:
        """Create origin with one commit on main that carries a bundle, and clone it."""
        git("init", "--quiet", "--bare", f"--initial-branch={BASE_BRANCH}", str(self.origin),
            cwd=self.root)
        git("clone", "--quiet", str(self.origin), str(self.work), cwd=self.root)
        bundle = self.work / ".devcontainer"
        bundle.mkdir()
        (bundle / "devcontainer.json").write_text("{}\n", encoding="utf-8")
        (self.work / BUNDLE_PART).write_text("old\n", encoding="utf-8")
        (self.work / "README.md").write_text("readme\n", encoding="utf-8")
        git("add", "--all", cwd=self.work)
        git("commit", "--quiet", "-m", "seed", cwd=self.work)
        git("push", "--quiet", "origin", f"HEAD:refs/heads/{BASE_BRANCH}", cwd=self.work)

    def regenerate(self) -> None:
        """Change the bundle in the checkout, as the workflow's generate step would."""
        (self.work / BUNDLE_PART).write_text("new\n", encoding="utf-8")

    def commit_to_refresh(self, name: str, identity: dict[str, str] | None = None,
                          count: int = 1) -> str:
        """Add count commits to origin's refresh branch under identity and return its tip."""
        start = self.refresh_tip() or BASE_BRANCH
        git("switch", "--quiet", "--detach", start, cwd=self.work)
        (self.work / name).write_text(f"{name}\n", encoding="utf-8")
        git("add", name, cwd=self.work)
        for number in range(count):
            git("commit", "--quiet", "--allow-empty", "-m", f"{name} {number}", cwd=self.work,
                identity=identity)
        git("push", "--quiet", "origin", f"HEAD:refs/heads/{REFRESH_BRANCH}", cwd=self.work)
        git("switch", "--quiet", BASE_BRANCH, cwd=self.work)
        return self.refresh_tip()

    def earlier_regeneration(self) -> str:
        """Put an earlier run's commit on the refresh branch, then move the base past it."""
        tip = self.commit_to_refresh(BUNDLE_PART)
        (self.work / "README.md").write_text("moved on\n", encoding="utf-8")
        git("commit", "--quiet", "--all", "-m", "base moves", cwd=self.work)
        git("push", "--quiet", "origin", BASE_BRANCH, cwd=self.work)
        return tip

    def run_publish(self, *args: str, pulls: tuple = (),
                    **settings: str) -> subprocess.CompletedProcess[str]:
        """Run the publisher in the checkout with the stubs on PATH."""
        arguments = args if args else (BASE_BRANCH, REFRESH_BRANCH, str(self.report))
        self.pulls.write_text(json.dumps(list(pulls)), encoding="utf-8")
        env = {
            **os.environ,
            **BASE_ENV,
            "PATH": f"{self.stub_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            "REAL_GIT": shutil.which("git"),
            "REAL_TIMEOUT": shutil.which("timeout"),
            "UNDER_TIMEOUT": "",
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_SERVER_URL": SERVER,
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "PUSH_TOKEN": PUSH_TOKEN,
            "PR_TOKEN": "",
            "GH_STUB_LOG": str(self.gh_log),
            "GH_STUB_TOKENS": str(self.gh_tokens),
            "GH_STUB_BOUNDS": str(self.gh_bounds),
            "GH_STUB_PULLS": str(self.pulls),
            "GH_STUB_ORIGIN": str(self.origin),
            "GH_STUB_BODY": str(self.body),
            "GIT_BOUNDS": str(self.git_bounds),
            **settings,
        }
        return subprocess.run(
            ("bash", str(SCRIPT), *arguments),
            cwd=self.work,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=120,
        )

    def logged(self, log: Path) -> list[str]:
        """The lines a stub recorded, none when it never ran."""
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    def gh_verbs(self) -> list[str]:
        """The pull request subcommand of every gh call, in order."""
        return [call.split()[1] for call in self.logged(self.gh_log)]

    def refresh_tip(self) -> str:
        """Return the refresh branch tip on origin, or an empty string when it was not pushed."""
        return git("for-each-ref", "--format=%(objectname)", f"refs/heads/{REFRESH_BRANCH}",
                   cwd=self.origin)

    def tip_parent(self) -> str:
        """The commit the refresh branch's tip was made on."""
        return git("rev-parse", f"{self.refresh_tip()}~1", cwd=self.origin)

    def base_tip(self) -> str:
        """The commit the checkout stands on."""
        return git("rev-parse", "HEAD", cwd=self.work)

    def output(self, result: subprocess.CompletedProcess[str]) -> str:
        """Both streams of a run, for an assertion message."""
        return result.stdout + result.stderr


class RefreshPublishTests(PublisherCase):
    """Positive, negative and boundary coverage of the publisher's contract."""

    # Positive: with the setting off, a run without PRAETOR_PR_TOKEN pushes, links and stays green.

    def test_without_a_pr_token_the_branch_is_pushed_and_linked(self) -> None:
        """With the setting off the run stays green, pushes, and links the pull request to open."""
        self.regenerate()

        result = self.run_publish()

        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("::warning::devcontainer-refresh: pushed " + REFRESH_BRANCH, result.stdout)
        self.assertIn(COMPARE_URL, result.stdout)
        self.assertNotEqual(self.refresh_tip(), "")
        self.assertEqual(self.gh_verbs(), ["list", "create"])
        self.assertEqual(set(self.logged(self.gh_tokens)), {PUSH_TOKEN})
        self.assertIn("has to be opened apart from this job", result.stdout)
        self.assertNotIn("setting", result.stdout)
        summary = self.summary.read_text(encoding="utf-8")
        self.assertIn(COMPARE_URL, summary)
        self.assertIn(REPORT.strip(), summary)

    def test_the_pushed_commit_is_signed_off_and_names_its_base(self) -> None:
        """The commit carries the DCO trailer of the job identity and the base it was cut from."""
        self.regenerate()
        base = self.base_tip()

        self.run_publish()

        message = git("log", "-1", "--format=%B", self.refresh_tip(), cwd=self.origin)
        self.assertIn("Signed-off-by: Refresh Test <refresh-test@example.invalid>", message)
        self.assertIn(f"Regenerated from {base}", message)
        self.assertEqual(self.tip_parent(), base)

    def test_without_a_pr_token_an_open_pull_request_is_left_alone(self) -> None:
        """A GITHUB_TOKEN push would move the open pull request to a head no check ran on."""
        self.regenerate()

        result = self.run_publish(pulls=(pull(42),))

        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("::warning::devcontainer-refresh: pull request #42", result.stdout)
        self.assertIn("Land #42", result.stdout)
        self.assertEqual(self.refresh_tip(), "")
        self.assertEqual(self.gh_verbs(), ["list"])

    def test_the_job_token_opens_the_pull_request_when_the_setting_allows_it(self) -> None:
        """With the setting on the job token opens it, and the run names the approval step."""
        self.regenerate()

        result = self.run_publish(**ACTIONS_MAY_OPEN)

        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn(f"::warning::devcontainer-refresh: opened {NEW_PULL_URL}", result.stdout)
        self.assertIn("Approve workflows to run", result.stdout)
        self.assertNotIn(COMPARE_URL, result.stdout)
        self.assertEqual(self.gh_verbs(), ["list", "create"])
        self.assertEqual(set(self.logged(self.gh_tokens)), {PUSH_TOKEN})

    def test_another_refusal_of_the_job_token_fails(self) -> None:
        """Only the known setting refusal is a warning; a near miss must not stay green."""
        for refusal in ("Resource not accessible by integration",
                        "Creating this pull request is not permitted"):
            with self.subTest(refusal=refusal):
                self.setUp()
                self.regenerate()

                result = self.run_publish(GH_STUB_REFUSAL=refusal)

                self.assertEqual(result.returncode, 1, self.output(result))
                self.assertIn("could not open its pull request with GITHUB_TOKEN", result.stdout)
                self.assertIn(refusal, result.stdout)
                self.assertNotIn("::warning::", result.stdout)

    # Positive: with PRAETOR_PR_TOKEN the run opens or updates the pull request with it.

    def test_with_a_pr_token_the_pull_request_is_opened(self) -> None:
        """The secret opens the pull request into the base, silently and with its own token."""
        self.regenerate()

        result = self.run_publish(**WITH_PR_PAT)

        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertNotIn("::warning::", result.stdout)
        self.assertNotEqual(self.refresh_tip(), "")
        self.assertEqual(self.gh_verbs(), ["list", "create"])
        self.assertIn(f"--base {BASE_BRANCH} --head {REFRESH_BRANCH}",
                      self.logged(self.gh_log)[-1])
        self.assertEqual(set(self.logged(self.gh_tokens)), {PR_TOKEN})

    def test_with_a_pr_token_the_open_pull_request_is_updated(self) -> None:
        """An open refresh pull request is edited, not opened a second time."""
        self.regenerate()

        result = self.run_publish(pulls=(pull(7),), **WITH_PR_PAT)

        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("updated pull request #7", result.stdout)
        self.assertEqual(self.gh_verbs(), ["list", "edit"])

    # Negative: a configured token that cannot publish, and every unreadable state, fail.

    def test_with_a_pr_token_a_refused_pull_request_fails_naming_the_branch(self) -> None:
        """A refused creation with the secret is an error."""
        self.regenerate()

        result = self.run_publish(**WITH_PR_PAT, GH_STUB_FAIL="create")

        self.assertEqual(result.returncode, 1, self.output(result))
        self.assertIn(f"::error::devcontainer-refresh: pushed {REFRESH_BRANCH} but could not open",
                      result.stdout)

    def test_with_a_pr_token_a_refused_update_fails(self) -> None:
        """A refused edit with the secret is an error."""
        self.regenerate()

        result = self.run_publish(pulls=(pull(7),), **WITH_PR_PAT, GH_STUB_FAIL="edit")

        self.assertEqual(result.returncode, 1, self.output(result))
        self.assertIn("could not update pull request #7", result.stdout)

    def test_a_refused_push_fails_before_any_pull_request_is_written(self) -> None:
        """A push that does not arrive stops the run with either token."""
        names = {"secret": "PRAETOR_PR_TOKEN", "job token, setting on": "GITHUB_TOKEN"}
        for credential, token_name in names.items():
            with self.subTest(credential=credential):
                self.setUp()
                self.regenerate()
                git("remote", "set-url", "--push", "origin", str(self.root / "missing.git"),
                    cwd=self.work)

                result = self.run_publish(pulls=(), **CREDENTIALS[credential])

                self.assertEqual(result.returncode, 1, self.output(result))
                self.assertIn(f"could not push {REFRESH_BRANCH} with {token_name}", result.stdout)
                self.assertEqual(self.gh_verbs(), ["list"])
                self.assertNotIn("::warning::", result.stdout)

    def test_an_unreadable_origin_fails_before_any_forge_call(self) -> None:
        """An unread branch looks exactly like no branch; nothing may be published over it."""
        self.regenerate()
        git("remote", "set-url", "origin", str(self.root / "missing.git"), cwd=self.work)

        result = self.run_publish(**WITH_PR_PAT)

        self.assertEqual(result.returncode, 1, self.output(result))
        self.assertIn(f"could not read {REFRESH_BRANCH}", result.stdout)
        self.assertEqual(self.gh_verbs(), [])

    def test_a_failed_listing_fails_before_anything_is_pushed(self) -> None:
        """An unread listing looks exactly like no open pull request; it must not push over one."""
        self.regenerate()

        result = self.run_publish(GH_STUB_FAIL="list")

        self.assertEqual(result.returncode, 1, self.output(result))
        self.assertIn("::error::devcontainer-refresh: could not list", result.stdout)
        self.assertEqual(self.refresh_tip(), "")

    def test_a_listing_that_is_not_a_number_is_refused(self) -> None:
        """An answer of another shape is an error, never a pull request number."""
        for answer in ("#42 main", "42"):
            with self.subTest(answer=answer):
                self.setUp()
                self.regenerate()

                result = self.run_publish(GH_STUB_RAW_LIST=answer)

                self.assertEqual(result.returncode, 1, self.output(result))
                self.assertIn("not a number and a base", result.stdout)
                self.assertEqual(self.refresh_tip(), "")

    def test_a_missing_setting_of_the_step_is_refused(self) -> None:
        """The push token and both identities must be set before anything is read."""
        for name in ("PUSH_TOKEN", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"):
            with self.subTest(variable=name):
                self.regenerate()

                result = self.run_publish(**{name: ""})

                self.assertEqual(result.returncode, 2, self.output(result))
                self.assertIn(f"{name} is empty", result.stderr)
                self.assertEqual(self.gh_verbs(), [])

    def test_a_missing_report_is_refused(self) -> None:
        """The freshness report is the pull request's body and has to exist."""
        self.regenerate()

        result = self.run_publish(BASE_BRANCH, REFRESH_BRANCH, str(self.root / "absent.txt"))

        self.assertEqual(result.returncode, 2, self.output(result))
        self.assertIn("does not exist", result.stderr)

    def test_wrong_argument_count_is_refused(self) -> None:
        """Too few and too many arguments print the usage line."""
        for arguments in ((BASE_BRANCH, REFRESH_BRANCH), (BASE_BRANCH, REFRESH_BRANCH, "a", "b")):
            with self.subTest(count=len(arguments)):
                result = self.run_publish(*arguments)

                self.assertEqual(result.returncode, 2, self.output(result))
                self.assertIn("usage:", result.stderr)

    def test_an_empty_branch_argument_is_refused(self) -> None:
        """An empty branch name is refused by name."""
        result = self.run_publish(BASE_BRANCH, "", str(self.report))

        self.assertEqual(result.returncode, 2, self.output(result))
        self.assertIn("REFRESH_BRANCH is empty", result.stderr)

    # Boundary: no change, an untracked part, a change outside the bundle, tokens and bounds.

    def test_an_unchanged_bundle_publishes_nothing(self) -> None:
        """Without a change there is no forge call and no push."""
        result = self.run_publish(**WITH_PR_PAT)

        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("nothing to publish", result.stdout)
        self.assertEqual(self.gh_verbs(), [])
        self.assertEqual(self.refresh_tip(), "")

    def test_an_untracked_source_part_counts_as_a_change(self) -> None:
        """A regeneration that only adds a part is published."""
        (self.work / ".devcontainer" / "praetor-source.001.b64").write_text(
            "part\n", encoding="utf-8")

        result = self.run_publish()

        self.assertEqual(result.returncode, 0, self.output(result))
        changed = git("diff-tree", "--no-commit-id", "--name-only", "-r", self.refresh_tip(),
                      cwd=self.origin)
        self.assertEqual(changed.splitlines(), [".devcontainer/praetor-source.001.b64"])

    def test_changes_outside_the_bundle_are_not_committed(self) -> None:
        """Only bundle files reach the refresh commit."""
        self.regenerate()
        (self.work / "README.md").write_text("edited\n", encoding="utf-8")

        result = self.run_publish()

        self.assertEqual(result.returncode, 0, self.output(result))
        changed = git("diff-tree", "--no-commit-id", "--name-only", "-r", self.refresh_tip(),
                      cwd=self.origin)
        self.assertEqual(changed.splitlines(), [BUNDLE_PART])

    def test_tokens_are_never_passed_as_arguments_or_printed(self) -> None:
        """Neither token shows up in the output or in a gh argument."""
        for token_setting in ({}, WITH_PR_PAT):
            with self.subTest(pr_token=bool(token_setting)):
                self.setUp()
                self.regenerate()

                result = self.run_publish(**token_setting)

                self.assertEqual(result.returncode, 0, self.output(result))
                for token in (PUSH_TOKEN, PR_TOKEN):
                    self.assertNotIn(token, self.output(result))
                    self.assertNotIn(token, "\n".join(self.logged(self.gh_log)))

    def test_every_call_to_the_forge_runs_under_the_time_bound(self) -> None:
        """Each gh call and each git call that talks to origin goes through `timeout`."""
        runs = (("secret", (pull(7),), ["list", "edit"]),
                ("secret", (), ["list", "create"]),
                ("job token, setting on", (), ["list", "create"]))
        for credential, pulls, verbs in runs:
            with self.subTest(credential=credential, verbs=verbs):
                self.setUp()
                self.earlier_regeneration()
                self.regenerate()

                result = self.run_publish(pulls=pulls, **CREDENTIALS[credential])

                self.assertEqual(result.returncode, 0, self.output(result))
                self.assertEqual(self.gh_verbs(), verbs)
                self.assertEqual(self.logged(self.gh_bounds), ["1"] * len(verbs))
                self.assertEqual(self.logged(self.git_bounds),
                                 ["ls-remote 1", "fetch 1", "push 1"])


WARNING = "::warning::devcontainer-refresh: "
ERROR = "::error::devcontainer-refresh: "
INFO = "devcontainer-refresh: "
SECRET_ADVICE = ("configure the PRAETOR_PR_TOKEN secret (contents and pull-requests write) "
                 "so this job opens and updates the pull request itself")
FREE = f"Move any work still needed to another branch, then delete {REFRESH_BRANCH}."
FOREIGN = (f"{REFRESH_BRANCH} holds commit {{theirs}} by A Person, which does not carry this job's "
           "author and committer address. Nothing was pushed, so the branch keeps it. ")
TOO_MANY = (f"{REFRESH_BRANCH} holds more than 20 commits beyond {BASE_BRANCH}, and this job "
            "makes one. Nothing was pushed. ")
STILL_OPEN = (f"pull request #7 from {REFRESH_BRANCH} is still open with an earlier regeneration. "
              "This run pushes nothing: a push with GITHUB_TOKEN would move it to a head whose "
              f"checks wait for approval. Land #7, or {SECRET_ADVICE}.")
RETARGETED = (f"pull request #7 from {REFRESH_BRANCH} targets release, not {BASE_BRANCH}. This run "
              f"pushes nothing and opens no second pull request. Point it at {BASE_BRANCH}, or "
              "close it.")
OPENED_BY_JOB_TOKEN = (f"opened {NEW_PULL_URL} with GITHUB_TOKEN. Its checks wait for approval: a "
                       "person with write access selects 'Approve workflows to run' on it. To have "
                       f"them start by themselves, {SECRET_ADVICE}.")
OPENED_APART = (f"pushed {REFRESH_BRANCH} without a pull request: GitHub does not let this job "
                f"open one here. The pull request for {REFRESH_BRANCH} has to be opened apart from "
                f"this job: {COMPARE_URL}")


def free_after(pulls: str) -> str:
    """The advice where pull requests are open from the branch."""
    return (f"Deleting {REFRESH_BRANCH} closes its open pull requests, so land or close these "
            f"first: {pulls}. Then move any work still needed to another branch and delete "
            f"{REFRESH_BRANCH}.")


# Every outcome of a run: state of the repository, open pull requests, settings, exit status and
# the one line the run prints. A warning is also the step summary's text.
SECRET_ON = {**WITH_PR_PAT, **ACTIONS_MAY_OPEN}
RELEASE = (pull(7, base="release"),)
TEXT_CASES = (
    ("unchanged", (), WITH_PR_PAT, 0, INFO + "the committed bundle already carries this "
     "checkout's source; nothing to publish"),
    ("fresh", (), WITH_PR_PAT, 0, INFO + f"opened a pull request from {REFRESH_BRANCH}"),
    ("fresh", (), SECRET_ON, 0, INFO + f"opened a pull request from {REFRESH_BRANCH}"),
    ("earlier", (pull(7),), WITH_PR_PAT, 0, INFO + "updated pull request #7"),
    ("earlier", (pull(7),), SECRET_ON, 0, INFO + "updated pull request #7"),
    ("fresh", (), ACTIONS_MAY_OPEN, 0, WARNING + OPENED_BY_JOB_TOKEN),
    ("fresh", (), {}, 0, WARNING + OPENED_APART),
    ("earlier", (pull(7),), ACTIONS_MAY_OPEN, 0, WARNING + STILL_OPEN),
    ("earlier", (pull(7),), {}, 0, WARNING + STILL_OPEN),
    ("earlier", RELEASE, WITH_PR_PAT, 0, WARNING + RETARGETED),
    ("earlier", RELEASE, ACTIONS_MAY_OPEN, 0, WARNING + RETARGETED),
    ("earlier", RELEASE, {}, 0, WARNING + RETARGETED),
    ("person", (), WITH_PR_PAT, 1, WARNING + FOREIGN + FREE),
    ("person", (pull(7),), {}, 1, WARNING + FOREIGN + free_after("#7")),
    ("person", RELEASE, WITH_PR_PAT, 1, WARNING + FOREIGN + free_after("#7")),
    ("person", (pull(7), pull(8, base="release")), ACTIONS_MAY_OPEN, 1,
     WARNING + FOREIGN + free_after("#7 #8")),
    ("many", (), WITH_PR_PAT, 1, WARNING + TOO_MANY + FREE),
    ("many", (pull(7),), {}, 1, WARNING + TOO_MANY + free_after("#7")),
    ("push refused", (), WITH_PR_PAT, 1, ERROR + f"could not push {REFRESH_BRANCH} with "
     "PRAETOR_PR_TOKEN; if it moved since this run read it, the next run reads it again"),
    ("push refused", (), {}, 1, ERROR + f"could not push {REFRESH_BRANCH} with "
     "GITHUB_TOKEN; if it moved since this run read it, the next run reads it again"),
    ("no origin", (), WITH_PR_PAT, 1, ERROR + f"could not read {REFRESH_BRANCH} on origin"),
    ("earlier", (), {**WITH_PR_PAT, "GIT_STUB_FAIL": "fetch"}, 1,
     ERROR + f"could not fetch {REFRESH_BRANCH} from origin"),
    ("earlier", (), {**WITH_PR_PAT, "GIT_STUB_FAIL": "log"}, 1,
     ERROR + f"could not list the commits of {REFRESH_BRANCH}"),
    ("fresh", (), {"GH_STUB_FAIL": "list"}, 1,
     ERROR + f"could not list the open pull requests from {REFRESH_BRANCH}"),
    ("fresh", (), {"GH_STUB_RAW_LIST": "#42 main"}, 1, ERROR + "listing the pull requests from "
     f"{REFRESH_BRANCH} returned '#42 main', not a number and a base"),
    ("earlier", (pull(7),), {**WITH_PR_PAT, "GH_STUB_FAIL": "edit"}, 1, ERROR + f"pushed "
     f"{REFRESH_BRANCH} but could not update pull request #7 with PRAETOR_PR_TOKEN"),
    ("fresh", (), {**WITH_PR_PAT, "GH_STUB_FAIL": "create"}, 1, ERROR + f"pushed "
     f"{REFRESH_BRANCH} but could not open its pull request with PRAETOR_PR_TOKEN; check that "
     f"the token has contents and pull-requests write on {REPOSITORY}, or open the pull request "
     "from that branch"),
    ("fresh", (), {"GH_STUB_REFUSAL": "Resource not accessible by integration"}, 1,
     ERROR + f"pushed {REFRESH_BRANCH} but could not open its pull request with GITHUB_TOKEN: "
     "pull request create failed: GraphQL: Resource not accessible by integration (create)"),
)


class RefreshTextTests(PublisherCase):
    """One outcome, one text: the whole line, so no advice drifts from what the run did."""

    def arrange(self, state: str) -> str:
        """Bring a fresh repository into the named state; return the person's commit, if any."""
        self.setUp()
        theirs = ""
        if state in ("earlier", "person"):
            self.earlier_regeneration()
        if state == "person":
            theirs = self.commit_to_refresh("person.txt", PERSON)
        if state == "many":
            self.commit_to_refresh("job.txt", count=script_bound("MAX_BRANCH_COMMITS") + 1)
        if state != "unchanged":
            self.regenerate()
        if state == "push refused":
            git("remote", "set-url", "--push", "origin", str(self.root / "missing.git"),
                cwd=self.work)
        if state == "no origin":
            git("remote", "set-url", "origin", str(self.root / "missing.git"), cwd=self.work)
        return theirs

    def test_each_outcome_prints_its_one_text(self) -> None:
        """The printed line and, for a warning, the step summary are exactly the table's."""
        for number, (state, pulls, settings, status, line) in enumerate(TEXT_CASES):
            with self.subTest(case=number, state=state):
                expected = line.replace("{theirs}", self.arrange(state))

                result = self.run_publish(pulls=pulls, **settings)

                self.assertEqual(result.returncode, status, self.output(result))
                said = [text for text in result.stdout.splitlines()
                        if text.startswith((WARNING, ERROR, INFO))]
                self.assertEqual(said, [expected], self.output(result))
                self.assert_summary(expected)

    def assert_summary(self, line: str) -> None:
        """A warning is repeated in the step summary with the report; nothing else is written."""
        if not line.startswith(WARNING):
            self.assertFalse(self.summary.exists())
            return
        report = f"Freshness before regeneration:\n\n```text\n{REPORT}```\n"
        self.assertEqual(self.summary.read_text(encoding="utf-8"),
                         f"{line.removeprefix(WARNING)}\n\n{report}\n")

    def test_the_pull_request_says_what_it_carries(self) -> None:
        """The body names the base and the report, for a run on schedule or by hand."""
        base = self.base_tip()
        self.regenerate()

        result = self.run_publish(**WITH_PR_PAT)

        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertEqual(self.body.read_text(encoding="utf-8"), (
            "## Summary of Changes\n\n"
            f"Regeneration of the committed `.devcontainer` bundle from {base} by the refresh job "
            "(#338). Only the bundle files change.\n\n"
            f"Freshness before regeneration:\n\n```text\n{REPORT}```\n"))


class RefreshStateTests(PublisherCase):
    """Every state of the refresh branch and its pull request, under every credential.

    The states are the ones a scheduled run can find: no branch yet; a branch with an open pull
    request; a branch whose pull request was closed; and a branch ahead of the base it was cut
    from with no pull request, which is what a refused creation leaves behind.
    """

    def publish_in_state(self, credential: str, earlier: bool, pulls: tuple = ()):
        """Run one regeneration in a fresh repository; return (result, old tip, base tip)."""
        self.setUp()
        old = self.earlier_regeneration() if earlier else ""
        base = self.base_tip()
        self.regenerate()
        result = self.run_publish(pulls=pulls, **CREDENTIALS[credential])
        self.assertEqual(result.returncode, 0, self.output(result))
        return result, old, base

    def assert_published_anew(self, credential: str, result, base: str) -> None:
        """The branch carries one regeneration of base, and a pull request was asked for."""
        self.assertEqual(self.tip_parent(), base)
        self.assertEqual(self.gh_verbs(), ["list", "create"])
        refused = credential == "job token, setting off"
        self.assertEqual(COMPARE_URL in result.stdout, refused, result.stdout)

    def test_state_branch_absent(self) -> None:
        """The first run pushes the branch and asks for a pull request."""
        for credential in CREDENTIALS:
            with self.subTest(credential=credential):
                result, _, base = self.publish_in_state(credential, earlier=False)

                self.assert_published_anew(credential, result, base)

    def test_state_open_pull_request(self) -> None:
        """Only the secret moves an open pull request; the job token leaves it alone."""
        for credential in CREDENTIALS:
            with self.subTest(credential=credential):
                result, old, base = self.publish_in_state(
                    credential, earlier=True, pulls=(pull(7),))

                if credential == "secret":
                    self.assertEqual(self.tip_parent(), base)
                    self.assertEqual(self.gh_verbs(), ["list", "edit"])
                else:
                    self.assertEqual(self.refresh_tip(), old)
                    self.assertEqual(self.gh_verbs(), ["list"])
                    self.assertIn("Land #7", result.stdout)

    def test_state_closed_pull_request(self) -> None:
        """A closed pull request is never edited or waited for: the run opens a new one."""
        for credential in CREDENTIALS:
            with self.subTest(credential=credential):
                result, _, base = self.publish_in_state(
                    credential, earlier=True, pulls=(pull(2115, state="closed"),))

                self.assert_published_anew(credential, result, base)
                self.assertNotIn("2115", result.stdout)

    def test_state_branch_ahead_without_a_pull_request(self) -> None:
        """A branch a refused creation left behind is rebuilt from the base and offered again."""
        for credential in CREDENTIALS:
            with self.subTest(credential=credential):
                result, old, base = self.publish_in_state(credential, earlier=True)

                self.assert_published_anew(credential, result, base)
                self.assertNotEqual(self.refresh_tip(), old)


class RefreshGuardTests(PublisherCase):
    """What people put on the refresh branch and on pull requests stays theirs."""

    def assert_kept(self, result, tip: str, named: str) -> None:
        """The run failed, warned with the foreign commit, and wrote nothing to the forge."""
        self.assertEqual(result.returncode, 1, self.output(result))
        warning = f"::warning::devcontainer-refresh: {REFRESH_BRANCH} holds commit {named} by "
        self.assertIn(warning, result.stdout)
        self.assertIn(named, self.summary.read_text(encoding="utf-8"))
        self.assertEqual(self.refresh_tip(), tip)
        self.assertEqual(self.gh_verbs(), ["list"])

    def test_a_foreign_commit_is_never_overwritten(self) -> None:
        """Every credential, with and without an open pull request."""
        for credential in CREDENTIALS:
            for pulls in ((), (pull(7),)):
                with self.subTest(credential=credential, open=bool(pulls)):
                    self.setUp()
                    self.earlier_regeneration()
                    theirs = self.commit_to_refresh("person.txt", PERSON)
                    self.regenerate()

                    result = self.run_publish(pulls=pulls, **CREDENTIALS[credential])

                    self.assert_kept(result, theirs, theirs)

    def test_a_commit_a_person_rewrote_is_foreign(self) -> None:
        """An amended or cherry-picked commit keeps one of the job's two identities only."""
        for role in ("AUTHOR", "COMMITTER"):
            with self.subTest(foreign=role):
                self.setUp()
                key = f"GIT_{role}_EMAIL"
                theirs = self.commit_to_refresh("person.txt", {key: PERSON[key]})
                self.regenerate()

                result = self.run_publish(**WITH_PR_PAT)

                self.assert_kept(result, theirs, theirs)

    def test_a_foreign_commit_under_the_jobs_commit_is_kept(self) -> None:
        """Every commit beyond the base is judged, not only the tip."""
        theirs = self.commit_to_refresh("person.txt", PERSON)
        tip = self.commit_to_refresh("job.txt")
        self.regenerate()

        result = self.run_publish(**WITH_PR_PAT)

        self.assert_kept(result, tip, theirs)

    def test_a_merge_a_person_made_into_the_branch_is_kept(self) -> None:
        """Merging the base into the branch adds a commit of theirs; it is judged like any other."""
        self.earlier_regeneration()
        git("switch", "--quiet", "--detach", self.refresh_tip(), cwd=self.work)
        git("merge", "--quiet", "--no-ff", "-m", "merge main", BASE_BRANCH, cwd=self.work,
            identity=PERSON)
        git("push", "--quiet", "origin", f"HEAD:refs/heads/{REFRESH_BRANCH}", cwd=self.work)
        git("switch", "--quiet", BASE_BRANCH, cwd=self.work)
        theirs = self.refresh_tip()
        parents = git("rev-list", "--parents", "-n", "1", theirs, cwd=self.origin).split()[1:]
        self.assertEqual(len(parents), 2, "the case needs a real merge commit")
        self.regenerate()

        result = self.run_publish(**WITH_PR_PAT)

        self.assert_kept(result, theirs, theirs)

    def test_a_branch_that_cannot_be_fetched_is_not_judged_by_an_old_fetch(self) -> None:
        """A runner's checkout leaves a FETCH_HEAD behind; a failed fetch must not read it."""
        self.earlier_regeneration()
        tip = self.refresh_tip()
        git("fetch", "--quiet", "origin", BASE_BRANCH, cwd=self.work)
        self.regenerate()

        result = self.run_publish(**WITH_PR_PAT, GIT_STUB_FAIL="fetch")

        self.assertEqual(result.returncode, 1, self.output(result))
        self.assertIn(f"::error::devcontainer-refresh: could not fetch {REFRESH_BRANCH}",
                      result.stdout)
        self.assertEqual(self.refresh_tip(), tip)
        self.assertEqual(self.gh_verbs(), [])

    def test_the_branch_is_read_up_to_its_bound(self) -> None:
        """At the bound of the job's own commits the run publishes; one more is refused."""
        bound = script_bound("MAX_BRANCH_COMMITS")
        for count, status in ((bound, 0), (bound + 1, 1)):
            with self.subTest(commits=count):
                self.setUp()
                tip = self.commit_to_refresh("job.txt", count=count)
                self.regenerate()

                result = self.run_publish(**WITH_PR_PAT)

                self.assertEqual(result.returncode, status, self.output(result))
                self.assertEqual(self.refresh_tip() == tip, status == 1)
                self.assertEqual(f"more than {bound} commits" in result.stdout, status == 1)

    def test_the_own_pull_request_is_found_behind_many_others(self) -> None:
        """gh lists 30 unless told more: forks of that branch name must not hide ours."""
        forks = tuple(pull(200 + number, fork=True)
                      for number in range(script_bound("MAX_LISTED_PULL_REQUESTS") - 1))
        self.regenerate()

        result = self.run_publish(pulls=(*forks, pull(7)), **WITH_PR_PAT)

        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertEqual(self.gh_verbs(), ["list", "edit"])

    def test_a_branch_that_moves_after_the_read_is_not_overwritten(self) -> None:
        """The push carries a lease on the head that was read, or on the branch being absent."""
        for credential in CREDENTIALS:
            for earlier in (False, True):
                with self.subTest(credential=credential, branch_existed=earlier):
                    self.setUp()
                    if earlier:
                        self.earlier_regeneration()
                    git("commit", "--quiet", "--allow-empty", "-m", "theirs", cwd=self.work,
                        identity=PERSON)
                    git("push", "--quiet", "origin", "HEAD:refs/heads/person-work", cwd=self.work)
                    theirs = self.base_tip()
                    git("reset", "--quiet", "--keep", "HEAD~1", cwd=self.work)
                    self.regenerate()

                    result = self.run_publish(
                        **CREDENTIALS[credential],
                        GH_STUB_MOVE=f"refs/heads/{REFRESH_BRANCH} {theirs}")

                    self.assertEqual(result.returncode, 1, self.output(result))
                    self.assertIn(f"could not push {REFRESH_BRANCH}", result.stdout)
                    self.assertEqual(self.refresh_tip(), theirs)
                    self.assertEqual(self.gh_verbs(), ["list"])

    def test_a_pull_request_from_a_fork_is_never_rewritten(self) -> None:
        """A fork may name its branch like ours; its title and body stay."""
        for credential in CREDENTIALS:
            with self.subTest(credential=credential):
                self.setUp()
                base = self.base_tip()
                self.regenerate()

                result = self.run_publish(pulls=(pull(90, fork=True),), **CREDENTIALS[credential])

                self.assertEqual(result.returncode, 0, self.output(result))
                self.assertEqual(self.gh_verbs(), ["list", "create"])
                self.assertEqual(self.tip_parent(), base)
                self.assertNotIn("#90", result.stdout)

    def test_the_own_pull_request_is_picked_over_others(self) -> None:
        """A fork's, and one into another branch, leave the refresh pull request to be edited."""
        for other in (pull(90, fork=True), pull(8, base="release")):
            for pulls in ((other, pull(7)), (pull(7), other)):
                with self.subTest(order=[entry["number"] for entry in pulls]):
                    self.setUp()
                    self.regenerate()

                    result = self.run_publish(pulls=pulls, **WITH_PR_PAT)

                    self.assertEqual(result.returncode, 0, self.output(result))
                    self.assertEqual(self.gh_verbs(), ["list", "edit"])
                    self.assertTrue(self.logged(self.gh_log)[-1].startswith("pr edit 7 "))

    def test_a_pull_request_that_is_not_ours_does_not_stop_the_run(self) -> None:
        """A fork's into another base and one from another branch are no refresh pull request."""
        for other in (pull(91, base="release", fork=True), pull(12, head="feature/x")):
            with self.subTest(number=other["number"]):
                self.setUp()
                self.regenerate()

                result = self.run_publish(pulls=(other,), **WITH_PR_PAT)

                self.assertEqual(result.returncode, 0, self.output(result))
                self.assertEqual(self.gh_verbs(), ["list", "create"])
                self.assertNotIn("targets release", result.stdout)

    def test_a_retargeted_pull_request_gets_no_second_one(self) -> None:
        """One of ours pointed at another branch is named and left as it is."""
        for credential in CREDENTIALS:
            with self.subTest(credential=credential):
                self.setUp()
                old = self.earlier_regeneration()
                self.regenerate()

                result = self.run_publish(pulls=(pull(7, base="release"),),
                                          **CREDENTIALS[credential])

                self.assertEqual(result.returncode, 0, self.output(result))
                self.assertIn(f"pull request #7 from {REFRESH_BRANCH} targets release",
                              result.stdout)
                self.assertIn("#7", self.summary.read_text(encoding="utf-8"))
                self.assertEqual(self.refresh_tip(), old)
                self.assertEqual(self.gh_verbs(), ["list"])


class RefreshWiringTests(unittest.TestCase):
    """The workflow step that runs the publisher, pinned so its contract cannot drift."""

    STEP_MARKER = "      - name: Open Or Update The Refresh Pull Request\n"

    def setUp(self) -> None:
        """Cut the publishing step out of the workflow."""
        self.document = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(self.STEP_MARKER, self.document, "the publishing step is no longer named")
        rest = self.document.split(self.STEP_MARKER, 1)[1]
        end = re.search(r"^      - name: ", rest, flags=re.MULTILINE)
        self.step = rest[: end.start()] if end else rest

    def test_the_pr_token_has_no_job_token_fallback(self) -> None:
        """A fallback hides the missing secret, so the script would try and fail to open the PR."""
        self.assertIn("PR_TOKEN: ${{ secrets.PRAETOR_PR_TOKEN }}\n", self.step)
        self.assertNotRegex(self.document, r"PRAETOR_PR_TOKEN\s*\|\|")

    def test_the_job_may_open_a_pull_request_with_its_token(self) -> None:
        """Without this scope the token-less creation fails however the repository is set."""
        job = self.document.split("\njobs:\n", 1)[1]
        scope = r"\n    permissions:\n(      [a-z-]+: [a-z]+\n)*      pull-requests: write\n"
        self.assertRegex(job, scope)

    def test_the_push_token_is_the_job_token(self) -> None:
        """The job's own token is the one the branch push falls back to."""
        self.assertIn("PUSH_TOKEN: ${{ github.token }}\n", self.step)

    def test_the_step_runs_the_publisher_and_publishes_nothing_inline(self) -> None:
        """One implementation of the publishing logic (HISS-19): the script, which is tested."""
        self.assertIn("run: scripts/devcontainer_refresh_publish.sh ", self.step)
        self.assertNotIn("gh pr", self.step)
        self.assertNotIn("git push", self.step)

    def test_the_arguments_match_the_usage_line(self) -> None:
        """The step passes the three arguments the script documents."""
        run_line = re.search(r"run: scripts/devcontainer_refresh_publish\.sh (.+)\n", self.step)
        self.assertIsNotNone(run_line, "the step no longer runs the publisher")
        passed = re.findall(r'"\$([A-Z_]+)[^"]*"', run_line.group(1))
        usage = re.search(r'usage: \$0 ([A-Z_ ]+)"', SCRIPT.read_text(encoding="utf-8"))
        self.assertIsNotNone(usage, "the script no longer documents a usage line")

        self.assertEqual(passed, ["REFRESH_BASE_BRANCH", "REFRESH_BRANCH", "RUNNER_TEMP"])
        self.assertEqual(usage.group(1).split(), ["BASE_BRANCH", "REFRESH_BRANCH", "REPORT_FILE"])
        self.assertIn('"$RUNNER_TEMP/freshness.txt"', run_line.group(1))
        self.assertIn('> "$RUNNER_TEMP/freshness.txt"', self.document)

    def test_the_commit_identity_is_set_for_author_and_committer(self) -> None:
        """--signoff takes the committer identity; an unset one fails on a fresh runner."""
        for name in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME",
                     "GIT_COMMITTER_EMAIL"):
            with self.subTest(variable=name):
                self.assertRegex(self.step, rf"\n          {name}: \$\{{\{{ vars\.PRAETOR_BOT_")


if __name__ == "__main__":
    unittest.main()
