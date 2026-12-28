#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
#
# SPDX-License-Identifier: EUPL-1.2

set -euo pipefail

# Sourced by the matrix after its main selection. Use the caller's show
# function to append every stream, even after an earlier selection failed.
adopt=${1:?}
cli=${2:?}
cli_half=${3:?}
if [ "${ADOPT:?}" = true ]; then
  go test -json -count=1 -timeout 30m "${adopt##-*}" >"$RUNNER_TEMP/run-2.json" 2>&1 || status=$?
  show "$RUNNER_TEMP/run-2.json"
else
  echo "run-2 skipped: adopt is not selected"
fi
if [ "${CLI:?}" = true ]; then
  go test -json -count=1 -timeout 30m -run "$cli_half" "${cli##-*}" >"$RUNNER_TEMP/run-3.json" 2>&1 || status=$?
  show "$RUNNER_TEMP/run-3.json"
  go test -json -count=1 -timeout 30m -skip "$cli_half" "${cli##-*}" >"$RUNNER_TEMP/run-4.json" 2>&1 || status=$?
  show "$RUNNER_TEMP/run-4.json"
else
  echo "run-3/run-4 skipped: CLI is not selected"
fi
if [ "${status:?}" -ne 0 ]; then
  echo "::error::One or more package selections failed with exit status $status."
fi
