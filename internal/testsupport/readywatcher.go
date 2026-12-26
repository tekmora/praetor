// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

// ReadyWatcherBash is a stand-in for bash, first on PATH in front of the remote workspace script of admission. The script
// starts its watcher as "bash -c SCRIPT praetor-admit-watch LIMIT PID". That one waits here until the file FIXTURE_READY
// exists, so the limit of a test step counts from the moment the step says it is ready, however slowly a busy host starts
// it. With FIXTURE_CANCEL set the watcher then finds its input closed, as after a lost connection. Every other call goes to
// FIXTURE_BASH at once. The wait ends after 1500 looks, over 30 seconds, so a step that never gets ready leaves no process
// behind.
const ReadyWatcherBash = `#!/bin/sh
if [ "$3" = praetor-admit-watch ]; then
    i=0
    while [ ! -e "$FIXTURE_READY" ] && [ "$i" -lt 1500 ]; do sleep 0.02; i=$((i + 1)); done
    if [ -n "${FIXTURE_CANCEL:-}" ]; then exec </dev/null; fi
fi
exec "$FIXTURE_BASH" "$@"
`
