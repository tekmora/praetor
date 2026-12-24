// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dogfood

import (
	"errors"
	"strings"
	"testing"
)

// 3D (HISS-15): a failed git step names the step and keeps its cause; a long output keeps its start and its end
// within the bound, a short one stays whole.
func TestPublicGitErrorKeepsBothEndsOfTheOutput(t *testing.T) {
	cause := errors.New("exit status 128")
	long := "first line\n" + strings.Repeat("remote: progress\n", maxPublicGitExcerpt) + "fatal: the reason"
	got := publicGitError("clone", cause, long)
	message := got.Error()
	if !errors.Is(got, cause) || !strings.HasPrefix(message, "clone: exit status 128 (first line\n") ||
		!strings.HasSuffix(message, "\nfatal: the reason)") || len(message) > maxPublicGitExcerpt+200 {
		t.Errorf("want a bounded error with both ends of the output, got %d bytes", len(message))
	}
	if short := publicGitError("checkout", cause, "fatal: no").Error(); short != "checkout: exit status 128 (fatal: no)" {
		t.Errorf("short output = %q", short)
	}
}
