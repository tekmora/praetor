// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/forge"
)

const (
	releaseOwnPublisherRule   = "release-own-publisher"
	maxReleasePackages        = 1024
	skipReleaseOwnNoConfig    = "[SKIP] " + releaseOwnPublisherRule + " not checked: no release-please configuration at the paths read."
	skipReleaseOwnNoPublisher = "[SKIP] " + releaseOwnPublisherRule + " not checked: no workflow under .github/workflows publishes a GitHub release."
)

// AuditOwnReleasePublisher requires release-please to leave release creation to an own publisher.
// Repositories without a release-please configuration or publishing workflow skip the check and say so.
func AuditOwnReleasePublisher(ctx context.Context, root string) (string, error) {
	if ctx == nil {
		return "", errors.New("[FAIL] release-own-publisher: the audit requires a context")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	configs, err := ownReleaseConfigs(ctx, root)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s: %w", releaseOwnPublisherRule, err)
	}
	if len(configs) == 0 {
		return skipReleaseOwnNoConfig, nil
	}
	prefix := simpleReleasePrefix(configs)
	publishers, separate, err := forge.MeasureReleasePublishersForPrefix(ctx, root, prefix)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s: %w", releaseOwnPublisherRule, err)
	}
	if len(publishers) == 0 && len(separate) != 0 {
		return fmt.Sprintf("[PASS] %s: release-please component %q is disjoint from publishing workflow(s): %s.",
			releaseOwnPublisherRule, prefix, strings.Join(separate, ", ")), nil
	}
	if len(publishers) == 0 {
		return skipReleaseOwnNoPublisher, nil
	}
	return judgeOwnReleaseConfigs(configs, publishers)
}

var componentTagName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

// simpleReleasePrefix accepts only an explicit component in a single simple root
// package. Unknown strategies, plugins and config overrides retain the normal gate.
func simpleReleasePrefix(configs map[string][]byte) string {
	if len(configs) != 1 {
		return ""
	}
	config, err := decodeReleaseConfig(configs["release-please-config.json"])
	if err != nil {
		return ""
	}
	delete(config, "$schema")
	packages, ok := config["packages"].(map[string]any)
	if !ok || len(config) != 1 || len(packages) != 1 {
		return ""
	}
	pkg, ok := packages["."].(map[string]any)
	if !ok {
		return ""
	}
	return simplePackageComponent(pkg)
}

// simplePackageComponent requires a literal component and rejects unrecognized package options.
func simplePackageComponent(pkg map[string]any) string {
	component, named := pkg["component"].(string)
	if !named || pkg["release-type"] != "simple" || pkg["include-component-in-tag"] != true ||
		pkg["package-name"] != component || !componentTagName.MatchString(component) {
		return ""
	}
	for key := range pkg {
		switch key {
		case "release-type", "component", "package-name", "include-component-in-tag",
			"version-file", "changelog-path", "bump-minor-pre-major":
		default:
			return ""
		}
	}
	return component
}
