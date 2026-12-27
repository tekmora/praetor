// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// StatusContextApps pins single required status checks to a GitHub App: the status check context
// to the integration_id of the App. The manifest names the App by a slug praetor knows or by its
// integration id; decoding resolves the slug, so every reader compares one number.
type StatusContextApps map[string]int

// UnmarshalYAML reads the mapping node by node, because a plain map decode would accept a context
// written as a number and would name no context in its errors. A repeated context is refused.
func (a *StatusContextApps) UnmarshalYAML(node *yaml.Node) error {
	if err := validateStatusContextAppsNode(node); err != nil {
		return err
	}
	if len(node.Content)/2 > MaxDeclaredStatusContexts {
		return fmt.Errorf("status_context_apps exceeds %d entries", MaxDeclaredStatusContexts)
	}
	apps := make(StatusContextApps, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content) && i < 2*MaxDeclaredStatusContexts; i += 2 {
		key := node.Content[i]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
			return fmt.Errorf("status_context_apps entry %d: context must be a string", i/2)
		}
		if _, repeated := apps[key.Value]; repeated {
			return fmt.Errorf("status_context_apps duplicate context %.80q", key.Value)
		}
		id, err := statusContextAppID(node.Content[i+1])
		if err != nil {
			return fmt.Errorf("status_context_apps context %.80q: %w", key.Value, err)
		}
		apps[key.Value] = id
	}
	*a = apps
	return nil
}

// validateStatusContextAppsNode refuses every shape but a mapping. The section decoder asks it
// too: yaml never calls UnmarshalYAML for null, which would read as an unset key.
func validateStatusContextAppsNode(node *yaml.Node) error {
	if node != nil && node.Kind != yaml.MappingNode {
		return errors.New("status_context_apps must map status contexts to an app slug or an integration id")
	}
	return nil
}

// statusContextAppID reads one App: a known slug, or an integration id written as a plain decimal
// number. validate refuses an id that is not positive.
func statusContextAppID(node *yaml.Node) (int, error) {
	if node.Kind != yaml.ScalarNode {
		return 0, errors.New("app must be a slug or a positive integration id")
	}
	switch node.Tag {
	case "!!str":
		return statusContextAppSlugID(node.Value)
	case "!!int":
		id, err := strconv.Atoi(node.Value)
		if err != nil || strconv.Itoa(id) != node.Value {
			return 0, fmt.Errorf("integration id %.40s must be a plain decimal integer", node.Value)
		}
		return id, nil
	default:
		return 0, fmt.Errorf("app %.40q must be a slug or a positive integration id", node.Value)
	}
}

// statusContextAppSlugID resolves a slug from the table status_checks_app reads. An unknown slug
// is refused with the way to its id, since praetor resolves none over the network.
func statusContextAppSlugID(slug string) (int, error) {
	if id, known := statusChecksAppIDs[slug]; known {
		return id, nil
	}
	if strings.TrimSpace(slug) == "" {
		return 0, errors.New("app cannot be empty")
	}
	if _, err := strconv.Atoi(slug); err == nil {
		return 0, fmt.Errorf("app %.40q is text: write the integration id as a number, without quotes", slug)
	}
	return 0, fmt.Errorf("app %.80q is unknown (known slugs: %s): give its integration id instead, the field id of GET apps/%s",
		slug, knownStatusChecksApps(), url.PathEscape(slug))
}

// validate holds decoded entries and those a caller builds to the bounds of status_contexts.
func (a StatusContextApps) validate() error {
	if len(a) > MaxDeclaredStatusContexts {
		return fmt.Errorf("status_context_apps exceeds %d entries", MaxDeclaredStatusContexts)
	}
	contexts := slices.Sorted(maps.Keys(a))
	for i := 0; i < len(contexts) && i < MaxDeclaredStatusContexts; i++ {
		if err := validateStatusContext(contexts[i]); err != nil {
			return fmt.Errorf("status_context_apps context %.80q: %w", contexts[i], err)
		}
		if a[contexts[i]] <= 0 {
			return fmt.Errorf("status_context_apps context %.80q: integration id %d must be positive", contexts[i], a[contexts[i]])
		}
	}
	return nil
}

// StatusCheckPins answers which GitHub App each required status check is bound to. The zero value
// binds none.
type StatusCheckPins struct {
	own         StatusContextApps
	defaultID   int
	defaultSlug string
}

// StatusCheckPins resolves the pins b declares. It is the one place that ranks them: a context's
// own status_context_apps entry wins over status_checks_app, the default of every other context.
func (b BranchProtectionPolicy) StatusCheckPins() (StatusCheckPins, error) {
	id, err := StatusChecksAppIntegrationID(b.StatusChecksApp)
	if err != nil {
		return StatusCheckPins{}, err
	}
	return StatusCheckPins{own: b.StatusContextApps, defaultID: id, defaultSlug: b.StatusChecksApp}, nil
}

// Declared reports whether any status check is pinned.
func (p StatusCheckPins) Declared() bool { return len(p.own) > 0 || p.defaultID > 0 }

// IntegrationID is the integration_id the status check context must carry, or 0 for one that any
// source may report.
func (p StatusCheckPins) IntegrationID(context string) int {
	if id, pinned := p.own[context]; pinned {
		return id
	}
	return p.defaultID
}

// Describe names the integration_id context must carry and the setting it comes from, or "none".
func (p StatusCheckPins) Describe(context string) string {
	if id, pinned := p.own[context]; pinned {
		return fmt.Sprintf("%d (status_context_apps)", id)
	}
	if p.defaultID > 0 {
		return fmt.Sprintf("%d (%s)", p.defaultID, p.defaultSlug)
	}
	return "none"
}

// Renamed returns p with the old name of a renamed context bound as its new name is. p keeps its
// own entries.
func (p StatusCheckPins) Renamed(oldName, newName string) StatusCheckPins {
	id, pinned := p.own[newName]
	if !pinned {
		return p
	}
	p.own = maps.Clone(p.own)
	p.own[oldName] = id
	return p
}

// UnrequiredContextApps lists, sorted, the contexts status_context_apps names and required lacks.
func (b BranchProtectionPolicy) UnrequiredContextApps(required []string) []string {
	known := make(map[string]bool, len(required))
	for _, context := range required {
		known[context] = true
	}
	return slices.DeleteFunc(slices.Sorted(maps.Keys(b.StatusContextApps)), func(context string) bool { return known[context] })
}

// WithoutContextApps returns b minus the status_context_apps entries of contexts. b keeps its own.
func (b BranchProtectionPolicy) WithoutContextApps(contexts []string) BranchProtectionPolicy {
	b.StatusContextApps = maps.Clone(b.StatusContextApps)
	for _, context := range contexts {
		delete(b.StatusContextApps, context)
	}
	return b
}
