// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func controllerDoc(path string) string {
	return "hooks: {controller_checkout: " + strconv.Quote(path) + "}"
}

func TestOperatorControllerCheckout_Positive_WorkstationLayer(t *testing.T) {
	checkout := filepath.Join(t.TempDir(), "controller")
	policy, err := loadOperatorDocs(t, "", controllerDoc(checkout))
	if err != nil {
		t.Fatal(err)
	}
	if got := policy.OperatorSettings().Hooks.ControllerCheckout; got != checkout {
		t.Errorf("controller checkout = %q, want %q", got, checkout)
	}
}

func TestOperatorControllerCheckout_Negative_HostDataAndShape(t *testing.T) {
	checkout := filepath.Join(t.TempDir(), "controller")
	if _, err := loadOperatorDocs(t, controllerDoc(checkout), ""); err == nil || !strings.Contains(err.Error(), "hooks.controller_checkout") {
		t.Errorf("fleet layer: error = %v, want hooks.controller_checkout host-data refusal", err)
	}
	for _, value := range []string{"relative/controller", "./controller", checkout + string(filepath.Separator) + ".." + string(filepath.Separator) + "x", "$HOME/controller"} {
		if _, err := loadOperatorDocs(t, "", controllerDoc(value)); err == nil || !strings.Contains(err.Error(), "hooks.controller_checkout") {
			t.Errorf("value %q: error = %v, want hooks.controller_checkout", value, err)
		}
	}
}

func TestOperatorControllerCheckout_Boundary_EmptyAndDefault(t *testing.T) {
	if got := DefaultOperatorSettings().Hooks.ControllerCheckout; got != "" {
		t.Errorf("default controller checkout = %q, want none", got)
	}
	policy, err := loadOperatorDocs(t, "", controllerDoc(""))
	if err != nil {
		t.Fatal(err)
	}
	if got := policy.OperatorSettings().Hooks.ControllerCheckout; got != "" {
		t.Errorf("empty declaration = %q", got)
	}
}
