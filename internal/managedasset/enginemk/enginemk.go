// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Package enginemk holds the managed engine Makefile fragment and launcher paths that adoption writes and the
// test-timeout audit reads. It imports nothing, so both internal/adopt and internal/forge can use it without an
// import cycle through internal/managedasset.
package enginemk

// The managed paths, the include line adoption inserts at the top of a root Makefile, and the fragment's exact text.
const (
	EngineLauncherPath    = ".config/lefthook/engine.sh"
	EngineMakefilePath    = ".config/praetor/engine.mk"
	EngineMakefileInclude = "-include " + EngineMakefilePath
	EngineMakefileContent = "# Praetor engine resolution; included by Makefiles to align $(PRAETORCTL) with the hook launcher (#906).\n" +
		"ifneq ($(wildcard " + EngineLauncherPath + "),)\n" +
		"PRAETOR_ENGINE = $(eval PRAETOR_ENGINE := $(or $(shell sh " + EngineLauncherPath + " --print-path),$(error praetor hooks: engine launcher failed to resolve praetorctl)))$(PRAETOR_ENGINE)\n" +
		"PRAETORCTL ?= $(PRAETOR_ENGINE)\n" +
		"endif\n\n" +
		"praetor_engine_goal := $(.DEFAULT_GOAL)\n" +
		".PHONY: praetor-engine-path\n" +
		"praetor-engine-path:\n" +
		"\t@echo $(PRAETORCTL)\n" +
		".DEFAULT_GOAL := $(praetor_engine_goal)\n"
)
