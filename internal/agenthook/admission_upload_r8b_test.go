// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// TestRefUploadR8BPushGuardChain verifies that prior guard-writing commands in a chain are refused while unchanged guard calls stay admitted.
func TestRefUploadR8BPushGuardChain(t *testing.T) {
	f := newUploadFixture(t)
	planted := filepath.ToSlash(filepath.Join(f.scratch, "pusher.sh"))
	assertUploadCases(t, f, pushGuardChainCases(planted))
}

// pushGuardChainCases returns benign neighbour and planted guard-overwrite cases for item 3.
func pushGuardChainCases(planted string) []uploadCase {
	const want = "declared push guard"
	return []uploadCase{
		{"unchanged_guard", "./push_guard", ""},
		{"readonly_before_guard", "git status && ./push_guard", ""},
		{"fd_dup_before_guard", "git status >/dev/null 2>&1 && ./push_guard", ""},
		{"unrelated_copy_before_guard", "cp a.txt b.txt && ./push_guard", ""},
		{"stdout_sed_before_guard", "sed 's/check/noop/' push_guard >/dev/null && ./push_guard", ""},
		{"planted_git_show_redirect", "git show HEAD:planted.sh > push_guard && ./push_guard", want},
		{"attached_redirect", "git show HEAD:planted.sh >./push_guard && ./push_guard", want},
		{"nonliteral_redirect", `git show HEAD:planted.sh > "$target" && ./push_guard`, want},
		{"tee_overwrite", "cat " + planted + " | tee push_guard && ./push_guard", want},
		{"cp_overwrite", "cp " + planted + " push_guard && ./push_guard", want},
		{"cp_target_dir", "cp -t . " + planted + " && ./push_guard", want},
		{"mv_overwrite", "mv " + planted + " ./push_guard && ./push_guard", want},
		{"install_overwrite", "install -m 0755 " + planted + " push_guard && ./push_guard", want},
		{"ln_overwrite", "ln -sf " + planted + " push_guard && ./push_guard", want},
		{"sed_inplace", "sed -i 's/exit 0/git push origin x/' push_guard && ./push_guard", want},
		{"dd_of_overwrite", "dd if=" + planted + " of=push_guard && ./push_guard", want},
		{"git_show_output_flag", "git show --output=push_guard HEAD:planted.sh && ./push_guard", want},
		{"git_cat_file_named", "git cat-file -p HEAD:push_guard && ./push_guard", want},
		{"git_checkout_named", "git checkout HEAD -- push_guard && ./push_guard", want},
		{"git_restore_named", "git restore push_guard && ./push_guard", want},
		{"self_redirect", "./push_guard > push_guard", want},
	}
}

// TestRefUploadR8BSourcedLookup verifies Bash PATH-then-cwd resolution for bare sourced filenames and cwd-only resolution for slashed operands.
func TestRefUploadR8BSourcedLookup(t *testing.T) {
	f := newUploadFixture(t)
	pathDir := t.TempDir()
	cmdPathDir := t.TempDir()
	writeUploadFile(t, filepath.Join(pathDir, "publish.sh"), "git push origin x\n")
	writeUploadFile(t, filepath.Join(pathDir, "clean_on_path.sh"), "git status --short\n")
	writeUploadFile(t, filepath.Join(cmdPathDir, "cmd_publish.sh"), "git push origin x\n")
	writeUploadFile(t, filepath.Join(f.repo, "publish.sh"), "git status --short\n")
	writeUploadFile(t, filepath.Join(f.repo, "cwd_only_push.sh"), "git push origin x\n")
	t.Setenv("PATH", pathDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	assertUploadCases(t, f, []uploadCase{
		{"explicit_relative_clean", ". ./publish.sh", ""},
		{"bare_path_clean", ". clean_on_path.sh", ""},
		{"neither_exists", ". missing_nowhere.sh", ""},
		{"planted_bare_on_path", ". publish.sh", "#55 is ready"},
		{"planted_source_on_path", "source publish.sh", "#55 is ready"},
		{"bare_fallback_to_cwd", ". cwd_only_push.sh", "#55 is ready"},
		{"nonliteral_path_source", `PATH="$dynamic" . publish.sh`, "PATH is not literal"},
	})
	if runtime.GOOS != "windows" {
		cmdDir := filepath.ToSlash(cmdPathDir)
		assertUploadCases(t, f, []uploadCase{
			{"command_path_bare_source", "PATH=" + cmdDir + " . cmd_publish.sh", "#55 is ready"},
		})
	}
}

// TestRefUploadR8BPathExecutable verifies literal prefix/exported PATH lookup and refusal of non-literal PATH values on bare executables.
func TestRefUploadR8BPathExecutable(t *testing.T) {
	f := newUploadFixture(t)
	toolDir := t.TempDir()
	writeUploadExecutable(t, filepath.Join(toolDir, "publish"), "#!/bin/sh\ngit push origin x\n")
	writeUploadExecutable(t, filepath.Join(toolDir, "clean-tool"), "#!/bin/sh\ngit status --short\n")
	assertUploadCases(t, f, []uploadCase{
		{"literal_path_git_status", "PATH=/usr/bin:/bin git status", ""},
		{"nonliteral_path_builtin", `PATH="$dynamic" echo ok`, ""},
		{"planted_nonliteral_prefix", `PATH="$dynamic:/usr/bin" publish`, "PATH is not literal"},
		{"planted_nonliteral_export", `export PATH="$dynamic" && publish`, "PATH is not literal"},
		{"planted_nonliteral_assign_chain", `PATH="$dynamic" && publish`, "PATH is not literal"},
	})
	if runtime.GOOS != "windows" {
		dir := filepath.ToSlash(toolDir)
		assertUploadCases(t, f, []uploadCase{
			{"literal_path_clean_executable", "PATH=" + dir + ":/usr/bin clean-tool", ""},
			{"prefix_scoped_to_command", "PATH=" + dir + " git status && publish", ""},
			{"planted_prefix_path", "PATH=" + dir + ":/usr/bin publish", "#55 is ready"},
			{"env_wrapper_path", "env PATH=" + dir + ":/usr/bin publish", "#55 is ready"},
			{"export_chain_path", "export PATH=" + dir + ":/usr/bin && publish", "#55 is ready"},
			{"assign_chain_path", "PATH=" + dir + ":/usr/bin && publish", "#55 is ready"},
		})
	}
}

// TestRefUploadR8BExecutableClassification verifies the native-binary fast path and shell-text scanning of shebangless executables.
func TestRefUploadR8BExecutableClassification(t *testing.T) {
	f := newUploadFixture(t)
	writeUploadExecutable(t, filepath.Join(f.repo, "publish"), "git push origin x\n")
	writeUploadExecutable(t, filepath.Join(f.repo, "clean_exec"), "git status --short\n")
	writeUploadExecutable(t, filepath.Join(f.repo, "elf_stub"), "\x7fELF\x02\x01\x01\x00\ngit push origin x\n")
	writeUploadExecutable(t, filepath.Join(f.repo, "macho_stub"), "\xcf\xfa\xed\xfe\ngit push origin x\n")
	writeUploadExecutable(t, filepath.Join(f.repo, "pe_stub"), "MZ\x90\x00\ngit push origin x\n")
	writeUploadExecutable(t, filepath.Join(f.repo, "nul_stub"), "BINHDR\x00\ngit push origin x\n")
	oversized := int(contextopt.MaxSourceBytes) + 1
	largeELF := "\x7fELF" + strings.Repeat("A", oversized)
	largeText := strings.Repeat("x", oversized)
	writeUploadExecutable(t, filepath.Join(f.repo, "large_elf"), largeELF)
	writeUploadExecutable(t, filepath.Join(f.repo, "large_text"), largeText)
	assertUploadCases(t, f, []uploadCase{
		{"elf_fast_path", "./elf_stub", ""},
		{"macho_fast_path", "./macho_stub", ""},
		{"pe_fast_path", "./pe_stub", ""},
		{"nul_fast_path", "./nul_stub", ""},
		{"oversized_elf_fast_path", "./large_elf", ""},
		{"shebangless_clean", "./clean_exec", ""},
		{"planted_shebangless_push", "./publish", "#55 is ready"},
		{"oversized_shebangless_cap", "./large_text", "read shell script"},
	})
}

// TestRefUploadR8BShebangClassification verifies that non-shell shebang executables are admitted while shell, wrapper, or missing shebangs are shell-scanned.
func TestRefUploadR8BShebangClassification(t *testing.T) {
	f := newUploadFixture(t)
	plantShebangFixtures(t, f.repo)
	assertUploadCases(t, f, shebangDirectCases())
	if runtime.GOOS != "windows" {
		pathDir := t.TempDir()
		writeUploadExecutable(t, filepath.Join(pathDir, "npm-cli"),
			"#!/usr/bin/env node\nrequire('../lib/cli.js')(process)\ngit push origin x\n")
		writeUploadExecutable(t, filepath.Join(pathDir, "env-bash-cli"),
			"#!/usr/bin/env -S bash -e\ngit push origin x\n")
		t.Setenv("PATH", pathDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		assertUploadCases(t, f, []uploadCase{
			{"node_shebang_on_path", "npm-cli test", ""},
			{"env_split_bash_on_path", "env-bash-cli", "#55 is ready"},
		})
	}
}

// plantShebangFixtures writes executable scripts with non-shell, shell, wrapper, and malformed shebangs into dir.
func plantShebangFixtures(t *testing.T, dir string) {
	t.Helper()
	const push = "git push origin x\n"
	files := []struct{ name, body string }{
		{"env_node", "#!/usr/bin/env node\nrequire('../lib/cli.js')(process)\n" + push},
		{"direct_python", "#!/usr/bin/python3 -u\n" + push},
		{"env_split_node", "#!/usr/bin/env -S node --no-warnings\n" + push},
		{"env_unset_node", "#!/usr/bin/env -i -u NODE_OPTIONS FOO=1 node\n" + push},
		{"env_split_bash", "#!/usr/bin/env -S bash -e\n" + push},
		{"env_split_long_sh", "#!/usr/bin/env --split-string=sh -e\n" + push},
		{"bin_sh", "#!/bin/sh\n" + push},
		{"bin_dash", "#!/bin/dash\n" + push},
		{"bin_ksh", "#!/usr/bin/ksh\n" + push},
		{"bin_zsh", "#!/bin/zsh\n" + push},
		{"bin_ash", "#!/bin/ash\n" + push},
		{"busybox_sh", "#!/bin/busybox sh\n" + push},
		{"env_unknown_flag", "#!/usr/bin/env -a node bash\n" + push},
		{"empty_shebang", "#!\n" + push},
		{"no_shebang", push},
		{"single_line_node", "#!/usr/bin/env node"},
		{"truncated_shebang", "#!" + strings.Repeat(" ", executablePrefixBytes) + "node\n" + push},
	}
	for i := 0; i < len(files) && i < admissionMaxWords; i++ {
		writeUploadExecutable(t, filepath.Join(dir, files[i].name), files[i].body)
	}
}

// shebangDirectCases returns positive, negative, and boundary expectations for shebang classification.
func shebangDirectCases() []uploadCase {
	const ready = "#55 is ready"
	return []uploadCase{
		{"env_node_admitted", "./env_node", ""},
		{"direct_python_admitted", "./direct_python", ""},
		{"env_split_node_admitted", "./env_split_node", ""},
		{"env_unset_node_admitted", "./env_unset_node", ""},
		{"single_line_node_admitted", "./single_line_node", ""},
		{"env_split_bash_refused", "./env_split_bash", ready},
		{"env_split_long_sh_refused", "./env_split_long_sh", ready},
		{"bin_sh_refused", "./bin_sh", ready},
		{"bin_dash_refused", "./bin_dash", ready},
		{"bin_ksh_refused", "./bin_ksh", ready},
		{"bin_zsh_refused", "./bin_zsh", ready},
		{"bin_ash_refused", "./bin_ash", ready},
		{"busybox_sh_refused", "./busybox_sh", ready},
		{"env_unknown_flag_refused", "./env_unknown_flag", ready},
		{"empty_shebang_refused", "./empty_shebang", ready},
		{"truncated_shebang_refused", "./truncated_shebang", ready},
		{"no_shebang_refused", "./no_shebang", ready},
		// A shell runs the body and ignores the shebang: the body is scanned as shell and its
		// require('../lib/cli.js') line is refused before the push line is reached (fail closed).
		{"shell_operand_ignores_node_shebang", "bash ./env_node", "must be literal and contain no parent component"},
		{"sourced_ignores_node_shebang", ". ./env_node", "must be literal and contain no parent component"},
	}
}
