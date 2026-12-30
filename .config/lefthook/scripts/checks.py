"""Scoped, read-only file and Go checks used by hooks and Make targets."""

import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

from common import HookError, clean_env, paths, present_files, resolved_relative_to, run
from privacy import PRIVATE_STATE_ERROR
from toolchain import checked_codespell, make_program, require_floors

GO_CONFIG = {"go.mod", "go.sum", "go.work", "go.work.sum", "Makefile",
             ".golangci.yml", ".gosec.json"}
# Every suffix `go build` compiles or links into a package: go/build's fileListForExt, which
# sorts cgo, assembler, Fortran, SWIG and .syso inputs into a Package's file lists.
GO_EXTENSIONS = {".go", ".c", ".cc", ".cpp", ".cxx", ".m", ".h", ".hh", ".hpp", ".hxx",
                 ".f", ".F", ".for", ".f90", ".s", ".S", ".sx", ".swig", ".swigcxx", ".syso"}
# What `compile-context --verify` reads or checks: canonical AGENTS.md and .agents/ (personas,
# skills, plugin copies), the six vendor files (internal/agentcontext/render.go
# vendorTargets) and the vendor persona directories (compiler.CompileAgentSurfaces).
# test_context_changed_covers_every_compile_context_path runs the real compile-context and
# fails if it writes a path these do not match.
CONTEXT = {"AGENTS.md", "AGENTS.readonly.md", "CLAUDE.md", ".windsurfrules",
           ".github/copilot-instructions.md", ".gemini/GEMINI.md", ".codex/rules.md"}
# .claude/skills/ is the client skill directory compile-context copies register skills to
# (vendorTargets skillDir, compiler.VerifyClientSkills).
CONTEXT_PREFIXES = (".agents/", ".cursor/rules/", ".claude/agents/", ".claude/skills/",
                    ".codex/agents/", ".gemini/agents/", ".github/agents/")
# The extensions semgrep assigns each language a rule can target, from semgrep's language
# table (semgrep_interfaces/lang.json, "exts", semgrep 1.178.0). Keyed by the names
# .config/semgrep/hiss-invariants.yml uses; test_semgrep_suffixes_cover_every_rule_language
# fails when a rule names a language missing here.
SEMGREP_LANGUAGE_EXTENSIONS = {
    "go": {".go"},
    "python": {".py", ".pyi"},
    "rust": {".rs"},
    "c": {".c", ".h"},
    "cpp": {".cc", ".cpp", ".cxx", ".c++", ".pcc", ".tpp", ".C", ".h", ".hh", ".hpp", ".hxx",
            ".inl", ".ipp"},
    "javascript": {".cjs", ".js", ".jsx", ".mjs"},
    "typescript": {".ts", ".tsx"},
}
SEMGREP_SUFFIXES = frozenset().union(*SEMGREP_LANGUAGE_EXTENSIONS.values())
# `go run` rebuilds the CLI before the gate starts its own clock. The gate enforces its run
# deadline itself; this margin only keeps the hook from killing it before it can report
# which deadline fired.
GATE_LAUNCH_MARGIN = 120
# Bounds `gate deadline --json`: a build of the CLI and one environment read.
GATE_QUERY_TIMEOUT = 300
# The repository's own CLI, built from the checked snapshot.
CLI = ["go", "run", "./cmd/standardsctl"]
# The scanner `praetorctl security govuln` starts, by the name PATH resolves (toolchain.BY_NAME).
GOVULN_SCANNER = ["govulncheck"]
# Trivy scan configuration for tool modules; matches CI security.yml.
# Order: engine-prepush-trivy-tool-modules-20261027.
TRIVY_SCANNERS = ("vuln",)
TRIVY_SEVERITY = ("HIGH", "CRITICAL")
TRIVY_TIMEOUT = 300
MAX_TOOL_MODULE_DIRS = 64


def context_changed(names):
    return any(name in CONTEXT or name.startswith(CONTEXT_PREFIXES) for name in names)


def parallel(commands, directory):
    """Bound concurrency and collect every error; no result is silently dropped."""
    failures = []
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = []
        for cmd in commands:
            env = clean_env()
            env.update(getattr(cmd, "env", None) or {})
            jobs.append((cmd, pool.submit(run, cmd, cwd=directory, env=env, timeout=600)))
        for cmd, future in jobs:
            try:
                output = future.result()
                if output:
                    print(output.decode(errors="replace"), end="")  # caveman:not-applicable untrusted-passthrough
            except HookError as error:
                failures.append(str(error))
    if failures:
        raise HookError("\n".join(failures))


def text_checks(directory, names):
    """Scan non-binary files for merge markers and Python or JSON syntax errors.

    Collects all non-binary paths and forwards them to spelling verification.
    """
    text_files = []
    for name in names:
        path = directory / name
        raw = path.read_bytes()
        if b"\0" in raw:
            continue
        text_files.append(name)
        text = raw.decode("utf-8", errors="replace")
        if re.search(r"(?m)^(<{7} |={7}$|>{7} )", text):
            raise HookError(f"{name}: unresolved merge marker")
        if path.suffix == ".py":
            try:
                ast.parse(raw, filename=name)
            except (SyntaxError, UnicodeError) as error:
                raise HookError(str(error)) from error
        if path.suffix == ".json":
            try:
                json.loads(raw)
            except (ValueError, UnicodeError) as error:
                raise HookError(f"{name}: {error}") from error
    spelling_check(directory, text_files)


# The spelling check caps input to comply with HISS-02 bounded loops and avoid runaway subprocess batches.
MAX_SPELLING_PATHS = 10000


def spelling_check(directory, names):
    """Check text with the repository's codespell config, when opted in.

    Vendored hook policies need not enable spelling. Once .codespellrc exists,
    a missing executable, an outdated version, or a failed check refuses the change.
    Batches keep staged path lists below platform command-line limits, as gofmt_check
    does, and staged paths are capped at MAX_SPELLING_PATHS to comply with HISS-02.
    """
    if not names or not (directory / ".codespellrc").is_file():
        return
    if len(names) > MAX_SPELLING_PATHS:
        raise HookError(f"spelling check path count exceeds {MAX_SPELLING_PATHS}")
    checked_codespell()
    for start in range(0, len(names), GOFMT_BATCH):
        run(["codespell", "--config", ".codespellrc", "--", *names[start:start + GOFMT_BATCH]],
            cwd=directory, timeout=120)


# Go's own convention: a directory with this name holds inputs, never source. is_fixture
# applies it to a file list and semgrep_commands applies it to a whole-tree scan, so both
# forms of one scan agree on what the corpus is.
FIXTURE_DIRECTORY = "testdata"


def is_fixture(name):
    """Report whether a path is fixture input rather than source this repository owns."""
    slashed = name.replace("\\", "/")
    return slashed.startswith(FIXTURE_DIRECTORY + "/") or f"/{FIXTURE_DIRECTORY}/" in slashed


# A Helm chart renders YAML; its templates are not YAML. "{{- if }}" is a syntax
# error to every YAML parser, so a template can never pass yamllint, while the
# chart's own Chart.yaml and values.yaml are ordinary documents and stay in scope.
# Helm renders templates/ recursively, so a template sits at any depth below it;
# matching only a direct child would block every commit staging the first
# template someone files under templates/rbac/ or templates/tests/.
CHART_MANIFEST = "Chart.yaml"
CHART_TEMPLATE_DIRECTORY = "templates"


def is_chart_template(directory, name):
    """Report whether a path is a Helm chart template rather than a YAML document."""
    parts = Path(name.replace("\\", "/")).parts
    # The last part is the file name; a chart root is whatever directory holds
    # Chart.yaml next to the templates/ directory the file sits under.
    for index in range(len(parts) - 1):
        if parts[index] != CHART_TEMPLATE_DIRECTORY:
            continue
        if (directory / Path(*parts[:index]) / CHART_MANIFEST).is_file():
            return True
    return False


# gofmt_check hands gofmt at most this many files per run, so a whole-tree check stays under
# the Windows command-line limit (32,767 characters) however many Go files the tree holds.
GOFMT_BATCH = 200


def gofmt_check(directory, names):
    """Fail when a Go source file among names is not gofmt-clean.

    The one gofmt check: the pre-commit hook runs it on the staged set, and `make fmt-check`
    (hooks.py fmt-check), which CI calls, runs it on every tracked Go file. testdata holds
    inputs to the rules, not source governed by them: a HISS-10 fixture is deliberately
    unformatted because that is what it demonstrates, and a semgrep fixture deliberately
    violates an invariant. Go itself never builds testdata either.
    """
    gofiles = [name for name in names if name.endswith(".go") and not is_fixture(name)]
    unformatted = []
    for start in range(0, len(gofiles), GOFMT_BATCH):
        output = run(["gofmt", "-l", *gofiles[start:start + GOFMT_BATCH]], cwd=directory)
        if output:
            unformatted.append(output.decode())
    if unformatted:
        raise HookError("Run gofmt and stage the intended changes:\n" + "".join(unformatted))


def lint_commands(directory, files):
    """Return one command per linter that has files to check among files, in a fixed order.

    These are the tools held to a version floor (.config/lefthook/tool-floors.txt): each
    command starts with the tool's name, which file_checks hands to require_floors before
    anything runs. A linter with no file of its type yields no command and is not probed.
    """
    groups = [(["shellcheck"], lambda p: p.endswith(".sh")),
              (["actionlint"], lambda p: p.startswith(".github/workflows/")
               and p.endswith((".yml", ".yaml"))),
              (["hadolint"], lambda p: Path(p).name == "Dockerfile"),
              (["yamllint", "--strict", "-d", "{extends: relaxed, rules: {line-length: disable}}"],
               lambda p: p.endswith((".yml", ".yaml")) and not is_chart_template(directory, p))]
    commands = []
    for command, predicate in groups:
        matches = [name for name in files if predicate(name)]
        if matches:
            commands.append([*command, *matches])
    return commands


GOLANGCI_TOOL_PACKAGES = {
    "github.com/golangci/golangci-lint/v2/cmd/golangci-lint",
    "github.com/golangci/golangci-lint/cmd/golangci-lint",
}


def golangci_lint_command(directory, packages):
    """Run the declared golangci-lint tool module, refusing an unpinned fallback."""
    for modfile in ("tools/lint/go.mod", "tools/go/go.mod"):
        if not (directory / modfile).is_file():
            continue
        listed = run(["go", "list", f"-modfile={modfile}", "tool"], cwd=directory,
                     env=clean_env())
        tools = {line.strip() for line in listed.decode("utf-8").splitlines()}
        if tools & GOLANGCI_TOOL_PACKAGES:
            # A second lint on this host waits for the first one's lock instead of failing
            # the push with "parallel golangci-lint is running" (#855).
            return ["go", "tool", f"-modfile={modfile}", "golangci-lint",
                    "run", "--allow-serial-runners", *packages]
    raise HookError("golangci-lint has no pinned tool directive; add a pinned tool to "
                    "tools/lint/go.mod (preferred) or tools/go/go.mod before pushing Go changes")


# The harness self-tests a change to the hook policy runs. These suites travel with the
# policy; the scripts/ suites exist only where the snapshot carries them.
SELF_TESTS = (".config/lefthook/scripts/test_hooks.py",
              ".config/lefthook/scripts/test_security_scope.py",
              ".config/lefthook/scripts/test_checkpoint.py",
              ".config/lefthook/scripts/test_race_packages.py")
OPTIONAL_SELF_TESTS = ("scripts/test_checkpoint_hooks.py", "scripts/test_praetor_hook.py")
SPELLING_SELF_TEST = ".config/lefthook/scripts/test_spelling.py"


def self_test_commands(directory):
    """Return the policy validation and one command per self-test suite in directory.

    Each suite runs under sys.executable: the interpreter .config/lefthook/python.sh resolved
    for this hook, so a suite never runs under a second interpreter named by a command (#339).
    Spelling self-tests run only when the repository configures codespell (.codespellrc).
    """
    suites = [*SELF_TESTS]
    if (directory / ".codespellrc").is_file() and (directory / SPELLING_SELF_TEST).is_file():
        suites.append(SPELLING_SELF_TEST)
    suites.extend(name for name in OPTIONAL_SELF_TESTS if (directory / name).exists())
    return [["lefthook", "validate"], *([sys.executable, "-B", suite] for suite in suites)]


HOOK_LINT_SUITE = "scripts/test_emitted_hook_lint.py"
HOOK_SOURCE_PREFIXES = (".config/lefthook/scripts/", ".config/agent/hooks/")
HOOK_LINT_BIN_ENV = "PRAETOR_HOOK_LINT_BIN"
HOOK_LINT_LOCK = ".config/hook-lint/requirements.txt"
HOOK_LINT_GO_MOD = "tools/go/go.mod"
HOOK_LINT_VENV_TIMEOUT = 120
HOOK_LINT_PIP_TIMEOUT = 300
HOOK_LINT_GO_TIMEOUT = 300


class Command(list):
    """Command argv with optional environment overrides."""

    def __init__(self, args, env=None):
        super().__init__(args)
        self.env = dict(env) if env else None


def hook_sources_changed(names):
    """Report whether pushed paths include hook sources or the hook lint test itself."""
    return any(name == HOOK_LINT_SUITE or name.startswith(HOOK_SOURCE_PREFIXES) for name in names)


def load_hook_lint(directory):
    path = directory / HOOK_LINT_SUITE
    if not path.is_file():
        return None
    scripts_dir = str((directory / "scripts").resolve())
    added = False
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
        added = True
    try:
        spec = importlib.util.spec_from_file_location("test_emitted_hook_lint", path)
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if added and scripts_dir in sys.path:
            sys.path.remove(scripts_dir)


def hook_lint_digest(directory):
    """Return the 16-hex digest of what a built toolchain depends on.

    Both locks of the pushed snapshot and the interpreter: a venv does not outlive the Python it
    was made with, so a Python upgrade must build a new one instead of reusing a dead one.
    """
    req_file = directory / HOOK_LINT_LOCK
    go_mod_file = directory / HOOK_LINT_GO_MOD
    if not req_file.is_file():
        raise HookError(f"hook lint requirements lock missing: {req_file}")
    if not go_mod_file.is_file():
        raise HookError(f"hook lint go.mod missing: {go_mod_file}")
    hasher = hashlib.sha256()
    hasher.update(req_file.read_bytes())
    hasher.update(go_mod_file.read_bytes())
    hasher.update(sys.version.encode())
    return hasher.hexdigest()[:16]


def hook_lint_cache_root(cache_home=None):
    """Return the folder that holds the hook lint toolchain builds."""
    if cache_home is None:
        env_cache = os.environ.get("XDG_CACHE_HOME")
        cache_base = Path(env_cache).expanduser() if env_cache else Path.home() / ".cache"
    else:
        cache_base = Path(cache_home)
    return cache_base / "praetor" / "hook-lint"


def venv_bin(venv):
    """Return the directory of a venv's executables on this platform."""
    return venv / ("Scripts" if os.name == "nt" else "bin")


def _install_hook_lint_venv(build, directory, runner):
    try:
        runner([sys.executable, "-m", "venv", str(build)],
               cwd=directory, env=clean_env(), timeout=HOOK_LINT_VENV_TIMEOUT)
    except (HookError, OSError) as error:
        raise HookError(f"hook lint toolchain provisioning failed (venv): {error}\n"
                        "CI command: python3 -m venv <dir>") from error


def _install_hook_lint_pip(build, directory, runner):
    python = venv_bin(build) / ("python.exe" if os.name == "nt" else "python")
    try:
        runner([str(python), "-m", "pip", "install", "--require-hashes", "-r", str(directory / HOOK_LINT_LOCK)],
               cwd=directory, env=clean_env(), timeout=HOOK_LINT_PIP_TIMEOUT)
    except (HookError, OSError) as error:
        raise HookError(f"hook lint toolchain provisioning failed (pip install): {error}\n"
                        f"CI command: <dir>/bin/python -m pip install --require-hashes -r {HOOK_LINT_LOCK}") from error


def _install_hook_lint_go(build, directory, runner):
    ci = f"GOBIN=<dir>/bin go install -modfile={HOOK_LINT_GO_MOD} mvdan.cc/gofumpt mvdan.cc/sh/v3/cmd/shfmt"
    if shutil.which("go") is None:
        raise HookError(f"hook lint toolchain provisioning failed (go missing): 'go' not found on PATH\nCI command: {ci}")
    go_env = clean_env()
    go_env["GOBIN"] = str(venv_bin(build))
    try:
        runner(["go", "install", f"-modfile={(directory / HOOK_LINT_GO_MOD).as_posix()}",
                "mvdan.cc/gofumpt", "mvdan.cc/sh/v3/cmd/shfmt"],
               cwd=directory, env=go_env, timeout=HOOK_LINT_GO_TIMEOUT)
    except (HookError, OSError) as error:
        raise HookError(f"hook lint toolchain provisioning failed (go install): {error}\nCI command: {ci}") from error


def _ready_hook_lint_bin(root, pointer, digest):
    """Return the executables of the build the pointer names, or None when there is none."""
    try:
        name = pointer.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    bin_dir = venv_bin(root / name)
    return bin_dir if name.startswith(f"{digest}-") and bin_dir.is_dir() else None


def _publish_hook_lint_build(root, pointer, build):
    """Name a finished build in the pointer file, atomically."""
    with tempfile.NamedTemporaryFile("w", dir=root, delete=False, encoding="utf-8") as handle:
        handle.write(build.name)
    os.replace(handle.name, pointer)


def provision_hook_lint(directory, cache_home=None, runner=run):
    """Return the bin directory of the pinned hook lint toolchain, built once per digest.

    The same steps as CI's Install Pinned Hook Lint Toolchain. A venv's scripts hold its absolute
    path, on Windows inside their .exe launchers, so a build cannot be renamed into place: each
    build keeps its own folder, and a pointer file written last names the finished one. An
    interrupted or failed build is never used, and two parallel pushes each finish a valid one.
    """
    digest = hook_lint_digest(directory)
    root = hook_lint_cache_root(cache_home)
    pointer = root / f"{digest}.ready"
    ready = _ready_hook_lint_bin(root, pointer, digest)
    if ready is not None:
        return ready
    root.mkdir(parents=True, exist_ok=True)
    build = Path(tempfile.mkdtemp(dir=root, prefix=f"{digest}-"))
    try:
        _install_hook_lint_venv(build, directory, runner)
        _install_hook_lint_pip(build, directory, runner)
        _install_hook_lint_go(build, directory, runner)
        _publish_hook_lint_build(root, pointer, build)
    except BaseException:
        shutil.rmtree(build, ignore_errors=True)
        raise
    return venv_bin(build)


def require_hook_lint_tools(directory, environ=None):
    """Require the pinned hook lint toolchain before running the suite (HISS-19, HISS-21)."""
    module = load_hook_lint(directory)
    if module is None:
        return
    pins = module.toolchain_pins()
    failures = []
    for tool in (*module.TOOLS, *module.GO_PINNED_TOOLS):
        _, problem, _ = module.resolve_tool(tool, pins, environ=environ)
        if problem is not None:
            failures.append(problem)
    if failures:
        raise HookError("\n".join(failures))


def file_checks(directory, names):
    """Run formatting, text integrity, linters and policy self-tests on changed files."""
    files = present_files(directory, names)
    if any(name == ".workingdir" or name.startswith(".workingdir/") for name in files):
        raise HookError(PRIVATE_STATE_ERROR)
    text_checks(directory, files)
    gofmt_check(directory, files)
    commands = lint_commands(directory, files)
    # A linter below its floor gives a verdict the tree was never measured with (#343), so
    # the version is settled before any of them runs.
    require_floors(command[0] for command in commands)
    if any(name in {"lefthook.yml", ".codex/hooks.json", ".claude/settings.json",
                    ".gemini/settings.json", ".agents/plugins/praetor/hooks.json",
                    ".agents/plugins/praetor/praetor_hook.py", "scripts/test_checkpoint_hooks.py",
                    "scripts/test_praetor_hook.py"}
           or name.startswith((".config/lefthook/", ".config/agent/", ".config/semgrep/")) for name in files):
        commands.extend(self_test_commands(directory))
    if hook_sources_changed(names) and (directory / HOOK_LINT_SUITE).is_file():
        hook_env = {HOOK_LINT_BIN_ENV: str(provision_hook_lint(directory))}
        require_hook_lint_tools(directory, environ=hook_env)
        commands.append(Command([sys.executable, "-B", HOOK_LINT_SUITE], env=hook_env))
    if context_changed(names):
        commands.append([*CLI, "compile-context", "--verify"])
    parallel(commands, directory)


def decode_packages(raw):
    text = raw.decode()
    decoder = json.JSONDecoder()
    packages = []
    offset = 0
    for _ in range(len(text) + 1):
        if offset >= len(text):
            return packages
        item, offset = decoder.raw_decode(text, offset)
        packages.append(item)
        while offset < len(text) and text[offset].isspace():
            offset += 1
    raise HookError("Go package listing exceeded its input bound")


def package_relative(path, directory):
    """Return a Go package directory relative to the snapshot as a slash path.

    A directory outside the snapshot is a HookError naming it, never an uncaught ValueError
    traceback. go_packages and local_package_patterns both confine `go list` output this way.
    """
    try:
        return resolved_relative_to(path, directory).as_posix()
    except ValueError as error:
        raise HookError(f"Go package directory is outside the checked snapshot: {path}") from error


def _resolve_test_embeds(directory, packages):
    """Go resolves test embed patterns only when listing tests."""
    def unresolved(pkg):
        """Identify packages whose test embed patterns still need file lists."""
        return (pkg.get("TestEmbedPatterns") and not pkg.get("TestEmbedFiles")
                or pkg.get("XTestEmbedPatterns") and not pkg.get("XTestEmbedFiles"))

    pending = {pkg["ImportPath"]: pkg for pkg in packages if unresolved(pkg)}
    if not pending:
        return
    fields = "-json=ImportPath,TestEmbedFiles,XTestEmbedFiles"
    listed = decode_packages(run(["go", "list", "-test", fields, *pending], cwd=directory,
                                 env=clean_env()))
    for pkg in listed:
        # Ignore the extra test binaries and recompiled variants from -test.
        original = pending.get(pkg["ImportPath"])
        if original is not None:
            original.update(pkg)
            if not unresolved(original):
                del pending[pkg["ImportPath"]]
    if pending:
        raise HookError("Incomplete Go test embed listing: " + ", ".join(sorted(pending)))


def _go_importers(packages, changed):
    """Follow production imports to closure, then include one layer of test importers."""
    production = set(changed)
    for _ in range(len(packages)):
        previous = len(production)
        for pkg in packages:
            if production.intersection(pkg.get("Imports", [])):
                production.add(pkg["ImportPath"])
        if len(production) == previous:
            break
    return production.union(pkg["ImportPath"] for pkg in packages
                            if production.intersection(pkg.get("TestImports", []))
                            or production.intersection(pkg.get("XTestImports", [])))


def go_packages(directory, names, reverse=False):
    """Select packages affected by source, configuration or embedded input changes."""
    if not names or not (directory / "go.mod").exists():
        return []
    sources = {name for name in names if Path(name).suffix in GO_EXTENSIONS}
    full = any(name in GO_CONFIG or name.startswith(".config/semgrep/") for name in names)
    # Embedded inputs can be markdown or any other suffix. Inspect Go's actual
    # EmbedFiles metadata before concluding that documentation has no consumers.
    packages = decode_packages(run(["go", "list", "-json", "./..."], cwd=directory,
                                   env=clean_env()))
    if not full:
        _resolve_test_embeds(directory, packages)
    production = set()
    tests = set()
    for pkg in packages:
        relative = package_relative(pkg["Dir"], directory)
        prefix = "" if relative == "." else relative + "/"
        local = {name for name in sources if Path(name).parent.as_posix() == relative}
        fixtures = {name for name in names if name.startswith(prefix + "testdata/")}
        test_files = {prefix + item for field in ("TestGoFiles", "XTestGoFiles")
                      for item in pkg.get(field, [])}
        embedded = {prefix + item for item in pkg.get("EmbedFiles", [])}
        test_embeds = {prefix + item for field in ("TestEmbedFiles", "XTestEmbedFiles")
                       for item in pkg.get(field, [])}
        patterns = any(pkg.get(field) for field in
                       ("EmbedPatterns", "TestEmbedPatterns", "XTestEmbedPatterns"))
        deleted_input = any(not (directory / name).exists() for name in names
                            if name in fixtures or (patterns and name.startswith(prefix)))
        # Only known test inputs stop here. Unlisted sources and deletions stay conservative.
        if full or local - test_files or embedded.intersection(names) or deleted_input:
            production.add(pkg["ImportPath"])
        elif local or fixtures or test_embeds.intersection(names):
            tests.add(pkg["ImportPath"])
    if reverse and production and not full:
        production = _go_importers(packages, production)
    return sorted(production | tests)


def local_package_patterns(directory, packages):
    """Resolve selected import paths to confined directories for filesystem-based tools."""
    listed = decode_packages(run(["go", "list", "-json", *packages], cwd=directory,
                                 env=clean_env()))
    patterns = {}
    for package in listed:
        path = Path(package["Dir"])
        relative = package_relative(path, directory)
        if not path.is_dir():
            raise HookError(f"Go package directory does not exist: {path}")
        patterns[package["ImportPath"]] = "." if relative == "." else "./" + relative
    if set(patterns) != set(packages):
        raise HookError("Go package directory listing does not match the selected import paths")
    return [patterns[package] for package in packages]


def checkpoint_checks(directory, names):
    """Build and race-test affected packages for an explicitly named WIP destination."""
    packages = go_packages(directory, names, reverse=True)
    if not packages:
        print("Checkpoint Go gates: no affected packages")
        return
    print("Checkpoint Go scope: " + ", ".join(packages))
    listed = decode_packages(run(["go", "list", "-json", *packages], cwd=directory,
                                 env=clean_env()))
    buildable = [pkg["ImportPath"] for pkg in listed if pkg.get("GoFiles") or pkg.get("CgoFiles")]
    if buildable:
        parallel([["go", "build", *buildable]], directory)
    # go build rejects explicit test-only packages. Keep those in the race gate,
    # which compiles and executes their tests rather than silently dropping them.
    parallel([["go", "test", "-race", "-count=1", "-timeout=5m", *packages]], directory)


def tool_module_dirs(directory, names):
    """Sorted unique tools/<name> folders whose go.mod or go.sum appears in pushed names and exists in tree.

    Order: engine-prepush-trivy-tool-modules-20261027.
    """
    found = set()
    for name in names:
        if is_fixture(name):
            continue
        parts = Path(name.replace("\\", "/")).parts
        if len(parts) == 3 and parts[0] == "tools" and parts[2] in {"go.mod", "go.sum"}:
            tool_dir = f"tools/{parts[1]}"
            if (directory / tool_dir / "go.mod").is_file():
                found.add(tool_dir)
                if len(found) >= MAX_TOOL_MODULE_DIRS:
                    break
    return sorted(found)


def trivy_tool_command(tool_dir):
    """Return the command scanning one nested tool module directory with Trivy: trivy fs takes exactly one
    target and stops with "multiple targets cannot be specified" otherwise (order
    engine-1629-landing-failed-20261027-0914).

    Order: engine-prepush-trivy-tool-modules-20261027.
    """
    return ["trivy", "fs", "--scanners", ",".join(TRIVY_SCANNERS), "--severity", ",".join(TRIVY_SEVERITY),
            "--exit-code", "1", "--skip-version-check", tool_dir]


def tool_module_check(directory, names, gate="all"):
    """Scan touched nested tool modules with Trivy at CI severity.

    Order: engine-prepush-trivy-tool-modules-20261027.
    """
    if gate not in {"all", "sec", "vuln"}:
        return
    dirs = tool_module_dirs(directory, names)
    if not dirs:
        return
    dirs_str = ", ".join(dirs)
    if shutil.which("trivy") is None:
        print(f"Trivy not installed: tool-module vulnerability scan skipped for {dirs_str}; "
              "scan runs only in CI security.yml")
        return
    failed = []
    for tool_dir in dirs:
        try:
            run(trivy_tool_command(tool_dir), cwd=directory, env=clean_env(), timeout=TRIVY_TIMEOUT)
        except HookError as error:
            tail = "\n".join(str(error).strip().splitlines()[-30:])
            failed.append(f"{tool_dir}:\n{tail}")
    if failed:
        raise HookError("Trivy tool module vulnerability scan failed for " + "\n".join(failed))


def source_checks(directory, names, gate="all", base=None, receipt_check=None):
    """Verify an exported snapshot; governance bootstraps only its absent private ledger."""
    tool_module_check(directory, names, gate=gate)
    packages = go_packages(directory, names, reverse=True)
    governance = governance_commands(directory, names, bool(packages), base=base)
    audit = gate == "all" and any(cmd[3:4] == ["audit"] for cmd in governance)
    # Only strict pushes supply a receipt check. They need a receipt even without an audit.
    push_receipt = gate == "all" and receipt_check is not None and (directory / ".standards.yaml").is_file()
    full_gate = audit or push_receipt
    if audit:
        # The Make target initializes only absent state, then audits it strictly.
        # Finish before parallel flavor checks and the later receipt pipeline.
        run([make_program(), "--no-print-directory", "state-audit"], cwd=directory,
            env=clean_env())
    if gate == "all":
        parallel(governance, directory)
        parallel(semgrep_commands(directory, names, base=base), directory)
    if not packages:
        print("Go gates: no affected packages")
    else:
        print("Go scope: " + ", ".join(packages))
        parallel(source_commands(directory, packages, gate, full_gate), directory)
    if full_gate:
        if receipt_check is not None and receipt_check(packages):
            return False
        return run_full_gate(directory, packages)
    return False


def source_commands(directory, packages, gate, full_gate):
    """Select flavor checks; the signed pipeline owns race/security checks when present."""
    local = local_package_patterns(directory, packages) if gate in {"all", "lint", "sec"} else []
    commands = {"test": ["go", "test", "-race", "-count=1", "-timeout=5m", *packages],
                "sec": ["gosec", "-conf", ".gosec.json", *local],
                # The Go vulnerability gate (internal/govuln), the one implementation gate run's
                # security stage and make vuln run. It judges the build of the whole module, so
                # it scans every package: a module-level finding has no package to scope by.
                "vuln": [*CLI, "security", "govuln", "--path=.", "--", *GOVULN_SCANNER]}
    if gate in {"all", "lint"}:
        commands["lint"] = golangci_lint_command(directory, local)
    if full_gate:
        # gate run enforces the selected race tests, gosec and vulnerability checks.
        return [commands["lint"]]
    return list(commands.values()) if gate == "all" else [commands[gate]]


def gate_timeout(report):
    """Bound the gate subprocess by the gate's own resolved run deadline plus the launch margin.

    ``report`` is the output of ``gate deadline --json``. The gate resolves
    PRAETOR_TEST_STAGE_TIMEOUT, clamps it and adds its allowance for the other stages
    itself; the hook reuses that value instead of parsing the variable a second time, so the
    two cannot drift. A fixed 600 s here killed the gate below its documented ceiling (#314).
    """
    try:
        seconds = json.loads(report)["timeout_seconds"]
    except (ValueError, KeyError, TypeError) as error:
        raise HookError(f"gate deadline: no usable run deadline in {report!r}: {error}") from error
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds <= 0:
        raise HookError(f"gate deadline: run deadline must be a positive number of seconds, got {seconds!r}")
    return seconds + GATE_LAUNCH_MARGIN


def race_packages_arg(packages):
    """Bind receipt verification and issuance to the same explicit Go scope."""
    return "--race-packages=" + (",".join(packages) or "none")


def run_full_gate(directory, packages=None):
    """Run the gate with the selected race scope and verify its receipt."""
    command = [*CLI, "gate"]
    report = run([*command, "deadline", "--json"], cwd=directory, env=clean_env(),
                 timeout=GATE_QUERY_TIMEOUT)
    timeout = gate_timeout(report)
    scope = [] if packages is None else [race_packages_arg(packages)]
    for subcommand in ("run", "verify"):
        args = scope if subcommand == "run" else []
        run([*command, subcommand, "--path=.", *args], cwd=directory, env=clean_env(),
            timeout=timeout, capture=False)
    return True


def semgrep_commands(directory, names, base=None):
    """Keep HISS whole-file checks and compare Go permission findings to the push base."""
    rules = ".config/semgrep/hiss-invariants.yml"
    permissions = ".config/semgrep/go-permissions.yml"
    # The HISS-20 corpus is input to the rules, not source governed by them: its positive
    # fixtures exist precisely because they violate an invariant, so scanning them blocks
    # every push that touches the corpus. The HISS scanner skips it for the same reason.
    source = [name for name in present_files(directory, names)
              if Path(name).suffix in SEMGREP_SUFFIXES and not is_fixture(name)]
    go_source = [name for name in source if Path(name).suffix == ".go"]
    commands = []
    if any(name.startswith(".config/semgrep/") for name in names):
        # A changed rule is judged against the whole tree, and the corpus stays out of that
        # scan too. Naming "." alone dropped the filter above, so every push whose range
        # touched the rules failed on the fixtures written to violate them.
        source = ["--exclude", FIXTURE_DIRECTORY, "."]
    if source and (directory / rules).exists():
        commands.append(["semgrep", "scan", "--error", "--config", rules, *source])
    # The rules file is the opt-in, as .codespellrc is for spelling: adoption does not emit it,
    # so a repository without it has no permission scan. A push that removes it is refused.
    named = any(str(name) == permissions for name in names)
    if not (directory / permissions).exists():
        if named:
            raise HookError(f"Go permission rules file removed: {permissions}; "
                            "restore it or remove the permission gate in its own reviewed change")
        return commands
    if go_source:
        if not base:
            raise HookError("Go permission scan requires a trusted push baseline; no scan performed")
        commands.append(["semgrep", "scan", "--error", "--config", permissions,
                         "--baseline-commit", base, *go_source])
    elif named:
        commands.append(["semgrep", "validate", permissions])
    return commands


def governance_commands(directory, names, source, base=None):
    """Retain governance, flavor and ledger controls where changes affect them."""
    commands = []
    config = context_changed(names) or any(
        name.startswith((".standards", ".config/", ".agents/", ".claude/", ".codex/",
                         ".gemini/", ".cursor/", ".devcontainer/", ".github/", "templates/"))
        or name in {"lefthook.yml", "README.md"} for name in names)
    if (directory / ".standards.yaml").exists() and (source or config):
        scope = audit_scope(directory, names, base)
        commands.extend([[*CLI, "audit", *scope], [*CLI, "flavor", "audit", "."]])
    if (directory / ".workingdir").exists() and any(name.startswith(".workingdir/") for name in names):
        commands.append([*CLI, "state", "audit", "."])
    return commands


# Linux kernel MAX_ARG_STRLEN limits each argv entry to 131072 bytes (32 pages).
# Keep --touched comfortably below that ceiling to prevent E2BIG argument-list overflow.
# Order: engine-hooks-audit-touched-e2big-fix-20261026.
TOUCHED_ARG_LIMIT = 120_000


def audit_scope(directory, names, base):
    """Bind G02's debt ratchet and touched-file guard to the actual snapshot diff.

    Limits argument length below single-argument ceiling
    (order engine-hooks-audit-touched-e2big-fix-20261026).
    """
    args = []
    touched = names
    if base is not None:
        # A caller-supplied missing/invalid ref is a failure, never permission to
        # turn off the historical baseline comparison. Freeze valid refs to OIDs.
        oid = run(["git", "rev-parse", "--verify", "--end-of-options", base + "^{commit}"],
                  cwd=directory, env=clean_env()).decode().strip()
        args.append("--base=" + oid)
    else:
        touched = paths(run(["git", "ls-tree", "-r", "--name-only", "-z", "HEAD"],
                            cwd=directory, env=clean_env()))
        print("audit: trusted prior commit absent; scope: every tracked path. "
              "historical baseline growth comparison unavailable.")
    # The current G02 CLI accepts CSV and at most 10,000 trimmed entries. Refuse
    # inputs it cannot represent instead of silently auditing a smaller set.
    if len(touched) > 10000 or any(
        not name or name != name.strip() or any(char in name for char in ",\r\n")
        for name in touched
    ):
        raise HookError("Audit touched paths exceed the CLI's lossless CSV/10,000-path contract")
    if touched:
        touched_arg = "--touched=" + ",".join(touched)
        # Linux kernel MAX_ARG_STRLEN ceiling: order engine-hooks-audit-touched-e2big-fix-20261026.
        if len(touched_arg.encode("utf-8")) <= TOUCHED_ARG_LIMIT:
            args.append(touched_arg)
        elif base is not None:
            print(f"audit: {len(touched)} touched paths exceed argument limit; "
                  f"audit derives touched files from base.", file=sys.stderr)
        else:
            raise HookError(
                f"Audit touched paths ({len(touched)}) exceed single-argument limit "
                f"({TOUCHED_ARG_LIMIT} bytes) without base ref"
            )
    return args
