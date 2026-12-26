"""Replace a name of the checkpoint scripts in a test, in every module whose code reads it.

common.py and checkpoint.py import their parts from sibling modules, so one name is bound in
several of them. mock.patch.object on one module leaves the callers in the others on the shipped
object, and a test that does so passes while it tests nothing."""

import ast
import contextlib
import functools
import importlib
from pathlib import Path
from unittest import mock

# The modules of each script, itself first.
FAMILIES = {
    "common": ("common", "common_tools", "common_process", "common_gitenv", "common_session"),
    "checkpoint": (
        "checkpoint",
        "checkpoint_base",
        "checkpoint_policy",
        "checkpoint_tree",
        "checkpoint_landed",
        "checkpoint_publication",
    ),
}


@functools.lru_cache(maxsize=32)
def names_read(path):
    """Return every name the Python file at path reads; an import or an assignment is no read."""
    nodes = ast.walk(ast.parse(Path(path).read_text(encoding="utf-8")))
    return frozenset(
        node.id for node in nodes if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
    )


@functools.lru_cache(maxsize=1)
def attributes_read():
    """Return every "module.name" a script beside this one reads, as common.CHECKPOINT_GRACE.

    Such a read sees the binding of the module it names, whoever reads the name there."""
    found = set()
    for path in sorted(Path(__file__).parent.glob("*.py")):
        if path.name.startswith("test_"):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                found.add(f"{node.value.id}.{node.attr}")
    return frozenset(found)


def readers(family, name):
    """Return the modules of family, a key of FAMILIES, whose binding of the global name is read:
    by their own code, or by a script as an attribute of the module."""
    modules = [importlib.import_module(module) for module in FAMILIES[family]]
    return [
        module
        for module in modules
        if hasattr(module, name)
        and (
            name in names_read(module.__spec__.origin)
            or f"{module.__name__}.{name}" in attributes_read()
        )
    ]


@contextlib.contextmanager
def patched(family, name, new=mock.DEFAULT, **options):
    """Bind name to one replacement in every module of family that reads it, and yield it.

    The arguments after family are those of mock.patch.object. A name no module reads is an
    AssertionError: replacing it would change nothing."""
    modules = readers(family, name)
    if not modules:
        raise AssertionError(f"no module of {family}.py reads {name}")
    replacement = mock.MagicMock(**options) if new is mock.DEFAULT else new
    with contextlib.ExitStack() as stack:
        for module in modules:
            stack.enter_context(mock.patch.object(module, name, replacement))
        yield replacement
