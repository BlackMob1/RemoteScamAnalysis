"""Canonical API ownership with Java import/package shadowing rules.

This helper proves a source-level type reference, not library execution or
network contact. Explicit noncanonical qualifications never borrow an SDK
import. Wildcard imports cannot override application classes in the same
package, including classes declared in another source file.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from .artifacts import ArtifactPath


_NAME = r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*"
_DECLARATION = re.compile(r"\b(?:class|interface|enum|record|object)\s+([A-Za-z_$][\w$]*)")


@lru_cache(maxsize=8192)
def _source_symbols(path_s):
    """Small cached symbol metadata; source strings are not retained."""
    path = ArtifactPath(path_s)
    try:
        if path.stat().st_size > 4_000_000:
            return "", frozenset(), frozenset(), ()
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return "", frozenset(), frozenset(), ()
    from .interproc import _masked
    code = _masked(text)
    pm = re.search(r"\bpackage\s+(" + _NAME + r")\s*;?", code)
    package = pm.group(1) if pm else ""
    all_declared = set()
    top_level = set()
    cursor = 0
    depth = 0
    for dm in _DECLARATION.finditer(code):
        between = code[cursor:dm.start()]
        depth += between.count("{") - between.count("}")
        name = dm.group(1)
        all_declared.add(name)
        if depth == 0:
            top_level.add(name)
        cursor = dm.end()
    imports = tuple(im.group(1) for im in re.finditer(
        r"\bimport\s+(?!static\b)(" + _NAME + r"(?:\.\*)?)\s*;?", code))
    return package, frozenset(all_declared), frozenset(top_level), imports


@lru_cache(maxsize=8192)
def _package_header(path_s):
    path=ArtifactPath(path_s)
    try:
        with path.open(encoding='utf-8',errors='ignore') as stream:text=stream.read(65536)
        from .interproc import _masked
        code=_masked(text)
        match=re.search(r'\bpackage\s+('+_NAME+r')\s*;?',code)
        if match:return match.group(1)
        if path.stat().st_size>65536:
            return _source_symbols(path_s)[0] if path.stat().st_size<=4_000_000 else None
        return ''
    except OSError:return None


@lru_cache(maxsize=128)
def _package_symbols(root_s, package):
    """Index actual declarations, rather than relying on file names/paths."""
    root = ArtifactPath(root_s) / "sources"
    result = set()
    if root.is_dir():
        for pattern in ("*.java", "*.kt"):
            for path in root.rglob(pattern):
                header_package=_package_header(str(path))
                if header_package is None:return None
                if header_package!=package:continue
                if path.stat().st_size>4_000_000:return None
                _package, _all, top_level, _imports = _source_symbols(str(path))
                result.update(top_level)
    return frozenset(result)


def canonical_type(root, path, short_name, raw_qualified="", allowed=()) -> bool:
    """Whether this type reference uniquely names an allowed canonical API.

    ``allowed`` contains exact FQCNs, for example ``('okhttp3.WebSocket',)``.
    The caller supplies the raw declared type when available. Official FQCNs
    are accepted directly; an explicit other FQCN is rejected immediately.

    For unqualified names, current-file declarations are rejected. A single
    official import is accepted; a nonofficial/conflicting import is rejected.
    Without a single import, same-package top-level declarations shadow
    wildcard imports. Ambiguous canonical wildcards are rejected.
    """
    short_name = str(short_name or "").strip()
    canonical = frozenset(str(value).strip() for value in allowed if str(value).strip())
    if not short_name or not canonical:
        return False
    raw = str(raw_qualified or "").strip().removeprefix("@").strip()
    if raw:
        if raw in canonical:
            return True
        if "." in raw or raw != short_name:
            return False
    package, declared, _top, imports = _source_symbols(str(Path(path).resolve()))
    if short_name in declared:
        return False
    exact_imports = {value for value in imports if not value.endswith(".*") and value.rsplit(".", 1)[-1] == short_name}
    if exact_imports:
        return len(exact_imports) == 1 and next(iter(exact_imports)) in canonical
    wildcard_packages = {value[:-2] for value in imports if value.endswith(".*")}
    matches = {value for value in canonical if value.rsplit(".", 1)[0] in wildcard_packages}
    if len(matches) != 1:
        return False
    root_s=str(Path(root).resolve())
    symbols = _package_symbols(root_s,package)
    if symbols is None or short_name in symbols:
        return False
    official_package = next(iter(matches)).rsplit(".", 1)[0]
    # A second imported application package declaring the same short type makes
    # wildcard resolution ambiguous; canonical spelling does not resolve it.
    for pkg in wildcard_packages-{official_package,package}:
        symbols=_package_symbols(root_s,pkg)
        if symbols is None or short_name in symbols:return False
    return True
