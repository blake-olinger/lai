"""Tree-hash verification stamp and cache helpers for scripts/check_mutation.py."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import cast

GREMLINS_CACHE_REL = Path(".gremlins_cache")
STAMP_FILENAME = "stamp.json"
STAMP_VERSION = 1

_STAMP_SINGLE_FILES: tuple[str, ...] = (
    "pyproject.toml",
    "uv.lock",
    "mise.toml",
    "openapi.json",
    "docs/api-reference.md",
)
_STAMP_PY_DIRS: tuple[str, ...] = ("src", "tests", "scripts")
_STAMP_AUX_DIRS: tuple[str, ...] = ("config", "deploy", ".github")
_IGNORED_PARTS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".hypothesis",
        ".gremlins_cache",
        ".import_linter_cache",
        "coverage",
        "dist",
        "site",
    }
)


def is_ci_environment() -> bool:
    """Return True when running under CI where whole-run local stamps must never skip execution."""
    ci_val = os.environ.get("CI", "").strip().lower()
    gh_val = os.environ.get("GITHUB_ACTIONS", "").strip().lower()
    return ci_val in {"1", "true", "yes"} or gh_val == "true"


def resolve_tier_key(tier: str, targets: str | None) -> str:
    """Build a stable cache-stamp key for a tier or custom comma-separated target override."""
    if targets is None:
        return tier
    digest = hashlib.sha256(targets.strip().encode("utf-8")).hexdigest()[:12]
    return f"custom:{digest}"


def _is_ignored(rel_path: Path) -> bool:
    return any(part in _IGNORED_PARTS for part in rel_path.parts)


def _collect_dir_files(repo_root: Path, dir_name: str, pattern: str) -> list[Path]:
    base = repo_root / dir_name
    if not base.is_dir():
        return []
    found: list[Path] = []
    for file_path in base.rglob(pattern):
        if not file_path.is_file():
            continue
        rel = file_path.relative_to(repo_root)
        if not _is_ignored(rel):
            found.append(rel)
    return found


def _iter_fingerprint_files(repo_root: Path) -> list[Path]:
    """Collect sorted relative paths of all files affecting mutation test outcomes."""
    candidates: set[Path] = {
        Path(rel_str) for rel_str in _STAMP_SINGLE_FILES if (repo_root / rel_str).is_file()
    }
    for dir_name in _STAMP_PY_DIRS:
        candidates.update(_collect_dir_files(repo_root, dir_name, "*.py"))
    for dir_name in _STAMP_AUX_DIRS:
        candidates.update(_collect_dir_files(repo_root, dir_name, "*"))
    return sorted(candidates, key=lambda item: item.as_posix())


def compute_tree_fingerprint(
    repo_root: Path,
    *,
    resolved_targets: str,
    min_score: float,
    mutant_timeout: int,
) -> str:
    """Compute a deterministic SHA-256 fingerprint of inputs and gate parameters."""
    hasher = hashlib.sha256()
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    header = (
        f"stamp_v={STAMP_VERSION}\n"
        f"py={py_ver}\n"
        f"targets={resolved_targets}\n"
        f"min_score={min_score:.4f}\n"
        f"timeout={mutant_timeout}\n"
    )
    hasher.update(header.encode("utf-8"))
    for rel in _iter_fingerprint_files(repo_root):
        full_path = repo_root / rel
        raw = full_path.read_bytes()
        hasher.update(rel.as_posix().encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(str(len(raw)).encode("ascii"))
        hasher.update(b"\x00")
        hasher.update(raw)
        hasher.update(b"\n")
    return hasher.hexdigest()


def _stamp_path(repo_root: Path) -> Path:
    return repo_root / GREMLINS_CACHE_REL / STAMP_FILENAME


def _load_stamp_map(path: Path) -> dict[str, dict[str, object]]:
    if not path.is_file():
        return {}
    try:
        loaded: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(loaded, dict):
        return {}
    raw_map = cast("dict[object, object]", loaded)
    cleaned: dict[str, dict[str, object]] = {}
    for key, val in raw_map.items():
        if isinstance(key, str) and isinstance(val, dict):
            cleaned[key] = cast("dict[str, object]", val)
    return cleaned


def read_valid_stamp(
    repo_root: Path,
    *,
    tier_key: str,
    fingerprint: str,
) -> dict[str, object] | None:
    """Return the cached passing stamp entry if it matches fingerprint, else None."""
    entries = _load_stamp_map(_stamp_path(repo_root))
    entry = entries.get(tier_key)
    if entry is None:
        return None
    if entry.get("fingerprint") != fingerprint or entry.get("passed") is not True:
        return None
    return entry


def write_passing_stamp(
    repo_root: Path,
    *,
    tier_key: str,
    fingerprint: str,
    metrics: tuple[int, int, float],
) -> None:
    """Persist a verified passing tree-hash stamp atomically under .gremlins_cache/."""
    zapped, total, percentage = metrics
    path = _stamp_path(repo_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    entries = _load_stamp_map(path)
    entries[tier_key] = {
        "fingerprint": fingerprint,
        "passed": True,
        "zapped": zapped,
        "total": total,
        "percentage": percentage,
    }
    tmp_path = path.with_suffix(f".tmp.{os.getpid()}")
    tmp_path.write_text(json.dumps(entries, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_path.replace(path)
