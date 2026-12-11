"""Unit tests for scripts/check_mutation.py and scripts/_mutation_targets.py."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import _mutation_targets, check_mutation  # noqa: E402

if TYPE_CHECKING:
    from scripts._mutation_targets import MutationTier

_EXPECTED_MIN_SCORE = 85.0
_CUSTOM_MIN_SCORE = 90.5
_DEFAULT_TIMEOUT = 120
_CUSTOM_TIMEOUT = 35
_CUSTOM_WORKERS = 3


def _write_report(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(payload, str):
        path.write_text(payload, encoding="utf-8")
    else:
        path.write_text(json.dumps(payload), encoding="utf-8")


_ISOLATED_GIT_STRIP_KEYS: tuple[str, ...] = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_PREFIX",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
)


def _run_git(repo: Path, *args: str) -> None:
    git_exe = shutil.which("git")
    assert git_exe is not None
    env = {k: v for k, v in os.environ.items() if k not in _ISOLATED_GIT_STRIP_KEYS}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    completed = subprocess.run(  # noqa: S603
        [git_exe, *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout


def test_mutation_target_lists_exist_and_exclude_removed_ollama_provider() -> None:
    """Every target in CRITICAL and FULL exists, is unique, and omits ollama_provider."""
    critical = _mutation_targets.CRITICAL_MUTATION_TARGETS
    full = _mutation_targets.FULL_MUTATION_TARGETS
    assert len(critical) == len(set(critical))
    assert len(full) == len(set(full))
    assert set(critical).issubset(set(full))
    assert len(full) > len(critical)
    assert "src/lai/guardrails/ollama_provider.py" not in full

    for rel_path in full:
        target = REPO_ROOT / rel_path
        assert target.is_file(), f"Missing mutation target: {rel_path}"
        tree = ast.parse(target.read_text(encoding="utf-8"))
        assert tree.body, f"Mutation target has no statements: {rel_path}"


def test_resolve_mutation_targets_tiers_and_override() -> None:
    """Tier resolution maps critical/full and honors explicit --targets override."""
    assert _mutation_targets.resolve_mutation_targets("critical") == ",".join(
        _mutation_targets.CRITICAL_MUTATION_TARGETS
    )
    assert _mutation_targets.resolve_mutation_targets("full") == ",".join(
        _mutation_targets.FULL_MUTATION_TARGETS
    )
    assert (
        _mutation_targets.resolve_mutation_targets("full", "src/lai/security/keys.py")
        == "src/lai/security/keys.py"
    )
    with pytest.raises(ValueError, match="empty"):
        _mutation_targets.resolve_mutation_targets("critical", "   ")


def test_build_parser_defaults_env_vars_and_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    """CLI parser honors env defaults and explicit tier/diff-base/threshold/cache flags."""
    for env_key in (
        "LAI_MIN_MUTATION_SCORE",
        "LAI_MUTANT_TIMEOUT",
        "LAI_MUTATION_NO_CACHE",
        "LAI_DIFF_BASE",
    ):
        monkeypatch.delenv(env_key, raising=False)
    default_args = check_mutation.build_parser().parse_args([])
    assert default_args.tier == "critical"
    assert default_args.targets is None
    assert default_args.diff_base is None
    assert default_args.min_score == _EXPECTED_MIN_SCORE
    assert default_args.mutant_timeout == _DEFAULT_TIMEOUT
    assert default_args.no_cache is False
    assert default_args.clear_cache is False

    monkeypatch.setenv("LAI_MIN_MUTATION_SCORE", "88.5")
    monkeypatch.setenv("LAI_MUTANT_TIMEOUT", "35")
    monkeypatch.setenv("LAI_MUTATION_NO_CACHE", "true")
    monkeypatch.setenv("LAI_DIFF_BASE", "origin/main")
    env_args = check_mutation.build_parser().parse_args([])
    assert env_args.min_score == 88.5
    assert env_args.mutant_timeout == _CUSTOM_TIMEOUT
    assert env_args.no_cache is True
    # LAI_DIFF_BASE must only take effect when --diff-base is passed explicitly.
    assert env_args.diff_base is None

    explicit_args = check_mutation.build_parser().parse_args(
        [
            "--tier",
            "full",
            "--min-score",
            "90.5",
            "--targets",
            "src/a.py",
            "--diff-base",
            "origin/main",
            "--workers",
            "3",
            "--mutant-timeout",
            "45",
            "--clear-cache",
        ]
    )
    assert explicit_args.tier == "full"
    assert explicit_args.min_score == _CUSTOM_MIN_SCORE
    assert explicit_args.targets == "src/a.py"
    assert explicit_args.diff_base == "origin/main"
    assert explicit_args.workers == _CUSTOM_WORKERS
    assert explicit_args.mutant_timeout == 45
    assert explicit_args.clear_cache is True


@pytest.mark.parametrize(
    ("payload", "min_score", "expected_rc"),
    [
        ({"summary": {"total": 20, "zapped": 17, "pardoned": 0, "percentage": 85.0}}, 85.0, 0),
        ({"summary": {"total": 20, "zapped": 16, "pardoned": 1, "percentage": 80.0}}, 85.0, 1),
        ({"summary": {"total": 0, "zapped": 0, "pardoned": 0, "percentage": 0.0}}, 85.0, 1),
        ({"other": {}}, 85.0, 1),
        ([1, 2, 3], 85.0, 1),
        ("{not valid json", 85.0, 1),
        ({"summary": {"total": "bad", "zapped": 1, "pardoned": 0, "percentage": 85.0}}, 85.0, 1),
        ({"summary": {"total": 1, "zapped": 1, "pardoned": 0, "percentage": False}}, 85.0, 1),
        ({"summary": {"total": True, "zapped": 1, "pardoned": 0, "percentage": 85.0}}, 85.0, 1),
    ],
)
def test_evaluate_gremlins_report_cases(
    tmp_path: Path,
    payload: object,
    min_score: float,
    expected_rc: int,
) -> None:
    """evaluate_gremlins_report accepts passing scores and rejects invalid or low reports."""
    report_path = tmp_path / "gremlins.json"
    _write_report(report_path, payload)
    assert check_mutation.evaluate_gremlins_report(report_path, min_score) == expected_rc


def test_evaluate_gremlins_report_missing_file(tmp_path: Path) -> None:
    """Missing gremlins JSON report returns failure code 1."""
    missing = tmp_path / "missing.json"
    assert check_mutation.evaluate_gremlins_report(missing, _EXPECTED_MIN_SCORE) == 1


def test_run_mutation_gate_cleans_up_on_success_and_honors_cache_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Successful mutation gate runs suites, cleans coverage/gremlins, and honors cache flags."""
    monkeypatch.setattr(check_mutation, "REPO_ROOT", tmp_path)
    recorded: list[tuple[str, ...]] = []

    def _fake_run(*args: str) -> int:
        recorded.append(args)
        report = tmp_path / check_mutation.GREMLINS_JSON_REL
        _write_report(
            report,
            {"summary": {"total": 10, "zapped": 9, "pardoned": 0, "percentage": 90.0}},
        )
        return 0

    monkeypatch.setattr(check_mutation, "_run_pytest", _fake_run)
    rc = check_mutation.run_mutation_gate(tier="critical")
    assert rc == 0
    assert not (tmp_path / "coverage").exists()
    assert len(recorded) == 1
    args = recorded[0]
    assert "tests/unit" in args
    assert "tests/integration" in args
    assert "--gremlin-cache" in args
    assert f"--gremlin-targets={','.join(_mutation_targets.CRITICAL_MUTATION_TARGETS)}" in args

    assert check_mutation.run_mutation_gate(targets="src/mod.py", use_cache=False) == 0
    assert "--gremlin-cache" not in recorded[1]
    assert check_mutation.run_mutation_gate(targets="src/mod.py", clear_cache=True) == 0
    assert "--gremlin-clear-cache" in recorded[2]


@pytest.mark.parametrize(
    ("pytest_rc", "percentage", "tier"),
    [
        (1, 95.0, "critical"),
        (0, 70.0, "full"),
    ],
)
def test_run_mutation_gate_preserves_report_on_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pytest_rc: int,
    percentage: float,
    tier: MutationTier,
) -> None:
    """Failed pytest or below-threshold score preserves coverage/gremlins/gremlins.json."""
    monkeypatch.setattr(check_mutation, "REPO_ROOT", tmp_path)
    report = tmp_path / check_mutation.GREMLINS_JSON_REL
    recorded_args: list[tuple[str, ...]] = []

    def _fake_run(*args: str) -> int:
        recorded_args.append(args)
        _write_report(
            report,
            {"summary": {"total": 10, "zapped": 7, "pardoned": 0, "percentage": percentage}},
        )
        return pytest_rc

    monkeypatch.setattr(check_mutation, "_run_pytest", _fake_run)
    rc = check_mutation.run_mutation_gate(tier=tier, min_score=_EXPECTED_MIN_SCORE)
    assert rc == 1
    assert report.exists()
    expected_targets = _mutation_targets.resolve_mutation_targets(tier)
    assert f"--gremlin-targets={expected_targets}" in recorded_args[0]


def test_diff_base_skips_when_intersection_is_empty(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Empty intersection between changed files and tier targets skips pytest cleanly (rc == 0)."""
    monkeypatch.setattr(check_mutation, "REPO_ROOT", tmp_path)

    def _fake_changed(_ref: str) -> set[str]:
        return {"README.md", "docs/runbooks/README.md"}

    called: list[tuple[str, ...]] = []

    def _fake_run(*args: str) -> int:
        called.append(args)
        return 0

    monkeypatch.setattr(check_mutation, "_changed_files_since", _fake_changed)
    monkeypatch.setattr(check_mutation, "_run_pytest", _fake_run)

    rc = check_mutation.run_mutation_gate(tier="critical", diff_base="origin/main", use_cache=False)
    assert rc == 0
    assert called == []
    assert "Skipping mutation testing" in capsys.readouterr().out


def test_diff_base_mutates_only_intersected_targets_in_tier_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Partial intersection passes only the modified tier targets to pytest-gremlins."""
    monkeypatch.setattr(check_mutation, "REPO_ROOT", tmp_path)
    changed = {
        "README.md",
        "src/lai/security/scopes.py",
        "src/lai/security/keys.py",
        "src/lai/db/backup.py",  # full-only, not in critical tier
    }

    def _fake_changed(_ref: str) -> set[str]:
        return changed

    monkeypatch.setattr(check_mutation, "_changed_files_since", _fake_changed)
    recorded: list[tuple[str, ...]] = []

    def _fake_run(*args: str) -> int:
        recorded.append(args)
        _write_report(
            tmp_path / check_mutation.GREMLINS_JSON_REL,
            {"summary": {"total": 12, "zapped": 11, "pardoned": 0, "percentage": 91.7}},
        )
        return 0

    monkeypatch.setattr(check_mutation, "_run_pytest", _fake_run)
    rc = check_mutation.run_mutation_gate(tier="critical", diff_base="origin/main", use_cache=False)
    assert rc == 0
    assert len(recorded) == 1
    assert "--gremlin-cache" not in recorded[0]
    assert "--gremlin-targets=src/lai/security/keys.py,src/lai/security/scopes.py" in recorded[0]


def test_diff_base_and_targets_interaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """--targets intersects with --diff-base when both are set and skips git without --diff-base."""
    monkeypatch.setattr(check_mutation, "REPO_ROOT", tmp_path)
    recorded: list[tuple[str, ...]] = []

    def _fake_run(*args: str) -> int:
        recorded.append(args)
        _write_report(
            tmp_path / check_mutation.GREMLINS_JSON_REL,
            {"summary": {"total": 10, "zapped": 9, "pardoned": 0, "percentage": 90.0}},
        )
        return 0

    def _fake_changed(_ref: str) -> set[str]:
        return {"src/lai/security/keys.py"}

    monkeypatch.setattr(check_mutation, "_run_pytest", _fake_run)
    monkeypatch.setattr(check_mutation, "_changed_files_since", _fake_changed)

    rc = check_mutation.run_mutation_gate(
        targets="src/lai/security/keys.py,src/lai/security/scopes.py",
        diff_base="origin/main",
        use_cache=False,
    )
    assert rc == 0
    assert len(recorded) == 1
    assert "--gremlin-targets=src/lai/security/keys.py" in recorded[0]

    # When explicit --targets has zero overlap with diff, skip cleanly.
    rc_skip = check_mutation.run_mutation_gate(
        targets="src/lai/security/scopes.py",
        diff_base="origin/main",
        use_cache=False,
    )
    assert rc_skip == 0
    assert len(recorded) == 1

    # Without --diff-base, git is never consulted.
    def _fail_git(_ref: str) -> set[str]:
        msg = "git should not be called"
        raise AssertionError(msg)

    monkeypatch.setattr(check_mutation, "_changed_files_since", _fail_git)
    rc_direct = check_mutation.run_mutation_gate(targets="src/lai/security/scopes.py")
    assert rc_direct == 0
    assert len(recorded) == 2
    assert "--gremlin-targets=src/lai/security/scopes.py" in recorded[1]


@pytest.mark.parametrize("bad_ref", ["", "   ", "--output=pwn", "nonexistent-ref-xyz"])
def test_diff_base_invalid_or_unresolvable_ref_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_ref: str,
) -> None:
    """Invalid, flag-like, or unresolvable --diff-base refs fail closed with rc != 0."""
    _run_git(tmp_path, "init")
    _run_git(tmp_path, "config", "user.email", "test@example.com")
    _run_git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "README.md").write_text("init\n", encoding="utf-8")
    _run_git(tmp_path, "add", "README.md")
    _run_git(tmp_path, "commit", "-m", "initial")

    monkeypatch.setattr(check_mutation, "REPO_ROOT", tmp_path)
    called: list[tuple[str, ...]] = []

    def _fake_run(*args: str) -> int:
        called.append(args)
        return 0

    monkeypatch.setattr(check_mutation, "_run_pytest", _fake_run)

    rc = check_mutation.run_mutation_gate(tier="critical", diff_base=bad_ref)
    assert rc == 1
    assert called == []
    assert "ERROR:" in capsys.readouterr().err


def test_diff_base_real_git_repo_merge_base_diff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real git diff <base>...HEAD scopes strictly to branch commits and ignores base drift."""
    _run_git(tmp_path, "init", "-b", "main")
    _run_git(tmp_path, "config", "user.email", "test@example.com")
    _run_git(tmp_path, "config", "user.name", "Test")

    target_a = tmp_path / "src/lai/security/keys.py"
    target_b = tmp_path / "src/lai/security/scopes.py"
    target_a.parent.mkdir(parents=True, exist_ok=True)
    target_a.write_text("A = 1\n", encoding="utf-8")
    target_b.write_text("B = 1\n", encoding="utf-8")
    _run_git(tmp_path, "add", ".")
    _run_git(tmp_path, "commit", "-m", "base")

    # Feature branch modifies only target_a.
    _run_git(tmp_path, "checkout", "-b", "feature")
    target_a.write_text("A = 2\n", encoding="utf-8")
    _run_git(tmp_path, "add", "src/lai/security/keys.py")
    _run_git(tmp_path, "commit", "-m", "modify keys")

    # Simulate main advancing with an unrelated edit to target_b.
    _run_git(tmp_path, "checkout", "main")
    target_b.write_text("B = 2\n", encoding="utf-8")
    _run_git(tmp_path, "add", "src/lai/security/scopes.py")
    _run_git(tmp_path, "commit", "-m", "main modifies scopes")
    _run_git(tmp_path, "checkout", "feature")

    monkeypatch.setattr(check_mutation, "REPO_ROOT", tmp_path)
    recorded: list[tuple[str, ...]] = []

    def _fake_run(*args: str) -> int:
        recorded.append(args)
        _write_report(
            tmp_path / check_mutation.GREMLINS_JSON_REL,
            {"summary": {"total": 10, "zapped": 9, "pardoned": 0, "percentage": 90.0}},
        )
        return 0

    monkeypatch.setattr(check_mutation, "_run_pytest", _fake_run)
    rc = check_mutation.run_mutation_gate(tier="critical", diff_base="main", use_cache=False)
    assert rc == 0
    assert len(recorded) == 1
    # Triple-dot main...HEAD excludes main's edit to scopes.py and mutates only keys.py.
    assert "--gremlin-targets=src/lai/security/keys.py" in recorded[0]


def test_diff_base_ignores_foreign_worktree_git_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Foreign GIT_DIR/GIT_WORK_TREE env vars do not pollute diff resolution or temp repos."""
    foreign_repo = tmp_path / "foreign"
    target_repo = tmp_path / "target"
    foreign_repo.mkdir()
    target_repo.mkdir()

    _run_git(foreign_repo, "init", "-b", "main")
    _run_git(foreign_repo, "config", "user.email", "foreign@example.com")
    _run_git(foreign_repo, "config", "user.name", "Foreign")
    (foreign_repo / "README.md").write_text("foreign\n", encoding="utf-8")
    _run_git(foreign_repo, "add", "README.md")
    _run_git(foreign_repo, "commit", "-m", "foreign init")
    foreign_config_before = (foreign_repo / ".git" / "config").read_text(encoding="utf-8")

    # Simulate running pytest inside a linked git worktree container whose env points elsewhere.
    monkeypatch.setenv("GIT_DIR", str(foreign_repo / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(foreign_repo))

    _run_git(target_repo, "init", "-b", "main")
    _run_git(target_repo, "config", "user.email", "target@example.com")
    _run_git(target_repo, "config", "user.name", "Target")
    keys_file = target_repo / "src/lai/security/keys.py"
    keys_file.parent.mkdir(parents=True, exist_ok=True)
    keys_file.write_text("A = 1\n", encoding="utf-8")
    _run_git(target_repo, "add", ".")
    _run_git(target_repo, "commit", "-m", "base")
    _run_git(target_repo, "checkout", "-b", "feature")
    keys_file.write_text("A = 2\n", encoding="utf-8")
    _run_git(target_repo, "add", "src/lai/security/keys.py")
    _run_git(target_repo, "commit", "-m", "touch keys")

    monkeypatch.setattr(check_mutation, "REPO_ROOT", target_repo)
    recorded: list[tuple[str, ...]] = []

    def _fake_run(*args: str) -> int:
        recorded.append(args)
        _write_report(
            target_repo / check_mutation.GREMLINS_JSON_REL,
            {"summary": {"total": 10, "zapped": 9, "pardoned": 0, "percentage": 90.0}},
        )
        return 0

    monkeypatch.setattr(check_mutation, "_run_pytest", _fake_run)
    rc = check_mutation.run_mutation_gate(tier="critical", diff_base="main", use_cache=False)
    assert rc == 0
    assert len(recorded) == 1
    assert "--gremlin-targets=src/lai/security/keys.py" in recorded[0]
    assert (foreign_repo / ".git" / "config").read_text(encoding="utf-8") == foreign_config_before


def test_isolated_temp_env_sets_and_restores_env_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    """isolated_temp_env isolates TEMP/TMP/TMPDIR and restores prior env and cleans up."""
    monkeypatch.setenv("TEMP", "orig-temp")
    monkeypatch.setenv("TMP", "orig-tmp")
    monkeypatch.delenv("TMPDIR", raising=False)

    created_dir: Path | None = None
    with _mutation_targets.isolated_temp_env() as tmp_dir:
        created_dir = tmp_dir
        assert tmp_dir.is_dir()
        for key in ("TEMP", "TMP", "TMPDIR"):
            assert os.environ.get(key) == str(tmp_dir)

    assert created_dir is not None
    assert not created_dir.exists()
    assert os.environ.get("TEMP") == "orig-temp"
    assert os.environ.get("TMP") == "orig-tmp"
    assert "TMPDIR" not in os.environ
