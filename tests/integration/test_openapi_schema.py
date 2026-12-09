"""Integration tests validating OpenAPI 3.1 schema parity and CI/CD workflow YAML files."""

from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import yaml
from openapi_spec_validator import validate as validate_openapi_spec

from lai.api.app import create_app
from lai.config.settings import LaiSettings

if TYPE_CHECKING:
    import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import export_openapi  # noqa: E402
from scripts._openapi_markdown import render_api_reference_markdown  # noqa: E402

_SHA_USES_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def _load_yaml_mapping(path: Path) -> dict[object, object]:
    loaded: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict), f"{path} must parse as a YAML mapping"
    return cast("dict[object, object]", loaded)


def _get_triggers(workflow: dict[object, object]) -> dict[str, object]:
    # PyYAML (YAML 1.1) parses bare `on:` as boolean True.
    raw_on = workflow.get("on") if "on" in workflow else workflow.get(True)
    assert isinstance(raw_on, dict), "Workflow must define an 'on' trigger mapping"
    return {str(k): v for k, v in cast("dict[object, object]", raw_on).items()}


def _assert_step_uses_pinned(steps: list[dict[str, object]], context: str) -> None:
    for step in steps:
        if "uses" not in step:
            continue
        uses_val = str(step["uses"]).strip()
        if uses_val.startswith("./"):
            local_dir = REPO_ROOT / uses_val.removeprefix("./")
            assert (local_dir / "action.yml").is_file() or (local_dir / "action.yaml").is_file(), (
                f"{context} references missing local action {uses_val!r}"
            )
            continue
        assert _SHA_USES_RE.fullmatch(uses_val) is not None, (
            f"{context} uses unpinned action {uses_val!r}"
        )


def _assert_all_uses_sha_pinned(workflow: dict[object, object], name: str) -> None:
    jobs = cast("dict[str, dict[str, object]]", workflow["jobs"])
    for job_name, job_cfg in jobs.items():
        steps = cast("list[dict[str, object]]", job_cfg.get("steps", []))
        _assert_step_uses_pinned(steps, f"{name}:{job_name}")


def _assert_composite_action_uses_sha_pinned(action_path: Path) -> None:
    action = _load_yaml_mapping(action_path)
    runs = cast("dict[str, object]", action["runs"])
    assert runs.get("using") == "composite"
    steps = cast("list[dict[str, object]]", runs.get("steps", []))
    assert steps, f"{action_path} must define at least one step"
    _assert_step_uses_pinned(steps, str(action_path.relative_to(REPO_ROOT)))


def test_openapi_json_and_markdown_match_app_and_export_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Checked-in openapi.json and docs/api-reference.md match create_app() and --check."""
    openapi_path = REPO_ROOT / "openapi.json"
    markdown_path = REPO_ROOT / "docs" / "api-reference.md"
    assert openapi_path.exists()
    assert markdown_path.exists()
    checked_in_json = openapi_path.read_text(encoding="utf-8")
    checked_in_md = markdown_path.read_text(encoding="utf-8")

    app = create_app(LaiSettings())
    live_schema = app.openapi()
    validate_openapi_spec(cast("Any", live_schema))

    rendered = json.dumps(live_schema, indent=2, sort_keys=True) + "\n"
    assert checked_in_json == rendered
    assert checked_in_md == render_api_reference_markdown(live_schema)

    monkeypatch.chdir(REPO_ROOT)
    monkeypatch.setattr(sys, "argv", ["export_openapi.py", "--check"])
    assert export_openapi.main() == 0

    paths = cast("dict[str, object]", live_schema["paths"])
    for expected_path in (
        "/v1/health",
        "/v1/system/status",
        "/v1/system/alerts",
        "/v1/system/alerting",
        "/v1/system/alerting/test",
        "/v1/system/analytics",
        "/v1/system/analytics/config",
        "/v1/system/config/oidc",
        "/v1/system/config/cors",
        "/v1/system/config/limits",
        "/v1/system/config/guardrails",
        "/v1/system/config/updates",
        "/v1/system/config/reload",
        "/v1/projects",
        "/v1/files",
        "/v1/files/stream",
        "/v1/sessions",
        "/v1/sessions/{session_id}/messages",
        "/v1/models",
        "/v1/chat/completions",
        "/v1/tools",
        "/v1/tool-approvals/{approval_id}",
        "/v1/tool-approvals/{approval_id}/resolve",
        "/v1/tool-approvals/{approval_id}/result",
        "/v1/client-apps",
        "/v1/client-apps/{app_id}",
    ):
        assert expected_path in paths
    app_ops = cast("dict[str, object]", paths["/v1/client-apps/{app_id}"])
    assert {"patch", "delete"}.issubset(app_ops)
    schemas = cast("dict[str, dict[str, object]]", live_schema["components"]["schemas"])
    for schema_name in ("Project", "ProjectCreateRequest"):
        props = cast("dict[str, object]", schemas[schema_name]["properties"])
        assert "workspace_root" not in props


def test_github_workflows_and_renovate_parse_with_expected_triggers_and_jobs() -> None:
    """Validate CI, docs, release workflows, composite action SHA pinning, and Renovate config."""
    workflows_dir = REPO_ROOT / ".github" / "workflows"
    expected_workflows = {"ci.yml", "docs.yml", "release.yml"}
    assert {p.name for p in workflows_dir.glob("*.yml")} == expected_workflows

    build_action = REPO_ROOT / ".github" / "actions" / "build-ci-image" / "action.yml"
    assert build_action.is_file()
    _assert_composite_action_uses_sha_pinned(build_action)

    ci = _load_yaml_mapping(workflows_dir / "ci.yml")
    assert ci.get("permissions") == {"contents": "read"}
    ci_triggers = _get_triggers(ci)
    assert {"pull_request", "schedule", "workflow_dispatch"}.issubset(ci_triggers)
    assert "push" not in ci_triggers
    ci_jobs = cast("dict[str, dict[str, object]]", ci["jobs"])
    assert "verify" in ci_jobs
    assert ci_jobs["verify"].get("name") == "Verify (Linux container, Python 3.13)"
    _assert_all_uses_sha_pinned(ci, "ci.yml")

    release = _load_yaml_mapping(workflows_dir / "release.yml")
    rel_triggers = _get_triggers(release)
    assert "push" in rel_triggers
    assert cast("dict[str, object]", rel_triggers["push"]).get("tags") == ["v*.*.*"]
    rel_jobs = cast("dict[str, dict[str, object]]", release["jobs"])
    assert "release" in rel_jobs
    assert rel_jobs["release"].get("environment") == "release"
    rel_steps = cast("list[dict[str, object]]", rel_jobs["release"].get("steps", []))
    assert any("bump_version.py --check-tag" in str(step.get("run", "")) for step in rel_steps)
    _assert_all_uses_sha_pinned(release, "release.yml")

    docs = _load_yaml_mapping(workflows_dir / "docs.yml")
    assert docs.get("permissions") == {"contents": "read"}
    docs_triggers = _get_triggers(docs)
    assert {"push", "workflow_dispatch"}.issubset(docs_triggers)
    assert "pull_request" not in docs_triggers
    docs_push = cast("dict[str, object]", docs_triggers["push"])
    assert docs_push.get("branches") == ["main"]
    assert docs_push.get("paths")
    docs_jobs = cast("dict[str, dict[str, object]]", docs["jobs"])
    assert {"build", "deploy"}.issubset(docs_jobs)
    deploy_env = cast("dict[str, object]", docs_jobs["deploy"].get("environment"))
    assert deploy_env.get("name") == "github-pages"
    _assert_all_uses_sha_pinned(docs, "docs.yml")

    assert not (REPO_ROOT / ".github" / "dependabot.yml").exists()
    renovate = cast(
        "dict[str, object]", json.loads((REPO_ROOT / "renovate.json").read_text("utf-8"))
    )
    assert renovate.get("minimumReleaseAge") == "7 days"
    assert "mise" not in renovate
    for key in ("pep621", "dockerfile", "github-actions", "customManagers"):
        assert key in renovate
    gha_cfg = cast("dict[str, object]", renovate["github-actions"])
    gha_patterns = cast("list[str]", gha_cfg["managerFilePatterns"])
    assert any("actions" in pattern for pattern in gha_patterns)


def _load_toml_mapping(path: Path) -> dict[str, object]:
    loaded = tomllib.loads(path.read_text(encoding="utf-8"))
    return cast("dict[str, object]", loaded)


def test_supply_chain_cooldown_and_locked_pip_audit_configuration() -> None:
    """Validate 7-day release cooldowns, Renovate managers, and poe tasks/pip-audit config."""
    audit_project_dir = REPO_ROOT / ".github" / "tools" / "pip-audit"
    for project_dir in (REPO_ROOT, audit_project_dir):
        pyproject = _load_toml_mapping(project_dir / "pyproject.toml")
        tool_cfg = cast("dict[str, object]", pyproject["tool"])
        uv_cfg = cast("dict[str, object]", tool_cfg["uv"])
        assert uv_cfg.get("exclude-newer") == "7 days"

        lock_data = _load_toml_mapping(project_dir / "uv.lock")
        lock_options = cast("dict[str, object]", lock_data["options"])
        assert lock_options.get("exclude-newer-span") == "P7D"

    assert not (REPO_ROOT / "mise.toml").exists()
    root_pyproject = _load_toml_mapping(REPO_ROOT / "pyproject.toml")
    root_tool = cast("dict[str, object]", root_pyproject["tool"])
    poe_cfg = cast("dict[str, object]", root_tool["poe"])
    assert poe_cfg.get("include") == "tasks.toml"
    assert cast("dict[str, object]", poe_cfg["executor"]).get("type") == "simple"

    tasks_cfg = _load_toml_mapping(REPO_ROOT / "tasks.toml")
    poe_tasks = cast(
        "dict[str, dict[str, object]]",
        cast("dict[str, object]", cast("dict[str, object]", tasks_cfg["tool"])["poe"])["tasks"],
    )
    audit_task = poe_tasks["audit"]
    audit_run = str(audit_task.get("shell", audit_task.get("cmd", "")))
    assert "uv tool run pip-audit" not in audit_run
    assert "--no-hashes" not in audit_run
    assert "/opt/pip-audit-venv/bin/python -m pip_audit --disable-pip" in audit_run

    ci = _load_yaml_mapping(REPO_ROOT / ".github" / "workflows" / "ci.yml")
    ci_jobs = cast("dict[str, dict[str, object]]", ci["jobs"])
    ci_steps = cast("list[dict[str, object]]", ci_jobs["verify"].get("steps", []))
    ci_run_blocks = "\n".join(str(step.get("run", "")) for step in ci_steps)
    assert "ci ci-pr" in ci_run_blocks
    assert "ci ci-scheduled" in ci_run_blocks
    assert "mise" not in ci_run_blocks

    renovate = cast(
        "dict[str, object]", json.loads((REPO_ROOT / "renovate.json").read_text("utf-8"))
    )
    pep621 = cast("dict[str, object]", renovate["pep621"])
    patterns = cast("list[str]", pep621["managerFilePatterns"])
    assert any("pyproject" in p for p in patterns)
    assert any("pip-audit" in p for p in patterns)
    assert renovate.get("minimumReleaseAge") == "7 days"
