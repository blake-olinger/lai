"""Deterministic fixtures and optional multi-tenant/SPN checks for scripts/live_e2e_smoke.py."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

if TYPE_CHECKING:
    import httpx

_HTTP_OK = 200
_HTTP_CREATED = 201
_HTTP_NOT_FOUND = 404
_HTTP_UNPROCESSABLE = 422


class SmokeCheckError(RuntimeError):
    """Raised when a live E2E hardware assertion fails."""


@dataclass(frozen=True, slots=True)
class SpnSmokeOptions:
    """Configuration for optional multi-tenant and M2M SPN isolation smoke checks."""

    base_url: str
    model_name: str = "gemma4-26b-a4b"
    spn_token: str | None = None
    user_a: str = "coworker_a"
    user_b: str = "coworker_b"
    second_tenant_token: str | None = None
    second_tenant_end_user: str | None = None
    fallback_project_id: str | None = None


def build_oai_payload(
    msg: str,
    *,
    model: str = "gemma4-26b-a4b",
    stream: bool = False,
    max_tokens: int = 120,
    user: str | None = None,
) -> dict[str, Any]:
    """Build an OpenAI /v1/chat/completions request body targeting the configured profile."""
    payload: dict[str, Any] = {
        "model": model,
        "messages": [{"role": "user", "content": msg}],
        "stream": stream,
        "enable_thinking": False,
        "max_tokens": max_tokens,
    }
    if user is not None:
        payload["user"] = user
    return payload


def build_rag_fixtures() -> tuple[bytes, bytes]:
    """Return a tiny Python module and matching 1,490-line service log with a traceback."""
    code = (
        b"def avg_lat(ms: float, active_workers: int) -> float:\n    return ms / active_workers\n"
    )
    lines = [
        f"2026-11-17T07:{(i // 60):02d}:{(i % 60):02d}Z INFO [pool] tick={i}"
        for i in range(1, 1490)
    ]
    lines[740:745] = [
        "2026-11-17T07:12:20Z ERROR [pool] Unhandled exception flushing stats",
        "Traceback (most recent call last):",
        '  File "worker_pool.py", line 2, in avg_lat',
        "    return ms / active_workers",
        "ZeroDivisionError: float division by zero",
    ]
    return code, ("\n".join(lines) + "\n").encode()


def build_oversized_log() -> bytes:
    """Return a >12k-token cluster log with two distinct critical incidents for map-reduce."""
    lines = [
        f"2026-11-17T08:{(i // 60):02d}:{(i % 60):02d}Z INFO [mesh] seq={i} "
        f"shard={(i % 8)} req=req_{i:05d}_trace"
        for i in range(1, 780)
    ]
    lines[20] = "2026-11-17T08:00:20Z ERROR [cache] INCIDENT ALPHA: REDIS_CLUSTER_SPLIT_BRAIN"
    lines[760] = "2026-11-17T08:12:40Z CRITICAL [nvme] INCIDENT OMEGA: NVME_NAMESPACE_READ_ONLY"
    return ("\n".join(lines) + "\n").encode()


def _require(condition: bool, detail: str) -> None:
    if not condition:
        raise SmokeCheckError(detail)


def _bearer_headers(token: str, end_user_id: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if end_user_id is not None:
        headers["X-LAI-End-User-Id"] = end_user_id
    return headers


def _assert_error_code(
    resp: httpx.Response,
    expected_status: int,
    expected_code: str,
    label: str,
) -> None:
    _require(resp.status_code == expected_status, f"{label} -> {resp.status_code}: {resp.text}")
    body: object = resp.json()
    actual_code: object = None
    if isinstance(body, dict):
        err_obj: object = cast("dict[str, object]", body).get("error")
        if isinstance(err_obj, dict):
            actual_code = cast("dict[str, object]", err_obj).get("code")
    _require(actual_code == expected_code, f"{label} code={actual_code!r}: {resp.text}")


async def _verify_spn_rejection_guards(
    client: httpx.AsyncClient,
    opts: SpnSmokeOptions,
    spn_token: str,
) -> None:
    """Verify /v1/models exemption plus 422 missing and mismatch SPN end-user ID guards."""
    models_resp = await client.get(
        f"{opts.base_url}/v1/models",
        headers=_bearer_headers(spn_token),
        timeout=30.0,
    )
    _require(
        models_resp.status_code == _HTTP_OK,
        f"SPN GET /v1/models -> {models_resp.status_code}: {models_resp.text}",
    )
    models_data = models_resp.json().get("data", [])
    _require(
        any(item.get("id") == opts.model_name for item in models_data),
        f"SPN /v1/models missing {opts.model_name!r}: {models_data!r}",
    )

    missing_hdr = await client.get(
        f"{opts.base_url}/v1/projects",
        headers=_bearer_headers(spn_token),
        timeout=30.0,
    )
    _assert_error_code(missing_hdr, _HTTP_UNPROCESSABLE, "missing_end_user_id", "SPN /v1/projects")

    missing_oai = await client.post(
        f"{opts.base_url}/v1/chat/completions",
        headers=_bearer_headers(spn_token),
        json=build_oai_payload("ping", model=opts.model_name, max_tokens=16),
        timeout=60.0,
    )
    _assert_error_code(
        missing_oai, _HTTP_UNPROCESSABLE, "missing_end_user_id", "SPN /v1/chat/completions"
    )

    mismatch_oai = await client.post(
        f"{opts.base_url}/v1/chat/completions",
        headers=_bearer_headers(spn_token, opts.user_a),
        json=build_oai_payload("ping", model=opts.model_name, max_tokens=16, user=opts.user_b),
        timeout=60.0,
    )
    _assert_error_code(
        mismatch_oai, _HTTP_UNPROCESSABLE, "end_user_id_mismatch", "SPN header/body mismatch"
    )


async def _verify_spn_coworker_isolation(
    client: httpx.AsyncClient,
    opts: SpnSmokeOptions,
    spn_token: str,
) -> str:
    """Create coworker A project and assert coworker B gets 404 across REST and OpenAI routes."""
    _require(opts.user_a != opts.user_b, "LAI_E2E_SPN_USER_A and LAI_E2E_SPN_USER_B must differ.")
    create_a = await client.post(
        f"{opts.base_url}/v1/projects",
        headers=_bearer_headers(spn_token, opts.user_a),
        json={"name": "e2e-spn-coworker-a"},
        timeout=30.0,
    )
    _require(
        create_a.status_code == _HTTP_CREATED,
        f"SPN coworker A create project -> {create_a.status_code}: {create_a.text}",
    )
    project_a = str(create_a.json()["id"])

    get_a = await client.get(
        f"{opts.base_url}/v1/projects/{project_a}",
        headers=_bearer_headers(spn_token, opts.user_a),
        timeout=30.0,
    )
    _require(get_a.status_code == _HTTP_OK, f"SPN coworker A GET -> {get_a.status_code}")

    get_b = await client.get(
        f"{opts.base_url}/v1/projects/{project_a}",
        headers=_bearer_headers(spn_token, opts.user_b),
        timeout=30.0,
    )
    _require(
        get_b.status_code == _HTTP_NOT_FOUND,
        f"SPN coworker B GET coworker A project -> {get_b.status_code}: {get_b.text}",
    )

    list_b = await client.get(
        f"{opts.base_url}/v1/projects",
        headers=_bearer_headers(spn_token, opts.user_b),
        timeout=30.0,
    )
    _require(list_b.status_code == _HTTP_OK, f"SPN coworker B list -> {list_b.status_code}")
    b_ids = {item["id"] for item in list_b.json().get("items", [])}
    _require(project_a not in b_ids, f"Coworker A project {project_a} leaked in coworker B list.")

    oai_a_body = build_oai_payload(
        "Reply OK.", model=opts.model_name, max_tokens=24, user=opts.user_a
    )
    oai_a_body["project_id"] = project_a
    oai_a = await client.post(
        f"{opts.base_url}/v1/chat/completions",
        headers=_bearer_headers(spn_token),
        json=oai_a_body,
        timeout=120.0,
    )
    _require(oai_a.status_code == _HTTP_OK, f"SPN coworker A OpenAI user -> {oai_a.text}")

    oai_b_body = build_oai_payload(
        "Reply OK.", model=opts.model_name, max_tokens=24, user=opts.user_b
    )
    oai_b_body["project_id"] = project_a
    oai_b = await client.post(
        f"{opts.base_url}/v1/chat/completions",
        headers=_bearer_headers(spn_token),
        json=oai_b_body,
        timeout=60.0,
    )
    _require(
        oai_b.status_code == _HTTP_NOT_FOUND,
        f"SPN coworker B OpenAI cross-access -> {oai_b.status_code}: {oai_b.text}",
    )
    return project_a


async def _verify_second_tenant_isolation(
    client: httpx.AsyncClient,
    opts: SpnSmokeOptions,
    target_project_id: str | None,
) -> None:
    """Assert a second tenant token receives 404 when reading another tenant's project."""
    if not opts.second_tenant_token or not target_project_id:
        return
    resp = await client.get(
        f"{opts.base_url}/v1/projects/{target_project_id}",
        headers=_bearer_headers(opts.second_tenant_token, opts.second_tenant_end_user),
        timeout=30.0,
    )
    _require(
        resp.status_code == _HTTP_NOT_FOUND,
        f"Cross-tenant GET {target_project_id} -> {resp.status_code}: {resp.text}",
    )


async def run_optional_multitenant_spn_checks(
    client: httpx.AsyncClient,
    opts: SpnSmokeOptions,
) -> str:
    """Run optional multi-tenant and SPN isolation checks when tokens are configured."""
    if not opts.spn_token and not opts.second_tenant_token:
        return "skipped (set LAI_E2E_SPN_TOKEN / LAI_E2E_SECOND_TENANT_TOKEN to enable)"

    checks: list[str] = []
    if opts.spn_token:
        await _verify_spn_rejection_guards(client, opts, opts.spn_token)
        project_a = await _verify_spn_coworker_isolation(client, opts, opts.spn_token)
        checks.append("spn-guards+coworker-404+models-exempt")
        try:
            if opts.second_tenant_token:
                await _verify_second_tenant_isolation(client, opts, project_a)
                checks.append("cross-tenant-404")
        finally:
            del_resp = await client.delete(
                f"{opts.base_url}/v1/projects/{project_a}",
                headers=_bearer_headers(opts.spn_token, opts.user_a),
                timeout=30.0,
            )
            _require(
                del_resp.status_code == _HTTP_OK,
                f"Cleanup SPN project {project_a} -> {del_resp.status_code}: {del_resp.text}",
            )
    else:
        await _verify_second_tenant_isolation(client, opts, opts.fallback_project_id)
        checks.append("cross-tenant-404")

    return ", ".join(checks)
