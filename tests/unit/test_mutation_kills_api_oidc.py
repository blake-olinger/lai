"""Mutation-killing tests for deps, RequestContextMiddleware, and OIDC JWT validation."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from starlette.requests import Request

from lai.api._analytics import extract_post_header_error_status, extract_principal_ids
from lai.api._streaming import guard_openai_sse_frames, guard_orchestrator_sse_frames
from lai.api.deps import extract_request_credentials, get_current_principal
from lai.api.errors import serialize_post_header_error_json
from lai.api.middleware import RequestContextMiddleware
from lai.api.runtime import build_app_services, close_app_services
from lai.config.settings import LaiSettings
from lai.domain.auth import ApiScope, AuthMethod, AuthPrincipal, RequestCredentials
from lai.domain.errors import (
    AuthenticationError,
    InferenceBackendError,
    ValidationFailedError,
)
from lai.domain.observability import LoggingConfig
from lai.observability import configure_observability
from lai.security import OidcJwtAuthProvider, OidcProviderConfig

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Generator
    from pathlib import Path

    from starlette.types import Message, Receive, Scope, Send

    from lai.api.deps import AppServices

_HTTP_OK = 200
_FIFTY_MS = 50.0
_OIDC_ISS = "https://idp.mutation.test"
_OIDC_JWKS = f"{_OIDC_ISS}/.well-known/jwks.json"


@pytest.fixture(autouse=True)
def _reset_root_logging() -> Generator[None]:
    """Ensure root logger handlers created in tests are flushed and closed."""
    yield
    root = logging.getLogger()
    for handler in list(root.handlers):
        handler.flush()
        handler.close()
    root.handlers.clear()


def _http_request(headers: list[tuple[bytes, bytes]]) -> Request:
    scope: Scope = {
        "type": "http",
        "method": "GET",
        "path": "/health",
        "headers": headers,
        "client": ("127.0.0.1", 12345),
    }
    return Request(scope)


async def test_deps_schedule_creds_and_middleware_duration_ms(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Assert AppServices task return, scheme preservation, and middleware duration_ms."""
    sample_jwt = "sample-jwt-value"
    creds = extract_request_credentials(
        _http_request([(b"authorization", f"Bearer {sample_jwt}".encode("ascii"))]),
    )
    assert creds.authorization_scheme == "Bearer"
    assert creds.bearer_token == sample_jwt

    services = await build_app_services(LaiSettings(data_dir=tmp_path / "svc"))
    try:

        async def _job() -> str:
            return "bg_ok"

        task = services.schedule_background_task(_job(), name="unit-bg")
        assert isinstance(task, asyncio.Task)
        assert await task == "bg_ok"
    finally:
        await close_app_services(services)

    clock = [100.0]
    monkeypatch.setattr("lai.api.middleware.time.perf_counter", lambda: clock[0])
    log_dir = tmp_path / "mw_logs"
    manager = configure_observability(
        LoggingConfig(log_dir=log_dir, level="INFO", json_console=False, enable_file_logs=True),
    )
    try:

        async def _ok_app(scope: Scope, receive: Receive, send: Send) -> None:
            del scope, receive
            clock[0] += 0.05
            await send({"type": "http.response.start", "status": _HTTP_OK, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        async def _recv() -> Message:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: Message) -> None:
            del msg

        await RequestContextMiddleware(_ok_app)(
            {"type": "http", "method": "GET", "path": "/health", "headers": []},
            _recv,
            _send,
        )
    finally:
        manager.close()
        for handler in list(logging.getLogger().handlers):
            handler.flush()
            handler.close()
        logging.getLogger().handlers.clear()

    mw_events = [
        json.loads(line)
        for line in (log_dir / "lai.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    completed = [row for row in mw_events if row.get("event") == "http_request_completed"]
    assert len(completed) == 1
    assert completed[0]["duration_ms"] == pytest.approx(_FIFTY_MS)


async def test_oidc_provider_enforces_signature_and_audience_verification() -> None:
    """Reject wrong-key RS256 signatures and mismatched aud claims."""
    good_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk: dict[str, Any] = json.loads(RSAAlgorithm.to_jwk(good_key.public_key()))
    jwk.update({"kid": "k1", "alg": "RS256", "use": "sig"})

    now = datetime.now(UTC)
    forged_sig_jwt = jwt.encode(
        {
            "iss": _OIDC_ISS,
            "sub": "u1",
            "aud": "lai-api",
            "azp": "cid-web",
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        },
        wrong_key,
        algorithm="RS256",
        headers={"kid": "k1"},
    )
    bad_aud_jwt = jwt.encode(
        {
            "iss": _OIDC_ISS,
            "sub": "u1",
            "aud": "wrong-aud",
            "azp": "cid-web",
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        },
        good_key,
        algorithm="RS256",
        headers={"kid": "k1"},
    )
    provider = OidcJwtAuthProvider(
        OidcProviderConfig(
            enabled=True,
            issuer_url=_OIDC_ISS,
            jwks_url=_OIDC_JWKS,
            audience="lai-api",
            require_email_verified=False,
            jwks_cache_ttl_seconds=60.0,
        ),
    )
    with respx.mock(assert_all_called=True) as mock:
        mock.get(_OIDC_JWKS).mock(return_value=httpx.Response(_HTTP_OK, json={"keys": [jwk]}))
        for raw_token in (forged_sig_jwt, bad_aud_jwt):
            creds = extract_request_credentials(
                _http_request([(b"authorization", f"Bearer {raw_token}".encode("ascii"))]),
            )
            with pytest.raises(AuthenticationError):
                await provider.authenticate(creds)


def _spn_request(
    method: str,
    path: str,
    *,
    headers: list[tuple[bytes, bytes]] = [],  # noqa: B006
    body: bytes = b"",
) -> Request:
    sent = False

    async def _receive() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    scope: Scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": list(headers),
        "client": ("127.0.0.1", 12345),
    }
    return Request(scope, receive=_receive)


async def test_deps_spn_sub_principal_extraction_and_exemptions() -> None:
    """Kill mutants across SPN route exemptions, body/header parsing, and fallback subject."""
    spn_user = AuthPrincipal(
        principal_id="oidc:t1:spn-oid",
        auth_method=AuthMethod.OIDC,
        scopes=(ApiScope.CHAT_WRITE, ApiScope.PROJECTS_READ),
        subject="spn-oid",
        tenant_id="t1",
        is_spn=True,
    )
    spn_admin = spn_user.model_copy(update={"scopes": (ApiScope.ADMIN,)})
    spn_no_sub = spn_user.model_copy(update={"subject": None})
    human = spn_user.model_copy(update={"is_spn": False})

    rpm_calls: list[tuple[str, str, int, int]] = []

    class _IpLim:
        async def acquire(self, _k: str) -> None:
            return None

    class _TwoTierLim:
        async def acquire_two_tier(
            self, user_key: str, tenant_key: str, *, user_rpm: int, tenant_rpm: int
        ) -> None:
            rpm_calls.append((user_key, tenant_key, user_rpm, tenant_rpm))

    def _svc(p: AuthPrincipal) -> AppServices:
        class _Auth:
            async def authenticate(self, _c: RequestCredentials) -> AuthPrincipal:
                return p

        return cast(
            "AppServices",
            SimpleNamespace(
                settings=LaiSettings(rate_limit_rpm=50, tenant_rate_limit_rpm=500),
                ip_rate_limiter=_IpLim(),
                rate_limiter=_TwoTierLim(),
                authenticator=_Auth(),
            ),
        )

    # Human ignores X-LAI-End-User-Id; GET /v1/models/ exempt; POST /v1/models not exempt
    p_hum = await get_current_principal(
        _spn_request("GET", "/v1/projects", headers=[(b"x-lai-end-user-id", b"spoof")]),
        _svc(human),
    )
    assert p_hum.principal_id == "oidc:t1:spn-oid"
    assert p_hum.end_user_id is None

    assert (
        await get_current_principal(_spn_request("GET", "/v1/models/"), _svc(spn_user))
    ).principal_id == "oidc:t1:spn-oid"
    with pytest.raises(ValidationFailedError) as exc_post_m:
        await get_current_principal(_spn_request("POST", "/v1/models"), _svc(spn_user))
    assert exc_post_m.value.code == "missing_end_user_id"

    # Control-plane routes exempt ONLY for ADMIN SPN
    for cp_path in ("/v1/system", "/v1/system/status", "/v1/client-apps", "/v1/client-apps/a1"):
        res_adm = await get_current_principal(_spn_request("GET", cp_path), _svc(spn_admin))
        assert res_adm.principal_id == "oidc:t1:spn-oid"
        with pytest.raises(ValidationFailedError) as exc_cp:
            await get_current_principal(_spn_request("GET", cp_path), _svc(spn_user))
        assert exc_cp.value.code == "missing_end_user_id"
    with pytest.raises(ValidationFailedError) as exc_adm_data:
        await get_current_principal(_spn_request("GET", "/v1/projects"), _svc(spn_admin))
    assert exc_adm_data.value.code == "missing_end_user_id"

    # OpenAI POST /v1/chat/completions body edge cases (empty, bad JSON, list, int, blank, GET)
    for method, raw_body in (
        ("POST", b""),
        ("POST", b"\xff\xfe"),
        ("POST", b"{bad"),
        ("POST", b'["not-dict"]'),
        ("POST", b'{"user": 123}'),
        ("POST", b'{"user": "   "}'),
        ("GET", b'{"user": "alice"}'),
    ):
        with pytest.raises(ValidationFailedError) as exc_e:
            await get_current_principal(
                _spn_request(method, "/v1/chat/completions", body=raw_body), _svc(spn_user)
            )
        assert exc_e.value.code == "missing_end_user_id"
        assert exc_e.value.details == {"header": "X-LAI-End-User-Id"}

    # Mismatch vs match vs fallback subject when principal.subject is None
    with pytest.raises(ValidationFailedError) as exc_mm:
        await get_current_principal(
            _spn_request(
                "POST",
                "/v1/chat/completions/",
                headers=[(b"x-lai-end-user-id", b"u1")],
                body=b'{"user": "u2"}',
            ),
            _svc(spn_user),
        )
    assert exc_mm.value.code == "end_user_id_mismatch"
    assert exc_mm.value.details == {"header": "X-LAI-End-User-Id", "field": "user"}

    derived = await get_current_principal(
        _spn_request(
            "POST",
            "/v1/chat/completions",
            headers=[(b"x-lai-end-user-id", b"end-u1")],
            body=b'{"user": "end-u1"}',
        ),
        _svc(spn_user),
    )
    assert derived.principal_id == "oidc:t1:spn-oid:user:end-u1"
    assert derived.end_user_id == "end-u1"
    assert rpm_calls[-1] == ("oidc:t1:spn-oid:user:end-u1", "t1", 50, 500)

    fallback = await get_current_principal(
        _spn_request("GET", "/v1/projects", headers=[(b"x-lai-end-user-id", b"u9")]),
        _svc(spn_no_sub),
    )
    assert fallback.principal_id == "oidc:t1:oidc:t1:spn-oid:user:u9"


async def test_post_header_error_callbacks_and_middleware_effective_status(
    tmp_path: Path,
) -> None:
    """Kill mutants in errors.py, _streaming.py, _analytics.py, and middleware.py."""
    recorded_statuses: list[int] = []
    lai_bytes = serialize_post_header_error_json(
        InferenceBackendError("down"),
        request_id="req_1",
        on_error_status=recorded_statuses.append,
    )
    assert json.loads(lai_bytes)["error"]["details"]["status_code"] == "502"
    unhandled_bytes = serialize_post_header_error_json(
        RuntimeError("boom"),
        request_id="req_2",
        on_error_status=recorded_statuses.append,
    )
    assert json.loads(unhandled_bytes)["error"]["code"] == "internal_error"
    assert recorded_statuses == [502, 500]

    # Verify on_error_status=None paths and SSE frame guard callbacks
    assert serialize_post_header_error_json(InferenceBackendError("x"), request_id=None)
    assert serialize_post_header_error_json(RuntimeError("x"), request_id=None)

    sse_statuses: list[int] = []

    async def _fail_stream(exc: Exception) -> AsyncIterator[str]:
        yield "data: start\n\n"
        raise exc

    _ = [
        f
        async for f in guard_orchestrator_sse_frames(
            _fail_stream(InferenceBackendError("bad")), on_error_status=sse_statuses.append
        )
    ]
    _ = [
        f
        async for f in guard_openai_sse_frames(
            _fail_stream(RuntimeError("crash")), on_error_status=sse_statuses.append
        )
    ]
    assert sse_statuses == [502, 500]

    # _analytics extractors handle non-dict, bool, and valid AuthPrincipal state
    assert extract_principal_ids({"type": "http", "state": "bad"}) == (None, None, None)
    assert extract_post_header_error_status({"type": "http", "state": "bad"}) is None
    assert (
        extract_post_header_error_status(
            {"type": "http", "state": {"post_header_error_status": True}}
        )
        is None
    )

    # RequestContextMiddleware uses post_header_error_status and logs tenant_id
    log_dir = tmp_path / "post_hdr_logs"
    mgr = configure_observability(
        LoggingConfig(log_dir=log_dir, level="INFO", json_console=False, enable_file_logs=True)
    )
    try:
        principal = AuthPrincipal(
            principal_id="oidc:t-err:sub:user:u1",
            auth_method=AuthMethod.OIDC,
            scopes=(ApiScope.CHAT_WRITE,),
            tenant_id="t-err",
            oauth_client_id="cid-1",
        )

        async def _post_err_app(scope: Scope, _r: Receive, send: Send) -> None:
            scope["state"]["principal"] = principal
            await send({"type": "http.response.start", "status": _HTTP_OK, "headers": []})
            scope["state"]["post_header_error_status"] = 502
            await send({"type": "http.response.body", "body": b"err"})

        async def _recv() -> Message:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(_m: Message) -> None:
            return None

        await RequestContextMiddleware(_post_err_app)(
            {"type": "http", "method": "POST", "path": "/v1/chat/completions", "headers": []},
            _recv,
            _send,
        )
    finally:
        mgr.close()
        for handler in list(logging.getLogger().handlers):
            handler.flush()
            handler.close()
        logging.getLogger().handlers.clear()

    rows = [
        json.loads(line)
        for line in (log_dir / "lai.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    completed = [r for r in rows if r.get("event") == "http_request_completed"]
    assert len(completed) == 1
    assert completed[0]["status_code"] == 502
    assert completed[0]["tenant_id"] == "t-err"
    assert completed[0]["principal_id"] == "oidc:t-err:sub:user:u1"
