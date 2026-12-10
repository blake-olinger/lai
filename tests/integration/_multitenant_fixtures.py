"""Shared multi-tenant OIDC JWT mint, scripted inference, and settings helpers for Phase 4 tests."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from http import HTTPStatus as S
from typing import TYPE_CHECKING, Any

import jwt
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from lai.config.settings import LaiSettings
from lai.domain.auth import ApiScope
from lai.domain.chat import TokenUsage
from lai.domain.guardrails import (
    GuardrailBlockMode,
    GuardrailConfig,
    GuardrailDecision,
    GuardrailDirection,
    GuardrailOutputMode,
    GuardrailVerdict,
)
from lai.domain.inference import (
    BackendHealth,
    InferenceChunk,
    InferenceRequest,
    InferenceResponse,
    InferenceToolCall,
)
from lai.domain.observability import LoggingConfig
from lai.domain.tenancy import EdgeMode, OidcTenantConfig, OidcTenantMode, TenantQuotaConfig
from lai.ports.guardrails import GuardrailProviderPort
from lai.ports.inference import InferenceProviderPort
from tests._helpers import bearer_headers

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator
    from contextlib import AbstractContextManager
    from pathlib import Path

    import httpx

    from lai.api.deps import AppServices
    from lai.domain.tools import ToolSpec

GOOGLE_ISS = "https://accounts.google.com"
GOOGLE_JWKS = "https://www.googleapis.com/oauth2/v3/certs"
_ENTRA_BASE = "https://login.microsoftonline.com"
_ADMIN_TID = "11111111-1111-4111-8111-111111111111"
_TEST_TID = "22222222-2222-4222-8222-222222222222"
_PROD_TID = "33333333-3333-4333-8333-333333333333"
ADMIN_ISS = f"{_ENTRA_BASE}/{_ADMIN_TID}/v2.0"
ADMIN_JWKS = f"{_ENTRA_BASE}/{_ADMIN_TID}/discovery/v2.0/keys"
TEST_ISS = f"{_ENTRA_BASE}/{_TEST_TID}/v2.0"
TEST_JWKS = f"{_ENTRA_BASE}/{_TEST_TID}/discovery/v2.0/keys"
PROD_ISS = f"{_ENTRA_BASE}/{_PROD_TID}/v2.0"
PROD_JWKS = f"{_ENTRA_BASE}/{_PROD_TID}/discovery/v2.0/keys"
ADMIN_OID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TEST_OID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
PROD_OID = "99999999-9999-4999-8999-999999999999"
SHARED_CID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
ADMIN_AUD = "api://bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
TEST_AUD = "api://eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
PROD_AUD = "api://88888888-8888-4888-8888-888888888888"


_RSA_PUBLIC_EXPONENT = 65537
_RSA_KEY_SIZE = 2048


@lru_cache(maxsize=1)
def _mint_rsa_keypair() -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=_RSA_PUBLIC_EXPONENT, key_size=_RSA_KEY_SIZE)
    jwk_dict: dict[str, Any] = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk_dict.update({"kid": "mt-oidc-k1", "alg": "RS256", "use": "sig"})
    return priv, jwk_dict


class MultiTenantJwtMint:
    """In-memory RS256 signer minting Google human and Entra SPN tokens across tenants."""

    def __init__(self) -> None:
        self._key, self.jwk = _mint_rsa_keypair()

    def mock_jwks(self) -> AbstractContextManager[respx.MockRouter]:
        """Mock all tenant JWKS endpoints while passing ASGI testserver calls through."""
        router = respx.mock(assert_all_called=False)
        router.route(host="testserver").pass_through()
        for url in (GOOGLE_JWKS, ADMIN_JWKS, TEST_JWKS, PROD_JWKS):
            router.get(url).respond(S.OK, json={"keys": [self.jwk]})
        return router

    def _sign(self, claims: dict[str, Any]) -> str:
        now = datetime.now(UTC)
        payload = {
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=10)).timestamp()),
            **claims,
        }
        return jwt.encode(
            payload,
            self._key,
            algorithm="RS256",
            headers={"kid": str(self.jwk["kid"])},
        )

    def google_ops(self, *, end_user_id: str | None = None) -> dict[str, str]:
        """Mint a human Google operator ADMIN token with optional spoofed end-user header."""
        tok = self._sign(
            {
                "iss": GOOGLE_ISS,
                "aud": "google-ops-client",
                "sub": "google-sub-1",
                "email": "ops@acme.test",
                "email_verified": True,
            }
        )
        extra = {"X-LAI-End-User-Id": end_user_id} if end_user_id else {}
        return bearer_headers(tok, **extra)

    def admin_spn(self, *, end_user_id: str | None = None) -> dict[str, str]:
        """Mint an internal Entra ADMIN SPN token."""
        tok = self._sign(
            {
                "iss": ADMIN_ISS,
                "aud": ADMIN_AUD,
                "sub": ADMIN_OID,
                "oid": ADMIN_OID,
                "azp": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                "idtyp": "app",
            }
        )
        extra = {"X-LAI-End-User-Id": end_user_id} if end_user_id else {}
        return bearer_headers(tok, **extra)

    def customer_spn(
        self,
        *,
        prod: bool = False,
        end_user_id: str | None = None,
        roles: list[str] | None = None,
    ) -> dict[str, str]:
        """Mint an external customer-test or customer-prod Entra SPN token."""
        claims: dict[str, Any] = {
            "iss": PROD_ISS if prod else TEST_ISS,
            "aud": PROD_AUD if prod else TEST_AUD,
            "sub": PROD_OID if prod else TEST_OID,
            "oid": PROD_OID if prod else TEST_OID,
            "azp": SHARED_CID,
            "idtyp": "app",
        }
        if roles is not None:
            claims["roles"] = roles
        tok = self._sign(claims)
        extra = {"X-LAI-End-User-Id": end_user_id} if end_user_id else {}
        return bearer_headers(tok, **extra)


class ScriptedInference(InferenceProviderPort):
    """Inference double supporting prompt capture, tool dispatch, holds, and mid-stream fails."""

    def __init__(
        self,
        *,
        hold_first: bool = False,
        dispatch_tool: str | None = None,
        fail_after_first_chunk: Exception | None = None,
        delay_before_error: float = 0.0,
    ) -> None:
        self.hold_first = hold_first
        self.dispatch_tool = dispatch_tool
        self.fail_after_first_chunk = fail_after_first_chunk
        self.delay_before_error = delay_before_error
        self.entered, self.release = asyncio.Event(), asyncio.Event()
        self._held = False
        self._dispatched = False
        self.seen_prompts: list[str] = []

    async def chat_complete(self, request: InferenceRequest) -> InferenceResponse:
        del request
        return InferenceResponse(content="ok")

    async def chat_stream(self, request: InferenceRequest) -> AsyncGenerator[InferenceChunk]:
        self.seen_prompts.append("\n".join(m.content for m in request.messages))
        if self.hold_first and not self._held:
            self._held = True
            self.entered.set()
            await self.release.wait()
        if self.dispatch_tool and not self._dispatched:
            self._dispatched = True
            yield InferenceChunk(
                tool_calls=(
                    InferenceToolCall(
                        id="tc_exec_1",
                        name=self.dispatch_tool,
                        arguments_json='{"cmd":"status"}',
                    ),
                ),
                finish_reason="tool_calls",
                usage=TokenUsage(prompt_tokens=6, completion_tokens=4, total_tokens=10),
            )
            return
        if self.fail_after_first_chunk is not None:
            if self.delay_before_error > 0:
                await asyncio.sleep(self.delay_before_error)
            else:
                yield InferenceChunk(content_delta="partial ")
                await asyncio.sleep(0.03)
            raise self.fail_after_first_chunk
        yield InferenceChunk(
            content_delta="tenant-reply",
            finish_reason="stop",
            usage=TokenUsage(prompt_tokens=8, completion_tokens=4, total_tokens=12),
        )

    async def health(self) -> BackendHealth:
        return BackendHealth(healthy=True, status="ok")


class KeywordBlockGuardrail(GuardrailProviderPort):
    """Guardrail provider blocking ingress prompts containing 'FORBIDDEN'."""

    @property
    def name(self) -> str:
        return "keyword-guard"

    async def evaluate(self, prompt: str) -> GuardrailDecision:
        if "FORBIDDEN" in prompt:
            return GuardrailDecision(
                verdict=GuardrailVerdict.BLOCK,
                provider=self.name,
                direction=GuardrailDirection.INGRESS,
                violated_policy="no_dangerous_content",
                reason="matched keyword",
                prompt_sha256="0" * 64,
                prompt_chars=len(prompt),
                scrubbed_prompt=prompt[:32],
            )
        return GuardrailDecision(
            verdict=GuardrailVerdict.ALLOW,
            provider=self.name,
            direction=GuardrailDirection.INGRESS,
            prompt_sha256="0" * 64,
            prompt_chars=len(prompt),
            scrubbed_prompt=prompt[:32],
        )

    async def evaluate_response(self, prompt: str, response: str) -> GuardrailDecision:
        del prompt
        return GuardrailDecision(
            verdict=GuardrailVerdict.ALLOW,
            provider=self.name,
            direction=GuardrailDirection.EGRESS,
            prompt_sha256="0" * 64,
            prompt_chars=len(response),
            scrubbed_prompt=response[:32],
        )


def build_multitenant_settings(
    tmp_path: Path,
    *,
    test_quotas: TenantQuotaConfig | None = None,
    guardrails_enabled: bool = False,
    keepalive_s: float = 10.0,
    json_threshold_s: float = 20.0,
) -> LaiSettings:
    """Build 4-tenant LaiSettings (Google ops + Admin SPN + Customer Test/Prod SPNs)."""
    data_dir = tmp_path / "data"
    tenants = (
        OidcTenantConfig(
            tenant_id="google-ops",
            preset="google",
            mode=OidcTenantMode.USER,
            external=False,
            audiences=("google-ops-client",),
            allowed_emails=("ops@acme.test",),
            admin_emails=("ops@acme.test",),
        ),
        OidcTenantConfig(
            tenant_id="ops-spn-admin",
            mode=OidcTenantMode.SPN,
            external=False,
            issuer_url=ADMIN_ISS,
            jwks_url=ADMIN_JWKS,
            audiences=(ADMIN_AUD,),
            allowed_subjects=(ADMIN_OID,),
            admin_subjects=(ADMIN_OID,),
        ),
        OidcTenantConfig(
            tenant_id="customer-test",
            mode=OidcTenantMode.SPN,
            external=True,
            issuer_url=TEST_ISS,
            jwks_url=TEST_JWKS,
            audiences=(TEST_AUD,),
            allowed_subjects=(TEST_OID,),
            allowed_client_ids=(SHARED_CID,),
            role_scopes={
                "LAI.Tools.Approve": (ApiScope.TOOLS_APPROVE,),
                "LAI.Tools.Exec": (ApiScope.TOOLS_EXEC,),
            },
            quotas=test_quotas,
        ),
        OidcTenantConfig(
            tenant_id="customer-prod",
            mode=OidcTenantMode.SPN,
            external=True,
            issuer_url=PROD_ISS,
            jwks_url=PROD_JWKS,
            audiences=(PROD_AUD,),
            allowed_subjects=(PROD_OID,),
            allowed_client_ids=(SHARED_CID,),
        ),
    )
    return LaiSettings(
        data_dir=data_dir,
        models_dir=tmp_path / "models",
        bin_dir=tmp_path / "bin",
        edge_mode=EdgeMode.LOOPBACK_ONLY,
        cors_allowed_origins=("https://app.acme.test",),
        oidc_tenants=tenants,
        keepalive_interval_seconds=keepalive_s,
        json_keepalive_threshold_seconds=json_threshold_s,
        logging=LoggingConfig(log_dir=data_dir / "logs", enable_file_logs=False),
        guardrails=GuardrailConfig(
            enabled=guardrails_enabled,
            block_mode=GuardrailBlockMode.REFUSAL_MESSAGE,
            output_mode=GuardrailOutputMode.OFF,
        ),
    )


def count_blob_files(svc: AppServices) -> int:
    """Count persisted files under the local blob store directory."""
    blobs_dir = svc.settings.data_dir / "blobs"
    if not blobs_dir.exists():
        return 0
    return sum(1 for item in blobs_dir.rglob("*") if item.is_file())


async def post_oai_chat(  # noqa: PLR0913
    client: httpx.AsyncClient,
    headers: dict[str, str],
    *,
    content: str = "hi",
    stream: bool = False,
    project_id: str | None = None,
    user: str | None = None,
) -> httpx.Response:
    """POST /v1/chat/completions with concise optional LAI/OpenAI parameters."""
    payload: dict[str, object] = {
        "messages": [{"role": "user", "content": content}],
        "stream": stream,
    }
    if project_id is not None:
        payload["project_id"] = project_id
    if user is not None:
        payload["user"] = user
    return await client.post("/v1/chat/completions", headers=headers, json=payload)


async def register_app_http(  # noqa: PLR0913
    client: httpx.AsyncClient,
    headers: dict[str, str],
    *,
    name: str,
    tenant_id: str,
    oauth_client_id: str,
    allowed_tiers: list[str],
    tools: list[ToolSpec],
) -> httpx.Response:
    """POST /v1/client-apps with tenant_id and serialized ToolSpecs."""
    return await client.post(
        "/v1/client-apps",
        headers=headers,
        json={
            "name": name,
            "tenant_id": tenant_id,
            "oauth_client_id": oauth_client_id,
            "allowed_tiers": allowed_tiers,
            "registered_tools": [spec.model_dump(mode="json") for spec in tools],
        },
    )


async def upload_text_file(  # noqa: PLR0913
    client: httpx.AsyncClient,
    headers: dict[str, str],
    project_id: str,
    filename: str,
    content: bytes,
    *,
    wait: bool = True,
) -> httpx.Response:
    """POST /v1/files multipart text upload with configurable wait flag."""
    wait_param = "true" if wait else "false"
    return await client.post(
        f"/v1/files?wait={wait_param}",
        headers=headers,
        data={"project_id": project_id},
        files={"file": (filename, content, "text/plain")},
    )
