"""Pure domain models, prefixed IDs, and error hierarchy."""

from __future__ import annotations

from lai.domain.analytics import (
    AnalyticsConfig,
    AnalyticsReport,
    EndpointUsageSummary,
    HourlyUsageBucket,
    PrincipalUsageSummary,
    TenantUsageSummary,
    TokenUsageRecord,
    UsageEvent,
)
from lai.domain.auth import (
    ApiKeyRecord,
    ApiScope,
    AuthMethod,
    AuthPrincipal,
    CreatedApiKey,
    RequestCredentials,
    expand_scopes,
)
from lai.domain.chat import ClientToolCallEvent, InferenceToolCall
from lai.domain.client_apps import ClientAppRecord
from lai.domain.errors import (
    ClientToolDispatchError,
    ConflictError,
    GuardrailBlockedError,
    StorageFailureError,
)
from lai.domain.guardrails import (
    GuardrailBlockMode,
    GuardrailConfig,
    GuardrailDecision,
    GuardrailVerdict,
    PromptAuditEntry,
    SafetyPrinciple,
)
from lai.domain.observability import (
    AlertCategory,
    AlertEvent,
    AlertSeverity,
    AlertSinkDeliveryResult,
    LoggingConfig,
    SmtpAlertConfig,
    SmtpTlsMode,
)
from lai.domain.tenancy import (
    EdgeMode,
    OidcTenantConfig,
    OidcTenantMode,
    TenantQuotaConfig,
    canonical_jwks_url_allowed,
    normalize_issuer_url,
    normalize_oidc_identifier,
    validate_end_user_id,
    validate_oidc_runtime_update,
    validate_tenant_id,
)

__all__ = [
    "AlertCategory",
    "AlertEvent",
    "AlertSeverity",
    "AlertSinkDeliveryResult",
    "AnalyticsConfig",
    "AnalyticsReport",
    "ApiKeyRecord",
    "ApiScope",
    "AuthMethod",
    "AuthPrincipal",
    "ClientAppRecord",
    "ClientToolCallEvent",
    "ClientToolDispatchError",
    "ConflictError",
    "CreatedApiKey",
    "EdgeMode",
    "EndpointUsageSummary",
    "GuardrailBlockMode",
    "GuardrailBlockedError",
    "GuardrailConfig",
    "GuardrailDecision",
    "GuardrailVerdict",
    "HourlyUsageBucket",
    "InferenceToolCall",
    "LoggingConfig",
    "OidcTenantConfig",
    "OidcTenantMode",
    "PrincipalUsageSummary",
    "PromptAuditEntry",
    "RequestCredentials",
    "SafetyPrinciple",
    "SmtpAlertConfig",
    "SmtpTlsMode",
    "StorageFailureError",
    "TenantQuotaConfig",
    "TenantUsageSummary",
    "TokenUsageRecord",
    "UsageEvent",
    "canonical_jwks_url_allowed",
    "expand_scopes",
    "normalize_issuer_url",
    "normalize_oidc_identifier",
    "validate_end_user_id",
    "validate_oidc_runtime_update",
    "validate_tenant_id",
]
