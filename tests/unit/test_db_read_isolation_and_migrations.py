"""Unit tests for SQLite read-connection isolation, v1->v2 migrations, and tenant-scoped repos."""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import aiosqlite
import pytest

from lai.db import (
    SqliteClientAppRepository,
    SqliteDatabase,
    SqliteFileRepository,
    SqliteProjectRepository,
    SqliteUsageAnalyticsRepository,
)
from lai.db.schema import CURRENT_SCHEMA_VERSION
from lai.domain.analytics import TokenUsageRecord, UsageEvent
from lai.domain.client_apps import ClientAppRecord
from lai.domain.errors import (
    AuthorizationError,
    ConflictError,
    PayloadTooLargeError,
    StorageFailureError,
)
from lai.domain.files import FileKind, FileRecord, FileStatus
from lai.domain.projects import Project

if TYPE_CHECKING:
    from pathlib import Path

_TS = "2026-01-01T00:00:00+00:00"
_UPPER_GUID = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890"
_LOWER_GUID = _UPPER_GUID.lower()

_V1_SCHEMA_DDL = """
PRAGMA user_version = 1;
CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    default_model_profile TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE client_apps (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    oauth_client_id TEXT NOT NULL UNIQUE,
    allowed_tiers_json TEXT NOT NULL,
    registered_tools_json TEXT NOT NULL DEFAULT '[]',
    allowed_project_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    expires_at TEXT,
    revoked_at TEXT
);
CREATE UNIQUE INDEX idx_client_apps_oauth_client_id_active
    ON client_apps(oauth_client_id) WHERE revoked_at IS NULL;
CREATE TABLE usage_principal_hourly (
    bucket_hour TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    oauth_client_id TEXT NOT NULL DEFAULT '',
    request_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_hour, principal_id, oauth_client_id)
);
INSERT INTO projects VALUES (
    'prj_v1', 'v1-project', '', 'gemma4-26b-a4b', 'usr_v1',
    '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'
);
INSERT INTO client_apps VALUES (
    'app_guid', 'entra-app', 'A1B2C3D4-E5F6-7890-ABCD-EF1234567890', '["read"]', '[]', '[]',
    '2026-01-01T00:00:00+00:00', NULL, NULL, NULL
);
INSERT INTO client_apps VALUES (
    'app_google', 'google-app', 'CaseSensitive-Google.apps.googleusercontent.com',
    '["read"]', '[]', '[]', '2026-01-01T00:00:00+00:00', NULL, NULL, NULL
);
INSERT INTO usage_principal_hourly VALUES (
    '2026-11-19T15:00:00+00:00', 'oidc:u1', 'cid-1', 4, 1, 100, 50, 150
);
INSERT INTO usage_principal_hourly VALUES (
    '2026-11-19T15:00:00+00:00', 'key:k1', '', 2, 0, 20, 10, 30
);
"""


def _file_record(
    project_id: str,
    *,
    file_id: str,
    size_bytes: int,
) -> FileRecord:
    return FileRecord(
        id=file_id,
        project_id=project_id,
        filename=f"{file_id}.txt",
        size_bytes=size_bytes,
        sha256="a" * 64,
        blob_path=f"blobs/{file_id}.txt",
        kind=FileKind.TEXT,
        status=FileStatus.READY,
    )


async def test_sqlite_read_connection_isolation_query_only_and_uri_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Local file DBs use a dedicated query_only read connection; :memory:/file: share _conn."""
    db_path = tmp_path / "isolated.db"
    async with SqliteDatabase(db_path) as db:
        q_row = await db.fetch_one("PRAGMA query_only;")
        assert q_row is not None
        assert int(q_row[0]) == 1
        write_q_cursor = await (await db.connect()).execute("PRAGMA query_only;")
        write_q_row = await write_q_cursor.fetchone()
        assert write_q_row is not None
        assert int(write_q_row[0]) == 0

        with pytest.raises(StorageFailureError):
            await db.fetch_one(
                "INSERT INTO projects (id, name, description, default_model_profile, "
                "owner_principal_id, tenant_id, created_at, updated_at) "
                "VALUES ('prj_ro', 'ro', '', 'g', 'u', 'default', ?, ?);",
                (_TS, _TS),
            )

        # Uncommitted INSERT inside write_transaction must NOT be visible on _read_conn.
        async with db.write_transaction() as write_conn:
            await write_conn.execute(
                "INSERT INTO projects (id, name, description, default_model_profile, "
                "owner_principal_id, tenant_id, created_at, updated_at) "
                "VALUES ('prj_tx', 'tx', '', 'g', 'u', 'default', ?, ?);",
                (_TS, _TS),
            )
            uncommitted = await db.fetch_one("SELECT id FROM projects WHERE id = ?;", ("prj_tx",))
            assert uncommitted is None
            uncommitted_all = await db.fetch_all(
                "SELECT id FROM projects WHERE id = ?;", ("prj_tx",)
            )
            assert uncommitted_all == []

        committed = await db.fetch_one("SELECT id FROM projects WHERE id = ?;", ("prj_tx",))
        assert committed is not None
        assert str(committed["id"]) == "prj_tx"

    await db.close()

    # :memory: and file: URI skip _read_conn and reuse _conn (query_only == 0).
    async with SqliteDatabase(":memory:") as mem_db:
        row = await mem_db.fetch_one("PRAGMA query_only;")
        assert row is not None
        assert int(row[0]) == 0

    uri_db = SqliteDatabase("file:lai_read_iso_test?mode=memory&cache=shared")
    async with uri_db:
        row = await uri_db.fetch_one("PRAGMA query_only;")
        assert row is not None
        assert int(row[0]) == 0

    # Simulated error during _connect_read closes partial connection and raises StorageFailureError.
    failing_db = SqliteDatabase(tmp_path / "fail_read.db")
    try:
        await failing_db.initialize()
        real_connect = aiosqlite.connect

        def _boom_connect(*args: object, **kwargs: object) -> object:
            del args, kwargs
            msg = "read connect boom"
            raise sqlite3.OperationalError(msg)

        monkeypatch.setattr(aiosqlite, "connect", _boom_connect)
        with pytest.raises(StorageFailureError):
            await failing_db.fetch_one("SELECT 1;")
        monkeypatch.setattr(aiosqlite, "connect", real_connect)
        recovered = await failing_db.fetch_one("PRAGMA query_only;")
        assert recovered is not None
        assert int(recovered[0]) == 1
    finally:
        await failing_db.close()


async def test_v1_to_v2_migration_projects_client_apps_and_usage_analytics(tmp_path: Path) -> None:
    """v1 -> v2 migration adds tenant_id, normalizes GUIDs, rebuilds PK, and is idempotent."""
    db_path = tmp_path / "v1_upgrade.db"
    async with aiosqlite.connect(db_path) as raw:
        await raw.executescript(_V1_SCHEMA_DDL)
        await raw.commit()

    async with SqliteDatabase(db_path) as db:
        # Second initialize() verifies complete idempotency.
        await db.initialize()

        ver_row = await db.fetch_one("PRAGMA user_version;")
        assert ver_row is not None
        assert int(ver_row[0]) == CURRENT_SCHEMA_VERSION == 2

        projects = SqliteProjectRepository(db)
        v1_proj = await projects.get("prj_v1")
        assert v1_proj is not None
        assert (v1_proj.owner_principal_id, v1_proj.tenant_id) == ("usr_v1", "default")

        apps = SqliteClientAppRepository(db)
        guid_app = await apps.get_by_id("app_guid")
        assert guid_app is not None
        assert (guid_app.tenant_id, guid_app.oauth_client_id) == ("default", _LOWER_GUID)
        assert await apps.get_by_oauth_client_id(_UPPER_GUID, tenant_id="default") == guid_app

        google_app = await apps.get_by_id("app_google")
        assert google_app is not None
        assert google_app.oauth_client_id == "CaseSensitive-Google.apps.googleusercontent.com"

        # Old single-tenant index is gone; same oauth_client_id is allowed in another tenant.
        idx_rows = await db.fetch_all("PRAGMA index_list(client_apps);")
        idx_names = {str(r[1]) for r in idx_rows}
        assert "idx_client_apps_oauth_client_id_active" not in idx_names
        assert "idx_client_apps_tenant_oauth_active" in idx_names

        sibling = ClientAppRecord(
            name="tenant-b-app", tenant_id="tenant-b", oauth_client_id=_UPPER_GUID
        )
        await apps.create(sibling)
        assert await apps.get_by_oauth_client_id(_UPPER_GUID, tenant_id="tenant-b") == sibling
        with pytest.raises(ConflictError):
            await apps.create(
                ClientAppRecord(
                    name="dup-default",
                    tenant_id="default",
                    oauth_client_id=_LOWER_GUID,
                )
            )

        # usage_principal_hourly rebuilt with tenant_id in composite PK and existing rows preserved.
        cols = await db.fetch_all("PRAGMA table_info(usage_principal_hourly);")
        pk_cols = {str(r[1]): int(r[5]) for r in cols if int(r[5]) > 0}
        assert set(pk_cols) == {"bucket_hour", "tenant_id", "principal_id", "oauth_client_id"}

        analytics = SqliteUsageAnalyticsRepository(db)
        ts = datetime(2026, 11, 19, 15, 30, tzinfo=UTC)
        await analytics.record_tokens(
            TokenUsageRecord(
                timestamp=ts,
                principal_id="oidc:u1",
                tenant_id="tenant-b",
                oauth_client_id="cid-1",
                prompt_tokens=40,
                completion_tokens=10,
                total_tokens=50,
            )
        )
        report = await analytics.get_report(window_hours=24, now=ts)
        assert report.unique_tenants == 2
        assert report.total_tokens == 230
        default_only = await analytics.get_report(window_hours=24, now=ts, tenant_id="default")
        assert default_only.unique_tenants == 1
        assert default_only.total_tokens == 180


async def test_project_repo_tenant_queries_and_atomic_quota_races(tmp_path: Path) -> None:
    """create_with_quota enforces exact legacy owner details, tenant details, and concurrency."""
    async with SqliteDatabase(tmp_path / "proj_quota.db") as db:
        repo = SqliteProjectRepository(db)
        p1 = await repo.create_with_quota(
            Project(name="a1", owner_principal_id="u1", tenant_id="tenant-a"),
            max_for_owner=1,
            max_for_tenant=2,
        )
        with pytest.raises(AuthorizationError) as exc_owner:
            await repo.create_with_quota(
                Project(name="a2", owner_principal_id="u1", tenant_id="tenant-a"),
                max_for_owner=1,
                max_for_tenant=2,
            )
        assert exc_owner.value.code == "quota_exceeded"
        assert exc_owner.value.details == {
            "max_projects_per_principal": "1",
            "current_projects": "1",
        }

        p2 = await repo.create_with_quota(
            Project(name="a2-u2", owner_principal_id="u2", tenant_id="tenant-a"),
            max_for_owner=1,
            max_for_tenant=2,
        )
        with pytest.raises(AuthorizationError) as exc_tenant:
            await repo.create_with_quota(
                Project(name="a3-u3", owner_principal_id="u3", tenant_id="tenant-a"),
                max_for_owner=5,
                max_for_tenant=2,
            )
        assert exc_tenant.value.code == "quota_exceeded"
        assert exc_tenant.value.details == {
            "max_projects_per_tenant": "2",
            "current_tenant_projects": "2",
            "tenant_id": "tenant-a",
        }

        assert await repo.count_for_tenant("tenant-a") == 2
        assert {p.id for p in await repo.list_for_tenant("tenant-a")} == {p1.id, p2.id}
        assert await repo.count_for_tenant("tenant-b") == 0

        # Concurrent race against max_for_tenant=3 on tenant-b must admit strictly 3.
        results = await asyncio.gather(
            *[
                repo.create_with_quota(
                    Project(name=f"race-{i}", owner_principal_id=f"user-{i}", tenant_id="tenant-b"),
                    max_for_owner=5,
                    max_for_tenant=3,
                )
                for i in range(8)
            ],
            return_exceptions=True,
        )
        succeeded = [r for r in results if isinstance(r, Project)]
        rejected = [r for r in results if isinstance(r, AuthorizationError)]
        assert (len(succeeded), len(rejected)) == (3, 5)
        assert await repo.count_for_tenant("tenant-b") == 3


async def test_file_repo_tenant_bytes_and_atomic_storage_quota_races(tmp_path: Path) -> None:
    """create_file_with_quota enforces exact legacy owner details, tenant details, and races."""
    async with SqliteDatabase(tmp_path / "file_quota.db") as db:
        projects = SqliteProjectRepository(db)
        files = SqliteFileRepository(db)
        p_a1 = await projects.create(Project(name="a1", owner_principal_id="u1", tenant_id="t-a"))
        p_a2 = await projects.create(Project(name="a2", owner_principal_id="u2", tenant_id="t-a"))
        p_b1 = await projects.create(Project(name="b1", owner_principal_id="u3", tenant_id="t-b"))

        await files.create_file_with_quota(
            _file_record(p_a1.id, file_id="fil_1", size_bytes=9),
            owner_principal_id="u1",
            tenant_id="t-a",
            max_bytes_for_owner=10,
            max_bytes_for_tenant=15,
        )
        with pytest.raises(PayloadTooLargeError) as exc_over:
            await files.create_file_with_quota(
                _file_record(p_a1.id, file_id="fil_over", size_bytes=2),
                owner_principal_id="u1",
                tenant_id="t-a",
                max_bytes_for_owner=10,
                max_bytes_for_tenant=15,
            )
        assert exc_over.value.details == {"max_storage_bytes_per_principal": "10"}

        await files.create_file_with_quota(
            _file_record(p_a1.id, file_id="fil_exact", size_bytes=1),
            owner_principal_id="u1",
            tenant_id="t-a",
            max_bytes_for_owner=10,
            max_bytes_for_tenant=15,
        )
        with pytest.raises(PayloadTooLargeError) as exc_at_limit:
            await files.create_file_with_quota(
                _file_record(p_a1.id, file_id="fil_zero", size_bytes=0),
                owner_principal_id="u1",
                tenant_id="t-a",
                max_bytes_for_owner=10,
                max_bytes_for_tenant=15,
            )
        assert exc_at_limit.value.details == {"max_storage_bytes_per_principal": "10"}

        with pytest.raises(PayloadTooLargeError) as exc_tenant:
            await files.create_file_with_quota(
                _file_record(p_a2.id, file_id="fil_tenant_over", size_bytes=6),
                owner_principal_id="u2",
                tenant_id="t-a",
                max_bytes_for_owner=10,
                max_bytes_for_tenant=15,
            )
        assert exc_tenant.value.details == {
            "max_storage_bytes_per_tenant": "15",
            "tenant_id": "t-a",
        }
        assert await files.sum_bytes_for_tenant("t-a") == 10

        # Concurrent race on t-b with max_bytes_for_tenant=10 admits strictly 2 x 5-byte files.
        race = await asyncio.gather(
            *[
                files.create_file_with_quota(
                    _file_record(p_b1.id, file_id=f"fil_r{i}", size_bytes=5),
                    owner_principal_id="u3",
                    tenant_id="t-b",
                    max_bytes_for_owner=100,
                    max_bytes_for_tenant=10,
                )
                for i in range(6)
            ],
            return_exceptions=True,
        )
        admitted = [r for r in race if isinstance(r, FileRecord)]
        denied = [r for r in race if isinstance(r, PayloadTooLargeError)]
        assert (len(admitted), len(denied)) == (2, 4)
        assert await files.sum_bytes_for_tenant("t-b") == 10


async def test_client_app_repo_tenant_scoping_and_analytics_filtering(tmp_path: Path) -> None:
    """Verify tenant-scoped client apps, isolated expired cleanup, and analytics ?tenant_id=."""
    async with SqliteDatabase(tmp_path / "tenant_apps_analytics.db") as db:
        apps = SqliteClientAppRepository(db)
        expired_ts = datetime.now(UTC) - timedelta(minutes=5)
        app_a_exp = ClientAppRecord(
            name="a-expired", tenant_id="t-a", oauth_client_id=_UPPER_GUID, expires_at=expired_ts
        )
        app_b_exp = ClientAppRecord(
            name="b-expired", tenant_id="t-b", oauth_client_id=_UPPER_GUID, expires_at=expired_ts
        )
        await apps.create(app_a_exp)
        await apps.create(app_b_exp)

        # Re-registering in t-a auto-revokes t-a's expired row without touching t-b's row.
        app_a_new = ClientAppRecord(name="a-new", tenant_id="t-a", oauth_client_id=_LOWER_GUID)
        await apps.create(app_a_new)
        old_a = await apps.get_by_id(app_a_exp.id)
        old_b = await apps.get_by_id(app_b_exp.id)
        assert old_a is not None
        assert old_a.revoked_at is not None
        assert old_b is not None
        assert old_b.revoked_at is None
        assert await apps.get_by_oauth_client_id(_UPPER_GUID, tenant_id="t-a") == app_a_new
        assert await apps.get_by_oauth_client_id(_UPPER_GUID, tenant_id="t-b") == app_b_exp
        assert await apps.get_by_oauth_client_id(_UPPER_GUID) is None
        assert {a.id for a in await apps.list_for_tenant("t-a")} == {app_a_exp.id, app_a_new.id}
        assert [a.id for a in await apps.list_for_tenant("t-b")] == [app_b_exp.id]

        analytics = SqliteUsageAnalyticsRepository(db)
        now = datetime(2026, 11, 19, 16, 15, tzinfo=UTC)
        await analytics.record_request(
            UsageEvent(
                timestamp=now,
                method="POST",
                route="/v1/chat/completions",
                status_code=200,
                duration_ms=50.0,
                principal_id="oidc:t-a:u1",
                tenant_id="t-a",
                oauth_client_id="cid-a",
            )
        )
        await analytics.record_request(
            UsageEvent(
                timestamp=now,
                method="POST",
                route="/v1/chat/completions",
                status_code=500,
                duration_ms=80.0,
                principal_id="oidc:t-a:u2",
                tenant_id="t-a",
            )
        )
        await analytics.record_request(
            UsageEvent(
                timestamp=now,
                method="GET",
                route="/v1/projects",
                status_code=200,
                duration_ms=10.0,
                principal_id="oidc:t-b:u1",
                tenant_id="t-b",
            )
        )
        await analytics.record_tokens(
            TokenUsageRecord(
                timestamp=now,
                principal_id="oidc:t-a:u1",
                tenant_id="t-a",
                oauth_client_id="cid-a",
                prompt_tokens=30,
                completion_tokens=20,
                total_tokens=50,
            )
        )
        await analytics.record_tokens(
            TokenUsageRecord(
                timestamp=now,
                principal_id="oidc:t-b:u1",
                tenant_id="t-b",
                prompt_tokens=100,
                completion_tokens=50,
                total_tokens=150,
            )
        )

        full = await analytics.get_report(window_hours=24, now=now)
        assert (full.unique_tenants, full.unique_principals, full.total_tokens) == (2, 3, 200)
        assert [t.tenant_id for t in full.tenants] == ["t-a", "t-b"]

        filtered = await analytics.get_report(window_hours=24, now=now, tenant_id="t-a")
        assert (filtered.unique_tenants, filtered.unique_principals, filtered.total_tokens) == (
            1,
            2,
            50,
        )
        assert filtered.total_requests == 3  # Global endpoint summary stays intact.
        assert len(filtered.endpoints) == 2
        assert len(filtered.tenants) == 1
        t_a = filtered.tenants[0]
        assert (
            t_a.tenant_id,
            t_a.request_count,
            t_a.error_count,
            t_a.unique_principals,
            t_a.total_tokens,
        ) == ("t-a", 2, 1, 2, 50)
        assert all(p.tenant_id == "t-a" for p in filtered.principals)
        assert filtered.hourly[0].total_tokens == 50
