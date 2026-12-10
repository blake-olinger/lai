"""Unit tests for LocalIngestionPipeline atomic storage quotas and blob rollback."""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

import pytest

from lai.db import SqliteDatabase, SqliteFileRepository, SqliteProjectRepository
from lai.domain.errors import PayloadTooLargeError, ValidationFailedError
from lai.domain.files import FileRecord, FileStatus
from lai.domain.observability import AlertCategory, LoggingConfig
from lai.domain.projects import Project
from lai.ingestion import (
    DeterministicHashEmbedder,
    LanceDbVectorStore,
    LocalBlobStore,
    LocalIngestionPipeline,
)
from lai.observability.logging import configure_observability

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Generator
    from pathlib import Path

_EMBED_DIMS = 32


async def _stream_payload(data: bytes) -> AsyncIterator[bytes]:
    yield data


def _stored_blob_files(blobs_dir: Path) -> list[Path]:
    if not blobs_dir.exists():
        return []
    return sorted(p for p in blobs_dir.rglob("*") if p.is_file())


@pytest.fixture(autouse=True)
def _cleanup_logging() -> Generator[None]:
    yield
    root = logging.getLogger()
    for handler in list(root.handlers):
        handler.flush()
        handler.close()
    root.handlers.clear()


async def test_ingest_upload_atomic_owner_and_tenant_quota_rollback_without_storage_alert(
    tmp_path: Path,
) -> None:
    """Quota 413 deletes the written blob, skips DB row, and emits zero STORAGE_FAILURE alerts."""
    log_dir = tmp_path / "logs"
    manager = configure_observability(
        LoggingConfig(log_dir=log_dir, level="INFO", json_console=False, enable_file_logs=False)
    )
    blobs_dir = tmp_path / "blobs"
    try:
        blob_store = LocalBlobStore(blobs_dir)
        embedder = DeterministicHashEmbedder(dimensions=_EMBED_DIMS)
        vector_store = LanceDbVectorStore(tmp_path / "lancedb", dimensions=_EMBED_DIMS)
        async with SqliteDatabase(tmp_path / "lai.db") as db:
            projects = SqliteProjectRepository(db)
            await projects.create(
                Project(
                    id="prj_u1",
                    name="User1",
                    owner_principal_id="usr_1",
                    tenant_id="tenant_a",
                )
            )
            await projects.create(
                Project(
                    id="prj_u2",
                    name="User2",
                    owner_principal_id="usr_2",
                    tenant_id="tenant_a",
                )
            )
            file_repo = SqliteFileRepository(db)
            pipeline = LocalIngestionPipeline(
                blob_store=blob_store,
                file_repo=file_repo,
                embedder=embedder,
                vector_store=vector_store,
            )

            # First upload fits within owner (100 B) and tenant (140 B) ceilings.
            first = await pipeline.ingest_upload(
                "prj_u1",
                "ok.txt",
                "text/plain",
                _stream_payload(b"a" * 80),
                owner_principal_id="usr_1",
                tenant_id="tenant_a",
                max_bytes_for_owner=100,
                max_bytes_for_tenant=140,
            )
            assert first.status is FileStatus.READY
            blobs_after_first = _stored_blob_files(blobs_dir)
            assert len(blobs_after_first) == 1

            # Second upload for usr_1 exceeds per-owner quota (80 + 30 > 100).
            with pytest.raises(PayloadTooLargeError) as owner_exc:
                await pipeline.ingest_upload(
                    "prj_u1",
                    "too_big_owner.txt",
                    "text/plain",
                    _stream_payload(b"b" * 30),
                    owner_principal_id="usr_1",
                    tenant_id="tenant_a",
                    max_bytes_for_owner=100,
                    max_bytes_for_tenant=140,
                )
            assert owner_exc.value.details == {"max_storage_bytes_per_principal": "100"}
            assert _stored_blob_files(blobs_dir) == blobs_after_first
            assert len(await file_repo.list_files("prj_u1")) == 1

            # Upload for usr_2 fits owner cap (70 <= 100) but exceeds tenant cap (80 + 70 > 140).
            with pytest.raises(PayloadTooLargeError) as tenant_exc:
                await pipeline.ingest_upload(
                    "prj_u2",
                    "too_big_tenant.txt",
                    "text/plain",
                    _stream_payload(b"c" * 70),
                    owner_principal_id="usr_2",
                    tenant_id="tenant_a",
                    max_bytes_for_owner=100,
                    max_bytes_for_tenant=140,
                )
            assert tenant_exc.value.details == {
                "max_storage_bytes_per_tenant": "140",
                "tenant_id": "tenant_a",
            }
            assert _stored_blob_files(blobs_dir) == blobs_after_first
            assert await file_repo.list_files("prj_u2") == []

            # No STORAGE_FAILURE alerts should ever fire for expected quota 413s.
            assert not any(
                alert.category is AlertCategory.STORAGE_FAILURE
                for alert in manager.recent_alerts(limit=20)
            )
    finally:
        manager.close()


async def test_ingest_upload_concurrent_quota_race_and_validation_and_real_db_failure(
    tmp_path: Path,
) -> None:
    """Concurrent uploads enforce atomic byte cap; missing scope fails fast; DB errors alert."""
    log_dir = tmp_path / "logs"
    manager = configure_observability(
        LoggingConfig(log_dir=log_dir, level="INFO", json_console=False, enable_file_logs=False)
    )
    blobs_dir = tmp_path / "blobs"
    try:
        blob_store = LocalBlobStore(blobs_dir)
        embedder = DeterministicHashEmbedder(dimensions=_EMBED_DIMS)
        vector_store = LanceDbVectorStore(tmp_path / "lancedb", dimensions=_EMBED_DIMS)
        async with SqliteDatabase(tmp_path / "lai.db") as db:
            projects = SqliteProjectRepository(db)
            await projects.create(
                Project(
                    id="prj_race",
                    name="Race",
                    owner_principal_id="usr_race",
                    tenant_id="tenant_race",
                )
            )
            file_repo = SqliteFileRepository(db)
            pipeline = LocalIngestionPipeline(
                blob_store=blob_store,
                file_repo=file_repo,
                embedder=embedder,
                vector_store=vector_store,
            )

            # Missing owner_principal_id / tenant_id fail closed before writing any blob.
            with pytest.raises(ValidationFailedError):
                await pipeline.ingest_upload(
                    "prj_race",
                    "no_owner.txt",
                    "text/plain",
                    _stream_payload(b"abc"),
                    max_bytes_for_owner=50,
                )
            with pytest.raises(ValidationFailedError):
                await pipeline.ingest_upload(
                    "prj_race",
                    "no_tenant.txt",
                    "text/plain",
                    _stream_payload(b"abc"),
                    max_bytes_for_tenant=50,
                )
            assert _stored_blob_files(blobs_dir) == []

            # 4 concurrent 60-byte uploads against a 150-byte cap: exactly 2 succeed, 2 roll back.
            outcomes = await asyncio.gather(
                *[
                    pipeline.ingest_upload(
                        "prj_race",
                        f"race_{idx}.txt",
                        "text/plain",
                        _stream_payload(f"worker-{idx}-".encode() + (b"x" * 51)),
                        owner_principal_id="usr_race",
                        tenant_id="tenant_race",
                        max_bytes_for_owner=150,
                        max_bytes_for_tenant=150,
                    )
                    for idx in range(4)
                ],
                return_exceptions=True,
            )
            succeeded = [item for item in outcomes if isinstance(item, FileRecord)]
            rejected = [item for item in outcomes if isinstance(item, PayloadTooLargeError)]
            assert len(succeeded) == 2
            assert len(rejected) == 2
            assert len(_stored_blob_files(blobs_dir)) == 2
            assert await file_repo.sum_bytes_for_owner("usr_race") <= 150
            assert not any(
                alert.category is AlertCategory.STORAGE_FAILURE
                for alert in manager.recent_alerts(limit=20)
            )

            # Owner-only quota with omitted tenant_id defaults tenant cleanly.
            extra = await pipeline.ingest_upload(
                "prj_race",
                "tiny.txt",
                "text/plain",
                _stream_payload(b"ok"),
                owner_principal_id="usr_race",
                max_bytes_for_owner=200,
            )
            assert extra.status is FileStatus.READY

            # Real metadata persistence error (FK violation on nonexistent project) STILL alerts.
            with pytest.raises(Exception, match="FOREIGN KEY"):
                await pipeline.ingest_upload(
                    "prj_missing_fk",
                    "bad_fk.txt",
                    "text/plain",
                    _stream_payload(b"hello"),
                    owner_principal_id="usr_race",
                    tenant_id="tenant_race",
                    max_bytes_for_owner=1000,
                )
            assert any(
                alert.category is AlertCategory.STORAGE_FAILURE and alert.component == "ingestion"
                for alert in manager.recent_alerts(limit=20)
            )
    finally:
        manager.close()
