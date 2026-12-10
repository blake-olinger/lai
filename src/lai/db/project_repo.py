"""SQLite repository for workspace projects."""

from __future__ import annotations

from typing import TYPE_CHECKING

from lai.db._codecs import clamp_limit, clamp_offset, format_dt, parse_dt
from lai.domain.errors import AuthorizationError
from lai.domain.projects import Project
from lai.ports.repositories import ProjectRepositoryPort

if TYPE_CHECKING:
    import aiosqlite

    from lai.db.connection import SqliteDatabase

_SELECT_COLUMNS = (
    "id, name, description, default_model_profile, owner_principal_id, "
    "tenant_id, created_at, updated_at"
)

_INSERT_PROJECT_SQL = """
    INSERT INTO projects (
        id, name, description,
        default_model_profile, owner_principal_id, tenant_id, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
"""


def _row_to_project(row: aiosqlite.Row) -> Project:
    """Map a projects SQLite row to a Project domain model."""
    return Project(
        id=str(row["id"]),
        name=str(row["name"]),
        description=str(row["description"]),
        default_model_profile=str(row["default_model_profile"]),
        owner_principal_id=str(row["owner_principal_id"]),
        tenant_id=str(row["tenant_id"]),
        created_at=parse_dt(str(row["created_at"])),
        updated_at=parse_dt(str(row["updated_at"])),
    )


def _project_insert_params(project: Project) -> tuple[str, ...]:
    """Build ordered SQL parameter tuple for inserting a Project row."""
    return (
        project.id,
        project.name,
        project.description,
        project.default_model_profile,
        project.owner_principal_id,
        project.tenant_id,
        format_dt(project.created_at),
        format_dt(project.updated_at),
    )


class SqliteProjectRepository(ProjectRepositoryPort):
    """SQLite persistence adapter implementing ProjectRepositoryPort."""

    def __init__(self, db: SqliteDatabase) -> None:
        self._db = db

    async def create(self, project: Project) -> Project:
        """Persist a new project."""
        await self._db.execute_write(_INSERT_PROJECT_SQL, _project_insert_params(project))
        return project

    async def create_with_quota(
        self,
        project: Project,
        *,
        max_for_owner: int | None = None,
        max_for_tenant: int | None = None,
    ) -> Project:
        """Atomically verify owner and tenant project quotas before persisting project."""
        async with self._db.write_transaction() as conn:
            if max_for_owner is not None:
                cursor = await conn.execute(
                    "SELECT COUNT(*) AS project_count FROM projects WHERE owner_principal_id = ?;",
                    (project.owner_principal_id,),
                )
                row = await cursor.fetchone()
                owner_count = int(row["project_count"]) if row is not None else 0
                if owner_count >= max_for_owner:
                    msg = (
                        f"Principal {project.owner_principal_id!r} reached the maximum "
                        f"project quota ({max_for_owner})."
                    )
                    raise AuthorizationError(
                        msg,
                        code="quota_exceeded",
                        details={
                            "max_projects_per_principal": str(max_for_owner),
                            "current_projects": str(owner_count),
                        },
                    )
            if max_for_tenant is not None:
                cursor = await conn.execute(
                    "SELECT COUNT(*) AS project_count FROM projects WHERE tenant_id = ?;",
                    (project.tenant_id,),
                )
                row = await cursor.fetchone()
                tenant_count = int(row["project_count"]) if row is not None else 0
                if tenant_count >= max_for_tenant:
                    msg = (
                        f"Tenant {project.tenant_id!r} reached the maximum "
                        f"project quota ({max_for_tenant})."
                    )
                    raise AuthorizationError(
                        msg,
                        code="quota_exceeded",
                        details={
                            "max_projects_per_tenant": str(max_for_tenant),
                            "current_tenant_projects": str(tenant_count),
                            "tenant_id": project.tenant_id,
                        },
                    )
            await conn.execute(_INSERT_PROJECT_SQL, _project_insert_params(project))
        return project

    async def get(self, project_id: str) -> Project | None:
        """Fetch a project by ID."""
        row = await self._db.fetch_one(
            f"SELECT {_SELECT_COLUMNS} FROM projects WHERE id = ?;",  # noqa: S608
            (project_id,),
        )
        return _row_to_project(row) if row is not None else None

    async def list_all(self, limit: int = 100, offset: int = 0) -> list[Project]:
        """List projects ordered by update and creation time descending."""
        rows = await self._db.fetch_all(
            f"SELECT {_SELECT_COLUMNS} FROM projects "  # noqa: S608
            "ORDER BY updated_at DESC, created_at DESC, rowid DESC LIMIT ? OFFSET ?;",
            (clamp_limit(limit), clamp_offset(offset)),
        )
        return [_row_to_project(row) for row in rows]

    async def list_for_owner(
        self,
        owner_principal_id: str,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Project]:
        """List projects owned by a principal ordered by update and creation time descending."""
        rows = await self._db.fetch_all(
            f"SELECT {_SELECT_COLUMNS} FROM projects WHERE owner_principal_id = ? "  # noqa: S608
            "ORDER BY updated_at DESC, created_at DESC, rowid DESC LIMIT ? OFFSET ?;",
            (owner_principal_id, clamp_limit(limit), clamp_offset(offset)),
        )
        return [_row_to_project(row) for row in rows]

    async def count_for_owner(self, owner_principal_id: str) -> int:
        """Count projects owned by a specific principal."""
        row = await self._db.fetch_one(
            "SELECT COUNT(*) AS project_count FROM projects WHERE owner_principal_id = ?;",
            (owner_principal_id,),
        )
        return int(row["project_count"]) if row is not None else 0

    async def list_for_tenant(
        self,
        tenant_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Project]:
        """List projects belonging to a tenant ordered by update and creation time descending."""
        rows = await self._db.fetch_all(
            f"SELECT {_SELECT_COLUMNS} FROM projects WHERE tenant_id = ? "  # noqa: S608
            "ORDER BY updated_at DESC, created_at DESC, rowid DESC LIMIT ? OFFSET ?;",
            (tenant_id, clamp_limit(limit), clamp_offset(offset)),
        )
        return [_row_to_project(row) for row in rows]

    async def count_for_tenant(self, tenant_id: str) -> int:
        """Count projects belonging to a specific tenant."""
        row = await self._db.fetch_one(
            "SELECT COUNT(*) AS project_count FROM projects WHERE tenant_id = ?;",
            (tenant_id,),
        )
        return int(row["project_count"]) if row is not None else 0

    async def delete(self, project_id: str) -> bool:
        """Delete a project, cleaning up FTS rows and cascading child records."""
        async with self._db.write_transaction() as conn:
            await conn.execute(
                "DELETE FROM chunks_fts WHERE project_id = ?;",
                (project_id,),
            )
            cursor = await conn.execute(
                "DELETE FROM projects WHERE id = ?;",
                (project_id,),
            )
            return cursor.rowcount > 0
