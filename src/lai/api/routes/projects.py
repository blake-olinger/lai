"""Project CRUD routes with per-principal ownership isolation and quotas."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from lai.api._tenancy import (
    is_admin_principal,
    require_accessible_project,
)
from lai.api.deps import AppServices, get_services, require_scope_dep
from lai.api.schemas.common import DeleteResponse
from lai.api.schemas.projects import ProjectCreateRequest, ProjectListResponse
from lai.domain.auth import ApiScope, AuthPrincipal
from lai.domain.projects import Project

router = APIRouter(prefix="/v1/projects", tags=["projects"])

_MAX_CLEANUP_FILES = 10_000


@router.post("", response_model=Project, status_code=status.HTTP_201_CREATED)
async def create_project(
    body: ProjectCreateRequest,
    principal: Annotated[AuthPrincipal, Depends(require_scope_dep(ApiScope.PROJECTS_WRITE))],
    services: Annotated[AppServices, Depends(get_services)],
) -> Project:
    """Create a new isolated project workspace with atomic two-tier quota enforcement."""
    project = Project(
        name=body.name,
        description=body.description,
        default_model_profile=body.default_model_profile,
        owner_principal_id=principal.principal_id,
        tenant_id=principal.tenant_id,
    )
    if is_admin_principal(principal):
        max_for_owner: int | None = None
        max_for_tenant: int | None = None
    else:
        quotas = services.settings.quotas_for_tenant(principal.tenant_id)
        max_for_owner = quotas.max_projects_per_user
        max_for_tenant = quotas.max_projects_per_tenant
    return await services.project_repo.create_with_quota(
        project,
        max_for_owner=max_for_owner,
        max_for_tenant=max_for_tenant,
    )


@router.get("", response_model=ProjectListResponse)
async def list_projects(
    principal: Annotated[AuthPrincipal, Depends(require_scope_dep(ApiScope.PROJECTS_READ))],
    services: Annotated[AppServices, Depends(get_services)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    tenant_id: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
) -> ProjectListResponse:
    """List workspace projects scoped to the caller (or filtered by tenant for admins)."""
    if is_admin_principal(principal):
        if tenant_id is not None:
            items = await services.project_repo.list_for_tenant(
                tenant_id,
                limit=limit,
                offset=offset,
            )
        else:
            items = await services.project_repo.list_all(limit=limit, offset=offset)
    else:
        items = await services.project_repo.list_for_owner(
            principal.principal_id,
            limit=limit,
            offset=offset,
        )
    return ProjectListResponse(items=items, count=len(items))


@router.get("/{project_id}", response_model=Project)
async def get_project(
    project_id: str,
    principal: Annotated[AuthPrincipal, Depends(require_scope_dep(ApiScope.PROJECTS_READ))],
    services: Annotated[AppServices, Depends(get_services)],
) -> Project:
    """Fetch a project by ID."""
    return await require_accessible_project(services, project_id, principal)


@router.delete("/{project_id}", response_model=DeleteResponse)
async def delete_project(
    project_id: str,
    principal: Annotated[AuthPrincipal, Depends(require_scope_dep(ApiScope.PROJECTS_WRITE))],
    services: Annotated[AppServices, Depends(get_services)],
) -> DeleteResponse:
    """Delete a project along with its stored file blobs, vectors, and metadata."""
    await require_accessible_project(services, project_id, principal)

    files = await services.file_repo.list_files(project_id, limit=_MAX_CLEANUP_FILES)
    for record in files:
        if services.vector_store is not None:
            await services.vector_store.delete_file_vectors(project_id, record.id)
        await services.blob_store.delete_blob(Path(record.blob_path))

    deleted = await services.project_repo.delete(project_id)
    return DeleteResponse(id=project_id, deleted=deleted)
