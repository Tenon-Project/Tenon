from __future__ import annotations

import re
import uuid
from collections.abc import Mapping

from .public_endpoint import GITEA_PUBLIC_URL_STYLE_BASE_PATH, GiteaPublicEndpoint


_CALLER = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")


class ProjectWebEntryService:
    """Resolve the administrator-selected Gitea entry for one caller project."""

    def __init__(
        self,
        *,
        caller_plugin_id: str,
        store,
        public_url: str,
        public_url_style: str = GITEA_PUBLIC_URL_STYLE_BASE_PATH,
        public_base_path: str,
    ) -> None:
        caller = str(caller_plugin_id or "").strip()
        if not _CALLER.fullmatch(caller) or caller in {"system", "scm-gitea"}:
            raise PermissionError("trusted caller plugin is required")
        self._caller = caller
        self._store = store
        self._endpoint = GiteaPublicEndpoint(
            public_url,
            url_style=public_url_style,
            base_path=public_base_path,
        )

    def resolve(self, payload: object) -> dict[str, str]:
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be an object")
        if not {"project_id"} <= set(payload) or set(payload) - {"project_id", "code_repository_id"}:
            raise ValueError("project web entry fields are invalid")
        raw_project_id = payload.get("project_id")
        try:
            project_id = str(uuid.UUID(str(raw_project_id)))
        except (AttributeError, TypeError, ValueError) as error:
            raise ValueError("project_id must be a UUID") from error
        if project_id != raw_project_id:
            raise ValueError("project_id must use canonical UUID form")
        repository_id = payload.get("code_repository_id")
        if "code_repository_id" in payload:
            if type(repository_id) is not str:
                raise ValueError("code_repository_id must be a canonical UUID")
            try:
                canonical_id = str(uuid.UUID(repository_id))
            except ValueError as error:
                raise ValueError("code_repository_id must be a canonical UUID") from error
            if canonical_id != repository_id:
                raise ValueError("code_repository_id must be a canonical UUID")
        bindings = self._store.list_repository_bindings(
            owner_plugin_id=self._caller,
            project_id=project_id,
        )
        active = []
        seen = set()
        for row in bindings:
            if not isinstance(row, Mapping):
                raise ValueError("repository binding is invalid")
            if (row.get("owner_plugin_id") != self._caller
                    or row.get("project_id") != project_id):
                raise PermissionError("repository binding scope differs")
            binding_id = row.get("code_repository_id")
            if type(binding_id) is not str:
                raise ValueError("repository binding identity is invalid")
            try:
                if str(uuid.UUID(binding_id)) != binding_id:
                    raise ValueError("repository binding identity is invalid")
            except ValueError as error:
                raise ValueError("repository binding identity is invalid") from error
            if binding_id in seen:
                raise ValueError("duplicate repository binding")
            seen.add(binding_id)
            if row.get("state") == "active":
                self._endpoint.repository_url_for(
                    project_id, row.get("organization_name"), row.get("repository_name"),
                )
                active.append(row)
        if repository_id is not None:
            active = [row for row in active if row.get("code_repository_id") == repository_id]
        if not active:
            raise LookupError("project repository binding is unavailable")
        if len(active) != 1:
            organizations = {row.get("organization_name") for row in active}
            if len(organizations) != 1:
                raise ValueError("project repository organizations differ")
            return {"url": self._endpoint.organization_url_for(project_id, active[0].get("organization_name"))}
        binding = active[0]
        return {"url": self._endpoint.repository_url_for(
            project_id, binding.get("organization_name"), binding.get("repository_name"),
        )}


__all__ = ["ProjectWebEntryService"]
