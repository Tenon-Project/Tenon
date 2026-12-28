"""项目 Web 入口解析服务。

根据管理员配置的公开 URL 风格，为受信任的调用插件解析其项目在
Gitea 侧的 Web 访问入口（仓库地址或组织地址）。
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping

from .public_endpoint import GITEA_PUBLIC_URL_STYLE_BASE_PATH, GiteaPublicEndpoint


_CALLER = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")


class ProjectWebEntryService:
    """解析单个调用项目在 Gitea 侧的对外访问入口。"""

    def __init__(
        self,
        *,
        caller_plugin_id: str,
        store,
        public_url: str,
        public_url_style: str = GITEA_PUBLIC_URL_STYLE_BASE_PATH,
        public_base_path: str,
    ) -> None:
        """初始化服务并校验调用方身份与公开端点配置。

        Args:
            caller_plugin_id: 调用插件标识，不得为 ``system`` 或 ``scm-gitea``。
            store: 仓库绑定数据仓储，提供 ``list_repository_bindings``。
            public_url: Gitea 对外访问基址（origin）。
            public_url_style: URL 风格，默认基路径风格。
            public_base_path: 基路径风格下的挂载路径。

        Raises:
            PermissionError: 调用插件标识不可信。
            ValueError: 公开 URL 或基路径配置非法。
        """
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
        """解析调用项目的 Gitea Web 入口地址。

        Args:
            payload: 请求映射，须含 ``project_id``，可选 ``code_repository_id``。

        Returns:
            含 ``url`` 键的字典，值为仓库或组织的外部访问地址。

        Raises:
            ValueError: 载荷字段不符、project_id/repository_id 非规范 UUID、
                绑定行非法、存在重复绑定或项目下组织不一致。
            PermissionError: 绑定行归属与调用方或项目不匹配。
            LookupError: 项目下没有可用的 active 仓库绑定。
        """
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
