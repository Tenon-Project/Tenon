from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Mapping

from src.plugin_sdk.runtime import get_actor_user_id, get_invocation_project_ids

from ..serializers import repository_slug


_CALLER = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")


class RepositoryControlPlane:
    """Caller-bound neutral SCM repository API orchestration."""

    def __init__(
        self,
        *,
        caller_plugin_id: str,
        store,
        identity_service,
        team_service,
        repository_service,
        webhook_service,
        audit: Callable[[int, str, str], object],
        ref_service=None,
        training_managed: bool = False,
    ):
        caller = str(caller_plugin_id or "")
        if not _CALLER.fullmatch(caller) or caller in {"system", "scm-gitea"}:
            raise PermissionError("trusted caller plugin is required")
        self._caller = caller
        if training_managed and caller != 'training-core':
            raise PermissionError('only Training Core may manage training repositories')
        # Preserve the legacy training repository namespace so old IDEs remain compatible.
        self._owner_scope = 'training-workspace' if training_managed else caller
        self._store = store
        self._identity = identity_service
        self._teams = team_service
        self._repositories = repository_service
        self._webhooks = webhook_service
        self._audit = audit
        self._refs = ref_service

    def create(self, payload: object) -> dict:
        data = _object(payload, {
            "actor", "project_id", "project_display_name", "code_repository_id",
            "repository_name", "description", "default_branch",
        })
        actor = _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        _project_scope(project_id)
        code_repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        display_name = _text(data.get("project_display_name"), "project_display_name", 100)
        repository_name = repository_slug(data.get("repository_name"))
        description = data.get('description', '')
        default_branch = data.get('default_branch', 'main')
        if type(description) is not str or len(description) > 500:
            raise ValueError('repository description is invalid')
        if type(default_branch) is not str or not default_branch or default_branch != default_branch.strip() or len(default_branch) > 255 or any(ord(char) < 32 or ord(char) == 127 for char in default_branch):
            raise ValueError('repository default branch is invalid')
        fence = getattr(self._store, "project_retirement_fenced", None)
        if callable(fence) and fence(project_id) is True:
            raise ValueError("project repository retirement fence is active")
        existing = self._store.get_repository_binding(code_repository_id)
        if existing is not None:
            existing = self._owned_binding(project_id, code_repository_id)
            if existing['repository_name'] != repository_name or existing['default_branch'] != default_branch:
                raise ValueError('repository creation intent conflicts')
            ready = bool(existing.get('webhook_id') and existing.get('webhook_secret_ref'))
            existing = self._webhooks.ensure_webhook(existing)
            if not ready:
                self._audit(actor, "scm.gitea.repository.provision",
                    f"project_id={project_id} code_repository_id={code_repository_id}")
            return self._view(existing)
        self._identity.ensure_user(
            user_id=actor,
            email="",
            display_name=f"user-{actor}",
        )
        organization = self._identity.ensure_organization(
            project_id=project_id,
            display_name=display_name,
            owner_plugin_id=self._owner_scope,
        )
        self._teams.ensure_project_teams(
            project_id=project_id,
            organization_name=organization["gitea_owner"],
            organization_id=organization["gitea_object_id"],
        )
        binding = self._repositories.ensure_repository(
            owner_plugin_id=self._owner_scope,
            project_id=project_id,
            code_repository_id=code_repository_id,
            organization_name=organization["gitea_owner"],
            repository_name=repository_name,
            description=description,
            default_branch=default_branch,
        )
        binding = self._webhooks.ensure_webhook(binding)
        self._audit(
            actor,
            "scm.gitea.repository.provision",
            f"project_id={project_id} code_repository_id={code_repository_id}",
        )
        return self._view(binding)

    def get(self, payload: object) -> dict:
        data = _object(payload, {"actor", "project_id", "code_repository_id"})
        _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        _project_scope(project_id)
        code_repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        return self._view(self._owned_binding(project_id, code_repository_id))

    def get_training_snapshot(self, payload: object) -> dict:
        if self._caller != "training-core" or self._owner_scope != "training-workspace":
            raise PermissionError("only Training Core may read its managed repository binding")
        data = _object(payload, {"actor", "project_id", "code_repository_id"})
        _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        _project_scope(project_id)
        code_repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        binding = self._owned_binding(project_id, code_repository_id)
        if binding.get("state") != "active":
            raise PermissionError("repository binding is not active")
        return _public_repository(binding)

    def list(self, payload: object) -> list[dict]:
        data = _object(payload, {"actor", "project_id"})
        _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        _project_scope(project_id)
        return [
            self._view(item)
            for item in self._store.list_repository_bindings(
                owner_plugin_id=self._owner_scope,
                project_id=project_id,
            )
        ]

    def archive(self, payload: object) -> dict:
        data = _object(payload, {"actor", "project_id", "code_repository_id"})
        actor = _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        _project_scope(project_id)
        code_repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        self._owned_binding(project_id, code_repository_id)
        binding = self._repositories.archive_repository(code_repository_id=code_repository_id)
        self._audit(
            actor,
            "scm.gitea.repository.archive",
            f"project_id={project_id} code_repository_id={code_repository_id}",
        )
        return self._view(binding)

    def _view(self, binding: Mapping[str, object]) -> dict:
        """返回仓库身份视图前按当前设置重算克隆地址（快照漂移时自愈落库）。"""
        return _public_repository(self._repositories.reconcile_clone_urls(dict(binding)))

    def _owned_binding(self, project_id: str, code_repository_id: str) -> dict:
        binding = self._store.get_repository_binding(code_repository_id)
        if not binding:
            raise LookupError("repository binding is unavailable")
        if str(binding.get("owner_plugin_id") or "") != self._owner_scope:
            raise PermissionError("repository belongs to another caller")
        if str(binding.get("project_id") or "") != project_id:
            raise PermissionError("repository belongs to another project")
        return dict(binding)

    def _readable_binding(self, project_id: str, code_repository_id: str) -> dict:
        """只读路径：允许同项目内任意已授权 provider 调用方读取他人绑定。

        写操作（create/archive/credential）必须继续使用 `_owned_binding`。
        归属边界由「同项目」这一事实约束：跨项目读取一律拒绝，
        调用方身份由宿主注入的 trusted caller 保证，不能伪造成本载荷字段。
        """
        binding = self._store.get_repository_binding(code_repository_id)
        if not binding:
            raise LookupError("repository binding is unavailable")
        if str(binding.get("project_id") or "") != project_id:
            raise PermissionError("repository belongs to another project")
        if str(binding.get("state") or "active") != "active":
            raise PermissionError("repository binding is not readable")
        return dict(binding)

    def _require_refs(self):
        if self._refs is None:
            raise LookupError("repository ref service is unavailable")
        return self._refs

    def branches(self, payload: object) -> dict:
        """列出仓库分支。"""
        from .repository_refs import page_number, page_size

        data = _object(payload, {"actor", "project_id", "code_repository_id", "page", "limit"})
        _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        _project_scope(project_id)
        code_repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        binding = self._readable_binding(project_id, code_repository_id)
        return self._require_refs().branches(
            binding,
            page=page_number(data.get("page")),
            limit=page_size(data.get("limit")),
        )

    def commits(self, payload: object) -> dict:
        """列出指定引用上的提交。"""
        from .repository_refs import page_number, page_size, ref_name

        data = _object(payload, {
            "actor", "project_id", "code_repository_id", "ref", "page", "limit",
        })
        _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        _project_scope(project_id)
        code_repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        binding = self._readable_binding(project_id, code_repository_id)
        return self._require_refs().commits(
            binding,
            ref=ref_name(data.get("ref"), default=str(binding.get("default_branch") or "main")),
            page=page_number(data.get("page")),
            limit=page_size(data.get("limit")),
        )

    def tree(self, payload: object) -> dict:
        """列出某个提交下指定目录的内容。"""
        from .repository_refs import archive_path, commit_sha, page_number, INDEX_MAX_PAGE

        data = _object(payload, {
            "actor", "project_id", "code_repository_id", "commit", "path", "index_page",
        })
        _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        _project_scope(project_id)
        code_repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        binding = self._readable_binding(project_id, code_repository_id)
        if "index_page" in data:
            page = page_number(data["index_page"])
            if page > INDEX_MAX_PAGE or archive_path(data.get("path")):
                raise ValueError("tree index scope is invalid")
            return self._require_refs().tree_index_page(binding, commit=commit_sha(data.get("commit")), page=page)
        return self._require_refs().tree(
            binding,
            commit=commit_sha(data.get("commit")),
            path=archive_path(data.get("path")),
        )

    def file(self, payload: object) -> dict:
        """读取单个文件的只读内容。"""
        from .repository_refs import archive_path, commit_sha

        data = _object(payload, {
            "actor", "project_id", "code_repository_id", "commit", "path",
        })
        _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        _project_scope(project_id)
        code_repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        binding = self._readable_binding(project_id, code_repository_id)
        return self._require_refs().file(
            binding,
            commit=commit_sha(data.get("commit")),
            path=archive_path(data.get("path")),
        )


def _object(payload: object, allowed: set[str]) -> dict:
    if type(payload) is not dict:
        raise ValueError("payload must be an object")
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError(f"unknown fields: {', '.join(sorted(str(item) for item in unknown))}")
    return dict(payload)


def _actor(value: object, caller: str) -> int:
    data = _object(value, {"user_id", "caller_plugin_id"})
    claimed_caller = str(data.get("caller_plugin_id") or "")
    if claimed_caller and claimed_caller != caller:
        raise PermissionError("actor caller does not match trusted caller")
    user_id = data.get("user_id")
    if type(user_id) is not int or not 1 <= user_id < 2**63:
        raise ValueError("actor.user_id is invalid")
    trusted = get_actor_user_id(default=None)
    if trusted is not None and trusted != user_id:
        raise PermissionError('actor differs from trusted invocation')
    return user_id


def _uuid(value: object, field: str) -> str:
    try:
        if type(value) is not str or str(uuid.UUID(value)) != value:
            raise ValueError
        return value
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc


def _project_scope(project_id: str) -> None:
    scope = get_invocation_project_ids()
    if scope and project_id not in scope:
        raise PermissionError('project exceeds trusted invocation scope')


def _text(value: object, field: str, max_length: int) -> str:
    text = str(value or "").strip()
    if not text or len(text) > max_length:
        raise ValueError(f"{field} is invalid")
    return text


def _public_repository(binding: Mapping[str, object]) -> dict:
    return {
        "owner_plugin_id": str(binding.get("owner_plugin_id") or ""),
        "project_id": str(binding.get("project_id") or ""),
        "code_repository_id": str(binding.get("code_repository_id") or ""),
        "organization_name": str(binding.get("organization_name") or ""),
        "repository_name": str(binding.get("repository_name") or ""),
        "default_branch": str(binding.get("default_branch") or "main"),
        "https_clone_url": str(binding.get("https_clone_url") or ""),
        "ssh_clone_url": str(binding.get("ssh_clone_url") or ""),
        "state": str(binding.get("state") or ""),
        "last_commit": str(binding.get("last_commit") or ""),
        "webhook_ready": bool(binding.get("webhook_id") and binding.get("webhook_secret_ref")),
    }


__all__ = ["RepositoryControlPlane"]
