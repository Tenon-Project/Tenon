"""仓库控制平面。

面向受信任调用插件的中性 SCM 仓库编排入口：创建/查询/列表/归档仓库，
以及分支、提交、目录树与文件内容的只读查询。
"""

from __future__ import annotations

from src.plugin_sdk.optional_member import read_optional_member
import re
import uuid
from collections.abc import Callable, Mapping

from src.plugin_sdk.runtime import get_actor_user_id, get_invocation_project_ids

from ..serializers import repository_slug


_CALLER = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")


class RepositoryControlPlane:
    """绑定调用方的中性 SCM 仓库 API 编排控制面。"""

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
        """初始化控制平面并校验调用方身份。

        Args:
            caller_plugin_id: 调用插件标识，不得为 ``system`` 或 ``scm-gitea``。
            store: 仓库绑定存储仓储。
            identity_service: 身份映射服务（用户/组织）。
            team_service: 团队服务。
            repository_service: 仓库服务（创建/归档/地址自愈）。
            webhook_service: Webhook 服务。
            audit: 审计回调，签名为 (user_id, 动作, 详情)。
            ref_service: 可选的仓库引用服务（分支/提交/目录/文件）。
            training_managed: 是否为 Training 托管模式（仅允许
                ``training-core``）。

        Raises:
            PermissionError: 调用插件不可信，或 Training 托管模式下
                调用方不是 ``training-core``。
        """
        caller = str(caller_plugin_id or "")
        if not _CALLER.fullmatch(caller) or caller in {"system", "scm-gitea"}:
            raise PermissionError("trusted caller plugin is required")
        self._caller = caller
        if training_managed and caller != 'training-core':
            raise PermissionError('only Training Core may manage training repositories')
        # 保留既有的 training 仓库命名空间，确保旧版 IDE 仍然兼容。
        self._owner_scope = 'training-workspace' if training_managed else caller
        self._store = store
        self._identity = identity_service
        self._teams = team_service
        self._repositories = repository_service
        self._webhooks = webhook_service
        self._audit = audit
        self._refs = ref_service

    def create(self, payload: object) -> dict:
        """创建（或幂等返回）项目仓库：串联用户、组织、团队、仓库与 Webhook。

        Args:
            payload: 请求映射，须含 actor/project_id/project_display_name/
                code_repository_id/repository_name，可选 description 与
                default_branch。

        Returns:
            仓库公开视图字典。

        Raises:
            ValueError: 字段非法、项目退役围栏激活，或既有绑定的
                创建意图（名称/默认分支）冲突。
            PermissionError: 操作者或项目委托范围校验失败。
            LookupError: Webhook 或仓库依赖的服务不可用。
        """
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
        fence = read_optional_member(self._store, lambda member: member.project_retirement_fenced, None)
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
        """查询单个仓库绑定的公开视图。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id。

        Returns:
            仓库公开视图字典。

        Raises:
            PermissionError: 操作者、项目委托范围或仓库归属校验失败。
            LookupError: 仓库绑定不可用。
        """
        data = _object(payload, {"actor", "project_id", "code_repository_id"})
        _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        _project_scope(project_id)
        code_repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        return self._view(self._owned_binding(project_id, code_repository_id))

    def get_training_snapshot(self, payload: object) -> dict:
        """读取 Training Core 托管仓库的绑定（仅限其自身命名空间）。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id。

        Returns:
            仓库公开视图字典。

        Raises:
            PermissionError: 调用方不是 ``training-core``、操作者或
                委托范围校验失败，或绑定不是 active 状态。
            LookupError: 仓库绑定不可用。
        """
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
        """列出当前调用方在项目下的全部仓库绑定。

        Args:
            payload: 请求映射，须含 actor/project_id。

        Returns:
            仓库公开视图字典的列表。

        Raises:
            PermissionError: 操作者或项目委托范围校验失败。
        """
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
        """归档仓库并更新绑定状态。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id。

        Returns:
            归档后的仓库公开视图字典。

        Raises:
            PermissionError: 操作者、项目委托范围或仓库归属校验失败。
            LookupError: 仓库绑定不可用，或仓库处于删除中/已删除状态。
        """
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
        """读取归属当前调用方与项目的仓库绑定。

        Args:
            project_id: 项目 UUID。
            code_repository_id: 代码仓库 UUID。

        Returns:
            仓库绑定字典。

        Raises:
            LookupError: 仓库绑定不可用。
            PermissionError: 仓库归属其他调用插件或项目。
        """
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
        """获取仓库引用服务；未配置时抛错。

        Returns:
            仓库引用服务实例。

        Raises:
            LookupError: 引用服务不可用。
        """
        if self._refs is None:
            raise LookupError("repository ref service is unavailable")
        return self._refs

    def branches(self, payload: object) -> dict:
        """列出仓库分支。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id/
                page/limit。

        Returns:
            分支分页结果字典。

        Raises:
            PermissionError: 操作者、委托范围或跨项目读取校验失败。
            LookupError: 仓库绑定不可读或引用服务不可用。
            ValueError: 分页参数非法。
        """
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
        """列出指定引用上的提交。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id/
                ref/page/limit；ref 缺省时用仓库默认分支。

        Returns:
            提交分页结果字典。

        Raises:
            PermissionError: 操作者、委托范围或跨项目读取校验失败。
            LookupError: 仓库绑定不可读或引用服务不可用。
            ValueError: 引用名或分页参数非法。
        """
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
        """列出某个提交下指定目录的内容。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id/
                commit；可带 path（目录路径）或 index_page（归档索引
                分页，二者互斥使用）。

        Returns:
            目录内容或索引分页结果字典。

        Raises:
            PermissionError: 操作者、委托范围或跨项目读取校验失败。
            LookupError: 仓库绑定不可读或引用服务不可用。
            ValueError: 提交、路径或索引页参数非法。
        """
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
        """读取单个文件的只读内容。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id/
                commit/path。

        Returns:
            文件内容结果字典。

        Raises:
            PermissionError: 操作者、委托范围或跨项目读取校验失败。
            LookupError: 仓库绑定不可读或引用服务不可用。
            ValueError: 提交或路径参数非法。
        """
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
    """校验请求字典并拒绝未知字段。

    Args:
        payload: 待校验的请求字典。
        allowed: 允许的字段集合。

    Returns:
        转换为普通字典的请求对象。

    Raises:
        ValueError: 值不是字典或含未知字段。
    """
    if type(payload) is not dict:
        raise ValueError("payload must be an object")
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError(f"unknown fields: {', '.join(sorted(str(item) for item in unknown))}")
    return dict(payload)


def _actor(value: object, caller: str) -> int:
    """校验操作者身份并与可信调用上下文比对。

    Args:
        value: actor 字典，字段须为 user_id（可附 caller_plugin_id）。
        caller: 受信调用插件标识。

    Returns:
        操作者用户主键。

    Raises:
        ValueError: 字段非法或 user_id 超出 63 位正整数范围。
        PermissionError: 声明的调用方与受信调用方不一致，或操作者
            与可信调用上下文不符。
    """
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
    """校验规范形式的 UUID 字符串。

    Args:
        value: 待校验的原始值。
        field: 用于错误提示的字段名。

    Returns:
        规范形式的 UUID 字符串。

    Raises:
        ValueError: 值不是字符串、无法解析为 UUID 或非规范形式。
    """
    try:
        if type(value) is not str or str(uuid.UUID(value)) != value:
            raise ValueError
        return value
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc


def _project_scope(project_id: str) -> None:
    """校验项目在可信调用的委托范围内。

    Args:
        project_id: 项目 UUID。

    Raises:
        PermissionError: 项目超出委托范围。
    """
    scope = get_invocation_project_ids()
    if scope and project_id not in scope:
        raise PermissionError('project exceeds trusted invocation scope')


def _text(value: object, field: str, max_length: int) -> str:
    """校验非空文本字段并限制最大长度。

    Args:
        value: 待校验的原始值。
        field: 用于错误提示的字段名。
        max_length: 最大允许长度。

    Returns:
        去除首尾空白后的文本。

    Raises:
        ValueError: 文本为空或超过最大长度。
    """
    text = str(value or "").strip()
    if not text or len(text) > max_length:
        raise ValueError(f"{field} is invalid")
    return text


def _public_repository(binding: Mapping[str, object]) -> dict:
    """构造仓库的对外公开视图（隐藏内部字段）。

    Args:
        binding: 内部仓库绑定映射。

    Returns:
        公开视图字典，含仓库身份、克隆地址、状态与 webhook 就绪标记。
    """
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
