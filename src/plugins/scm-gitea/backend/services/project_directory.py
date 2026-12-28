"""项目目录查询服务。

面向受信任的调用插件提供分页的项目标识目录，并在查询前后双重校验
调用身份与当前委托范围，防止越权枚举其他项目。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING
from uuid import UUID

from src.plugin_sdk.runtime import get_invocation_project_ids

if TYPE_CHECKING:
    from ..repositories import ScmDataRepository


@dataclass(frozen=True, slots=True)
class ProjectDirectoryQuery:
    """限定调用插件及项目委托范围的分页目录请求。

    Attributes:
        owner_plugin_id: 发起查询的调用插件标识。
        page: 请求页码，取值范围 1~2000。
        project_ids: 当前调用委托范围内的项目 UUID 元组。
    """

    owner_plugin_id: str
    page: int
    project_ids: tuple[str, ...]

    @classmethod
    def parse(cls, caller: object, payload: object) -> 'ProjectDirectoryQuery':
        """从可信调用身份与严格请求载荷构造目录查询。

        Args:
            caller: 调用插件标识字符串，须为小写连字符格式且不得为
                ``system`` 或 ``scm-gitea`` 自身。
            payload: 请求载荷字典，键集合须恰为 ``{'page'}``。

        Returns:
            构造完成的 ``ProjectDirectoryQuery`` 实例。

        Raises:
            PermissionError: 调用方身份不可信，或委托范围不是合法 UUID。
            ValueError: 载荷字段不符或页码越界。
        """
        if type(caller) is not str or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,99}', caller) or caller in {'system', 'scm-gitea'}:
            raise PermissionError('trusted project directory caller is required')
        if type(payload) is not dict or set(payload) != {'page'} or type(payload['page']) is not int or not 1 <= payload['page'] <= 2000:
            raise ValueError('project directory fields are invalid')
        scope = tuple(get_invocation_project_ids())
        if any(type(value) is not str or str(UUID(value)) != value for value in scope):
            raise PermissionError('project directory scope is invalid')
        return cls(caller, payload['page'], scope)


def project_directory(*, caller_plugin_id: str, store: ScmDataRepository, payload: object) -> dict[str, object]:
    """返回调用插件所属且位于当前委托范围内的项目标识。

    Args:
        caller_plugin_id: 调用插件标识。
        store: 项目目录数据仓储，提供 ``project_directory`` 查询。
        payload: 原始请求载荷，仅允许 ``page`` 字段。

    Returns:
        含 ``page``、``total`` 与 ``project_ids`` 的结果字典。

    Raises:
        ValueError: 查询结果类型不符、数量不完整、含非法 UUID 或重复项。
        PermissionError: 返回的项目超出当前调用委托范围。
    """
    query = ProjectDirectoryQuery.parse(caller_plugin_id, payload)
    total, projects = store.project_directory(query)
    if type(total) is not int or not 0 <= total <= 100000 or type(projects) is not tuple:
        raise ValueError('project directory result is invalid')
    if len(projects) != min(50, max(0, total - (query.page - 1) * 50)):
        raise ValueError('project directory result is incomplete')
    for project in projects:
        if type(project) is not str or str(UUID(project)) != project:
            raise ValueError('project directory identity is invalid')
        if query.project_ids and project not in query.project_ids:
            raise PermissionError('project directory exceeds invocation scope')
    if len(set(projects)) != len(projects):
        raise ValueError('project directory contains duplicate identities')
    return {'page': query.page, 'total': total, 'project_ids': list(projects)}
