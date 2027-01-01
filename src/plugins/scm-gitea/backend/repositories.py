"""SCM Gitea 的声明式数据仓储。

该模块是 ``scm-gitea`` 迁移至 SDK V3 时的数据适配层。它只处理 SDK
冻结 DTO 与普通字典，绝不向业务服务暴露 Django 模型、QuerySet 或事务对象。
当前先承载最敏感的 webhook、成员 Outbox 与 OAuth 授权状态路径；其余 V1
调用方在完整切换时会迁入本模块，届时再将插件清单升级为 API V2。
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Mapping

from src.plugin_sdk.data import (
    CreateRecord,
    DataFilter,
    DataPredicate,
    DataQuery,
    DataSort,
    RecordDTO,
    RecordKey,
    UpdateRecord,
)
from src.plugin_sdk.runtime import get_context
from src.plugin_sdk.errors import PluginConflictError
from src.plugin_sdk.time import parse_datetime_value

from .dtos import MembershipAccessGuard, MembershipCredentialRevocation

if TYPE_CHECKING:
    from .services.project_directory import ProjectDirectoryQuery


class DeliveryConflictError(ValueError):
    """同一 Webhook delivery 被不同原始载荷重放。"""


class StaleMembershipVersionError(ValueError):
    """成员领域版本不能回退。"""


class StaleOAuthGrantVersionError(ValueError):
    """OAuth refresh grant 的乐观并发版本已经变化。"""


def _record_key(value: object) -> RecordKey:
    """将任意标识值规范化为 SDK RecordKey（十进制整数或字符串）。"""
    text = str(value)
    return RecordKey(int(text) if text.isdecimal() else text)


def _record(value: RecordDTO) -> dict[str, object]:
    """把 SDK RecordDTO 展开为含 id 与 version 的普通字典。"""
    row = dict(value.fields)
    row["id"] = str(value.key.id)
    if value.version is not None:
        row["version"] = int(value.version)
    return row


def _utc_aware_from_epoch(value: int) -> datetime:
    """把 epoch 秒整数转换为 UTC 时区感知的 datetime；布尔值视为非法。"""
    if isinstance(value, bool):
        raise ValueError("epoch must be an integer")
    return datetime.fromtimestamp(int(value), tz=timezone.utc)


def _utc_aware_datetime(value: object) -> datetime:
    """解析任意时间值并归一化为 UTC 时区感知的 datetime；非法值报错。"""
    parsed = parse_datetime_value(value)
    if parsed is None:
        raise ValueError("datetime is invalid")
    return parsed.astimezone(timezone.utc)


def _first(
    repository,
    *,
    filters: tuple[DataFilter, ...],
    ordering: tuple[DataSort, ...] = (),
) -> dict[str, object] | None:
    """按过滤与排序条件取单条记录；无结果时返回 None。"""
    page = repository.list(DataQuery(filters=filters, ordering=ordering, page_size=1))
    return _record(page.records[0]) if page.records else None


def _verified_value(verified: object, field: str) -> object:
    """从已验签的 webhook 校验对象中读取指定字段；未知字段报错。"""
    if isinstance(verified, Mapping):
        return verified[field]
    if field == "delivery_id":
        return verified.delivery_id
    if field == "event":
        return verified.event
    if field == "event_type":
        return verified.event_type
    if field == "repository_id":
        return verified.repository_id
    if field == "payload_sha256":
        return verified.payload_sha256
    if field == "payload":
        return verified.payload
    raise ValueError("verified webhook field is invalid")


def _without_technical_fields(record: Mapping[str, object]) -> dict[str, object]:
    """剔除 id/version/幂等键/时间戳等技术字段，仅保留业务字段。"""
    return {
        key: value
        for key, value in dict(record).items()
        if key not in {"id", "version", "idempotency_key", "created_at", "updated_at"}
    }


def repository_retirement_matches(row: Mapping[str, object], request: dict, scope: dict) -> bool:
    """判断仓库行的退役意图是否与请求的审批、操作者与快照一致。"""
    intent = row.get("project_deletion_json")
    return isinstance(intent, dict) and set(intent) <= {"approval_id", "actor_user_id", "snapshot", "phase", "retry_not_before", "claim_id", "claim_until"} and all((
        intent.get("approval_id") == request["approval_id"],
        intent.get("actor_user_id") == request["actor_user_id"],
        intent.get("snapshot") == scope,
    ))


def repository_retirement_phase(row: Mapping[str, object]) -> str:
    """读取仓库行退役意图的阶段值；缺失或非法阶段时报错。"""
    intent = row.get("project_deletion_json")
    if not isinstance(intent, dict):
        raise ValueError("repository retirement reservation differs")
    phase = intent.get("phase", "legacy")
    if phase not in {"legacy", "reserved", "reserved_previous", "checked", "archived", "deleted"}:
        raise ValueError("repository retirement phase is invalid")
    return phase


def _retirement_claim(intent: Mapping[str, object]) -> tuple[str, int]:
    """读取并校验退役认领字段（claim_id 必须为 UUID、claim_until 必须为正整数）。"""
    claim, until = intent.get("claim_id", ""), intent.get("claim_until", 0)
    if claim == "" and until == 0:
        return "", 0
    if type(claim) is not str or type(until) is not int or until <= 0:
        raise ValueError("repository retirement claim is invalid")
    try:
        if str(uuid.UUID(claim)) != claim:
            raise ValueError
    except ValueError as error:
        raise ValueError("repository retirement claim is invalid") from error
    return claim, until


class ScmDataRepository:
    """当前 SDK 调用上下文中 SCM 已声明仓储的固定操作集合。"""

    __slots__ = ("__data",)

    def __init__(self, data=None):
        """初始化仓储；未显式注入数据面时取当前 SDK 调用上下文。"""
        self.__data = get_context().data if data is None else data

    def _repository(self, name: str, transaction=None):
        """按名称取仓储句柄；给定事务时在事务内取。"""
        return (transaction or self.__data).repository(name)

    def _upsert_by_natural_key(
        self,
        *,
        model: str,
        values: Mapping[str, object],
        filters: tuple[DataFilter, ...],
        idempotency_key: str,
    ) -> dict[str, object]:
        """按自然键幂等地创建或更新记录（乐观并发版本控制）。"""
        with self.__data.transaction() as transaction:
            repository = self._repository(model, transaction)
            existing = _first(repository, filters=filters)
            if existing is not None:
                if model == "GiteaRepositoryBinding" and existing.get("state") in {"deleting", "deleted"}:
                    raise ValueError("repository retirement fence is active")
                updated = repository.update(
                    _record_key(existing["id"]),
                    UpdateRecord(dict(values)),
                    expected_version=int(existing["version"]),
                )
                return _record(updated)
            created = repository.create(
                CreateRecord(dict(values)),
                idempotency_key=idempotency_key,
            )
        return _record(created)

    def get_user_mapping(self, user_id: int) -> dict[str, object] | None:
        """按宿主用户 ID 查询 Gitea 用户映射。"""
        return _first(
            self._repository("GiteaUserMapping"),
            filters=(DataFilter("user_id", "eq", int(user_id)),),
        )

    def get_user_mappings(self, user_ids: tuple[int, ...]) -> dict[int, dict[str, object]]:
        """批量按宿主用户 ID 查询 Gitea 用户映射，消除提交列表 N+1 查询。"""
        unique_ids = tuple(dict.fromkeys(int(uid) for uid in user_ids if int(uid) > 0))
        if not unique_ids:
            return {}
        page = self._repository("GiteaUserMapping").list(
            DataQuery(
                filters=(DataFilter("user_id", "in", unique_ids),),
                page=1,
                page_size=max(len(unique_ids), 1),
            )
        )
        result: dict[int, dict[str, object]] = {}
        for row in page.records:
            rec = _record(row)
            uid = rec.get("user_id")
            if isinstance(uid, int):
                result[uid] = rec
        return result

    def save_user_mapping(self, record: Mapping[str, object]) -> dict[str, object]:
        """按 user_id 幂等保存 Gitea 用户映射。"""
        values = _without_technical_fields(record)
        user_id = int(values["user_id"])
        return self._upsert_by_natural_key(
            model="GiteaUserMapping",
            values=values,
            filters=(DataFilter("user_id", "eq", user_id),),
            idempotency_key=f"user-mapping:{user_id}",
        )

    def get_object_mapping(
        self,
        object_type: str,
        local_object_id: str,
    ) -> dict[str, object] | None:
        """按对象类型与本地对象 ID 查询对象映射。"""
        return _first(
            self._repository("GiteaObjectMapping"),
            filters=(
                DataFilter("object_type", "eq", str(object_type)),
                DataFilter("local_object_id", "eq", str(local_object_id)),
            ),
        )

    def project_directory(self, query: ProjectDirectoryQuery) -> tuple[int, tuple[str, ...]]:
        """在分页前按组织类型、插件所有权和项目范围筛选目录。"""
        filters = [DataFilter('object_type', 'eq', 'organization'),
                   DataFilter('owner_plugin_id', 'eq', query.owner_plugin_id)]
        if query.project_ids:
            filters.append(DataFilter('local_object_id', 'in', query.project_ids))
        result = self._repository('GiteaObjectMapping').list(DataQuery(
            filters=tuple(filters), ordering=(DataSort('id'),), page=query.page, page_size=50,
            select=('local_object_id', 'owner_plugin_id', 'object_type'),
        ))
        projects = []
        for row in result.records:
            if row.fields['owner_plugin_id'] != query.owner_plugin_id or row.fields['object_type'] != 'organization':
                raise PermissionError('project directory ownership differs')
            projects.append(row.fields['local_object_id'])
        return result.total, tuple(projects)

    def save_object_mapping(self, record: Mapping[str, object]) -> dict[str, object]:
        """按对象类型 + 本地对象 ID 幂等保存对象映射。"""
        values = _without_technical_fields(record)
        object_type = str(values["object_type"])
        local_object_id = str(values["local_object_id"])
        return self._upsert_by_natural_key(
            model="GiteaObjectMapping",
            values=values,
            filters=(
                DataFilter("object_type", "eq", object_type),
                DataFilter("local_object_id", "eq", local_object_id),
            ),
            idempotency_key=f"object-mapping:{object_type}:{local_object_id}",
        )

    def get_team_mapping(self, project_id: object, role: str) -> dict[str, object] | None:
        """按项目与角色查询团队映射。"""
        return _first(
            self._repository("GiteaTeamMapping"),
            filters=(
                DataFilter("project_id", "eq", str(project_id)),
                DataFilter("role", "eq", str(role)),
            ),
        )

    def save_team_mapping(self, record: Mapping[str, object]) -> dict[str, object]:
        """按项目 + 角色幂等保存团队映射。"""
        values = _without_technical_fields(record)
        project_id = str(values["project_id"])
        role = str(values["role"])
        return self._upsert_by_natural_key(
            model="GiteaTeamMapping",
            values=values,
            filters=(
                DataFilter("project_id", "eq", project_id),
                DataFilter("role", "eq", role),
            ),
            idempotency_key=f"team-mapping:{project_id}:{role}",
        )

    def get_repository_binding_by_gitea_id(self, gitea_repository_id: object) -> dict[str, object] | None:
        """按 Gitea 仓库 ID 查询仓库绑定。"""
        return _first(
            self._repository("GiteaRepositoryBinding"),
            filters=(DataFilter("gitea_repository_id", "eq", int(gitea_repository_id)),),
        )

    def get_repository_binding(self, code_repository_id: object) -> dict[str, object] | None:
        """按代码仓库 UUID 查询仓库绑定。"""
        return _first(
            self._repository("GiteaRepositoryBinding"),
            filters=(DataFilter("code_repository_id", "eq", str(code_repository_id)),),
        )

    def save_repository_binding(self, record: Mapping[str, object]) -> dict[str, object]:
        """按代码仓库 ID 幂等保存仓库绑定。"""
        values = _without_technical_fields(record)
        code_repository_id = str(values["code_repository_id"])
        return self._upsert_by_natural_key(
            model="GiteaRepositoryBinding",
            values=values,
            filters=(DataFilter("code_repository_id", "eq", code_repository_id),),
            idempotency_key=f"repository-binding:{code_repository_id}",
        )

    def list_repository_bindings(
        self,
        *,
        owner_plugin_id: str,
        project_id: object,
    ) -> list[dict[str, object]]:
        """列出指定插件与项目下的全部仓库绑定。"""
        page = self._repository("GiteaRepositoryBinding").list(DataQuery(
            filters=(
                DataFilter("owner_plugin_id", "eq", str(owner_plugin_id)),
                DataFilter("project_id", "eq", str(project_id)),
            ),
            ordering=(DataSort("repository_name"), DataSort("created_at")),
            page_size=500,
        ))
        return [_record(item) for item in page.records]

    def project_repository_inventory(self, project_id: str, transaction=None) -> list[dict]:
        """列出项目的仓库清单；总数与条数不一致视为不完整并报错。"""
        page = self._repository("GiteaRepositoryBinding", transaction).list(DataQuery(
            filters=(DataFilter("project_id", "eq", project_id),), ordering=(DataSort("id"),), page_size=500))
        if page.total != len(page.records):
            raise ValueError("project repository inventory is incomplete")
        return [_record(row) for row in page.records]

    def project_retirement_fenced(self, project_id: str) -> bool:
        """判断项目仓库是否已进入删除/已删除的退役围栏状态。"""
        return any(row.get("state") in {"deleting", "deleted"} for row in self.project_repository_inventory(str(project_id)))

    def processing_project_membership(self, project_id: str) -> bool:
        """判断项目是否仍有处理中的成员 Outbox 任务。"""
        page = self._repository("GiteaMembershipOutbox").list(DataQuery(filters=(
            DataFilter("project_id", "eq", project_id), DataFilter("state", "eq", "processing")), page_size=1))
        return bool(page.total)

    def repository_deploy_key_inventory(self, code_repository_id: str) -> list[dict]:
        """列出仓库的 deploy key 绑定清单；不完整时报错。"""
        page = self._repository("GiteaDeployKeyBinding").list(DataQuery(
            filters=(DataFilter("code_repository_id", "eq", code_repository_id),), ordering=(DataSort("id"),), page_size=500))
        if page.total != len(page.records):
            raise ValueError("repository deploy key inventory is incomplete")
        return [_record(row) for row in page.records]

    def reserve_project_repositories(self, request: dict, *, now: int | None = None):
        """为项目删除请求预留各仓库绑定（写入退役意图并置 deleting）。"""
        now = int(datetime.now(timezone.utc).timestamp()) if now is None else now
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaRepositoryBinding", transaction)
            rows = {row["id"]: row for row in self.project_repository_inventory(request["project_id"], transaction)}
            for scope in request["repositories"]:
                row = rows.get(scope["id"])
                if row is None:
                    raise ValueError("repository binding disappeared")
                if any(row.get(field) != scope[field] for field in ("id", "code_repository_id", "owner_plugin_id", "organization_name", "repository_name", "gitea_repository_id")):
                    raise ValueError("repository binding identity differs")
                if row.get("state") in {"deleting", "deleted"} and repository_retirement_matches(row, request, scope):
                    continue
                if row.get("state") not in {"active", "archived", "deleting"} or row["version"] != scope["version"]:
                    raise ValueError("repository binding version differs")
                phase = "reserved"
                if row.get("state") == "deleting":
                    previous = row.get("project_deletion_json")
                    if isinstance(previous, dict) and _retirement_claim(previous)[1] > now:
                        raise PluginConflictError("repository retirement still claimed")
                    if isinstance(previous, dict) and isinstance(previous.get("snapshot"), dict) and all(previous["snapshot"].get(key) == value for key, value in scope.items() if key not in {"version", "refs_sha256"}):
                        phase = "reserved_previous"
                intent = {"approval_id": request["approval_id"], "actor_user_id": request["actor_user_id"], "snapshot": scope, "phase": phase}
                repository.update(_record_key(row["id"]), UpdateRecord({"state": "deleting", "project_deletion_json": intent}),
                                  expected_version=row["version"])

    def claim_repository_retirement(self, request, scope, expected_phase, claim_id, now, claim_until):
        """认领单个仓库的退役处理权（写入 claim_id/claim_until）。"""
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaRepositoryBinding", transaction)
            current = repository.get(key=_record_key(scope["id"]))
            if current is None:
                raise ValueError("repository retirement reservation missing")
            row = _record(current)
            if row.get("state") != "deleting" or not repository_retirement_matches(row, request, scope):
                raise ValueError("repository retirement reservation differs")
            if repository_retirement_phase(row) != expected_phase:
                raise PluginConflictError("repository retirement phase advanced")
            intent = dict(row["project_deletion_json"])
            if _retirement_claim(intent)[1] > now:
                raise PluginConflictError("repository retirement still claimed")
            intent.update({"claim_id": claim_id, "claim_until": claim_until})
            _retirement_claim(intent)
            if claim_until <= now:
                raise ValueError("repository retirement claim already expired")
            return _record(repository.update(_record_key(row["id"]), UpdateRecord({"project_deletion_json": intent}), expected_version=row["version"]))

    @staticmethod
    def _assert_retirement_claim(row, request, scope, phase, claim_id, now, min_remaining=0):
        """校验仓库行仍处于指定退役阶段，且认领未被取代或过期。"""
        if row.get("state") != "deleting" or not repository_retirement_matches(row, request, scope) or repository_retirement_phase(row) != phase:
            raise PluginConflictError("repository retirement scope or phase advanced")
        current_claim, until = _retirement_claim(row["project_deletion_json"])
        if current_claim != claim_id or until <= now + min_remaining:
            raise PluginConflictError("repository retirement claim expired or superseded")

    def assert_repository_retirement_claim(self, request, scope, phase, claim_id, now, *, min_remaining=0):
        """读取仓库行并校验退役认领有效，返回当前行。"""
        current = self._repository("GiteaRepositoryBinding").get(key=_record_key(scope["id"]))
        if current is None:
            raise PluginConflictError("repository retirement reservation missing")
        row = _record(current)
        self._assert_retirement_claim(row, request, scope, phase, claim_id, now, min_remaining)
        return row

    def finish_repository_retirement(self, request, scope, phase, next_phase, claim_id, now):
        """完成退役阶段推进；进入 deleted 时清空 webhook 关联字段。"""
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaRepositoryBinding", transaction)
            current = repository.get(key=_record_key(scope["id"]))
            if current is None:
                raise PluginConflictError("repository retirement reservation missing")
            row = _record(current)
            self._assert_retirement_claim(row, request, scope, phase, claim_id, now)
            intent = dict(row["project_deletion_json"])
            intent.pop("retry_not_before", None)
            intent.pop("claim_id", None)
            intent.pop("claim_until", None)
            intent["phase"] = next_phase
            values = {"project_deletion_json": intent, "state": "deleting"}
            if next_phase == "deleted":
                values.update({"state": "deleted", "webhook_id": None, "webhook_secret_ref": ""})
            repository.update(_record_key(row["id"]), UpdateRecord(values), expected_version=row["version"])

    def release_repository_retirement(self, request, scope, phase, claim_id, *, retry_not_before=None):
        """释放退役认领；可设置下次重试不早于时间。"""
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaRepositoryBinding", transaction)
            current = repository.get(key=_record_key(scope["id"]))
            if current is None:
                return
            row = _record(current)
            if row.get("state") != "deleting" or not repository_retirement_matches(row, request, scope) or repository_retirement_phase(row) != phase:
                return
            intent = dict(row["project_deletion_json"])
            if _retirement_claim(intent)[0] != claim_id:
                return
            intent.pop("claim_id", None)
            intent.pop("claim_until", None)
            if retry_not_before is not None:
                intent["retry_not_before"] = max(int(intent.get("retry_not_before", 0)), int(retry_not_before))
            repository.update(_record_key(row["id"]), UpdateRecord({"project_deletion_json": intent}), expected_version=row["version"])

    def create_repository_binding(self, record: Mapping[str, object]) -> dict[str, object]:
        """按 Gitea 仓库 ID 幂等创建仓库绑定；已存在时直接返回。"""
        values = dict(record)
        repository_id = int(values["gitea_repository_id"])
        existing = self.get_repository_binding_by_gitea_id(repository_id)
        if existing is not None:
            return existing
        created = self._repository("GiteaRepositoryBinding").create(
            CreateRecord(values),
            idempotency_key=f"repository-binding:{repository_id}",
        )
        return _record(created)

    def record_webhook_delivery(self, record: Mapping[str, object]) -> tuple[dict[str, object], bool]:
        """记录 webhook delivery；重复 delivery 校验载荷一致性后返回既有记录。"""
        values = dict(record)
        delivery_id = str(values["delivery_id"])
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaWebhookDelivery", transaction)
            existing = _first(repository, filters=(DataFilter("delivery_id", "eq", delivery_id),))
            if existing is not None:
                self._validate_delivery_replay(existing, values)
                return existing, False
            created = repository.create(
                CreateRecord(values),
                idempotency_key=f"webhook-delivery:{delivery_id}",
            )
        return _record(created), True

    def apply_webhook_delivery(
        self,
        verified: object,
        *,
        now: datetime | None = None,
    ) -> dict[str, object]:
        """应用已验签的 webhook 事件：更新绑定同步状态并落库 delivery。"""
        delivery_id = str(_verified_value(verified, "delivery_id"))
        event = str(_verified_value(verified, "event"))
        event_type = str(_verified_value(verified, "event_type"))
        repository_id = int(_verified_value(verified, "repository_id"))
        payload_sha256 = str(_verified_value(verified, "payload_sha256"))
        payload = _verified_value(verified, "payload")
        if not isinstance(payload, Mapping):
            raise ValueError("verified webhook payload is invalid")
        current = _utc_aware_datetime(now if now is not None else datetime.now(timezone.utc))
        with self.__data.transaction() as transaction:
            bindings = self._repository("GiteaRepositoryBinding", transaction)
            deliveries = self._repository("GiteaWebhookDelivery", transaction)
            binding = _first(bindings, filters=(
                DataFilter("gitea_repository_id", "eq", repository_id),
                DataFilter("state", "eq", "active"),
            ))
            if binding is None:
                raise LookupError("repository binding is unavailable")
            existing = _first(deliveries, filters=(DataFilter("delivery_id", "eq", delivery_id),))
            if existing is not None:
                self._validate_delivery_replay(existing, {
                    "event": event,
                    "gitea_repository_id": repository_id,
                    "payload_sha256": payload_sha256,
                })
                return {"created": False, "delivery": existing, "binding": binding}

            binding_changes: dict[str, object] = {"last_synced_at": current}
            if event == "push":
                commit = str(payload.get("after") or "")
                if not re.fullmatch(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?", commit):
                    raise ValueError("push commit is invalid")
                binding_changes["last_commit"] = commit.lower()
            updated_binding = bindings.update(
                _record_key(binding["id"]),
                UpdateRecord(binding_changes),
                expected_version=int(binding["version"]),
            )
            delivery = deliveries.create(
                CreateRecord({
                    "delivery_id": delivery_id,
                    "event": event,
                    "event_type": event_type,
                    "gitea_repository_id": repository_id,
                    "payload_sha256": payload_sha256,
                    "state": "processed",
                    "processed_at": current,
                }),
                idempotency_key=f"webhook-delivery:{delivery_id}",
            )
        return {
            "created": True,
            "delivery": _record(delivery),
            "binding": _record(updated_binding),
        }

    @staticmethod
    def _validate_delivery_replay(existing: Mapping[str, object], incoming: Mapping[str, object]) -> None:
        """校验重复 delivery 的载荷哈希、仓库与事件一致，冲突时抛错。"""
        if str(existing.get("payload_sha256") or "") != str(incoming["payload_sha256"]):
            raise DeliveryConflictError("delivery payload hash conflict")
        if int(existing.get("gitea_repository_id") or 0) != int(incoming["gitea_repository_id"]):
            raise DeliveryConflictError("delivery repository conflict")
        if str(existing.get("event") or "") != str(incoming["event"]):
            raise DeliveryConflictError("delivery event conflict")

    def get_desired_membership(self, project_id: object, user_id: object) -> dict[str, object] | None:
        """按项目与用户查询期望成员关系记录。"""
        return _first(
            self._repository("GiteaDesiredMembership"),
            filters=(
                DataFilter("project_id", "eq", str(project_id)),
                DataFilter("user_id", "eq", int(user_id)),
            ),
        )

    def membership_progress(self, project_id: str, page_number: int) -> dict[str, object]:
        """分页读取项目成员同步进度，并校验页码与字段合法性。"""
        if type(page_number) is not int or not 1 <= page_number <= 51:
            raise ValueError('SCM membership progress page is invalid')
        page = self._repository('GiteaDesiredMembership').list(DataQuery(filters=(DataFilter('project_id', 'eq', project_id),),
            ordering=(DataSort('id'),), page=page_number, page_size=200,
            select=('user_id', 'membership_version', 'last_synced_version', 'desired_role', 'drift_state')))
        if type(page.total) is not int or not 0 <= page.total <= 10001 or len(page.records) != min(200, max(0, page.total - (page_number - 1) * 200)):
            raise ValueError('SCM membership progress is incomplete')
        members = []
        for row in page.records:
            fields = row.fields
            if any(type(fields[key]) is not int or fields[key] < (0 if key == 'last_synced_version' else 1) or fields[key] >= 2**63 for key in ('user_id', 'membership_version', 'last_synced_version')) or type(fields['desired_role']) is not str or fields['desired_role'] not in {'admin', 'write', 'read', 'removed'} or type(fields['drift_state']) is not str or fields['drift_state'] not in {'pending', 'synced', 'failed'}:
                raise ValueError('SCM membership progress fields are invalid')
            members.append({'user_id': fields['user_id'], 'version': fields['membership_version'],
                'synced_version': fields['last_synced_version'], 'role': fields['desired_role'], 'state': fields['drift_state']})
        return {'project_id': project_id, 'page': page_number, 'total': page.total, 'members': members}

    def membership_directory(self, project_id: str) -> tuple[dict[str, int], ...]:
        """全量分页读取项目成员目录（用户 ID + 版本），校验完整性后按用户排序。"""
        page_number = 1
        total = None
        user_ids = set()
        members = []
        while True:
            page = self._repository('GiteaDesiredMembership').list(DataQuery(
                filters=(DataFilter('project_id', 'eq', project_id),),
                ordering=(DataSort('id'),), page=page_number, page_size=500,
                select=('user_id', 'membership_version'),
            ))
            if type(page.total) is not int or not 0 <= page.total <= 10001 or total is not None and total != page.total:
                raise ValueError('SCM membership directory changed or exceeds its bound')
            total = page.total
            for row in page.records:
                user_id = row.fields['user_id']
                version = row.fields['membership_version']
                if type(user_id) is not int or user_id < 1 or user_id in user_ids or type(version) is not int or not 1 <= version < 2**63:
                    raise ValueError('SCM membership directory identity is invalid')
                user_ids.add(user_id)
                members.append({'user_id': user_id, 'membership_version': version})
            if len(user_ids) == total:
                break
            if not page.records or len(user_ids) > total:
                raise ValueError('SCM membership directory is incomplete')
            page_number += 1
        return tuple(sorted(members, key=lambda item: item['user_id']))

    def save_desired_membership(self, record: Mapping[str, object]) -> dict[str, object]:
        """在独立事务中保存期望成员关系。"""
        with self.__data.transaction() as transaction:
            return self._save_desired_membership(record, transaction)

    def _save_desired_membership(self, record: Mapping[str, object], transaction) -> dict[str, object]:
        """在给定事务内按版本幂等保存期望成员关系；版本回退或意图冲突时报错。"""
        values = dict(record)
        project_id = str(values["project_id"])
        user_id = int(values["user_id"])
        membership_version = int(values["membership_version"])
        values.setdefault("drift_state", "pending")
        repository = self._repository("GiteaDesiredMembership", transaction)
        existing = _first(repository, filters=(
            DataFilter("project_id", "eq", project_id),
            DataFilter("user_id", "eq", user_id),
        ))
        if existing is not None:
            current_version = int(existing["membership_version"])
            if current_version > membership_version:
                raise StaleMembershipVersionError("membership version is stale")
            if current_version == membership_version:
                if any(existing.get(field) != values.get(field) for field in ("username", "desired_role", "state")):
                    raise ValueError("membership version intent conflicts")
                return dict(existing)
            updated = repository.update(
                _record_key(existing["id"]),
                UpdateRecord(values),
                expected_version=int(existing["version"]),
            )
            return _record(updated)
        created = repository.create(
            CreateRecord(values),
            idempotency_key=f"desired-membership:{project_id}:{user_id}:{membership_version}",
        )
        return _record(created)

    def enqueue_membership(self, record: Mapping[str, object]) -> dict[str, object]:
        """在独立事务中入队成员同步 Outbox 任务。"""
        with self.__data.transaction() as transaction:
            return self._enqueue_membership(record, transaction)

    def _enqueue_membership(self, record: Mapping[str, object], transaction) -> dict[str, object]:
        """在给定事务内按幂等键入队成员同步任务；同键意图不一致时报错。"""
        values = dict(record)
        key = str(values.pop("idempotency_key"))
        values.setdefault("state", "pending")
        values.setdefault("attempts", 0)
        values.setdefault("last_error", "")
        if "available_at" not in values:
            values["available_at"] = datetime.now(timezone.utc)
        values['available_at'] = _utc_aware_datetime(values['available_at'])
        repository = self._repository("GiteaMembershipOutbox", transaction)
        existing = _first(repository, filters=(DataFilter("idempotency_key", "eq", key),))
        if existing is not None:
            expected = (
                str(values["project_id"]), int(values["user_id"]),
                int(values["membership_version"]), str(values["operation"]),
                str(values["desired_role"]), str(values["username"]),
            )
            actual = (
                str(existing["project_id"]), int(existing["user_id"]),
                int(existing["membership_version"]), str(existing["operation"]),
                str(existing["desired_role"]), str(existing["username"]),
            )
            if actual != expected:
                raise ValueError("membership outbox idempotency conflict")
            return existing
        created = repository.create(CreateRecord(values), idempotency_key=key)
        return _record(created)

    def record_membership_change(
        self, desired: Mapping[str, object], outbox: Mapping[str, object],
    ) -> dict[str, object]:
        """在同一事务内原子保存期望成员关系并入队同步任务，校验两侧字段一致。"""
        desired_fields = {"project_id", "user_id", "username", "desired_role", "membership_version", "state"}
        outbox_fields = desired_fields | {"operation", "idempotency_key", "attempts"}
        if set(desired) != desired_fields or not outbox_fields <= set(outbox) or set(outbox) - outbox_fields - {"available_at"}:
            raise ValueError("membership change fields are invalid")
        for field in ("project_id", "user_id", "username", "desired_role", "membership_version"):
            if field not in desired or field not in outbox or desired[field] != outbox[field]:
                raise ValueError("membership change identities differ")
        if outbox["state"] != "pending" or type(outbox["attempts"]) is not int or outbox["attempts"] != 0:
            raise ValueError("membership change initial state is invalid")
        removed = desired["desired_role"] == "removed"
        if desired.get("state") != ("removed" if removed else "active") or outbox.get("operation") != ("delete" if removed else "upsert"):
            raise ValueError("membership change operation differs")
        with self.__data.transaction() as transaction:
            self._save_desired_membership(desired, transaction)
            return self._enqueue_membership(outbox, transaction)

    @staticmethod
    def _member_grants(repository, *, owner: str, project_id: str, user_id: int):
        """分页读取成员的全部未撤销凭据授权，校验集合完整性、唯一性与归属。"""
        rows = []
        total = None
        page_number = 1
        while True:
            page = repository.list(DataQuery(
                filters=(DataFilter('owner_plugin_id', 'eq', owner), DataFilter('project_id', 'eq', project_id),
                         DataFilter('user_id', 'eq', user_id), DataFilter('revoked_at', 'is_null', True)),
                ordering=(DataSort('id'),), page=page_number, page_size=500,
            ))
            if type(page.total) is not int or not 0 <= page.total <= 2000 or total is not None and page.total != total:
                raise ValueError('membership credential set changed or exceeds its bound')
            total = page.total
            rows.extend(_record(row) for row in page.records)
            if len(rows) == total:
                break
            if not page.records or len(rows) > total:
                raise ValueError('membership credential set is incomplete')
            page_number += 1
        if len({row['id'] for row in rows}) != len(rows):
            raise ValueError('membership credential identities are duplicated')
        if any(row['owner_plugin_id'] != owner or row['project_id'] != project_id or row['user_id'] != user_id for row in rows):
            raise PermissionError('membership credential scope differs')
        return rows

    @staticmethod
    def _queue_member_revocation(repository, *, values: dict[str, object], key: str) -> None:
        """按幂等键入队成员凭据撤销任务；已有意图冲突时报错。"""
        existing = _first(repository, filters=(DataFilter('idempotency_key', 'eq', key),))
        if existing is not None:
            for field, value in values.items():
                if field in {'available_at', 'state', 'attempts', 'last_error'}:
                    continue
                same = _utc_aware_datetime(existing[field]) == _utc_aware_datetime(value) if field == 'expires_at' else existing.get(field) == value
                if not same:
                    raise ValueError('membership credential revocation intent conflicts')
            return
        repository.create(CreateRecord(values), idempotency_key=key)

    def revoke_membership_credentials(
        self, *, project_id: str, user_id: int, membership_version: int, role: str, now: datetime,
    ) -> MembershipCredentialRevocation:
        """按成员版本撤销其 OAuth/PAT 凭据授权并入队撤销任务，返回两类计数。"""
        if role not in {'read', 'removed'} or type(user_id) is not int or user_id < 1 or type(membership_version) is not int or membership_version < 1:
            raise ValueError('membership credential request is invalid')
        current_time = _utc_aware_datetime(now)
        with self.__data.transaction() as transaction:
            desired_repository = self._repository('GiteaDesiredMembership', transaction)
            desired = _first(desired_repository, filters=(DataFilter('project_id', 'eq', project_id), DataFilter('user_id', 'eq', user_id)))
            if desired is None or desired['membership_version'] != membership_version or desired['desired_role'] != role:
                raise StaleMembershipVersionError('membership changed before credential revocation')
            mapping = _first(self._repository('GiteaObjectMapping', transaction), filters=(DataFilter('object_type', 'eq', 'organization'), DataFilter('local_object_id', 'eq', project_id)))
            if mapping is None or not mapping.get('owner_plugin_id') or mapping.get('local_object_id') != project_id:
                raise PermissionError('membership organization is unavailable')
            owner = mapping['owner_plugin_id']
            desired_repository.update(_record_key(desired['id']), UpdateRecord({'drift_state': 'pending'}), expected_version=desired['version'])
            oauth = self._repository('GiteaCredentialGrant', transaction)
            pat = self._repository('GiteaPatGrant', transaction)
            oauth_rows = self._member_grants(oauth, owner=owner, project_id=project_id, user_id=user_id)
            pat_rows = self._member_grants(pat, owner=owner, project_id=project_id, user_id=user_id)
            counts = [0, 0]
            reason = 'membership_removed' if role == 'removed' else 'permission_downgraded'
            for index, (repository, rows, outbox_name) in enumerate(((oauth, oauth_rows, 'GiteaCredentialRevocationOutbox'), (pat, pat_rows, 'GiteaPatRevocationOutbox'))):
                for grant in rows:
                    if grant['scope'] not in {'read:repository', 'write:repository'}:
                        raise ValueError('membership credential scope is invalid')
                    if role == 'read' and grant['scope'] == 'read:repository':
                        continue
                    expires = _utc_aware_datetime(grant['expires_at'])
                    values = {'owner_plugin_id': owner, 'project_id': project_id, 'workspace_id': grant['workspace_id'],
                              'reason': reason, 'state': 'pending', 'attempts': 0, 'last_error': '', 'available_at': current_time}
                    if index == 0:
                        kind = grant['grant_kind']
                        if kind not in {'oauth_shared', 'oauth_isolated'} or kind == 'oauth_isolated' and (type(grant['oauth_application_id']) is not int or grant['oauth_application_id'] < 1):
                            raise ValueError('membership OAuth grant is invalid')
                        residual = max(expires, current_time) if kind == 'oauth_shared' else current_time
                        values.update({'grant_id': grant['id'], 'grant_kind': kind, 'oauth_application_id': grant['oauth_application_id'], 'expires_at': expires})
                    else:
                        residual = max(expires, current_time)
                        values.update({'pat_grant_id': grant['id'], 'gitea_token_id': grant['gitea_token_id'], 'gitea_username': f'sm-u-{user_id}'})
                    self._queue_member_revocation(self._repository(outbox_name, transaction), values=values,
                                                  key=f"member-revoke:{grant['id']}:{membership_version}")
                    repository.update(_record_key(grant['id']), UpdateRecord({'revoked_at': current_time, 'residual_until': residual, 'revoke_reason': reason}), expected_version=grant['version'])
                    counts[index] += 1
        return MembershipCredentialRevocation(counts[0], counts[1])

    def _claim_outbox(self, model: str, now: datetime) -> dict[str, object] | None:
        """认领一条 Outbox 任务：取最早可处理项（含失联回收）并置为 processing。"""
        if model not in {'GiteaMembershipOutbox', 'GiteaCredentialRevocationOutbox', 'GiteaPatRevocationOutbox', 'GiteaDeployKeyOutbox'}:
            raise ValueError('outbox model is invalid')
        now = _utc_aware_datetime(now)
        with self.__data.transaction() as transaction:
            repository = self._repository(model, transaction)
            candidates = repository.list(DataQuery(
                predicate=DataPredicate.any_of(
                    DataPredicate.all_of(DataFilter('state', 'eq', 'pending'), DataFilter('available_at', 'lte', now)),
                    DataPredicate.all_of(DataFilter('state', 'eq', 'processing'), DataFilter('updated_at', 'lte', now - timedelta(minutes=5))),
                ),
                ordering=(DataSort('available_at'), DataSort('created_at')), page_size=1,
            ))
            candidate = _record(candidates.records[0]) if candidates.records else None
            if candidate is None:
                return None
            updated = repository.update(
                _record_key(candidate["id"]),
                UpdateRecord({"state": "processing", "attempts": int(candidate["attempts"]) + 1}),
                expected_version=int(candidate["version"]),
            )
        return _record(updated)

    def claim_membership(self, now: datetime) -> dict[str, object] | None:
        """认领一条成员同步 Outbox 任务。"""
        return self._claim_outbox('GiteaMembershipOutbox', now)

    def complete_membership(self, outbox_id: object, completed_at: datetime) -> None:
        """标记成员同步任务完成，并把对应期望成员关系置为已同步。"""
        with self.__data.transaction() as transaction:
            outbox = self._repository("GiteaMembershipOutbox", transaction)
            desired = self._repository("GiteaDesiredMembership", transaction)
            row = outbox.get(key=_record_key(outbox_id))
            if row is None:
                raise LookupError("membership outbox is unavailable")
            item = _record(row)
            completed = outbox.update(
                _record_key(item["id"]),
                UpdateRecord({"state": "completed", "completed_at": completed_at, "last_error": ""}),
                expected_version=int(item["version"]),
            )
            saved = _record(completed)
            membership = _first(desired, filters=(
                DataFilter("project_id", "eq", str(saved["project_id"])),
                DataFilter("user_id", "eq", int(saved["user_id"])),
                DataFilter("membership_version", "eq", int(saved["membership_version"])),
            ))
            if membership is not None:
                desired.update(
                    _record_key(membership["id"]),
                    UpdateRecord({
                        "last_synced_version": int(saved["membership_version"]),
                        "last_synced_at": completed_at,
                        "drift_state": "synced",
                    }),
                    expected_version=int(membership["version"]),
                )

    def fail_membership(
        self,
        outbox_id: object,
        error_code: str,
        available_at: datetime,
    ) -> None:
        """标记成员同步任务失败并安排重试，同时把漂移状态置为 failed。"""
        if error_code not in {"upstream_error", "mapping_missing", "invalid_payload"}:
            raise ValueError("membership error code is invalid")
        available_at = _utc_aware_datetime(available_at)
        with self.__data.transaction() as transaction:
            outbox = self._repository("GiteaMembershipOutbox", transaction)
            desired = self._repository("GiteaDesiredMembership", transaction)
            row = outbox.get(key=_record_key(outbox_id))
            if row is None:
                raise LookupError("membership outbox is unavailable")
            item = _record(row)
            pending = outbox.update(
                _record_key(item["id"]),
                UpdateRecord({
                    "state": "pending",
                    "last_error": str(error_code),
                    "available_at": available_at,
                }),
                expected_version=int(item["version"]),
            )
            saved = _record(pending)
            membership = _first(desired, filters=(
                DataFilter("project_id", "eq", str(saved["project_id"])),
                DataFilter("user_id", "eq", int(saved["user_id"])),
                DataFilter("membership_version", "eq", int(saved["membership_version"])),
            ))
            if membership is not None:
                desired.update(
                    _record_key(membership["id"]),
                    UpdateRecord({"drift_state": "failed"}),
                    expected_version=int(membership["version"]),
                )

    def enqueue_credential_revocation(self, record: Mapping[str, object]) -> dict[str, object]:
        """入队凭据撤销任务到 outbox。

        Args:
            record: 包含 grant_id/owner_plugin_id/project_id/workspace_id/
                grant_kind/oauth_application_id/expires_at/reason/
                idempotency_key/available_at 的记录。

        Returns:
            创建的 outbox 记录。
        """
        values = dict(record)
        required = {
            "grant_id", "owner_plugin_id", "project_id", "workspace_id",
            "grant_kind", "oauth_application_id", "expires_at", "reason",
            "idempotency_key", "available_at",
        }
        if set(values) != required:
            raise ValueError("credential revocation outbox fields are invalid")
        key = str(values.pop("idempotency_key"))
        values.setdefault("state", "pending")
        values.setdefault("attempts", 0)
        values.setdefault("last_error", "")
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaCredentialRevocationOutbox", transaction)
            existing = _first(repository, filters=(DataFilter("idempotency_key", "eq", key),))
            if existing is not None:
                return existing
            created = repository.create(CreateRecord(values), idempotency_key=key)
        return _record(created)

    def claim_credential_revocation(self, now: datetime) -> dict[str, object] | None:
        """认领一条凭据撤销 Outbox 任务。"""
        return self._claim_outbox('GiteaCredentialRevocationOutbox', now)

    def complete_credential_revocation(self, outbox_id: object, completed_at: datetime) -> None:
        """标记凭据撤销任务完成。

        Args:
            outbox_id: outbox 记录 ID。
            completed_at: 完成时间。
        """
        with self.__data.transaction() as transaction:
            outbox = self._repository("GiteaCredentialRevocationOutbox", transaction)
            row = outbox.get(key=_record_key(outbox_id))
            if row is None:
                raise LookupError("credential revocation outbox is unavailable")
            item = _record(row)
            outbox.update(
                _record_key(item["id"]),
                UpdateRecord({"state": "completed", "completed_at": completed_at, "last_error": ""}),
                expected_version=int(item["version"]),
            )

    def fail_credential_revocation(
        self,
        outbox_id: object,
        error_code: str,
        available_at: datetime,
    ) -> None:
        """标记凭据撤销任务失败并调度重试。

        Args:
            outbox_id: outbox 记录 ID。
            error_code: 错误码。
            available_at: 下次可重试时间。
        """
        if error_code not in {"upstream_error", "invalid_payload"}:
            raise ValueError("credential revocation error code is invalid")
        with self.__data.transaction() as transaction:
            outbox = self._repository("GiteaCredentialRevocationOutbox", transaction)
            row = outbox.get(key=_record_key(outbox_id))
            if row is None:
                raise LookupError("credential revocation outbox is unavailable")
            item = _record(row)
            outbox.update(
                _record_key(item["id"]),
                UpdateRecord({
                    "state": "pending",
                    "last_error": str(error_code),
                    "available_at": available_at,
                }),
                expected_version=int(item["version"]),
            )

    def save_deploy_key_binding(self, record: Mapping[str, object]) -> dict[str, object]:
        """创建或更新 deploy key binding。

        Args:
            record: deploy key binding 记录。

        Returns:
            保存的记录。
        """
        idempotency_key = str(record.get("idempotency_key") or "")
        values = _without_technical_fields(record)
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaDeployKeyBinding", transaction)
            existing = _first(repository, filters=(
                DataFilter("owner_plugin_id", "eq", str(values["owner_plugin_id"])),
                DataFilter("code_repository_id", "eq", str(values["code_repository_id"])),
                DataFilter("consumer_resource_id", "eq", str(values["consumer_resource_id"])),
                DataFilter("purpose", "eq", str(values["purpose"])),
            ))
            if existing is None:
                created = repository.create(
                    CreateRecord(values),
                    idempotency_key=idempotency_key,
                )
                return _record(created)
            updated = repository.update(
                _record_key(existing["id"]),
                UpdateRecord(values),
                expected_version=int(existing["version"]),
            )
            return _record(updated)

    def get_deploy_key_binding(
        self,
        *,
        owner_plugin_id: str,
        code_repository_id: object,
        consumer_resource_id: object,
        purpose: str,
    ) -> dict[str, object] | None:
        """按完整消费者身份查询 deploy key binding。

        Args:
            owner_plugin_id: 调用插件 ID。
            code_repository_id: 代码仓库 UUID。
            consumer_resource_id: 消费资源 UUID。
            purpose: 凭据用途。

        Returns:
            binding 记录；不存在时返回 None。
        """
        return _first(self._repository("GiteaDeployKeyBinding"), filters=(
            DataFilter("owner_plugin_id", "eq", str(owner_plugin_id)),
            DataFilter("code_repository_id", "eq", str(code_repository_id)),
            DataFilter("consumer_resource_id", "eq", str(consumer_resource_id)),
            DataFilter("purpose", "eq", str(purpose)),
        ))

    def mark_deploy_key_revoked(
        self,
        *,
        owner_plugin_id: str,
        code_repository_id: object,
        consumer_resource_id: object,
        purpose: str,
        expected_key_id: int | None,
        now: datetime,
        expected_fingerprint: str = '',
        expected_title: str = '',
    ) -> None:
        """标记 deploy key binding 为已撤销。

        Args:
            owner_plugin_id: 调用插件 ID。
            code_repository_id: 代码仓库 UUID。
            consumer_resource_id: 消费资源 UUID。
            purpose: 凭据用途。
            expected_key_id: 期望的 Gitea key ID；恢复场景可为 None。
            now: 当前时间。
            expected_fingerprint: 恢复场景期望的密钥指纹。
            expected_title: 恢复场景期望的标题。
        """
        if expected_key_id is None and (not expected_fingerprint.startswith('SHA256:') or not expected_title):
            raise ValueError('recovered deploy key identity is invalid')
        if expected_key_id is not None and (type(expected_key_id) is not int or expected_key_id < 1):
            raise ValueError('expected deploy key ID is invalid')
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaDeployKeyBinding", transaction)
            existing = _first(repository, filters=(
                DataFilter("owner_plugin_id", "eq", str(owner_plugin_id)),
                DataFilter("code_repository_id", "eq", str(code_repository_id)),
                DataFilter("consumer_resource_id", "eq", str(consumer_resource_id)),
                DataFilter("purpose", "eq", str(purpose)),
            ))
            if existing is None:
                raise LookupError("deploy key binding is unavailable")
            if existing['key_id'] != expected_key_id:
                return
            if expected_key_id is None and (existing['key_fingerprint'], existing['title']) != (expected_fingerprint, expected_title):
                return
            repository.update(
                _record_key(existing["id"]),
                UpdateRecord({"state": "revoked"}),
                expected_version=int(existing["version"]),
            )

    def enqueue_deploy_key_operation(self, record: Mapping[str, object], *, membership_guard: MembershipAccessGuard | None = None) -> dict[str, object]:
        """入队 deploy key 创建/撤销操作。

        Args:
            record: deploy key outbox 记录。
            membership_guard: 成员访问守卫；仅撤销类操作可携带。

        Returns:
            创建的 outbox 记录。
        """
        values = dict(record)
        key = str(values.pop("idempotency_key"))
        values.setdefault("state", "pending")
        values.setdefault("attempts", 0)
        values.setdefault("last_error", "")
        operation = values.get('operation')
        if operation not in {'create', 'revoke', 'expire', 'revoke_matching'}:
            raise ValueError('deploy key operation is invalid')
        if operation == 'revoke_matching' and (values.get('key_id') is not None or type(values.get('public_key')) is not str or type(values.get('read_only')) is not bool):
            raise ValueError('deploy key recovery identity is invalid')
        if operation == 'expire' and (values.get('key_id') is not None or values.get('read_only') is not True or type(values.get('public_key')) is not str or not values['public_key']):
            raise ValueError('deploy key expiry identity is invalid')
        if operation == 'revoke' and (type(values.get('key_id')) is not int or values['key_id'] < 1):
            raise ValueError('deploy key revocation ID is invalid')
        if membership_guard is not None and (type(membership_guard) is not MembershipAccessGuard or operation not in {'revoke', 'revoke_matching'}):
            raise ValueError('membership guard is invalid for this key operation')
        with self.__data.transaction() as transaction:
            if membership_guard is not None:
                desired_repository = self._repository('GiteaDesiredMembership', transaction)
                desired = _first(desired_repository, filters=(DataFilter('project_id', 'eq', values['project_id']), DataFilter('user_id', 'eq', membership_guard.user_id)))
                roles = {'read', 'removed'} if membership_guard.action == 'revoke' else {'write', 'admin'}
                if membership_guard.action not in {'revoke', 'rotate'} or desired is None or desired['membership_version'] != membership_guard.membership_version or desired['desired_role'] not in roles:
                    raise StaleMembershipVersionError('membership changed before key revocation')
                desired_repository.update(_record_key(desired['id']), UpdateRecord({'state': desired['state']}), expected_version=desired['version'])
            repository = self._repository("GiteaDeployKeyOutbox", transaction)
            existing = _first(repository, filters=(DataFilter("idempotency_key", "eq", key),))
            if existing is not None:
                fields = ('owner_plugin_id', 'project_id', 'code_repository_id', 'consumer_resource_id', 'purpose',
                          'operation', 'gitea_repository_id', 'organization_name', 'repository_name', 'key_id', 'title', 'public_key', 'read_only')
                if any(existing.get(field) != values.get(field) for field in fields):
                    raise ValueError('deploy key outbox intent conflicts')
                return existing
            created = repository.create(CreateRecord(values), idempotency_key=key)
            if operation == 'revoke':
                bindings = self._repository('GiteaDeployKeyBinding', transaction)
                binding = _first(bindings, filters=(
                    DataFilter('owner_plugin_id', 'eq', values['owner_plugin_id']), DataFilter('code_repository_id', 'eq', values['code_repository_id']),
                    DataFilter('consumer_resource_id', 'eq', values['consumer_resource_id']), DataFilter('purpose', 'eq', values['purpose']),
                ))
                if binding is None or binding['project_id'] != values['project_id']:
                    raise PermissionError('deploy key revocation binding scope differs')
                if binding['key_id'] == values['key_id']:
                    bindings.update(_record_key(binding['id']), UpdateRecord({'state': 'revoking'}), expected_version=binding['version'])
        return _record(created)

    def claim_deploy_key_operation(self, now: datetime) -> dict[str, object] | None:
        """认领一条 deploy key Outbox 任务。"""
        return self._claim_outbox('GiteaDeployKeyOutbox', now)

    def get_deploy_key_expiry(self, *, owner_plugin_id: str, code_repository_id: str, consumer_resource_id: str, purpose: str):
        """读取最近一次 deploy key 过期检查任务。"""
        return _first(self._repository('GiteaDeployKeyOutbox'), filters=(
            DataFilter('owner_plugin_id', 'eq', owner_plugin_id),
            DataFilter('code_repository_id', 'eq', code_repository_id),
            DataFilter('consumer_resource_id', 'eq', consumer_resource_id),
            DataFilter('purpose', 'eq', purpose), DataFilter('operation', 'eq', 'expire'),
        ), ordering=(DataSort('created_at', 'desc'), DataSort('id', 'desc')))

    def get_deploy_key_recovery(self, *, owner_plugin_id: str, code_repository_id: str, consumer_resource_id: str, purpose: str, idempotency_key: str):
        """读取指定撤销意图的真实执行状态。"""
        return _first(self._repository('GiteaDeployKeyOutbox'), filters=(
            DataFilter('owner_plugin_id', 'eq', owner_plugin_id), DataFilter('code_repository_id', 'eq', code_repository_id),
            DataFilter('consumer_resource_id', 'eq', consumer_resource_id), DataFilter('purpose', 'eq', purpose),
            DataFilter('operation', 'eq', 'revoke_matching'), DataFilter('idempotency_key', 'eq', idempotency_key),
        ))

    def requeue_deploy_key_expiry_checks(self, now: datetime, *, limit: int = 20) -> int:
        """把久未复核的过期/恢复任务重新置为 pending，返回重新入队条数。"""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('deploy key expiry batch size is invalid')
        now = _utc_aware_datetime(now)
        with self.__data.transaction() as transaction:
            outbox = self._repository('GiteaDeployKeyOutbox', transaction)
            rows = outbox.list(DataQuery(
                filters=(
                    DataFilter('operation', 'in', ('expire', 'revoke_matching')),
                    DataFilter('state', 'eq', 'completed'),
                    DataFilter('updated_at', 'lte', now - timedelta(minutes=30)),
                    DataFilter('available_at', 'lte', now),
                ),
                ordering=(DataSort('updated_at'), DataSort('id')),
                page=1,
                page_size=limit,
            ))
            for row in rows.records:
                item = _record(row)
                outbox.update(
                    _record_key(item['id']),
                    UpdateRecord({'state': 'pending', 'available_at': now, 'completed_at': None}),
                    expected_version=int(item['version']),
                )
            return len(rows.records)

    def complete_deploy_key_operation(self, outbox_id: object, completed_at: datetime) -> None:
        """标记 deploy key 操作完成。

        Args:
            outbox_id: outbox 记录 ID。
            completed_at: 完成时间。
        """
        with self.__data.transaction() as transaction:
            outbox = self._repository("GiteaDeployKeyOutbox", transaction)
            row = outbox.get(key=_record_key(outbox_id))
            if row is None:
                raise LookupError("deploy key outbox is unavailable")
            item = _record(row)
            outbox.update(
                _record_key(item["id"]),
                UpdateRecord({"state": "completed", "completed_at": completed_at, "last_error": ""}),
                expected_version=int(item["version"]),
            )

    def fail_deploy_key_operation(
        self,
        outbox_id: object,
        error_code: str,
        available_at: datetime,
    ) -> None:
        """标记 deploy key 操作失败并调度重试。

        Args:
            outbox_id: outbox 记录 ID。
            error_code: 错误码。
            available_at: 下次可重试时间。
        """
        if error_code not in {"upstream_error", "invalid_payload"}:
            raise ValueError("deploy key error code is invalid")
        with self.__data.transaction() as transaction:
            outbox = self._repository("GiteaDeployKeyOutbox", transaction)
            row = outbox.get(key=_record_key(outbox_id))
            if row is None:
                raise LookupError("deploy key outbox is unavailable")
            item = _record(row)
            outbox.update(
                _record_key(item["id"]),
                UpdateRecord({
                    "state": "pending",
                    "last_error": str(error_code),
                    "available_at": available_at,
                }),
                expected_version=int(item["version"]),
            )

    def create_pat_grant(self, record: Mapping[str, object]) -> dict[str, object]:
        """创建 PAT grant 记录。

        Args:
            record: PAT grant 记录。

        Returns:
            创建的记录。
        """
        values = dict(record)
        token_hash = str(values["token_hash"])
        created = self._repository("GiteaPatGrant").create(
            CreateRecord(values),
            idempotency_key=f"pat-grant:{token_hash}",
        )
        return _record(created)

    def get_pat_grant(self, grant_id: object) -> dict[str, object] | None:
        """按 ID 查询 PAT grant。

        Args:
            grant_id: grant UUID。

        Returns:
            grant 记录；不存在时返回 None。
        """
        row = self._repository("GiteaPatGrant").get(key=_record_key(grant_id))
        return _record(row) if row is not None else None

    def list_expired_pat_grants(self, *, now: datetime, limit: int = 100) -> tuple[dict[str, object], ...]:
        """批量读取已到期且未撤销的 PAT grant。"""
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError('expired PAT batch size is invalid')
        page = self._repository('GiteaPatGrant').list(DataQuery(
            filters=(DataFilter('state', 'eq', 'active'), DataFilter('revoked_at', 'is_null', True), DataFilter('expires_at', 'lte', _utc_aware_datetime(now))),
            ordering=(DataSort('id'),), page_size=limit,
        ))
        return tuple(_record(row) for row in page.records)

    def mark_pat_grant_revoked(self, grant_id: object, **changes: object) -> dict[str, object]:
        """标记 PAT grant 已撤销。

        Args:
            grant_id: grant UUID。
            changes: revoked_at/residual_until/revoke_reason。

        Returns:
            更新后的记录。
        """
        allowed = {"revoked_at", "residual_until", "revoke_reason"}
        if not changes or set(changes) - allowed:
            raise ValueError("PAT grant changes are invalid")
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaPatGrant", transaction)
            row = repository.get(key=_record_key(grant_id))
            if row is None:
                raise LookupError("PAT grant is unavailable")
            current = _record(row)
            updated = repository.update(
                _record_key(current["id"]),
                UpdateRecord(dict(changes)),
                expected_version=int(current["version"]),
            )
        return _record(updated)

    def enqueue_pat_revocation(self, record: Mapping[str, object]) -> dict[str, object]:
        """入队 PAT 撤销任务。

        Args:
            record: PAT revocation outbox 记录。

        Returns:
            创建的 outbox 记录。
        """
        values = dict(record)
        key = str(values.pop("idempotency_key"))
        values.setdefault("state", "pending")
        values.setdefault("attempts", 0)
        values.setdefault("last_error", "")
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaPatRevocationOutbox", transaction)
            existing = _first(repository, filters=(DataFilter("idempotency_key", "eq", key),))
            if existing is not None:
                return existing
            created = repository.create(CreateRecord(values), idempotency_key=key)
        return _record(created)

    def claim_pat_revocation(self, now: datetime) -> dict[str, object] | None:
        """认领一条 PAT 撤销 Outbox 任务。"""
        return self._claim_outbox('GiteaPatRevocationOutbox', now)

    def complete_pat_revocation(self, outbox_id: object, completed_at: datetime) -> None:
        """标记 PAT 撤销任务完成。

        Args:
            outbox_id: outbox 记录 ID。
            completed_at: 完成时间。
        """
        with self.__data.transaction() as transaction:
            outbox = self._repository("GiteaPatRevocationOutbox", transaction)
            row = outbox.get(key=_record_key(outbox_id))
            if row is None:
                raise LookupError("PAT revocation outbox is unavailable")
            item = _record(row)
            outbox.update(
                _record_key(item["id"]),
                UpdateRecord({"state": "completed", "completed_at": completed_at, "last_error": ""}),
                expected_version=int(item["version"]),
            )

    def fail_pat_revocation(
        self,
        outbox_id: object,
        error_code: str,
        available_at: datetime,
    ) -> None:
        """标记 PAT 撤销任务失败并调度重试。

        Args:
            outbox_id: outbox 记录 ID。
            error_code: 错误码。
            available_at: 下次可重试时间。
        """
        if error_code not in {"upstream_error", "invalid_payload"}:
            raise ValueError("PAT revocation error code is invalid")
        with self.__data.transaction() as transaction:
            outbox = self._repository("GiteaPatRevocationOutbox", transaction)
            row = outbox.get(key=_record_key(outbox_id))
            if row is None:
                raise LookupError("PAT revocation outbox is unavailable")
            item = _record(row)
            outbox.update(
                _record_key(item["id"]),
                UpdateRecord({
                    "state": "pending",
                    "last_error": str(error_code),
                    "available_at": available_at,
                }),
                expected_version=int(item["version"]),
            )

    def create_oauth_authorization_state(self, record: Mapping[str, object]) -> dict[str, object]:
        """创建或替换 OAuth 授权状态，并返回被替换的 Secret 引用列表。"""
        values = dict(record)
        if values.get("consumed_at") is not None:
            raise ValueError("OAuth authorization state fields are invalid")
        user_id = int(values["user_id"])
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaOAuthAuthorizationState", transaction)
            existing = _first(repository, filters=(DataFilter("user_id", "eq", user_id),))
            if existing is None:
                created = repository.create(
                    CreateRecord(values),
                    idempotency_key=f"oauth-authorization:{values['state_hash']}",
                )
                return {"state": _record(created), "superseded_secret_refs": []}
            old_ref = str(existing.get("code_verifier_secret_ref") or "")
            updated = repository.update(
                _record_key(existing["id"]),
                UpdateRecord(values),
                expected_version=int(existing["version"]),
            )
        return {
            "state": _record(updated),
            "superseded_secret_refs": [old_ref] if old_ref else [],
        }

    def consume_oauth_authorization_state(self, state_hash: str, *, now: datetime) -> dict[str, object] | None:
        """消费未过期且未使用的 OAuth 授权状态；不满足条件时返回 None。"""
        if not re.fullmatch(r"[0-9a-f]{64}", str(state_hash or "")):
            raise PermissionError("OAuth authorization state is invalid")
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaOAuthAuthorizationState", transaction)
            state = _first(repository, filters=(
                DataFilter("state_hash", "eq", str(state_hash)),
                DataFilter("consumed_at", "is_null", True),
                DataFilter("expires_at", "gt", now),
            ))
            if state is None:
                return None
            consumed = repository.update(
                _record_key(state["id"]),
                UpdateRecord({"consumed_at": now}),
                expected_version=int(state["version"]),
            )
        return _record(consumed)

    def list_oauth_authorization_states_for_cleanup(
        self,
        *,
        now: datetime,
        limit: int = 1000,
    ) -> tuple[dict[str, str], ...]:
        """选取待清理的 OAuth 授权状态（过期优先、已消费次之），返回 ID 与 Secret 引用。"""
        if isinstance(limit, bool) or not 1 <= int(limit) <= 5000:
            raise ValueError("OAuth state cleanup limit is invalid")
        repository = self._repository("GiteaOAuthAuthorizationState")
        remaining = int(limit)
        selected: list[dict[str, object]] = []
        expired_page_number = 1
        while remaining:
            expired_page = repository.list(DataQuery(
                filters=(DataFilter("expires_at", "lte", now),),
                ordering=(DataSort("expires_at"),),
                page=expired_page_number,
                page_size=500,
            ))
            for item in expired_page.records:
                selected.append(_record(item))
                remaining -= 1
                if not remaining:
                    break
            if len(expired_page.records) < expired_page.page_size:
                break
            expired_page_number += 1
        seen_ids = {str(item["id"]) for item in selected}
        page_number = 1
        while remaining:
            consumed_page = repository.list(DataQuery(
                filters=(DataFilter("consumed_at", "is_null", False),),
                ordering=(DataSort("consumed_at"),),
                page=page_number,
                page_size=500,
            ))
            if not consumed_page.records:
                break
            for item in consumed_page.records:
                row = _record(item)
                if str(row["id"]) in seen_ids:
                    continue
                selected.append(row)
                seen_ids.add(str(row["id"]))
                remaining -= 1
                if not remaining:
                    break
            if len(consumed_page.records) < consumed_page.page_size:
                break
            page_number += 1
        return tuple({
            "id": str(row["id"]),
            "secret_ref": str(row.get("code_verifier_secret_ref") or ""),
        } for row in selected)

    def delete_oauth_authorization_state(self, state_id: object, *, secret_ref: str) -> bool:
        """按 ID 删除 OAuth 授权状态；SecretRef 不一致时报错，不存在返回 False。"""
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaOAuthAuthorizationState", transaction)
            row = repository.get(key=_record_key(state_id))
            if row is None:
                return False
            current = _record(row)
            if str(current.get("code_verifier_secret_ref") or "") != str(secret_ref or ""):
                raise ValueError("OAuth authorization state SecretRef differs")
            repository.delete(
                _record_key(current["id"]),
                expected_version=int(current["version"]),
            )
        return True

    def get_oauth_user_grant(self, user_id: int) -> dict[str, object] | None:
        """按用户 ID 查询 OAuth 用户授权记录。"""
        return _first(
            self._repository("GiteaOAuthUserGrant"),
            filters=(DataFilter("user_id", "eq", int(user_id)),),
        )

    def replace_oauth_user_grant(self, record: Mapping[str, object]) -> dict[str, object]:
        """整体替换 OAuth 用户授权，并返回旧的 refresh Secret 引用。"""
        values = dict(record)
        required = {"user_id", "scope", "refresh_secret_ref", "state", "expires_at"}
        if set(values) != required:
            raise ValueError("OAuth user grant fields are invalid")
        user_id = int(values["user_id"])
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaOAuthUserGrant", transaction)
            existing = _first(repository, filters=(DataFilter("user_id", "eq", user_id),))
            if existing is None:
                created = repository.create(
                    CreateRecord(values),
                    idempotency_key=f"oauth-user-grant:{user_id}:1",
                )
                return {"grant": _record(created), "old_refresh_secret_ref": ""}
            old_ref = str(existing.get("refresh_secret_ref") or "")
            updated = repository.update(
                _record_key(existing["id"]),
                UpdateRecord({
                    "scope": str(values["scope"]),
                    "refresh_secret_ref": str(values["refresh_secret_ref"]),
                    "state": str(values["state"]),
                    "expires_at": values["expires_at"],
                }),
                expected_version=int(existing["version"]),
            )
        return {"grant": _record(updated), "old_refresh_secret_ref": old_ref}

    def rotate_oauth_user_grant(
        self,
        user_id: int,
        *,
        expected_version: int,
        changes: Mapping[str, object],
    ) -> dict[str, object]:
        """按乐观版本号轮换 OAuth 用户授权的 refresh Secret 与过期时间。"""
        values = dict(changes)
        required = {"refresh_secret_ref", "version", "expires_at"}
        if set(values) != required or int(values["version"]) != int(expected_version) + 1:
            raise ValueError("OAuth grant rotation changes are invalid")
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaOAuthUserGrant", transaction)
            existing = _first(
                repository,
                filters=(DataFilter("user_id", "eq", int(user_id)),),
            )
            if existing is None or int(existing["version"]) != int(expected_version):
                raise StaleOAuthGrantVersionError("OAuth grant version is stale")
            updated = repository.update(
                _record_key(existing["id"]),
                UpdateRecord({
                    "refresh_secret_ref": str(values["refresh_secret_ref"]),
                    "expires_at": values["expires_at"],
                }),
                expected_version=int(expected_version),
            )
        return _record(updated)

    def create_credential_grant(self, record: Mapping[str, object]) -> dict[str, object]:
        """创建凭据授权记录；字段集合必须与治理契约完全一致。"""
        values = dict(record)
        required = {
            "owner_plugin_id", "workspace_id", "project_id", "user_id",
            "repository_ids_json", "grant_kind", "scope", "token_hash",
            "token_hash_prefix", "refresh_secret_ref", "oauth_application_id",
            "fencing_epoch", "expires_at", "residual_until", "revoked_at",
            "revoke_reason",
        }
        if set(values) != required:
            raise ValueError("credential grant fields are invalid")
        created = self._repository("GiteaCredentialGrant").create(
            CreateRecord(values),
            idempotency_key=f"credential-issue:{uuid.uuid4().hex}",
        )
        return _record(created)

    def get_credential_grant(self, grant_id: object) -> dict[str, object] | None:
        """按 ID 查询凭据授权记录。"""
        row = self._repository("GiteaCredentialGrant").get(key=_record_key(grant_id))
        return _record(row) if row is not None else None

    def list_active_credential_grants(
        self,
        *,
        project_id: object,
        limit: int = 2000,
    ) -> tuple[dict[str, object], ...]:
        """分页读取项目未撤销的凭据授权；超出治理上限或分页异常时报错。"""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 2000:
            raise ValueError("credential grant limit is invalid")
        repository = self._repository("GiteaCredentialGrant")
        records: list[dict[str, object]] = []
        page_number = 1
        total: int | None = None
        while len(records) < limit:
            page = repository.list(DataQuery(
                filters=(
                    DataFilter("project_id", "eq", str(project_id)),
                    DataFilter("revoked_at", "is_null", True),
                ),
                ordering=(DataSort("created_at"), DataSort("id")),
                page=page_number,
                page_size=min(500, limit - len(records)),
            ))
            if total is None:
                total = int(page.total)
                if total > limit:
                    raise ValueError(
                        "active credential grant set exceeds the governance bound"
                    )
            elif int(page.total) != total:
                raise ValueError("active credential grant set changed during pagination")
            records.extend(_record(item) for item in page.records)
            if len(records) >= total:
                break
            if not page.records:
                raise ValueError("active credential grant pagination did not advance")
            page_number += 1
        if total is None or len(records) != total:
            raise ValueError("active credential grant pagination is incomplete")
        return tuple(records)

    def mark_grant_revoked(self, grant_id: object, **changes: object) -> dict[str, object]:
        """标记凭据授权已撤销（仅允许撤销相关字段）。"""
        allowed = {"revoked_at", "residual_until", "revoke_reason"}
        if not changes or set(changes) - allowed:
            raise ValueError("credential grant changes are invalid")
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaCredentialGrant", transaction)
            row = repository.get(key=_record_key(grant_id))
            if row is None:
                raise LookupError("credential grant is unavailable")
            current = _record(row)
            updated = repository.update(
                _record_key(current["id"]),
                UpdateRecord(dict(changes)),
                expected_version=int(current["version"]),
            )
        return _record(updated)

    def issue_sso_ticket_nonce(self, record: Mapping[str, object]) -> dict[str, object]:
        """签发 SSO ticket nonce；签发时间不晚于撤销水位时拒绝。"""
        values = dict(record)
        required = {
            "nonce_hash", "user_id", "gitea_username", "audience",
            "issued_at", "expires_at",
        }
        if set(values) != required:
            raise ValueError("SSO ticket nonce fields are invalid")
        nonce_hash = str(values["nonce_hash"])
        issued_at = _utc_aware_from_epoch(int(values["issued_at"]))
        values["issued_at"] = issued_at
        values["expires_at"] = _utc_aware_from_epoch(int(values["expires_at"]))
        with self.__data.transaction() as transaction:
            watermark_repository = self._repository(
                "GiteaSsoRevocationWatermark", transaction
            )
            watermark = self._ensure_sso_watermark(
                watermark_repository,
                user_id=int(values["user_id"]),
            )
            revoked_after = watermark.get("revoked_after")
            if (
                revoked_after is not None
                and issued_at <= _utc_aware_datetime(revoked_after)
            ):
                raise PermissionError("SSO session was revoked")
            watermark_repository.update(
                _record_key(watermark["id"]),
                UpdateRecord({"last_serialized_at": issued_at}),
                expected_version=int(watermark["version"]),
            )
            created = self._repository("GiteaSsoTicketNonce", transaction).create(
                CreateRecord(values),
                idempotency_key=f"sso-ticket-nonce:{nonce_hash}",
            )
        return _record(created)

    def exchange_sso_ticket(
        self,
        *,
        nonce_hash: str,
        user_id: int,
        audience: str,
        ticket_issued_at: int,
        now: int,
        assertion: Mapping[str, object],
    ) -> dict[str, object] | None:
        """用 ticket nonce 兑换 SSO assertion；被撤销、过期或不匹配时返回 None。"""
        current = _utc_aware_from_epoch(now)
        issued_at = _utc_aware_from_epoch(ticket_issued_at)
        assertion_values = dict(assertion)
        required = {
            "assertion_hash", "user_id", "gitea_username", "email",
            "signing_key_fingerprint", "expires_at",
        }
        if set(assertion_values) != required or int(assertion_values["user_id"]) != int(user_id):
            raise ValueError("SSO assertion fields are invalid")
        assertion_values["expires_at"] = _utc_aware_from_epoch(
            int(assertion_values["expires_at"])
        )
        with self.__data.transaction() as transaction:
            watermark_repository = self._repository(
                "GiteaSsoRevocationWatermark", transaction
            )
            watermark = self._ensure_sso_watermark(
                watermark_repository,
                user_id=int(user_id),
            )
            revoked_after = watermark.get("revoked_after")
            if (
                revoked_after is not None
                and issued_at <= _utc_aware_datetime(revoked_after)
            ):
                return None
            watermark_repository.update(
                _record_key(watermark["id"]),
                UpdateRecord({"last_serialized_at": current}),
                expected_version=int(watermark["version"]),
            )
            repository = self._repository("GiteaSsoTicketNonce", transaction)
            nonce = _first(repository, filters=(
                DataFilter("nonce_hash", "eq", str(nonce_hash)),
                DataFilter("user_id", "eq", int(user_id)),
                DataFilter("audience", "eq", str(audience)),
                DataFilter("consumed_at", "is_null", True),
                DataFilter("expires_at", "gt", current),
            ))
            if nonce is None:
                return None
            consumed = repository.update(
                _record_key(nonce["id"]),
                UpdateRecord({"consumed_at": current}),
                expected_version=int(nonce["version"]),
            )
            assertion_hash = str(assertion_values["assertion_hash"])
            created = self._repository("GiteaSsoAssertion", transaction).create(
                CreateRecord(assertion_values),
                idempotency_key=f"sso-assertion:{assertion_hash}",
            )
        return {
            "nonce": _record(consumed),
            "assertion": _record(created),
        }

    def get_sso_assertion(self, *, assertion_hash: str, now: int) -> dict[str, object] | None:
        """按哈希读取未撤销且未过期的 SSO assertion。"""
        return _first(
            self._repository("GiteaSsoAssertion"),
            filters=(
                DataFilter("assertion_hash", "eq", str(assertion_hash)),
                DataFilter("revoked_at", "is_null", True),
                DataFilter("expires_at", "gt", _utc_aware_from_epoch(now)),
            ),
        )

    def apply_sso_revocation(
        self,
        *,
        user_id: int,
        event_id: str,
        reason: str,
        occurred_at: datetime,
    ) -> int:
        """应用 SSO 撤销事件：推进撤销水位并批量撤销 assertion，返回撤销数。"""
        revoked_at = _utc_aware_datetime(occurred_at)
        count = 0
        with self.__data.transaction() as transaction:
            watermark_repository = self._repository(
                "GiteaSsoRevocationWatermark", transaction
            )
            watermark = self._ensure_sso_watermark(
                watermark_repository,
                user_id=int(user_id),
            )
            if watermark.get("last_event_id") == str(event_id):
                return 0
            current_watermark = watermark.get("revoked_after")
            if (
                current_watermark is not None
                and _utc_aware_datetime(current_watermark) >= revoked_at
            ):
                return 0
            watermark_repository.update(
                _record_key(watermark["id"]),
                UpdateRecord({
                    "revoked_after": revoked_at,
                    "last_event_id": str(event_id),
                    "last_reason": str(reason),
                    "last_serialized_at": revoked_at,
                }),
                expected_version=int(watermark["version"]),
            )
            repository = self._repository("GiteaSsoAssertion", transaction)
            while True:
                page = repository.list(DataQuery(
                    filters=(
                        DataFilter("user_id", "eq", int(user_id)),
                        DataFilter("revoked_at", "is_null", True),
                    ),
                    ordering=(DataSort("id"),),
                    page_size=500,
                ))
                if not page.records:
                    break
                for record in page.records:
                    current = _record(record)
                    repository.update(
                        _record_key(current["id"]),
                        UpdateRecord({"revoked_at": revoked_at}),
                        expected_version=int(current["version"]),
                    )
                    count += 1
        return count

    @staticmethod
    def _ensure_sso_watermark(repository, *, user_id: int) -> dict[str, object]:
        """按用户幂等确保 SSO 撤销水位记录存在。"""
        created = repository.create(
            CreateRecord({"user_id": int(user_id)}),
            idempotency_key=f"sso-revocation-watermark:{int(user_id)}",
        )
        return _record(created)

    def cleanup_sso(self, *, now: int, limit: int = 1000) -> dict[str, int]:
        """清理过期的 SSO ticket nonce 与 assertion，返回各自删除数。"""
        if isinstance(limit, bool) or not 1 <= int(limit) <= 5000:
            raise ValueError("SSO cleanup limit is invalid")
        current = _utc_aware_from_epoch(now)
        remaining = int(limit)

        def delete_expired(repository) -> int:
            """分页删除指定仓储中已过期的记录，返回删除数。"""
            nonlocal remaining
            count = 0
            while remaining:
                page_size = min(500, remaining)
                page = repository.list(DataQuery(
                    filters=(DataFilter("expires_at", "lte", current),),
                    ordering=(DataSort("expires_at"), DataSort("id")),
                    page_size=page_size,
                ))
                if not page.records:
                    break
                for record in page.records:
                    row = _record(record)
                    repository.delete(
                        _record_key(row["id"]),
                        expected_version=int(row["version"]),
                    )
                    count += 1
                    remaining -= 1
                if len(page.records) < page_size:
                    break
            return count

        with self.__data.transaction() as transaction:
            tickets = delete_expired(self._repository("GiteaSsoTicketNonce", transaction))
            assertions = delete_expired(self._repository("GiteaSsoAssertion", transaction))
        return {"tickets": tickets, "assertions": assertions}
    def provider_ready(self) -> bool:
        """判断 Provider 引导是否已完成。"""
        page = self._repository("GiteaProviderBootstrap").list(DataQuery(
            filters=(DataFilter("state", "eq", "completed"),),
            page_size=1,
        ))
        return bool(page.records)

    def latest_bootstrap_operation(self) -> dict[str, object] | None:
        """读取最近一次 Provider 引导操作记录。"""
        return _first(
            self._repository("GiteaProviderBootstrap"),
            filters=(),
            ordering=(DataSort("created_at", "desc"), DataSort("id", "desc")),
        )

    def get_bootstrap_operation(self, operation_id: object) -> dict[str, object] | None:
        """按 ID 查询 Provider 引导操作记录。"""
        row = self._repository("GiteaProviderBootstrap").get(key=_record_key(operation_id))
        return _record(row) if row is not None else None

    def get_bootstrap_operation_by_idempotency(
        self,
        idempotency_key: str,
    ) -> dict[str, object] | None:
        """按幂等键查询 Provider 引导操作记录。"""
        return _first(
            self._repository("GiteaProviderBootstrap"),
            filters=(DataFilter("idempotency_key", "eq", str(idempotency_key)),),
        )

    def create_bootstrap_operation(
        self,
        record: Mapping[str, object],
    ) -> tuple[dict[str, object], bool]:
        """创建 Provider 引导操作；同幂等键重放时校验意图后返回既有记录。"""
        values = dict(record)
        required = {
            "idempotency_key", "requested_by_user_id", "bootstrap_username",
            "bootstrap_password_secret_ref", "bootstrap_token_name", "service_username",
            "service_token_name",
        }
        if set(values) != required and set(values) != required | {"id"}:
            raise ValueError("bootstrap operation fields are invalid")
        values.pop("id", None)
        idempotency_key = str(values.pop("idempotency_key"))
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaProviderBootstrap", transaction)
            existing = _first(
                repository,
                filters=(DataFilter("provider_key", "eq", "default"),),
            )
            if existing is not None:
                if str(existing["idempotency_key"]) != idempotency_key:
                    raise ValueError("provider bootstrap is already active")
                expected = (int(values["requested_by_user_id"]), str(values["bootstrap_username"]))
                actual = (int(existing["requested_by_user_id"]), str(existing["bootstrap_username"]))
                if actual != expected:
                    raise ValueError("bootstrap idempotency key conflict")
                return existing, False
            created = repository.create(
                CreateRecord({
                    "provider_key": "default",
                    "requested_by_user_id": int(values["requested_by_user_id"]),
                    "bootstrap_username": str(values["bootstrap_username"]),
                    "bootstrap_password_secret_ref": str(values["bootstrap_password_secret_ref"]),
                    "bootstrap_token_id": None,
                    "bootstrap_token_name": str(values["bootstrap_token_name"]),
                    "service_username": str(values["service_username"]),
                    "service_password_secret_ref": "",
                    "service_token_secret_ref": "",
                    "service_token_id": None,
                    "service_token_name": str(values["service_token_name"]),
                    "state": "queued",
                    "attempts": 0,
                    "error_code": "",
                    "completed_at": None,
                }),
                idempotency_key=idempotency_key,
            )
        return _record(created), True

    def claim_bootstrap_operation(
        self,
        operation_id: object,
        *,
        now: datetime,
    ) -> dict[str, object] | None:
        """认领引导操作执行权；已完成直接返回，运行中且未失联返回 None。"""
        current = _utc_aware_datetime(now)
        stale_before = current.replace(microsecond=0) - timedelta(minutes=5)
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaProviderBootstrap", transaction)
            row = repository.get(key=_record_key(operation_id))
            if row is None:
                raise LookupError("bootstrap operation does not exist")
            operation = _record(row)
            if operation["state"] == "completed":
                return operation
            if operation["state"] == "running" and _utc_aware_datetime(operation["updated_at"]) > stale_before:
                return None
            claimed = repository.update(
                _record_key(operation["id"]),
                UpdateRecord({
                    "state": "running",
                    "attempts": int(operation["attempts"]) + 1,
                    "error_code": "",
                }),
                expected_version=int(operation["version"]),
            )
        return _record(claimed)

    def update_bootstrap_operation(
        self,
        operation_id: object,
        **changes: object,
    ) -> dict[str, object]:
        """按白名单字段更新引导操作记录；状态取值受限。"""
        allowed = {
            "state", "bootstrap_password_secret_ref", "bootstrap_token_id",
            "service_password_secret_ref", "service_token_secret_ref", "service_token_id",
            "error_code", "completed_at",
        }
        if not changes or set(changes) - allowed:
            raise ValueError("bootstrap operation changes are invalid")
        if "state" in changes and changes["state"] not in {
            "queued", "running", "failed", "cleanup_pending", "completed",
        }:
            raise ValueError("bootstrap operation state is invalid")
        values = dict(changes)
        if values.get("completed_at") is not None:
            values["completed_at"] = _utc_aware_datetime(values["completed_at"])
        with self.__data.transaction() as transaction:
            repository = self._repository("GiteaProviderBootstrap", transaction)
            row = repository.get(key=_record_key(operation_id))
            if row is None:
                raise LookupError("bootstrap operation does not exist")
            current = _record(row)
            updated = repository.update(
                _record_key(current["id"]),
                UpdateRecord(values),
                expected_version=int(current["version"]),
            )
        return _record(updated)

    def list_bootstrap_operation_ids_for_reconcile(
        self,
        *,
        now: datetime,
        limit: int = 20,
    ) -> tuple[str, ...]:
        """选取需要对账的引导操作 ID（待处理、失联运行或待清理凭据）。"""
        if isinstance(limit, bool) or not 1 <= int(limit) <= 100:
            raise ValueError("bootstrap reconcile limit is invalid")
        repository = self._repository("GiteaProviderBootstrap")
        current = _utc_aware_datetime(now)
        remaining = int(limit)
        selected: list[str] = []

        def append_matching(filters: tuple[DataFilter, ...]) -> None:
            """按过滤条件追加待对账操作 ID，直到配额用尽。"""
            nonlocal remaining
            if not remaining:
                return
            page = repository.list(DataQuery(
                filters=filters,
                ordering=(DataSort("updated_at"), DataSort("id")),
                page_size=remaining,
            ))
            selected.extend(str(item.key.id) for item in page.records)
            remaining -= len(page.records)

        append_matching((DataFilter("state", "in", ("queued", "failed", "cleanup_pending")),))
        append_matching((
            DataFilter("state", "eq", "running"),
            DataFilter("updated_at", "lte", current - timedelta(minutes=5)),
        ))
        append_matching((
            DataFilter("state", "eq", "completed"),
            DataFilter("service_token_secret_ref", "ne", ""),
        ))
        return tuple(selected)


__all__ = (
    "DeliveryConflictError",
    "ScmDataRepository",
    "StaleMembershipVersionError",
    "StaleOAuthGrantVersionError",
)
