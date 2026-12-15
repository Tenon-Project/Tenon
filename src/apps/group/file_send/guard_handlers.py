"""集群文件分发的 Guard 处理函数。"""
from __future__ import annotations

import posixpath
import uuid as _uuid
from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.contracts import (
    ExecuteContext,
    ExecuteResult,
    FileRef,
    FilesBlock,
    GuardKindSpec,
    Headline,
    ImpactBlock,
    ImpactFactor,
    InvalidationVerdict,
    PreviewBundle,
    Risk,
    ScopeRef,
    TargetsBlock,
    TerminalContext,
)


@dataclass(frozen=True)
class FileDeployPayload:
    """集群文件分发 payload。"""

    task_uuid: str
    group_id: int
    bundle_id: str
    node_uuids: tuple[str, ...]
    receive_directory: str


class FileDeployGuard:
    """集群文件分发受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按集群解析范围。"""
        group_id = payload.get("group_id")
        if group_id is None:
            return None
        return ScopeRef(kind="group", id=str(group_id))

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示待分发文件、目标节点与覆盖/批量影响。"""
        from src.apps.group.file_send.models import (
            DistributionTaskV2,
            FileBundle,
            FileBundleEntry,
        )
        from src.apps.group.manager.services.group_resolver import (
            resolve_group_preview_targets,
        )

        raw_gid = payload.get("group_id")
        try:
            gid = None if isinstance(raw_gid, bool) or raw_gid is None else int(raw_gid)
        except (TypeError, ValueError):
            gid = None
        if gid is not None and gid <= 0:
            gid = None

        receive_directory = str(payload.get("receive_directory") or "")
        task = None
        task_uuid = str(payload.get("task_uuid") or "")
        if gid is not None and task_uuid:
            try:
                parsed_task_uuid = _uuid.UUID(task_uuid)
                task = (
                    DistributionTaskV2.objects.select_related("bundle", "group")
                    .filter(uuid=parsed_task_uuid, group_id=gid)
                    .first()
                )
            except (TypeError, ValueError):
                task = None

        bundle = task.bundle if task is not None else None
        if bundle is None and gid is not None:
            bundle_id = str(payload.get("bundle_id") or "")
            try:
                if bundle_id:
                    bundle = (
                        FileBundle.objects.filter(
                            uuid=_uuid.UUID(bundle_id),
                            tasks__group_id=gid,
                        )
                        .distinct()
                        .first()
                    )
            except (TypeError, ValueError):
                bundle = None

        strategy: Mapping[str, object] = (
            task.strategy
            if task is not None and isinstance(task.strategy, Mapping)
            else {}
        )
        if "overwrite" in payload:
            overwrite = bool(payload.get("overwrite"))
        elif "overwrite" in strategy:
            overwrite = bool(strategy.get("overwrite"))
        else:
            overwrite = not bool(strategy.get("backup", True))
        reversible = bool(strategy.get("rollback_on_fail", False))

        file_refs: list[FileRef] = []
        file_count = 0
        bundle_name = ""
        if bundle is not None:
            bundle_name = str(bundle.name or "")
            entries = list(
                FileBundleEntry.objects.filter(bundle=bundle)
                .order_by("rel_path")[:100]
            )
            file_count = max(int(bundle.file_count or 0), len(entries))
            for entry in entries:
                dest_path = (
                    posixpath.join(receive_directory, entry.rel_path)
                    if receive_directory
                    else entry.rel_path
                )
                file_refs.append(
                    FileRef(
                        name=entry.rel_path,
                        size=max(0, int(entry.size or 0)),
                        dest_path=dest_path,
                        overwrite=overwrite,
                        sha256_short=str(entry.file_hash or "")[:12],
                    )
                )

        group_name, targets, node_total = resolve_group_preview_targets(
            payload.get("group_id"),
            payload.get("node_uuids"),
            limit=50,
        )

        factors: list[ImpactFactor] = []
        if overwrite:
            factors.append(
                ImpactFactor(
                    label_key="guard.impact.file_overwrite",
                    risk=risk,
                    detail="目标目录同名文件将被覆盖且未开启部署前备份",
                )
            )
        if node_total > 1:
            factors.append(
                ImpactFactor(
                    label_key="guard.impact.batch_deploy",
                    risk=risk,
                    detail=f"将向 {node_total} 台节点批量分发 {file_count} 个文件",
                )
            )
        if not factors:
            factors.append(
                ImpactFactor(
                    label_key="guard.impact.file_deploy",
                    risk=risk,
                    detail=f"将分发文件至目录 {receive_directory or '/'}",
                )
            )

        return PreviewBundle(
            version=2,
            headline=Headline(
                action="deploy",
                object_kind="file",
                count=file_count,
                object_label=bundle_name or group_name or None,
            ),
            blocks=(
                FilesBlock(items=tuple(file_refs)),
                TargetsBlock(kind="node", items=targets, total=node_total),
                ImpactBlock(reversible=reversible, factors=tuple(factors)),
            ),
        )

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"集群文件分发：{payload.get('receive_directory')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后恢复文件分发。"""
        from src.apps.group.file_send.models import DistributionTaskV2
        from src.apps.group.file_send.services.file_send_service_v2 import (
            FileSendServiceV2,
        )

        task_uuid = str(ctx.payload.get("task_uuid") or "")
        task = DistributionTaskV2.objects.filter(uuid=task_uuid).first()
        if task is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "task_not_found"})
        if task.status in {"completed", "partial", "failed"}:
            return ExecuteResult(ok=True, status="already_finished")
        claimed = DistributionTaskV2.objects.filter(
            uuid=task.uuid,
            status="waiting_guard",
        ).update(status="pending")
        if not claimed:
            return ExecuteResult(ok=False, status="not_waiting_guard", detail={"status": task.status})
        FileSendServiceV2.enqueue_dispatch(task_uuid, task.dispatch_generation)
        return ExecuteResult(ok=True, accepted=True, status="queued")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """任务已结束时失效。"""
        from src.apps.group.file_send.models import DistributionTaskV2

        task = DistributionTaskV2.objects.filter(
            uuid=str(payload.get("task_uuid") or ""),
        ).first()
        if task is None:
            return InvalidationVerdict(valid=False, reason="task_not_found")
        if task.status not in {"pending", "waiting_guard"}:
            return InvalidationVerdict(valid=False, reason=f"task_{task.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把等待中的分发任务收敛为失败。"""
        from django.utils import timezone

        from src.apps.group.file_send.models import DistributionTaskV2

        DistributionTaskV2.objects.filter(
            uuid=str(ctx.payload.get("task_uuid") or ""),
            status="waiting_guard",
        ).update(
            status="failed",
            completed_at=timezone.now(),
        )

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """文件分发不可修订。"""
        raise ValueError("集群文件分发不支持修订")

    def undo(self, ctx) -> None:
        """文件分发不支持撤销。"""
        raise ValueError("集群文件分发不支持撤销")


def build_file_deploy_kind() -> GuardKindSpec:
    """返回集群文件分发的受控操作类型声明。"""
    return GuardKindSpec(
        id="cluster.file.deploy",
        owner="file_send",
        label_key="guard.kinds.clusterFileDeploy",
        payload_schema=FileDeployPayload,
        base_risk=Risk.HIGH,
        scope_kind="group",
        assessors=(),
        grant_match_fields=("group_id", "bundle_id", "receive_directory"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=FileDeployGuard,
    )
