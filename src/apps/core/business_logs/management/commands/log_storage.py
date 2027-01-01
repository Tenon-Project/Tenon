"""管理命令：与系统设置页面共用迁移任务服务的 log_storage CLI。"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import uuid

from django.core.management.base import BaseCommand, CommandError

from src.apps.core.business_logs.migration_service import (
    LogMigrationService,
    MigrationError,
    MigrationSpec,
)
from src.apps.core.business_logs.routing import get_routing_snapshot


class Command(BaseCommand):
    """操作业务日志手动历史迁移任务（migrate/status/pause/resume/cancel/retry）。"""

    help = "管理业务日志历史迁移任务（与系统设置页面共享任务编号、进度与互斥锁）。"

    def add_arguments(self, parser) -> None:
        sub = parser.add_subparsers(dest="subcommand", required=True)

        p_mig = sub.add_parser("migrate", help="创建并可选启动手动迁移任务")
        p_mig.add_argument("--source", required=True, help="只读来源标识（如 legacy-output）")
        p_mig.add_argument("--source-kind", default="", help="来源类型（默认按 source 推断）")
        p_mig.add_argument("--dry-run", action="store_true", help="仅预检不写入")
        p_mig.add_argument("--request-id", default="", help="幂等请求 ID")
        p_mig.add_argument("--actor", default="cli:operator", help="可核验操作主体标识")
        p_mig.add_argument("--from", dest="time_from", default="", help="ISO8601 起始时间（含）")
        p_mig.add_argument("--to", dest="time_to", default="", help="ISO8601 结束时间（不含）")
        p_mig.add_argument("--kinds", nargs="*", default=[], help="限定日志类别")

        p_status = sub.add_parser("status", help="查询迁移任务状态与进度")
        p_status.add_argument("--job", required=True, help="迁移任务 UUID")

        for act in ("pause", "resume", "cancel", "retry"):
            p_act = sub.add_parser(act, help=f"执行迁移任务 {act}")
            p_act.add_argument("--job", required=True, help="迁移任务 UUID")
            p_act.add_argument("--version", type=int, required=True, help="期望并发版本号")
            p_act.add_argument("--actor", default="cli:operator", help="操作主体标识")

    def handle(self, *args, **options) -> None:
        service = LogMigrationService()
        cmd = options["subcommand"]
        try:
            if cmd == "migrate":
                source = str(options["source"])
                source_kind = str(options["source_kind"] or _infer_source_kind(source))
                routing = get_routing_snapshot(force_refresh=True)
                time_from = _parse_iso(options["time_from"]) if options["time_from"] else None
                time_to = _parse_iso(options["time_to"]) if options["time_to"] else None
                idem_key = str(options["request_id"] or f"cli-{uuid.uuid4()}")
                spec = MigrationSpec(
                    source_ref=source,
                    source_kind=source_kind,
                    expected_epoch=routing.epoch,
                    time_from=time_from,
                    time_to=time_to,
                    kinds=tuple(options["kinds"] or ()),
                    dry_run=bool(options["dry_run"]),
                )
                job, _ = service.create_migration(spec, requested_by=options["actor"], idempotency_key=idem_key)
                self.stdout.write(json.dumps(service.serialize_job(job), ensure_ascii=False))
            elif cmd == "status":
                job = service.get_job(options["job"])
                self.stdout.write(json.dumps(service.serialize_job(job), ensure_ascii=False))
            else:
                job = service.transition(
                    options["job"],
                    action=cmd,
                    expected_version=int(options["version"]),
                    actor=str(options["actor"]),
                )
                self.stdout.write(json.dumps(service.serialize_job(job), ensure_ascii=False))
        except MigrationError as exc:
            raise CommandError(f"{exc.code}: {exc}") from exc


def _infer_source_kind(source_ref: str) -> str:
    lowered = source_ref.lower()
    if "output" in lowered:
        return "legacy_output"
    if "audit" in lowered:
        return "legacy_audit"
    if "clickhouse" in lowered:
        return "clickhouse"
    if "victoria" in lowered:
        return "victorialogs"
    return "django"


def _parse_iso(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
