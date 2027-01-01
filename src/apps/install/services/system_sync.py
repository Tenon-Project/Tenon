"""系统状态启动同步服务。

供 docker-entrypoint 与开发模式 runserver / ASGI 模块级引导在启动阶段调用，
以幂等增量方式把模块 manifest 与插件清单的最新声明同步到数据库，并补种
内置默认数据（内置认证适配器、Playbook 默认模板、默认 Docker Hub 仓库
账户）。

与已废除的 ``initial_data`` 管理命令的语义边界：

- 只做增量同步：``apply_default_roles=False``，绝不重建内置角色授权，
  避免管理员手工撤销的权限和停用的角色在每次启动时被静默回滚；
- 不创建管理员账户、不写 ``system.installed`` 标记；
- 首装语义（管理员、站点设置、安装标记）完全归属安装管线
  ``apps.install.api.initializer.execute_installation``。

并发约定：启动进程可能同时触发同步（ASGI 模块级引导覆盖 daphne 主进程、
每个 reload worker、独立 worker/scheduler 容器），因此本服务用 Redis 单实例
锁保证同一时刻只有一个进程真正执行；未拿到锁的进程视为「已有进程在同步」
直接跳过（不报错、不重试），因为同步内容完全幂等，下一次启动或首个进程的
执行结果即可覆盖本次跳过。Redis 不可用时退化为无锁执行，由 SQLite 写锁的
有界重试兜底。
"""

from __future__ import annotations

import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings
from django.core.cache import cache
from django.db import OperationalError

from src.apps.permission_manager.services import PermissionSeedService
from src.util.cache_keys import CACHE_KEY_SYSTEM_SYNC_LOCK, CACHE_TTL_SYSTEM_SYNC_LOCK
from src.util.logger import Log


# SQLite 多进程并发写时的有界重试参数：busy_timeout 已覆盖绝大多数短暂锁
# 冲突，这里只兜底 WAL 快照冲突等边角，避免无限期拖住启动流程。
_MAX_DB_RETRIES = 3
_RETRY_BACKOFF_SECONDS = 0.5

#: 已从 ``Config`` 实体退役、需要清理存量行的设置键。迁移目录不入库，
#: 数据清理迁移无法交付到既有部署，统一在此每次启动幂等清理。
RETIRED_SETTING_KEYS: frozenset[str] = frozenset({
    # 节点认证改为每节点独立 node_token 后不再有读取方的全局共享密钥。
    "base.server_token",
})


def _align_gateway_terminal_records_dir() -> None:
    """把共享终端记录目录交给容器内网关 UID，保证非 root 网关可写。"""
    if os.name != "posix" or os.geteuid() != 0:
        return
    data_dir = Path(getattr(settings, "DATA_DIR", Path(settings.BASE_DIR) / "data"))
    records_dir = data_dir / "terminal_session_record"
    if not records_dir.is_dir():
        return
    try:
        os.chown(records_dir, 65532, 65532)
        os.chmod(records_dir, 0o750)
    except OSError as exc:
        Log.warning(f"调整网关终端记录目录属主失败 path={records_dir}: {exc}")


@dataclass(frozen=True)
class SystemSyncResult:
    """一次系统状态同步的结果统计。"""

    plugin_manifests_synced: int
    builtin_adapters_enabled: int
    playbook_templates_created: int
    docker_hub_account_ensured: bool


@dataclass(frozen=True)
class SystemSyncOutcome:
    """一次同步调用的最终结局。

    ``result`` 为 ``None`` 表示本次未实际执行（锁被其他进程持有或 Redis
    不可用且同步被跳过）；调用方据此区分「已同步」与「他处正在同步」。
    """

    result: SystemSyncResult | None
    skipped_reason: str = ""


def _purge_retired_setting_rows() -> int:
    """删除已退役配置项遗留的设置行。

    历史布局下迁移目录可能被 gitignore（``**/migrations/0*``），因此
    ``RunPython`` 型数据清理迁移无法随代码交付到既有部署。退役配置项的
    存量行改为在此清理：与本函数其他步骤一样，每次启动执行且幂等。

    Returns:
        实际删除的设置行数。
    """
    from src.apps.setting.models import Settings

    if not RETIRED_SETTING_KEYS:
        return 0
    queryset = Settings.objects.filter(key__in=RETIRED_SETTING_KEYS)
    matched = queryset.count()
    if matched:
        queryset.delete()
        Log.info(f"已清理退役配置项遗留设置行 {matched} 条")
    return matched


def _run_sync_steps() -> SystemSyncResult:
    """执行同步的各幂等步骤（调用方负责持锁与重试）。

    Returns:
        汇总本次执行结果的 ``SystemSyncResult``。
    """
    from src.apps.plugin.core.manager import plugin_manager

    # 惰性导入插件 / playbook / 容器镜像模块，与既有管理命令保持一致，
    # 避免在 Django app 注册期连带加载无关运行时。
    from src.apps.package_proxy.models import SourceGroup
    from src.apps.package_proxy.services.bootstrap import bootstrap_public_group
    if not SourceGroup.objects.exists():
        bootstrap_public_group()
    started = time.perf_counter()
    registered_plugins = plugin_manager.sync_plugin_manifests()
    registered = time.perf_counter()

    _purge_retired_setting_rows()

    from src.apps.permission_manager.services.legacy_migration import migrate_legacy_permissions_to_lp
    migrate_legacy_permissions_to_lp(dry_run=False, drop_legacy=False)

    seed_service = PermissionSeedService()
    # 增量同步：只 upsert manifest 声明的权限码并补建缺失的内置组，绝不覆盖管理员手工调整。
    seed_service.sync_tables(apply_default_groups=False)
    from src.apps.core.authz.resource.migration import migrate_legacy_group_policies_to_resource_grants
    migrate_legacy_group_policies_to_resource_grants()

    seed_service.invalidate_all_permission_cache()
    permissions_ready = time.perf_counter()

    from src.apps.plugin.core.bootstrap import enable_builtin_auth_adapters
    adapters_enabled = enable_builtin_auth_adapters()

    from src.apps.group.playbook.services.seed_templates import seed_default_templates
    templates_created, _ = seed_default_templates()

    from src.apps.container_image.api.registry_account_manager import seed_default_docker_hub_account
    seed_default_docker_hub_account()

    from src.apps.core.business_logs.routing import ensure_default_routing
    ensure_default_routing()

    from src.apps.node_manager.pki.ca import ensure_active_ca, ensure_gateway_server_certificate
    from src.apps.node_manager.pki.revocation import sync_crl_to_redis
    ensure_active_ca()
    ensure_gateway_server_certificate()
    _align_gateway_terminal_records_dir()
    sync_crl_to_redis()

    Log.info(
        f"系统状态同步完成: 插件清单 {len(registered_plugins)} 个, "
        f"内置认证适配器新启用 {adapters_enabled} 个, Playbook 模板新建 {templates_created} 个，"
        f"清单登记 {registered - started:.3f}s，权限与配置 {permissions_ready - registered:.3f}s，"
        f"适配器与默认数据 {time.perf_counter() - permissions_ready:.3f}s"
    )
    return SystemSyncResult(
        plugin_manifests_synced=len(registered_plugins),
        builtin_adapters_enabled=adapters_enabled,
        playbook_templates_created=templates_created,
        docker_hub_account_ensured=True,
    )


def sync_system_state() -> SystemSyncResult:
    """执行一次幂等的系统状态同步，返回各步骤统计。

    调用方约定：Docker 入口脚本中失败即中断启动（fail-fast，由调用方
    ``set -e`` 收敛）；开发模式 runserver / ASGI 引导中由调用方捕获异常
    仅告警。本函数自身在锁被其他进程持有时返回全零统计而不抛错；其余步骤
    失败（含重试后仍失败）向上抛出。

    Returns:
        同步结果统计（跳过或重复执行时计数为 0）。
    """
    outcome = sync_system_state_with_outcome()
    return outcome.result or SystemSyncResult(
        plugin_manifests_synced=0,
        builtin_adapters_enabled=0,
        playbook_templates_created=0,
        docker_hub_account_ensured=False,
    )


def sync_system_state_with_outcome() -> SystemSyncOutcome:
    """执行同步并回报是否实际运行，供启动链路决定日志与告警级别。

    与 :func:`sync_system_state` 的差别仅在返回值：跳过时
    ``result`` 为 ``None`` 且 ``skipped_reason`` 说明原因，调用方不会把
    「他处正在同步」误读为「本次已同步 0 项」。

    Returns:
        包含结果或跳过原因的 ``SystemSyncOutcome``。
    """
    # 单实例锁：同一时刻只允许一个进程执行同步。未拿到锁说明已有进程在
    # 同步（daphne 主进程与各 worker / 容器同时启动的典型形态），直接跳过
    # 而非等待或报错——同步幂等，跳过不会丢状态。
    # 锁值用随机 token 而非时间戳：时间戳精度受平台限制可能碰撞，
    # 碰撞会让释放阶段误删他人持有的锁。
    lock_value = secrets.token_hex(16)
    try:
        acquired = cache.add(
            CACHE_KEY_SYSTEM_SYNC_LOCK,
            lock_value,
            timeout=CACHE_TTL_SYSTEM_SYNC_LOCK,
        )
    except Exception as exc:
        # 缓存不可用时不能因锁失败而阻断启动，退化为无锁执行（重试兜底）。
        Log.warning(f"系统状态同步锁获取失败，退化为无锁执行: {exc}")
        acquired = True

    if not acquired:
        Log.info("系统状态同步跳过: 其他进程正在同步")
        return SystemSyncOutcome(result=None, skipped_reason="locked")

    try:
        result = _sync_with_db_retry()
    finally:
        _release_lock(lock_value)
    return SystemSyncOutcome(result=result)


def _sync_with_db_retry() -> SystemSyncResult:
    """带 SQLite 写锁有界重试的同步执行。

    Returns:
        成功执行返回的 ``SystemSyncResult``。

    Raises:
        OperationalError: 达到 ``_MAX_DB_RETRIES`` 次重试后仍因数据库锁失败时抛出。
    """
    for attempt in range(1, _MAX_DB_RETRIES + 1):
        try:
            return _run_sync_steps()
        except OperationalError as exc:
            if attempt >= _MAX_DB_RETRIES:
                Log.error(f"系统状态同步在 {attempt} 次尝试后仍因数据库锁失败: {exc}")
                raise
            Log.warning(
                f"系统状态同步遭遇数据库锁冲突，第 {attempt}/{_MAX_DB_RETRIES} 次重试: {exc}"
            )
            time.sleep(_RETRY_BACKOFF_SECONDS * attempt)
    raise AssertionError("unreachable")  # pragma: no cover - 循环必然 return 或 raise


def _release_lock(lock_value: str) -> None:
    """释放同步锁（仅当仍由本进程持有时）。

    Args:
        lock_value: 获取锁时写入的随机令牌。
    """
    try:
        if cache.get(CACHE_KEY_SYSTEM_SYNC_LOCK) == lock_value:
            cache.delete(CACHE_KEY_SYSTEM_SYNC_LOCK)
    except Exception as exc:
        # 锁释放失败只影响 TTL 内的其他启动进程，最坏等待 TTL 过期，不阻断。
        Log.warning(f"系统状态同步锁释放失败: {exc}")
