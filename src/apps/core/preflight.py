"""启动前外部环境检查（preflight）服务。

在 panel / worker / scheduler 进程启动前核验外部依赖
（数据库、Redis、TDengine、对象存储）的可用性，把"环境没装好"这类问题
拦在启动时刻，避免上线后出现「无法登录（Redis 断线，JWT 认证 fail-closed）、
无法上传/分发文件（对象存储断线）、无法记录遥测数据（TDengine 断线）」
等运行期故障：必需依赖不可用即拒绝启动并给出修复提示。

跳过：设置环境变量 ``SKIP_ENVIRONMENT_CHECK``（任意值，常见 ``=1``）即跳过，
与 ``SKIP_READY_DB_ACCESS`` 的读取语义一致（只判设置与否）。
``database`` 与 ``redis`` 恒为必需（JWT 认证 fail-closed / ORM 全停），
不可通过配置摘除；tdengine / s3 通过 settings.PREFLIGHT_REQUIRED_CHECKS
（环境变量 TENON_PREFLIGHT_REQUIRED_CHECKS，默认 database,redis）
加入必需集合，用于不提供对应外部服务的精简部署要硬性阻断的场景。

消息安全：报告与日志仅输出失败类别、掩码后的 host:port、异常类型与截断
后的异常文本；连接串中的密码、对象存储密钥等凭证永不落日志。
"""
from __future__ import annotations

import os
import queue
import threading
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

from django.conf import settings

from src.util.logger import Log

# 全部检查项；与 /healthz 的 database/cache/tdengine 口径对齐，外加对象存储 s3
# 与数据集 SFTP 上传所需的 sftpgo。
PREFLIGHT_KNOWN_CHECKS: tuple[str, ...] = ("database", "redis", "tdengine", "s3", "sftpgo")

# 恒必需项：Redis 不可用导致 JWT 黑名单与 nonce 防重放全部 fail-closed（无法登录），
# 数据库不可用导致 Django ORM 整体停摆，二者缺失时进程没有可用的运行含义。
PREFLIGHT_CRITICAL_CHECKS: frozenset[str] = frozenset(("database", "redis"))

# 跳过开关环境变量名：设置即跳过（值的语义不影响行为）。
SKIP_ENVIRONMENT_CHECK_VAR: str = "SKIP_ENVIRONMENT_CHECK"

# 单项探测看门狗上限（秒）。数据库探测透传驱动超时（服务端不可达时可能较长），
# 用统一上限兜底，避免某一项卡死整个启动阶段。
PROBE_WATCHDOG_SECONDS: float = 8.0

# 失败原因截断长度：驱动异常文本有时很长，只取首行摘要避免刷屏。
_DETAIL_MAX_LEN: int = 200

# 单项探测函数签名：返回 (是否通过, 摘要)。探测内部自行捕获异常，
# 保证单项失败不中断其余检查的汇总。
Prober = Callable[[], tuple[bool, str]]

# 每项依赖不可用时的修复提示（面向部署者的操作指引，不描述根因细节）。
_HINTS: dict[str, str] = {
    "database": "检查 DATABASE_URL / OCEANBASE_URL 与数据库服务是否已启动，修复后重试启动；SQLite 为本地文件，无需网络。",
    "redis": f"检查 REDIS_URL（默认 redis://localhost:6379）与 Redis 服务。登录鉴权、WebSocket、nonce 防重放与任务队列都依赖 Redis，断线将直接导致无法登录。确需受限环境启动时设置 {SKIP_ENVIRONMENT_CHECK_VAR}=1。",
    "tdengine": "检查 TDENGINE_URL（留空即主库模式，不启用时序库）与 TDengine 服务。断线主要影响监控图表、遥测存储与告警，不影响登录与命令执行。",
    "s3": "检查 S3_ENDPOINT（留空即本地文件系统模式；旧名 RUSTFS_ENDPOINT/MINIO_ENDPOINT 仍兼容）与 bucket（默认 file-distribution）。断线影响集群文件分发、节点制品下发与诊断产物上传，不影响登录与命令执行。",
    "sftpgo": "检查 SFTPGO_BINARY 或 PATH 中的 sftpgo（Linux 可开启 SFTPGO_AUTO_DOWNLOAD 自动下载固定版本）；LoongArch 无官方二进制时请配置 SFTPGO_MODE=external 并自行提供 SFTPGo。SFTP 不可用只影响数据集 SFTP 上传，不影响 Web/Git 上传。",
}


@dataclass(frozen=True)
class PreflightCheckResult:
    """单项依赖的探测结果。"""

    name: str
    required: bool
    passed: bool
    detail: str
    hint: str
    latency_ms: int


@dataclass(frozen=True)
class PreflightReport:
    """一次 preflight 的汇总报告。

    ``skipped=True`` 且 ``results`` 为空表示整体跳过
    （设置了 ``SKIP_ENVIRONMENT_CHECK``），此时视为通过。
    """

    results: tuple[PreflightCheckResult, ...]
    skipped: bool = False
    skip_reason: str = ""

    @property
    def blocking_failures(self) -> tuple[PreflightCheckResult, ...]:
        """阻止启动的失败项（必需且未通过）。"""
        return tuple(r for r in self.results if r.required and not r.passed)

    @property
    def optional_failures(self) -> tuple[PreflightCheckResult, ...]:
        """仅告警不阻断的失败项（可选且未通过）。"""
        return tuple(r for r in self.results if not r.required and not r.passed)

    @property
    def passed(self) -> bool:
        """是否存在必须修复的失败项。跳过或无必需失败均视为通过。"""
        if self.skipped:
            return True
        return not self.blocking_failures


def _detail_of(exc: BaseException) -> str:
    """把异常压缩为一行可输出的失败原因（不截断凭证，只截断长度）。"""
    text = " ".join(str(exc).split()) or type(exc).__name__
    return f"{type(exc).__name__}: {text[:_DETAIL_MAX_LEN]}"


def _mask_redis_url(url: str) -> str:
    """返回掩码后的 Redis URL（去凭证），仅保留 scheme/host/port/db。"""
    parsed = urlsplit(str(url or ""))
    host = parsed.hostname or "localhost"
    if parsed.port:
        host = f"{host}:{parsed.port}"
    scheme = parsed.scheme or "redis"
    return f"{scheme}://{host}{parsed.path}"


def _probe_database() -> tuple[bool, str]:
    """经 Django 数据库连接探测数据库可用性（SQLite / PostgreSQL / OceanBase 通用）。"""
    from django.db import connection

    engine = str(settings.DATABASES["default"].get("ENGINE") or "")
    if "sqlite" in engine:
        return True, "本地文件数据库，无需网络连通性"
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        return True, "SELECT 1 成功"
    except Exception as exc:
        return False, _detail_of(exc)


def _probe_redis() -> tuple[bool, str]:
    """探测 Redis 可用性。

    两段核验：先确认 Django cache 后端能取回底层客户端（配置接线正确），
    再按 REDIS_URL 独立建连做 set/get/delete 回环——JWT 黑名单与 nonce
    防重放走的就是缓存读写回环，只 PING 不足以证明鉴权链路可用。
    """
    try:
        from src.util.redis_client import get_redis_client

        get_redis_client()
    except Exception as exc:
        return False, _detail_of(exc)

    url = str(settings.CACHES["default"]["LOCATION"] or "")
    if not url:
        return False, "未解析出 REDIS_URL（CACHES.default.LOCATION 为空）"
    try:
        import redis

        client = redis.Redis.from_url(
            url,
            socket_connect_timeout=3,
            socket_timeout=3,
            decode_responses=True,
        )
        key = "preflight:redis"
        client.set(key, "ok", ex=5)
        try:
            if client.get(key) != "ok":
                return False, "Redis 读写回环校验失败"
        finally:
            try:
                client.delete(key)
            except Exception:
                pass
        return True, f"读写回环成功（{_mask_redis_url(url)}）"
    except Exception as exc:
        return False, _detail_of(exc)


def _probe_tdengine() -> tuple[bool, str]:
    """探测 TDengine REST API（SELECT SERVER_VERSION()），未配置时跳过。"""
    config = settings.TDENGINE
    url = str(config.get("URL") or "").rstrip("/")
    if not url:
        return True, "未配置 TDengine，跳过检查"
    try:
        import requests

        resp = requests.post(
            f"{url}/rest/sql",
            auth=(
                str(config.get("USER") or ""),
                str(config.get("PASSWORD") or ""),
            ),
            data=b"SELECT SERVER_VERSION()",
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
        if resp.status_code != 200:
            return False, f"TDengine 返回状态码 {resp.status_code}"
        try:
            body = resp.json()
        except ValueError:
            return False, "TDengine 响应不是有效 JSON"
        if body.get("code", -1) == 0:
            return True, f"SELECT SERVER_VERSION() 成功（{_mask_redis_url(url)}）"
        return False, f"TDengine SQL 执行失败：{body.get('desc', 'unknown')[:_DETAIL_MAX_LEN]}"
    except ImportError as exc:
        return False, f"requests 库未安装：{exc.name}"
    except Exception as exc:
        return False, _detail_of(exc)


def _public_endpoint_warning() -> str:
    """检查对象存储的对外地址是否指向本机回环。

    ``S3_PUBLIC_ENDPOINT`` 是**消费方（节点/外部）视角**的地址，面板用它生成
    预签名 URL。配成 ``localhost``/``127.0.0.1`` 时，节点容器里的 ``localhost``
    指向节点自己，下载必然失败——这类故障在运行期只表现为连接错误，很难定位。

    但单机部署（面板与对象存储同主机）确实可能用回环地址，所以这里只产出
    告警说明，不阻断启动。

    Returns:
        告警文本；配置合理或未配置时返回空串。
    """
    raw = str(settings.S3.get("PUBLIC_ENDPOINT") or "").strip()
    if not raw:
        return ""
    host = (urlsplit(raw if "://" in raw else f"//{raw}").hostname or "").strip().lower()
    if host not in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
        return ""
    return (
        f"S3_PUBLIC_ENDPOINT={raw} 指向本机回环地址；该地址是给节点/外部消费方"
        "下载用的，节点容器内的 localhost 指向节点自身，预签名 URL 会不可达。"
        "单机部署可忽略，集群部署请改为消费方可达的地址。"
    )


def _probe_s3() -> tuple[bool, str]:
    """探测对象存储连通性与 bucket 存在性（只查不建）。

    bucket 缺失按失败上报并提示用 ``util.s3Utils.ensure_bucket_exists``
    或安装向导修复：自动建 bucket 会产生预检不应有的写副作用。
    """
    from src.apps.s3_storage.state import is_s3_configured

    warning = _public_endpoint_warning()
    if warning:
        Log.warning(f"[preflight] {warning}")

    if not is_s3_configured():
        return True, "未配置 S3，使用本地对象存储"

    try:
        from src.util.s3Utils import get_s3_client
    except ImportError as exc:
        return False, f"S3 SDK 未安装：{exc.name}"

    bucket = str(settings.S3.get("BUCKET") or "")
    try:
        client = get_s3_client(connect_timeout=3, read_timeout=5, retries=0)
        if bucket:
            exists = client.bucket_exists(bucket)
            if not exists:
                return False, f"bucket 不存在：{bucket}"
            return True, f"bucket 校验成功：{bucket}"
        client.list_buckets()
        return True, "未指定 bucket，list_buckets 成功"
    except Exception as exc:
        return False, _detail_of(exc)


def _probe_sftpgo() -> tuple[bool, str]:
    """检查 SFTPGo 托管能力是否具备启动条件。

    不在此处下载二进制（启动期下载由 supervisor 执行并带退避），只解析现有
    来源：显式配置、自动安装目录或 PATH。未启用/external 模式按通过处理。
    """
    configured = settings.SFTPGO
    if not isinstance(configured, dict):
        return True, "未配置 SFTPGo，跳过检查"
    if not bool(configured.get("ENABLED")):
        return True, "SFTPGo 未启用"
    mode = str(configured.get("MODE") or "embedded")
    if mode == "disabled":
        return True, "SFTPGo 已禁用"
    if mode == "external":
        return True, "external 模式由外部 SFTPGo 实例提供"

    from src.apps.plugin.core.sftp_gateway.provisioning import (
        SftpGoUnavailable,
        platform_asset,
        resolve_binary,
    )

    try:
        binary = resolve_binary(allow_download=False)
        return True, f"二进制就绪：{binary.name}"
    except SftpGoUnavailable as exc:
        if bool(configured.get("AUTO_DOWNLOAD")) and platform_asset() is not None:
            return True, "二进制缺失，启动时将自动下载固定版本"
        return False, f"SFTPGo 不可用（{exc.reason}）"
    except Exception as exc:
        return False, f"SFTPGo 检查失败：{type(exc).__name__}"


def _default_probes() -> dict[str, Prober]:
    """默认的探测映射。单项探测内部已捕获异常，不会向外抛出中断汇总。"""
    return {
        "database": _probe_database,
        "redis": _probe_redis,
        "tdengine": _probe_tdengine,
        "s3": _probe_s3,
        "sftpgo": _probe_sftpgo,
    }


def run_preflight(
    *,
    required: frozenset[str] | None = None,
    probes: dict[str, Prober] | None = None,
) -> PreflightReport:
    """执行启动前外部依赖检查并返回汇总报告。

    参数：
        required: 参与阻断判定的依赖集合；缺省取
            ``settings.PREFLIGHT_REQUIRED_CHECKS ∪ PREFLIGHT_CRITICAL_CHECKS``。
        probes: 覆盖默认探测映射（测试用）；键为依赖名。

    返回：
        ``PreflightReport``；``passed=False`` 表示存在必需依赖失败，
        调用方应阻止进程启动。
    """
    if os.environ.get(SKIP_ENVIRONMENT_CHECK_VAR):
        Log.info(f"跳过启动前环境检查（已设置 {SKIP_ENVIRONMENT_CHECK_VAR}）")
        return PreflightReport(results=(), skipped=True, skip_reason=SKIP_ENVIRONMENT_CHECK_VAR)

    if required is None:
        required = frozenset(settings.PREFLIGHT_REQUIRED_CHECKS) | PREFLIGHT_CRITICAL_CHECKS
    unknown = sorted(set(required) - set(PREFLIGHT_KNOWN_CHECKS))
    if unknown:
        raise ValueError(
            f"preflight 必需集合含未知检查项：{', '.join(unknown)}（可选：{', '.join(PREFLIGHT_KNOWN_CHECKS)}）"
        )

    if probes is None:
        probes = _default_probes()

    # 每项探测独立 daemon 线程 + 队列收集：看门狗超时后残留线程不阻止
    # 进程退出（非 daemon 线程会被解释器 shutdown join——驱动层挂起
    # 时进程会按驱动自身超时慢慢拖住，达不成 fail-fast 拒启语义；Python
    # 3.13 的 ThreadPoolExecutor 工作线程恰恰是非 daemon）。daemon 线程
    # 还保证进程快速退出时 atexit / 日志 flush 行为与正常退出一致
    # （不用 os._exit 硬杀）。
    results: list[PreflightCheckResult] = []
    for name, prober in probes.items():
        result_box: queue.Queue[tuple[bool, str]] = queue.Queue(maxsize=1)

        def _run(
            box: queue.Queue[tuple[bool, str]] = result_box,
            target: Prober = prober,
        ) -> None:
            """在工作线程内执行单项探测并把结果写入队列。"""
            try:
                box.put(target(), block=False)
            except Exception as exc:  # 看门狗：单项探测异常不中断其余项的汇总
                box.put((False, _detail_of(exc)), block=False)

        worker = threading.Thread(
            target=_run,
            name=f"preflight-{name}",
            daemon=True,
        )
        start = time.perf_counter()
        worker.start()
        try:
            passed, detail = result_box.get(timeout=PROBE_WATCHDOG_SECONDS)
        except queue.Empty:
            passed, detail = False, f"探测超时（>{PROBE_WATCHDOG_SECONDS:.0f}s）"
        latency_ms = int((time.perf_counter() - start) * 1000)
        results.append(
            PreflightCheckResult(
                name=name,
                required=name in required,
                passed=bool(passed),
                detail=str(detail)[:_DETAIL_MAX_LEN],
                hint=_HINTS.get(name, ""),
                latency_ms=latency_ms,
            )
        )

    report = PreflightReport(results=tuple(results))
    _log_report(report)
    return report


def _log_report(report: PreflightReport) -> None:
    """按结论分级的汇总日志：必需失败 ERROR、可选失败 WARNING、全过 INFO。"""
    if report.skipped:
        return
    failures = report.blocking_failures
    if failures:
        names = ", ".join(r.name for r in failures)
        Log.error(f"启动前环境检查失败：必需依赖不可用：{names}")
        for result in failures:
            Log.error(f"  {result.name}（{result.latency_ms}ms）：{result.detail} 提示：{result.hint}")
        return
    optional = report.optional_failures
    if optional:
        names = ", ".join(f"{r.name}（{r.detail}）" for r in optional)
        Log.warning(f"启动前环境检查：可选依赖不可用（不阻断启动，相关功能降级）：{names}")
        return
    Log.info("启动前环境检查通过：数据库、Redis、TDengine、对象存储、SFTPGo 均就绪")


class PreflightBlockingError(Exception):
    """必需依赖探测失败、应阻止进程启动。

    管理命令侧捕获后转 ``CommandError`` 使退出码非零；worker / scheduler 命令
    在 ``handle()`` 顶部抛出后由 Django 统一处理。
    """

    def __init__(self, message: str, report: PreflightReport) -> None:
        """初始化异常消息并保存预检汇总报告。"""
        super().__init__(message)
        self.report = report


def ensure_preflight_passed(
    *,
    required: frozenset[str] | None = None,
    probes: dict[str, Prober] | None = None,
) -> PreflightReport:
    """执行预检，通过则返回报告；存在必需依赖失败则抛 ``PreflightBlockingError``。"""
    report = run_preflight(required=required, probes=probes)
    if report.passed:
        return report
    names = ", ".join(r.name for r in report.blocking_failures)
    raise PreflightBlockingError(
        f"启动前环境检查失败：必需依赖 {names} 不可用。请修复环境后重启"
        f"（各依赖修复提示见下方报告）；仅在确知环境受限时设置 {SKIP_ENVIRONMENT_CHECK_VAR}=1 跳过。",
        report,
    )


def _result_mark(ok: bool, required: bool) -> str:
    """单项结果行的状态标记：必需成功 ✓、必需失败 ✗、可选成功 ○、可选失败 △。"""
    if required:
        return "✓" if ok else "✗"
    return "○" if ok else "△"


def format_report(report: PreflightReport) -> str:
    """把检查报告格式化为人读的多行文本（命令 stdout/stderr 输出共用）。"""
    lines: list[str] = ["启动前环境检查："]
    if report.skipped:
        lines.append(f"  已按配置整体跳过（已设置 {report.skip_reason}），视为通过")
        return "\n".join(lines)
    for result in report.results:
        tag = "必需" if result.required else "可选"
        lines.append(
            f"  {_result_mark(result.passed, result.required)} [{tag}] {result.name}："
            f"{'通过' if result.passed else '失败'}（{result.latency_ms}ms）{result.detail}"
        )
        if result.required and not result.passed:
            lines.append(f"     修复提示：{result.hint}")
        elif not result.passed:
            lines.append("     不阻断启动，相关功能降级运行")
    failed_required = report.blocking_failures
    failed_optional = report.optional_failures
    if failed_required:
        lines.append(
            f"结论：{len(failed_required)} 项必需依赖失败，进程不允许启动"
            + (f"（另有 {len(failed_optional)} 项可选依赖不可用）" if failed_optional else "")
        )
    elif failed_optional:
        lines.append(f"结论：通过（{len(failed_optional)} 项可选依赖不可用，相关功能降级运行）")
    else:
        lines.append("结论：通过")
    return "\n".join(lines)
