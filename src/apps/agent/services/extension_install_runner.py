"""个人扩展安装任务的 worker 执行体。

职责边界：**只做「有界下载 → 解析声明 → 单事务落库」**。不在宿主
执行仓库脚本、不装包、不写可执行路径；下载目标逐跳经公网校验，
临时目录在 finally 中清理，任何失败都不留半安装状态。

任务即状态：`AgentJob` 记录阶段与结果，重复投递按幂等键返回既有
安装（`extensions.create_extension` 的同值语义），失败可由用户换新
幂等键重试。
"""
from __future__ import annotations

import hashlib
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

from src.util.logger import Log

from src.apps.agent.services import extensions as extension_service
from src.apps.agent.services.extension_install import (
    MAX_DOWNLOAD_BYTES,
    InstallValidationError,
    extract_manifest_from_archive,
    parse_manifest,
    validate_install_request,
)


class InstallExecutionError(RuntimeError):
    """安装执行失败（来源不可达、声明非法或落库冲突）。"""


def _download(source_url: str, destination: Path) -> tuple[bytes, str]:
    """有界下载来源内容并返回字节与摘要。

    逐跳重定向都重新走公网校验与固定地址传输（`pinned_public_transport`
    每跳新建：TCP 连到解析出的公网 IP、TLS SNI 保留原域名），不继承
    环境代理；响应体超过 `MAX_DOWNLOAD_BYTES` 即失败。
    """
    import httpx2

    from src.apps.agent.services.mcp_transport import pinned_public_transport

    digest = hashlib.sha256()
    chunks: list[bytes] = []
    received = 0
    current = source_url
    for _ in range(5):
        # 每跳重新解析并固定地址：重定向目标同样过公网校验，且连接
        # 不会因为 DNS 竞态落到校验时之外的 IP。transport 在 Client
        # 构造时注入（httpx2 不支持按请求覆盖）。
        transport = pinned_public_transport(current)
        try:
            with httpx2.Client(
                transport=transport, trust_env=False, follow_redirects=False,
                timeout=httpx2.Timeout(30, connect=10),
            ) as client:
                with client.stream("GET", current, headers={"Accept-Encoding": "identity"}) as response:
                    if response.is_redirect:
                        location = response.headers.get("location") or ""
                        if not location:
                            raise InstallExecutionError("来源重定向缺少目标地址")
                        current = location
                        continue
                    response.raise_for_status()
                    for chunk in response.iter_bytes():
                        received += len(chunk)
                        if received > MAX_DOWNLOAD_BYTES:
                            raise InstallExecutionError("安装来源超过大小限制")
                        digest.update(chunk)
                        chunks.append(chunk)
                    break
        finally:
            transport.close()
    else:
        raise InstallExecutionError("来源重定向次数过多")
    content = b"".join(chunks)
    destination.write_bytes(content)
    return content, digest.hexdigest()


def execute_install(user, payload: Mapping[str, object], *, should_abort: Callable[[], bool] | None = None) -> dict[str, object]:
    """执行一次安装任务。

    Parameters
    ----------
    user:
        任务归属用户（个人作用域的 owner）。
    payload:
        任务载荷，含 ``kind`` / ``source_url`` / ``key`` / ``display_name``
        / ``idempotency_key``。
    should_abort:
        落库前复查钩子（worker 传入任务是否已被取消）。下载可能耗时，
        期间用户取消时必须在写库前中止——否则任务显示已取消而扩展
        实际已安装。

    Returns
    -------
    dict
        安装结果（扩展主键、标识、来源摘要）。

    Raises
    ------
    InstallExecutionError
        校验、下载或落库失败；任务被取消时以取消原因失败。
    """
    request = validate_install_request(
        str(payload.get("kind") or ""),
        str(payload.get("source_url") or ""),
        str(payload.get("key") or ""),
        str(payload.get("display_name") or ""),
        str(payload.get("idempotency_key") or ""),
    )
    with tempfile.TemporaryDirectory(prefix="agent-extension-install-") as workspace:
        bundle = Path(workspace) / "source"
        content, digest = _download(request.source_url, bundle)
        if bundle.suffix in (".zip", ".whl") or content[:2] == b"PK":
            manifest = extract_manifest_from_archive(request.kind, content, source_digest=digest)
        elif content[:2] == b"\x1f\x8b" or bundle.suffix in (".tgz", ".tar"):
            manifest = extract_manifest_from_archive(request.kind, content, source_digest=digest)
        else:
            # Git 仓库地址：拉取远端声明文件而非整包归档。
            manifest = _fetch_repository_manifest(request.kind, request.source_url, digest)
        if should_abort is not None and should_abort():
            raise InstallExecutionError("安装任务已取消，未写入任何内容")
        extension = _persist(user, request, manifest)
    Log.info(f"[Agent] 个人扩展安装完成 user={user.pk} kind={request.kind} key={request.key}")
    return {"id": str(extension.pk), "key": request.key, "kind": request.kind, "source_digest": digest}


def _fetch_repository_manifest(kind: str, source_url: str, digest: str):
    """拉取托管平台 raw 声明直链。

    Git 仓库**根地址**没有通用的声明发现协议（各平台 raw 路径约定不同，
    默认分支也不同），静默猜测会产生不可预期的安装；这里只接受形态
    已是声明文件直链的来源，压缩包场景走归档解析。
    """
    import httpx2

    from src.apps.agent.services.extension_install import MANIFEST_FILENAMES, MAX_MANIFEST_BYTES
    from src.apps.agent.services.mcp_transport import pinned_public_transport

    manifest_name = MANIFEST_FILENAMES[0] if kind == "skill" else MANIFEST_FILENAMES[1]
    if not source_url.endswith(manifest_name):
        raise InstallExecutionError(
            f"来源必须是 {manifest_name} 声明直链或 zip/tar.gz 压缩包；Git 仓库根地址请使用仓库的声明文件链接",
        )
    transport = pinned_public_transport(source_url)
    try:
        with httpx2.Client(
            transport=transport, trust_env=False, follow_redirects=False,
            timeout=httpx2.Timeout(20, connect=10),
        ) as client:
            with client.stream("GET", source_url, headers={"Accept-Encoding": "identity"}) as response:
                if response.status_code != 200:
                    raise InstallExecutionError("声明文件不可访问")
                received = 0
                parts: list[bytes] = []
                for chunk in response.iter_bytes():
                    received += len(chunk)
                    if received > MAX_MANIFEST_BYTES:
                        raise InstallExecutionError("声明文件超过大小限制")
                    parts.append(chunk)
                content = b"".join(parts)
    finally:
        transport.close()
    if not content:
        raise InstallExecutionError("声明文件不可访问")
    return parse_manifest(kind, content, source_digest=digest)


def _persist(user, request, manifest):
    """在单个事务内落库为个人扩展。"""
    if manifest.key != request.key:
        raise InstallExecutionError("声明中的标识与请求不一致")
    if request.kind == "skill":
        payload: dict[str, object] = {
            "scope": "user",
            "skill_key": manifest.key,
            "display_name": request.display_name or manifest.display_name,
            "description": manifest.description,
            "prompt_template": manifest.instructions,
            "allowed_tools": list(manifest.allowed_tools),
            "enabled": True,
            "idempotency_key": request.idempotency_key,
        }
    else:
        payload = {
            "scope": "user",
            "server_key": manifest.key,
            "display_name": request.display_name or manifest.display_name,
            "transport_type": "http",
            "endpoint_url": manifest.endpoint_url,
            "metadata": {"tools": [dict(item) for item in manifest.tools]},
            "enabled": True,
            "idempotency_key": request.idempotency_key,
        }
    try:
        return extension_service.create_extension(user, request.kind, payload)
    except (InstallValidationError, ValueError) as error:
        raise InstallExecutionError(str(error)) from error


__all__ = ["InstallExecutionError", "execute_install"]
