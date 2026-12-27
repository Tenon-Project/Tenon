"""节点安装任务的短期 pip 凭证。"""

import secrets
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

from asgiref.sync import sync_to_async


def _environment(task_id, node_uuid, index):
    """为节点安装任务构建受管 pip 执行环境（代理索引与 netrc）。

    Args:
        task_id: 安装任务 ID。
        node_uuid: 节点 UUID。
        index: pip 代理索引地址。

    Returns:
        受管 pip 执行环境上下文管理器。
    """
    from src.apps.package_proxy.models import SourceGroup
    from src.apps.package_proxy.services.pip_execution import managed_environment

    group = SourceGroup.objects.get(enabled=True, is_default=True)
    return managed_environment(
        index, task_id, f"node:{node_uuid}", group.group_id, node_id=node_uuid,
    )


@asynccontextmanager
async def node_pip_session(plan, session):
    """为安装计划提供 pip 会话：计划自带离线 wheelhouse 时直接使用，否则注入短期远程凭证。

    Args:
        plan: 安装计划。
        session: SSH 会话对象。

    Yields:
        注入 pip 索引与 netrc 路径后的安装计划。
    """
    if plan.artifacts.wheelhouse:
        yield plan
        return
    async with remote_credentials(session, plan.website_url, plan.task_id, plan.node_uuid) as (index, path):
        yield replace(plan, pip_index_url=index, pip_netrc_path=path)


@asynccontextmanager
async def remote_credentials(session, website_url, task_id, node_uuid):
    """向节点下发短期 pip 凭证：netrc 经 SFTP 写入节点临时文件，用毕即删。

    Args:
        session: SSH 会话对象。
        website_url: 面板网站地址（必须为 HTTPS）。
        task_id: 安装任务 ID。
        node_uuid: 节点 UUID。

    Yields:
        （pip 索引地址、节点上 netrc 临时文件路径）元组。

    Raises:
        ValueError: 面板地址不是不含凭据、查询串与片段的纯 HTTPS 地址。
    """
    import asyncssh

    index = website_url.rstrip("/") + "/pip/simple/"
    url = urlsplit(index)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError("节点在线安装需要 HTTPS 面板地址")
    manager = await sync_to_async(_environment)(task_id, node_uuid, index)
    path = "/tmp/.tenon-pip-" + secrets.token_hex(24)
    env = await sync_to_async(manager.__enter__)()
    try:
        content = Path(env["NETRC"]).read_text(encoding="utf-8")
        async with session.conn.start_sftp_client() as sftp:
            handle = await sftp.open(path, "x", attrs=asyncssh.SFTPAttrs(permissions=0o600))
            try:
                async with handle:
                    await handle.write(content)
                yield index, path
            finally:
                await sftp.remove(path)
    finally:
        await sync_to_async(manager.__exit__)(None, None, None)
