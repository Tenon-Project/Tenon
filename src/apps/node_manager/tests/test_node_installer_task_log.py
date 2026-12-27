"""节点安装任务日志与 put_text 步骤的落库边界契约测试。

任务日志 ``step`` 列为 ``varchar(64)``：step 曾携带动态内容（把完整远程路径
拼成 ``put_text:<path>``，提权临时路径 32 位 task_id 拼出 66 字符，PostgreSQL
直接抛 ``value too long for type character varying(64)``，DataError 拖垮整个
安装任务）。契约：

- ``SshSession.put_text`` 返回定长 ``step`` token，远程路径只出现在 ``log``；
- ``_append_task_log`` 在落库边界把 ``step``/``level`` 按列宽截断，后续任何
  超长 step 不得再把安装任务打成 DataError。
"""
from __future__ import annotations

import asyncio

from src.apps.node_manager.models import NodeInstallTask
from src.apps.node_manager.services.node_installer.installer_service import _append_task_log
from src.apps.node_manager.services.node_installer.ssh_executor import SshSession
from src.tests.base import BaseTestCase

# platform_linux 生成形状：/tmp/.tenon-<32hex task_id>-panel-ca.pem（57 字符）
_TASK_ID = "1220cf770a3744a5b20b240a9304dde0"
_ELEVATED_TMP_PATH = f"/tmp/.tenon-{_TASK_ID}-panel-ca.pem"


class _FakeSftpHandle:
    """假 SFTP 文件句柄：记录写入内容。"""

    def __init__(self) -> None:
        """初始化空的写入内容记录列表。"""
        self.written: list[str] = []

    async def __aenter__(self) -> "_FakeSftpHandle":
        """异步上下文入口，直接返回自身。"""
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> bool:
        """异步上下文出口，不做清理并返回 False。"""
        return False

    async def write(self, data: str) -> None:
        """把写入内容追加到记录列表。"""
        self.written.append(data)


class _FakeSftp:
    """假 SFTP 客户端：记录打开过的路径与 chmod 权限位。"""

    def __init__(self) -> None:
        """初始化路径与权限位记录列表。"""
        self.paths: list[str] = []
        self.modes: list[int] = []

    async def __aenter__(self) -> "_FakeSftp":
        """异步上下文入口，直接返回自身。"""
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> bool:
        """异步上下文出口，不做清理并返回 False。"""
        return False

    def open(self, path: str, mode: str) -> _FakeSftpHandle:
        """记录打开的远程路径并返回假文件句柄。"""
        self.paths.append(path)
        return _FakeSftpHandle()

    async def chmod(self, path: str, mode: int) -> None:
        """记录 chmod 的权限位。"""
        self.modes.append(mode)


class _FakeSftpConn:
    """假 asyncssh 连接：仅支持 start_sftp_client 契约。"""

    def __init__(self) -> None:
        """初始化内嵌的假 SFTP 客户端。"""
        self.sftp = _FakeSftp()

    def start_sftp_client(self) -> _FakeSftp:
        """返回内嵌的假 SFTP 客户端（asyncssh 同步契约）。"""
        # asyncssh 契约：start_sftp_client 是同步方法，直接返回异步上下文管理器
        return self.sftp


class PutTextStepBoundedTests(BaseTestCase):
    """put_text 的 step 必须是有界 token，路径只进 log。"""

    def test_put_text_step_is_bounded_token_and_path_in_log(self) -> None:
        """验证 put_text 的 step 是有界 token，远程路径只出现在 log 中。"""
        # 历史缺陷形状：路径拼进 step 超出 varchar(64)
        assert len(f"put_text:{_ELEVATED_TMP_PATH}") > 64

        conn = _FakeSftpConn()
        result = asyncio.run(SshSession(conn).put_text(_ELEVATED_TMP_PATH, "ca-pem-content", mode=0o644))

        assert result.step == "put_text"
        assert len(result.step) <= 64
        assert _ELEVATED_TMP_PATH not in result.step
        assert result.log == f"written {_ELEVATED_TMP_PATH}"
        assert result.success is True
        assert conn.sftp.paths == [_ELEVATED_TMP_PATH]
        assert conn.sftp.modes == [0o644]


class TaskLogStepClampTests(BaseTestCase):
    """_append_task_log 必须在落库边界把 step/level 截断到列宽。"""

    def _task(self) -> NodeInstallTask:
        """创建测试节点并返回一条安装任务记录。"""
        node = self.create_node(name="clamp-node")
        return NodeInstallTask.objects.create(node=node)

    def test_append_task_log_clamps_overlong_step_to_column_width(self) -> None:
        """验证超长 step 在落库边界被截断到列宽且完整信息保留在 message。"""
        task = self._task()

        record = _append_task_log(
            task,
            step=f"put_text:{_ELEVATED_TMP_PATH}",  # 66 字符：曾经直接 DataError 的形状
            level="info",
            message=f"written {_ELEVATED_TMP_PATH}",
        )

        assert len(record.step) <= 64
        assert record.step.startswith("put_text:")
        assert _ELEVATED_TMP_PATH in record.message
        assert task.logs.count() == 1

    def test_append_task_log_clamps_overlong_level_and_allows_blank_step(self) -> None:
        """验证超长 level 被截断到列宽且空 step 允许落库。"""
        task = self._task()

        record = _append_task_log(task, step="", level="x" * 32, message="m")

        assert record.step == ""
        assert len(record.level) <= 16
