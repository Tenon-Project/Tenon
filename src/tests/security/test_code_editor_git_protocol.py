"""真实 Git receive-pack 与 SSH 传输测试；Gitea provider 策略集成另行测试。"""

import asyncio, asyncssh, subprocess, tempfile, pathlib, json, os, shlex
from src.apps.plugin.core.source_edit_adapter import commit_file
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginPermissionError,
    PluginValidationError,
    PluginUnavailableError,
)


async def _exercise():
    """搭建真实 Git 裸仓与 SSH 服务端，演练在线编辑的权限、CAS 与竞态场景。

    在临时目录中初始化种子仓库（含二进制、LFS 指针、符号链接、gitlink、
    大文件等陷阱路径），克隆为裸仓并配置受保护分支钩子，再通过 asyncssh
    起本地 SSH 服务代理 git-upload-pack / git-receive-pack，逐一验证：
    获取超时、未授权密钥、只读角色、受保护分支、非法路径拒绝、空文件
    编辑提交、陈旧 HEAD 冲突、回退/删除竞态与并发 CAS 精确唯一胜者。
    """
    with tempfile.TemporaryDirectory(prefix="real-git-", dir=".") as t:
        root = pathlib.Path(t).resolve()
        tree = root / "seed"
        bare = root / "repo.git"
        tree.mkdir()

        def git(cwd, *args, data=None, check=True):
            """在指定目录执行 git 命令，隔离系统/全局配置，失败时抛出异常。"""
            p = subprocess.run(
                ["git", *args],
                cwd=cwd,
                env={
                    **os.environ,
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": "/dev/null",
                },
                input=data,
                capture_output=True,
            )
            if check and p.returncode:
                raise RuntimeError((args, p.stderr.decode(), p.stdout.decode()))
            return p.stdout.decode(errors="replace").strip()

        git(tree, "init", "-q", "-b", "main")
        git(tree, "config", "user.name", "Fixture")
        git(tree, "config", "user.email", "fixture@example.test")
        (tree / "train.py").write_bytes(b"old\n")
        (tree / "empty.txt").write_bytes(b"")
        (tree / "binary.dat").write_bytes(b"\xff\x00")
        (tree / "pointer.txt").write_bytes(
            b"version https://git-lfs.github.com/spec/v1\noid sha256:0000\nsize 42\n"
        )
        (tree / "link").symlink_to("train.py")
        (tree / "big").write_bytes(b"x" * (512 * 1024 + 1))
        (tree / ".gitattributes").write_text(
            "tracked.txt filter=lfs diff=lfs merge=lfs -text\n"
        )
        (tree / "tracked.txt").write_text("plain-text but attributed LFS\n")
        git(tree, "add", ".")
        git(tree, "commit", "-qm", "seed")
        ancestor = git(tree, "rev-parse", "HEAD")
        git(
            tree, "update-index", "--add", "--cacheinfo", f"160000,{ancestor},submodule"
        )
        git(tree, "commit", "-qm", "gitlink")
        base = git(tree, "rev-parse", "HEAD")
        git(root, "clone", "-q", "--bare", str(tree), str(bare))
        git(bare, "config", "receive.denyNonFastForwards", "true")
        git(bare, "update-ref", "refs/heads/protected", base)
        # Real receive-pack enforces branch policy in the fixture hook.
        hook = bare / "hooks/pre-receive"
        hook.write_text(
            '#!/bin/sh\nwhile read old new ref; do\n [ "$ref" != refs/heads/protected ] || { echo "protected branch" >&2; exit 1; }\ndone\n'
        )
        hook.chmod(0o700)
        hostkey = asyncssh.generate_private_key("ssh-ed25519")
        developer = asyncssh.generate_private_key("ssh-ed25519")
        viewer = asyncssh.generate_private_key("ssh-ed25519")
        unknown = asyncssh.generate_private_key("ssh-ed25519")
        devpub = developer.convert_to_public()
        viewpub = viewer.convert_to_public()

        class Auth(asyncssh.SSHServer):
            """按公钥识别开发者/只读访客角色的 SSH 认证服务。"""

            def connection_made(self, conn):
                """记录连接对象供后续设置角色信息。"""
                self.conn = conn

            def begin_auth(self, username):
                """启用认证流程。"""
                return True

            def public_key_auth_supported(self):
                """声明支持公钥认证。"""
                return True

            def validate_public_key(self, username, key):
                """校验用户名与公钥，为开发者/访客连接标记角色。"""
                if username != "git":
                    return False
                if key == devpub:
                    self.conn.set_extra_info(role="developer")
                    return True
                if key == viewpub:
                    self.conn.set_extra_info(role="viewer")
                    return True
                return False

        race = {"mode": "normal", "event": None, "count": 0}
        evidence = []

        async def pump_reader(reader, writer, *, eof=True):
            """在两个流之间搬运数据，连接断开时静默结束。"""
            try:
                while data := await reader.read(32768):
                    writer.write(data)
                    await writer.drain()
            except (BrokenPipeError, ConnectionResetError, asyncssh.Error):
                pass
            finally:
                if eof:
                    try:
                        writer.write_eof()
                    except (
                        AttributeError,
                        BrokenPipeError,
                        ConnectionResetError,
                        asyncssh.Error,
                    ):
                        pass

        async def handle(proc):
            """处理 SSH 会话命令：校验 git 服务命令、角色写权限并注入竞态场景。"""
            argv = shlex.split(proc.command or "")
            if (
                len(argv) != 2
                or argv[0] not in ("git-upload-pack", "git-receive-pack")
                or argv[1] != "/repo.git"
            ):
                proc.stderr.write(b"unsupported")
                proc.exit(1)
                return
            role = proc.get_extra_info("role")
            evidence.append((argv[0], role))
            if argv[0] == "git-receive-pack" and role != "developer":
                proc.stderr.write(b"write denied")
                proc.exit(1)
                return
            if argv[0] == "git-receive-pack" and race["mode"] == "rewind":
                git(bare, "update-ref", "refs/heads/main", ancestor)
                race["mode"] = "normal"
            if argv[0] == "git-receive-pack" and race["mode"] == "delete":
                git(bare, "update-ref", "-d", "refs/heads/main")
                race["mode"] = "normal"
            if argv[0] == "git-receive-pack" and race["mode"] == "concurrent":
                race["count"] += 1
                if race["count"] == 2:
                    race["event"].set()
                await asyncio.wait_for(race["event"].wait(), 10)
            if argv[0] == "git-upload-pack" and race["mode"] == "slow-fetch":
                await asyncio.sleep(2)
                proc.exit(1)
                return
            child = await asyncio.create_subprocess_exec(
                argv[0],
                str(bare),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            in_task = asyncio.create_task(pump_reader(proc.stdin, child.stdin))
            outs = [
                asyncio.create_task(pump_reader(child.stdout, proc.stdout, eof=False)),
                asyncio.create_task(pump_reader(child.stderr, proc.stderr, eof=False)),
            ]
            rc = await child.wait()
            await asyncio.gather(*outs)
            in_task.cancel()
            proc.exit(rc)

        server = await asyncssh.create_server(
            Auth,
            "127.0.0.1",
            0,
            server_host_keys=[hostkey],
            process_factory=handle,
            encoding=None,
        )
        port = server.get_port()
        url = f"ssh://git@127.0.0.1:{port}/repo.git"
        known = (
            f"[127.0.0.1]:{port} " + hostkey.export_public_key().decode().strip() + "\n"
        )

        def cred(key):
            """把私钥与 known_hosts 打包为凭据 JSON 字符串。"""
            return json.dumps(
                {
                    "kind": "ssh_key",
                    "private_key": key.export_private_key("openssh").decode(),
                    "known_hosts": known,
                }
            )

        def edit(
            *,
            commit=base,
            path="train.py",
            content="new\n",
            key=developer,
            branch="main",
        ):
            """经真实 SSH 通道对裸仓执行一次在线文件提交编辑。"""
            return commit_file(
                url=url,
                branch=branch,
                base_commit=commit,
                path=path,
                content=content,
                message="online edit",
                author="user-42",
                email="user-42@example.test",
                credential=cred(key),
                egress_definition={
                    "schemes": ["ssh"],
                    "hosts": ["127.0.0.1"],
                    "ports": [port],
                },
            )

        async def run_edit(**kw):
            """在线程中运行同步的 edit 以适配异步演练流程。"""
            return await asyncio.to_thread(edit, **kw)

        async def reject(label, klass, **kw):
            """断言 edit 调用抛出预期异常类型，否则判定失败。"""
            try:
                await run_edit(**kw)
            except klass as exc:
                print(label, "PASS", type(exc).__name__)
                return
            raise AssertionError(label + " must fail")

        try:
            from src.apps.plugin.core import source_edit_adapter
            import time
            original_timeout = source_edit_adapter.GIT_EDIT_TIMEOUT_SECONDS
            source_edit_adapter.GIT_EDIT_TIMEOUT_SECONDS = 1
            race["mode"] = "slow-fetch"
            started = time.monotonic()
            try:
                await reject("slow SSH fetch deadline", PluginUnavailableError)
                assert time.monotonic() - started < 1.8
                assert git(bare, "rev-parse", "main") == base
            finally:
                race["mode"] = "normal"
                source_edit_adapter.GIT_EDIT_TIMEOUT_SECONDS = original_timeout
            await reject("unauthenticated key", PluginPermissionError, key=unknown)
            await reject("read-only viewer", PluginPermissionError, key=viewer)
            assert git(bare, "rev-parse", "main") == base
            await reject("protected branch", PluginPermissionError, branch="protected")
            assert git(bare, "rev-parse", "protected") == base
            for name in [
                "binary.dat",
                "pointer.txt",
                "link",
                "submodule",
                "big",
                "missing",
                "../outside",
                ".git/config",
            ]:
                await reject("reject " + name, PluginValidationError, path=name)
            try:
                attr_child = await run_edit(path="tracked.txt", content="changed\n")
            except PluginValidationError:
                print("LFS-attributed plain text PASS rejected")
            else:
                raise AssertionError(
                    "LFS-attributed plain text incorrectly allowed " + attr_child
                )
            child = await run_edit(path="empty.txt", content="created\n")
            assert git(bare, "rev-parse", "main") == child
            assert git(bare, "rev-parse", child + "^") == base
            assert git(bare, "show", child + ":empty.txt") == "created"
            assert git(bare, "show", child + ":train.py") == "old"
            assert (
                git(bare, "show", "-s", "--format=%an <%ae>", child)
                == "user-42 <user-42@example.test>"
            )
            print(
                "real SSH Git empty file edit, direct parent, author, unrelated file preserved PASS"
            )
            await reject("old HEAD after successful push", PluginConflictError)
            git(bare, "update-ref", "refs/heads/main", base)
            race["mode"] = "rewind"
            await reject("rewound remote HEAD after fetch", PluginConflictError)
            assert git(bare, "rev-parse", "main") == ancestor
            git(bare, "update-ref", "refs/heads/main", base)
            race["mode"] = "delete"
            await reject("deleted remote branch after fetch", PluginConflictError)
            assert not git(bare, "show-ref", "--verify", "refs/heads/main", check=False)
            git(bare, "update-ref", "refs/heads/main", base)
            race.update(mode="concurrent", count=0, event=asyncio.Event())
            results = await asyncio.gather(
                run_edit(content="first\n"),
                run_edit(content="second\n"),
                return_exceptions=True,
            )
            wins = [x for x in results if isinstance(x, str)]
            losers = [x for x in results if isinstance(x, Exception)]
            print("concurrent results:", [(type(x).__name__, str(x)) for x in results])
            assert len(wins) == len(losers) == 1
            assert git(bare, "rev-parse", "main") == wins[0]
            assert git(bare, "rev-parse", wins[0] + "^") == base
            assert isinstance(losers[0], PluginConflictError), (
                "race must be conflict (not permission error)"
            )
            print("concurrent CAS exact winner PASS")
            print("real SSH operations:", evidence)
        finally:
            server.close()
            await server.wait_closed()


def test_real_ssh_git_file_cas_and_permissions(monkeypatch):
    """真实 SSH Git 编辑全流程通过，且私有凭据与工作树目录全部被清理。"""
    from src.apps.plugin.core import source_edit_adapter

    original = source_edit_adapter.tempfile.TemporaryDirectory
    private_directories = []

    def record_directory(*args, **kwargs):
        """记录适配器创建的私有临时目录以便事后校验清理。"""
        directory = original(*args, **kwargs)
        if kwargs.get("prefix") == "sm-code-edit-":
            private_directories.append(pathlib.Path(directory.name))
        return directory

    monkeypatch.setattr(source_edit_adapter.tempfile, "TemporaryDirectory", record_directory)
    asyncio.run(_exercise())
    # Real private credential files and working trees must be gone after both
    # successful and denied/timeout/conflicting operations.
    assert len(private_directories) >= 10
    assert all(not directory.exists() for directory in private_directories)
