"""真实 Gitea Webhook 投递的端到端编排脚本。

在临时 Docker 网络中拉起 Gitea、面板与中继容器，创建仓库并推送一次
真实提交，验证 Webhook 经签名路由更新仓库绑定、重复投递幂等、伪造
签名被拒绝，最后在退出时清理全部容器与网络。
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


ROOT = next(p for p in Path(__file__).resolve().parents if (p / "manage.py").is_file())
ROUTE_PATH = "/api/plugins/scm-gitea/webhooks/repository"
PANEL_IMAGE = os.environ.get(
    "SCM_GITEA_WEBHOOK_PANEL_E2E_IMAGE",
    "tenon-django:workspace-e2e-current",
)
GITEA_IMAGE = "gitea/gitea:1.26.4"


def _docker(*args: str, timeout: int = 120) -> str:
    """执行 docker 子命令并返回标准输出。

    Args:
        *args: 传给 docker 的参数序列。
        timeout: 子命令超时秒数。

    Returns:
        去除首尾空白后的标准输出。

    Raises:
        RuntimeError: docker 命令返回非零退出码时抛出。
    """
    completed = subprocess.run(
        ("docker", *args),
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"docker {' '.join(args)} failed\n"
            f"stdout:\n{completed.stdout[-8000:]}\n"
            f"stderr:\n{completed.stderr[-8000:]}"
        )
    return completed.stdout.strip()


def _free_port() -> int:
    """申请一个当前未被占用的回环端口。

    Returns:
        可用的端口号。
    """
    import socket

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _wait_until(predicate, *, timeout: float, label: str):
    """轮询断言直到其返回真值或超时。

    Args:
        predicate: 无参断言函数，返回真值时结束等待。
        timeout: 最长等待秒数。
        label: 等待目标的描述，用于超时信息。

    Returns:
        断言函数返回的真值。

    Raises:
        TimeoutError: 在超时内断言始终未返回真值时抛出。
    """
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except Exception as error:  # 保留启动期的瞬时错误，供超时诊断使用。
            last_error = error
        time.sleep(0.25)
    detail = f": {last_error}" if last_error else ""
    raise TimeoutError(f"timed out waiting for {label}{detail}")


def _http_request(
    port: int,
    path: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    """向本地端口发起一次原始 HTTP 请求。

    Args:
        port: 目标端口。
        path: 请求路径。
        method: HTTP 方法。
        body: 原始请求体字节，可为 None。
        headers: 请求头字典，可为 None。

    Returns:
        (状态码, 响应体字节, 小写键响应头字典) 三元组。
    """
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    request_headers = dict(headers or {})
    if body is not None and not any(
        key.lower() == "content-length" for key in request_headers
    ):
        request_headers["Content-Length"] = str(len(body))
    try:
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        return (
            response.status,
            response.read(2 * 1024 * 1024),
            {str(key).lower(): str(value) for key, value in response.getheaders()},
        )
    finally:
        connection.close()


def _http_json(
    port: int,
    path: str,
    *,
    method: str = "GET",
    body: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, object], dict[str, str]]:
    """发起 HTTP 请求并把 JSON 响应体解析为字典。

    Args:
        port: 目标端口。
        path: 请求路径。
        method: HTTP 方法。
        body: 待序列化为 JSON 的请求体字典，可为 None。
        headers: 请求头字典，可为 None。

    Returns:
        (状态码, 解析后的响应字典, 小写键响应头字典) 三元组。

    Raises:
        RuntimeError: 响应体不是 JSON 对象时抛出。
    """
    payload = None if body is None else json.dumps(body).encode("utf-8")
    request_headers = {"Accept": "application/json", **(headers or {})}
    if payload is not None:
        request_headers["Content-Type"] = "application/json"
    status, raw, response_headers = _http_request(
        port,
        path,
        method=method,
        body=payload,
        headers=request_headers,
    )
    decoded = json.loads(raw.decode("utf-8")) if raw else {}
    if not isinstance(decoded, dict):
        raise RuntimeError(f"JSON response for {path} was not an object")
    return status, decoded, response_headers


def _run_git(arguments: tuple[str, ...], *, cwd: Path, token: str) -> str:
    """在指定目录执行 git 子命令并返回标准输出。

    Args:
        arguments: 传给 git 的参数序列。
        cwd: 命令执行目录。
        token: 用于在错误信息中脱敏的访问令牌。

    Returns:
        去除首尾空白后的标准输出。

    Raises:
        RuntimeError: git 命令返回非零退出码时抛出，错误信息中的令牌已脱敏。
    """
    completed = subprocess.run(
        ("git", *arguments),
        cwd=cwd,
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        timeout=60,
    )
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).replace(token, "***")
        raise RuntimeError(f"git {' '.join(arguments)} failed\n{detail[-8000:]}")
    return completed.stdout.strip()


def _binding_snapshot(database_path: Path, repository_id: int) -> tuple[str, int, int]:
    """以只读方式读取仓库绑定的最近提交、版本与投递计数。

    Args:
        database_path: 面板 SQLite 数据库路径。
        repository_id: Gitea 仓库 ID。

    Returns:
        (最近提交 SHA, 绑定版本号, 投递记录数) 三元组。

    Raises:
        LookupError: 仓库绑定记录缺失时抛出。
    """
    connection = sqlite3.connect(f"file:{database_path}?mode=ro", uri=True)
    try:
        binding = connection.execute(
            "SELECT last_commit, version FROM plugin_scm_gitea_gitea_repository_binding "
            "WHERE gitea_repository_id = ?",
            (repository_id,),
        ).fetchone()
        if binding is None:
            raise LookupError("GiteaRepositoryBinding is missing")
        delivery_count = connection.execute(
            "SELECT COUNT(*) FROM plugin_scm_gitea_gitea_webhook_delivery "
            "WHERE gitea_repository_id = ?",
            (repository_id,),
        ).fetchone()
    finally:
        connection.close()
    return str(binding[0] or ""), int(binding[1]), int(delivery_count[0])


def _read_capture(capture_path: Path) -> dict[str, object]:
    """读取中继捕获文件并解析为字典。

    Args:
        capture_path: 捕获文件路径。

    Returns:
        捕获内容字典。

    Raises:
        RuntimeError: 捕获内容不是 JSON 对象时抛出。
    """
    data = json.loads(capture_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise RuntimeError("Gitea relay capture is invalid")
    return data


def _hook_task(database_path: Path, hook_id: int) -> tuple[str, str, int, int, str]:
    """以只读方式读取 Gitea 最近一次 hook 任务记录。

    Args:
        database_path: Gitea SQLite 数据库路径。
        hook_id: Webhook 钩子 ID。

    Returns:
        (投递 UUID, 事件类型, 是否已投递, 是否成功, 载荷内容) 五元组。

    Raises:
        LookupError: Gitea 未持久化 hook 任务时抛出。
    """
    connection = sqlite3.connect(f"file:{database_path}?mode=ro", uri=True)
    try:
        row = connection.execute(
            "SELECT uuid, event_type, is_delivered, is_succeed, payload_content "
            "FROM hook_task WHERE hook_id = ? ORDER BY id DESC LIMIT 1",
            (hook_id,),
        ).fetchone()
    finally:
        connection.close()
    if row is None:
        raise LookupError("Gitea did not persist a hook task")
    return str(row[0]), str(row[1]), int(row[2]), int(row[3]), str(row[4])


def _container_logs(name: str) -> str:
    """读取指定容器的日志尾部用于诊断。

    Args:
        name: 容器名称。

    Returns:
        容器标准输出的最后 8000 字符。
    """
    completed = subprocess.run(
        ("docker", "logs", name),
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    return completed.stdout[-8000:]


def main() -> None:
    """编排完整的 Webhook 投递端到端流程。

    拉起 Gitea、面板与中继容器，创建仓库并推送真实提交，验证绑定更新、
    重复投递幂等与伪造签名拒绝；无论成功与否都在 finally 中清理容器与网络。

    Raises:
        RuntimeError: 任一外部步骤（容器、令牌、仓库、Webhook、断言）失败时抛出。
        TimeoutError: 等待投递或捕获超时时抛出。
    """
    suffix = uuid.uuid4().hex[:12]
    network = f"sm-scm-gitea-webhook-{suffix}"
    gitea = f"{network}-gitea"
    panel = f"{network}-panel"
    relay = f"{network}-relay"
    gitea_port = _free_port()
    panel_port = _free_port()
    gitea_started = False
    panel_started = False
    relay_started = False

    with tempfile.TemporaryDirectory(prefix=f"{network}-") as temporary_directory:
        temporary_root = Path(temporary_directory)
        gitea_data = temporary_root / "gitea-data"
        panel_data = temporary_root / "panel-data"
        panel_database = temporary_root / "panel-db"
        capture_directory = temporary_root / "capture"
        capture_path = capture_directory / "delivery.json"
        source_repository = temporary_root / "source"
        gitea_data.mkdir()
        panel_data.mkdir()
        panel_database.mkdir()
        capture_directory.mkdir()
        source_repository.mkdir()

        username = f"webhook-e2e-{suffix}"
        password = f"WebhookE2E-{suffix}-Password-123456"
        repository_name = f"delivery-{suffix}"
        webhook_secret = f"gitea-webhook-e2e-{uuid.uuid4().hex}{uuid.uuid4().hex}"
        project_id = str(uuid.uuid4())
        code_repository_id = str(uuid.uuid4())

        try:
            _docker("network", "create", network)
            _docker(
                "run",
                "-d",
                "--name",
                gitea,
                "--network",
                network,
                "--network-alias",
                "gitea",
                "-p",
                f"127.0.0.1:{gitea_port}:3000",
                "--mount",
                f"type=bind,src={gitea_data},dst=/data",
                "-e",
                "GITEA__database__DB_TYPE=sqlite3",
                "-e",
                "GITEA__database__PATH=/data/gitea/gitea.db",
                "-e",
                "GITEA__security__INSTALL_LOCK=true",
                "-e",
                "GITEA__service__DISABLE_REGISTRATION=true",
                "-e",
                "GITEA__webhook__ALLOWED_HOST_LIST=private",
                GITEA_IMAGE,
            )
            gitea_started = True
            _wait_until(
                lambda: _http_json(gitea_port, "/api/healthz")[0] == 200,
                timeout=90,
                label="Gitea 1.26.4 API health",
            )
            _docker(
                "exec",
                "--user",
                "git",
                gitea,
                "gitea",
                "admin",
                "user",
                "create",
                "--username",
                username,
                "--email",
                f"{username}@users.invalid",
                "--password",
                password,
                "--admin",
                "--must-change-password=false",
            )
            basic = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode(
                "ascii"
            )
            status, token_payload, _headers = _http_json(
                gitea_port,
                f"/api/v1/users/{username}/tokens",
                method="POST",
                body={"name": "scm-gitea-webhook-e2e", "scopes": ["all"]},
                headers={"Authorization": f"Basic {basic}"},
            )
            if status != 201:
                raise RuntimeError(f"Gitea token creation failed: {status} {token_payload}")
            token = str(token_payload.get("sha1") or "")
            if not token:
                raise RuntimeError("Gitea token response omitted sha1")
            authorization = {"Authorization": f"token {token}"}
            status, repository_payload, _headers = _http_json(
                gitea_port,
                "/api/v1/user/repos",
                method="POST",
                body={"name": repository_name, "private": True, "default_branch": "main"},
                headers=authorization,
            )
            if status != 201:
                raise RuntimeError(
                    f"Gitea repository creation failed: {status} {repository_payload}"
                )
            repository_id = int(repository_payload.get("id") or 0)
            if repository_id < 1:
                raise RuntimeError("Gitea repository response omitted id")

            panel_environment = (
                "-e",
                "DJANGO_SETTINGS_MODULE=gitea_webhook_panel_settings",
                "-e",
                "PYTHONPATH=/app/plugins/scm-gitea/tests/e2e:/app",
                "-e",
                "DEBUG=True",
                "-e",
                "TENON_FORCE_SQLITE=True",
                "-e",
                "SM_E2E_SQLITE_PATH=/runtime-db/panel.sqlite3",
                "-e",
                "SKIP_READY_DB_ACCESS=1",
                "-e",
                "TENON_WORKER_MODE=disabled",
                "-e",
                "DJANGO_SECRET_KEY=scm-gitea-webhook-e2e-django-secret",
                "-e",
                "JWT_SECRET_KEY=scm-gitea-webhook-e2e-jwt-secret",
                "-e",
                "PLUGIN_SECRET_MASTER_KEY=MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
                "-e",
                f"SM_GITEA_WEBHOOK_REPOSITORY_ID={repository_id}",
                "-e",
                f"SM_GITEA_WEBHOOK_PROJECT_ID={project_id}",
                "-e",
                f"SM_GITEA_WEBHOOK_CODE_REPOSITORY_ID={code_repository_id}",
                "-e",
                f"SM_GITEA_WEBHOOK_OWNER={username}",
                "-e",
                f"SM_GITEA_WEBHOOK_REPOSITORY={repository_name}",
                "-e",
                f"SM_GITEA_WEBHOOK_SECRET={webhook_secret}",
            )
            panel_mounts = (
                "--mount",
                f"type=bind,src={ROOT},dst=/app",
                "--mount",
                f"type=bind,src={panel_data},dst=/app/data",
                "--mount",
                f"type=bind,src={panel_database},dst=/runtime-db",
            )
            _docker(
                "run",
                "--rm",
                "--network",
                network,
                *panel_mounts,
                *panel_environment,
                PANEL_IMAGE,
                "sh",
                "/app/scripts/docker-entrypoint.sh",
                "python",
                "-m",
                "gitea_webhook_panel_seed",
                timeout=600,
            )
            _docker(
                "run",
                "-d",
                "--name",
                panel,
                "--network",
                network,
                "--network-alias",
                "panel",
                "-p",
                f"127.0.0.1:{panel_port}:8000",
                *panel_mounts,
                *panel_environment,
                PANEL_IMAGE,
                "daphne",
                "-b",
                "0.0.0.0",
                "-p",
                "8000",
                "Tenon.asgi:application",
            )
            panel_started = True

            forged_probe_body = json.dumps(
                {
                    "repository": {"id": repository_id},
                    "after": "0" * 40,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            _wait_until(
                lambda: _http_request(
                    panel_port,
                    ROUTE_PATH,
                    method="POST",
                    body=forged_probe_body,
                    headers={
                        "Content-Type": "application/json",
                        "X-Gitea-Delivery": f"preflight-{suffix}",
                        "X-Gitea-Event": "push",
                        "X-Gitea-Event-Type": "push",
                        "X-Gitea-Signature": "0" * 64,
                    },
                )[0]
                == 403,
                timeout=60,
                label="actual signed scm-gitea webhook route",
            )

            _docker(
                "run",
                "-d",
                "--name",
                relay,
                "--network",
                network,
                "--network-alias",
                "webhook-relay",
                "--mount",
                f"type=bind,src={ROOT},dst=/app",
                "--mount",
                f"type=bind,src={capture_directory},dst=/capture",
                "-e",
                "SCM_GITEA_WEBHOOK_RELAY_PORT=8080",
                "-e",
                f"SCM_GITEA_WEBHOOK_RELAY_UPSTREAM=http://panel:8000{ROUTE_PATH}",
                "-e",
                "SCM_GITEA_WEBHOOK_RELAY_CAPTURE=/capture/delivery.json",
                PANEL_IMAGE,
                "python",
                "/app/plugins/scm-gitea/tests/e2e/gitea_webhook_relay.py",
            )
            relay_started = True
            _wait_until(
                lambda: _docker("inspect", relay, "--format", "{{.State.Running}}")
                == "true",
                timeout=20,
                label="webhook relay",
            )

            status, hook_payload, _headers = _http_json(
                gitea_port,
                f"/api/v1/repos/{username}/{repository_name}/hooks",
                method="POST",
                body={
                    "type": "gitea",
                    "config": {
                        "url": f"http://webhook-relay:8080{ROUTE_PATH}",
                        "content_type": "json",
                        "secret": webhook_secret,
                    },
                    "events": ["push"],
                    "active": True,
                },
                headers=authorization,
            )
            if status != 201:
                raise RuntimeError(f"Gitea webhook creation failed: {status} {hook_payload}")
            hook_id = int(hook_payload.get("id") or 0)
            if hook_id < 1:
                raise RuntimeError("Gitea webhook response omitted id")

            _run_git(("init", "-b", "main"), cwd=source_repository, token=token)
            _run_git(("config", "user.name", "SCM Gitea Webhook E2E"), cwd=source_repository, token=token)
            _run_git(
                ("config", "user.email", "scm-gitea-webhook-e2e@example.test"),
                cwd=source_repository,
                token=token,
            )
            (source_repository / "README.md").write_text(
                "real Gitea webhook delivery\n",
                encoding="utf-8",
            )
            _run_git(("add", "README.md"), cwd=source_repository, token=token)
            _run_git(("commit", "-m", "deliver webhook"), cwd=source_repository, token=token)
            commit_sha = _run_git(("rev-parse", "HEAD"), cwd=source_repository, token=token)
            _run_git(
                (
                    "remote",
                    "add",
                    "origin",
                    f"http://{username}:{token}@127.0.0.1:{gitea_port}/{username}/{repository_name}.git",
                ),
                cwd=source_repository,
                token=token,
            )
            _run_git(("push", "-u", "origin", "main"), cwd=source_repository, token=token)

            panel_database_path = panel_database / "panel.sqlite3"
            _wait_until(
                lambda: _binding_snapshot(panel_database_path, repository_id)[0] == commit_sha,
                timeout=45,
                label="Gitea push delivery to update GiteaRepositoryBinding.last_commit",
            )
            capture = _wait_until(
                lambda: _read_capture(capture_path) if capture_path.exists() else None,
                timeout=15,
                label="captured real Gitea webhook request",
            )
            if int(capture.get("response_status") or 0) != 200:
                raise RuntimeError(
                    "the real Gitea webhook was not accepted by the scm-gitea route: "
                    f"{capture.get('response_body')!r}"
                )
            captured_headers = capture.get("headers")
            if not isinstance(captured_headers, dict):
                raise RuntimeError("the Gitea relay did not capture request headers")
            forwarded_headers = {
                str(key): str(value) for key, value in captured_headers.items()
            }
            normalized_headers = {key.lower(): value for key, value in forwarded_headers.items()}
            delivery_id = normalized_headers.get("x-gitea-delivery", "")
            signature = normalized_headers.get("x-gitea-signature", "")
            if not delivery_id or len(signature) != 64:
                raise RuntimeError("captured Gitea webhook omitted immutable delivery headers")
            delivery_body = base64.b64decode(str(capture.get("body_base64") or ""), validate=True)
            task = _wait_until(
                lambda: _hook_task(gitea_data / "gitea" / "gitea.db", hook_id),
                timeout=15,
                label="persisted Gitea hook task",
            )
            task_delivery_id, task_event, task_delivered, task_succeeded, task_body = task
            if (
                task_delivery_id != delivery_id
                or task_event != "push"
                or task_delivered != 1
                or task_succeeded != 1
                or task_body.encode("utf-8") != delivery_body
            ):
                raise RuntimeError("captured callback does not match Gitea's successful hook task")

            before_commit, before_version, before_delivery_count = _binding_snapshot(
                panel_database_path,
                repository_id,
            )
            if before_commit != commit_sha or before_delivery_count != 1:
                raise RuntimeError("initial Gitea delivery did not persist exactly one binding update")

            duplicate_status, duplicate_raw, _headers = _http_request(
                panel_port,
                ROUTE_PATH,
                method="POST",
                body=delivery_body,
                headers=forwarded_headers,
            )
            duplicate_payload = json.loads(duplicate_raw.decode("utf-8"))
            if (
                duplicate_status != 200
                or duplicate_payload.get("data", {}).get("accepted") is not True
                or duplicate_payload.get("data", {}).get("duplicate") is not True
            ):
                raise RuntimeError(
                    f"same Gitea delivery was not idempotent: {duplicate_status} {duplicate_payload}"
                )
            duplicate_commit, duplicate_version, duplicate_delivery_count = _binding_snapshot(
                panel_database_path,
                repository_id,
            )
            if (
                duplicate_commit != before_commit
                or duplicate_version != before_version
                or duplicate_delivery_count != before_delivery_count
            ):
                raise RuntimeError("duplicate delivery mutated the repository binding or delivery ledger")

            forged_headers = dict(forwarded_headers)
            signature_key = next(
                (key for key in forged_headers if key.lower() == "x-gitea-signature"),
                "X-Gitea-Signature",
            )
            forged_headers[signature_key] = "0" * 64
            forged_status, forged_raw, _headers = _http_request(
                panel_port,
                ROUTE_PATH,
                method="POST",
                body=delivery_body,
                headers=forged_headers,
            )
            if forged_status != 403:
                raise RuntimeError(
                    "forged Gitea signature was not rejected by the actual route: "
                    f"{forged_status} {forged_raw.decode('utf-8', errors='replace')}"
                )
            forged_commit, forged_version, forged_delivery_count = _binding_snapshot(
                panel_database_path,
                repository_id,
            )
            if (
                forged_commit != before_commit
                or forged_version != before_version
                or forged_delivery_count != before_delivery_count
            ):
                raise RuntimeError("forged signature mutated the repository binding or delivery ledger")

            print(
                "Gitea webhook delivery E2E: ok "
                f"(Gitea 1.26.4 push {commit_sha}, duplicate idempotent, forged rejected)"
            )
        except BaseException as error:
            diagnostics = []
            if relay_started:
                diagnostics.append(f"relay logs:\n{_container_logs(relay)}")
            if panel_started:
                diagnostics.append(f"panel logs:\n{_container_logs(panel)}")
            if gitea_started:
                diagnostics.append(f"gitea logs:\n{_container_logs(gitea)}")
            if diagnostics and hasattr(error, "add_note"):
                error.add_note("\n\n".join(diagnostics))
            raise
        finally:
            for container in (relay, panel, gitea):
                subprocess.run(
                    ("docker", "rm", "-f", container),
                    check=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                )
            subprocess.run(
                ("docker", "network", "rm", network),
                check=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )


if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        print(str(error), file=sys.stderr)
        for note in getattr(error, "__notes__", ()):
            print(note, file=sys.stderr)
        raise
