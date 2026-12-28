"""生成 SDK 风格 Tenon 插件的脚手架。"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path


PLUGIN_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


@dataclass(frozen=True)
class ScaffoldResult:
    """脚手架结果：插件 ID、目录与已写入文件清单。"""

    plugin_id: str
    plugin_dir: str
    files: tuple[str, ...]

    def to_dict(self) -> dict:
        """转为可序列化字典。"""
        return {
            "plugin_id": self.plugin_id,
            "plugin_dir": self.plugin_dir,
            "files": list(self.files),
        }


def _assert_plugin_id(plugin_id: str) -> str:
    """校验插件 ID 非空且仅含合法字符。

    Args:
        plugin_id: 候选插件 ID。

    Returns:
        去除首尾空白后的合法插件 ID。

    Raises:
        ValueError: ID 为空或含非法字符时抛出。
    """
    plugin_id = str(plugin_id or "").strip()
    if not plugin_id:
        raise ValueError("plugin_id 不能为空")
    if not PLUGIN_ID_RE.match(plugin_id):
        raise ValueError("plugin_id 只能包含字母、数字、下划线和连字符")
    return plugin_id


def _py_identifier(plugin_id: str) -> str:
    """把插件 ID 转成合法的 Python 标识符。"""
    return re.sub(r"\W+", "_", plugin_id).strip("_") or "plugin"


def _write_new(path: Path, content: str, *, force: bool) -> bool:
    """写入新文件；已存在且未指定 ``force`` 时跳过。"""
    if path.exists() and not force:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def _manifest_template(plugin_id: str, name: str, author: str, description: str) -> str:
    """生成示例 ``plugin.yaml`` 清单模板。"""
    return f"""id: {plugin_id}
name: {name}
version: 0.1.0
author: {author}
description: {description}
manifest_version: 1
api_version: 2
sdk_version: "^3.0"

permissions:
  - permission: api.route
    purpose:
      zh-CN: 提供插件示例 HTTP API
      en: Provide the sample plugin HTTP API
    effect:
      zh-CN: 已授权用户可以访问插件示例接口
      en: Authorized users can access the sample plugin endpoint
  - permission: event.subscribe
    purpose:
      zh-CN: 订阅示例事件
      en: Subscribe to sample events
    effect:
      zh-CN: 插件可以通过 `@plugin.event(...)` 监听领域事件
      en: The plugin can listen to domain events via `@plugin.event(...)`
  - permission: audit.define
    purpose:
      zh-CN: 声明插件示例审计动作
      en: Declare the sample audit action
    effect:
      zh-CN: 审计日志可以识别插件示例接口访问
      en: Audit logs can identify sample endpoint access
  - permission: audit.write
    purpose:
      zh-CN: 写入插件示例审计日志
      en: Write sample plugin audit logs
    effect:
      zh-CN: 用户访问插件接口时会记录审计日志
      en: Access to the plugin endpoint is recorded in audit logs

audit_actions:
  - action: 访问插件示例接口
    module: API
    description: 用户访问 {name} 示例接口

api_routes:
  - path: hello
    handler: api_hello
    required_permission: managePlugins
    methods:
      - GET
"""


def _backend_template(plugin_id: str) -> str:
    """生成插件 backend 入口模板（生命周期、事件与示例 API）。"""
    return f'''from src.plugin_sdk import Plugin, PluginEvent
from src.plugin_sdk.request import load_request


plugin = Plugin("{plugin_id}")


@plugin.lifecycle("load")
def on_load(ctx):
    ctx.log.info("插件已加载")


@plugin.event("plugin.example.ready")
def on_plugin_ready(ctx, event: PluginEvent):
    ctx.log.info("插件收到示例事件", data=event.data)


@plugin.handler("api_hello")
def api_hello(ctx, request):
    req = load_request(request)
    user_id = req.user_id
    if user_id:
        ctx.audit.write(user_id, "访问插件示例接口", "API", "hello")
    return ctx.http.success({{"message": "Hello from {plugin_id}!", "params": req.data_dict(), "client_ip": req.client_ip}})
'''


def _test_template(plugin_id: str) -> str:
    """生成插件示例测试模板（manifest ID 与 backend 导出断言）。"""
    return f'''import importlib.util
from pathlib import Path

import yaml


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def test_manifest_has_expected_id():
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["id"] == "{plugin_id}"


def test_backend_exports_sdk_plugin():
    spec = importlib.util.spec_from_file_location("{_py_identifier(plugin_id)}_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.plugin.plugin_id == "{plugin_id}"
'''


def _readme_template(plugin_id: str, name: str) -> str:
    """生成插件 README 模板（含 SDK 用法提示与本地校验命令）。"""
    return f"""# {name}

这是一个 Tenon SDK 插件。

事件回调会收到 `PluginEvent`，订阅接口会返回可关闭的 `EventSubscription`。
请求可以通过 `load_request()` 包装成 `PluginRequest`，统一读取 query、body、headers 和身份。
常见的分页和类型转换也已经内置：`req.query_int()`、`req.query_bool()`、`req.query_list()`、`req.query_choice()`、`req.preferred_language()`、`req.pagination()`。
如果插件设置或表单字段是 JSON 字符串，也可以直接使用 `src.plugin_sdk.parse_json()`、`parse_json_object()`、`parse_json_list()`。
如果你需要做严格校验，也可以直接使用 `src.plugin_sdk.validation` 里的 `require_mapping()`、`reject_unknown_fields()`、`validate_enum()` 等纯函数。
需要临时目录时，优先用 `self.ctx.temp_storage.tempdir()`；需要下载对象到本地临时文件时，优先用 `self.ctx.object_storage.download_to_tempfile()`。
如果已有本地文件路径，优先用 `self.ctx.object_storage.upload_file()`；如果是内存中的 bytes，继续用 `self.ctx.object_storage.write()`。

## 本地校验

```bash
python -m src.plugin_sdk.tools.cli validate .
python -m src.plugin_sdk.tools.cli package . --output dist
```

## 安装

将打包产物上传到 Tenon 插件管理页面，或放入宿主仓库的 `plugins/{plugin_id}` 后执行插件启用流程。
"""


def scaffold_plugin(
    plugin_id: str,
    target_dir: str | os.PathLike[str],
    *,
    name: str = "",
    author: str = "",
    description: str = "",
    force: bool = False,
    with_frontend: bool = False,
    with_tests: bool = True,
) -> ScaffoldResult:
    """在目标目录下生成一个新插件脚手架。

    Args:
        plugin_id: 插件 ID，仅允许字母、数字、下划线和连字符。
        target_dir: 脚手架父目录。
        name: 显示名称；缺省用 ``plugin_id``。
        author: 作者名；缺省为 ``Tenon Developer``。
        description: 插件描述；缺省自动生成。
        force: 目录已存在且非空时是否覆盖写入。
        with_frontend: 是否生成前端配置组件。
        with_tests: 是否生成示例测试。

    Returns:
        脚手架结果，含插件目录与已写入文件。

    Raises:
        ValueError: 插件 ID 非法时抛出。
        FileExistsError: 目录已存在且非空且未指定 ``force`` 时抛出。
    """
    plugin_id = _assert_plugin_id(plugin_id)
    target = Path(target_dir).resolve()
    plugin_dir = target / plugin_id
    if plugin_dir.exists() and any(plugin_dir.iterdir()) and not force:
        raise FileExistsError(f"插件目录已存在且非空: {plugin_dir}")

    display_name = name or plugin_id
    author_name = author or "Tenon Developer"
    desc = description or f"{display_name} plugin"

    written: list[str] = []
    files = {
        plugin_dir / "plugin.yaml": _manifest_template(plugin_id, display_name, author_name, desc),
        plugin_dir / "backend" / "__init__.py": _backend_template(plugin_id),
        plugin_dir / "README.md": _readme_template(plugin_id, display_name),
        plugin_dir / ".gitignore": "data/\nlogs/\n__pycache__/\n*.pyc\ndist/\n",
    }
    if with_tests:
        files[plugin_dir / "tests" / "test_manifest.py"] = _test_template(plugin_id)
    if with_frontend:
        files[plugin_dir / "frontend" / "Config.vue"] = """<template>
  <section class="plugin-config">
    <h2>{{ title }}</h2>
  </section>
</template>

<script setup>
defineProps({
  title: {
    type: String,
    default: "插件配置",
  },
})
</script>
"""

    for path, content in files.items():
        if _write_new(path, content, force=force):
            written.append(str(path))

    return ScaffoldResult(
        plugin_id=plugin_id,
        plugin_dir=str(plugin_dir),
        files=tuple(written),
    )
