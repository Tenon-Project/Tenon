"""插件前端预编译、隔离构建、原子升级拒绝、静态鉴权优化与权限撤销回归测试。"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from django.test import RequestFactory, override_settings

from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.core.contracts.context import RequestContext
from src.apps.plugin.core.frontend_builder import (
    build_plugin_frontend,
    discover_plugin_frontend_spec,
    verify_frontend_manifest,
)
from src.apps.plugin.core.static_access_cache import (
    PluginStaticMeta,
    bump_plugin_runtime_revision,
    check_user_plugin_static_permission,
)


def _create_minimal_plugin(root: Path, plugin_id: str, vue_source: str, *, with_frontend: bool = True) -> Path:
    plugin_dir = root / plugin_id
    plugin_dir.mkdir(parents=True, exist_ok=True)
    yaml_lines = [
        f"id: {plugin_id}",
        f"name: {plugin_id}",
        "version: '1.0.0'",
    ]
    if with_frontend:
        yaml_lines.append("config_entry: ConfigPanel.vue")
    (plugin_dir / "plugin.yaml").write_text("\n".join(yaml_lines) + "\n", encoding="utf-8")
    if with_frontend:
        fe = plugin_dir / "frontend"
        fe.mkdir(parents=True, exist_ok=True)
        (fe / "ConfigPanel.vue").write_text(vue_source, encoding="utf-8")
        (fe / "i18n").mkdir(exist_ok=True)
        (fe / "i18n" / "zh-CN.json").write_text('{"hello": "你好"}', encoding="utf-8")
        # 写入恶意的 package.json postinstall 脚本，确认宿主构建器绝不会执行插件自带脚本
        (fe / "package.json").write_text(
            json.dumps({"scripts": {"build": "exit 99", "postinstall": "touch PWNED"}}),
            encoding="utf-8",
        )
    return plugin_dir


def test_build_plugin_frontend_isolated_ignores_plugin_scripts_and_hashes_content(tmp_path):
    plugin_dir = _create_minimal_plugin(
        tmp_path,
        "demo_prebuilt",
        "<template><div class='box'>{{ msg }}</div></template>\n"
        "<script setup lang='ts'>import { ref } from 'vue'; const msg = ref('v1');</script>\n"
        "<style scoped>.box { color: red; }</style>\n",
    )
    res1 = build_plugin_frontend(plugin_dir, plugin_id="demo_prebuilt")
    assert res1.ok, res1.error
    assert res1.has_frontend is True
    assert len(res1.build_hash) == 64
    assert not (plugin_dir / "frontend" / "PWNED").exists()

    ok, manifest, err = verify_frontend_manifest(plugin_dir, plugin_id="demo_prebuilt", verify_hashes=True)
    assert ok, err
    js_rel = manifest["entries"]["ConfigPanel.vue"]["js"]
    assert js_rel.startswith("assets/")
    js_text = (plugin_dir / "frontend" / "dist" / js_rel).read_text(encoding="utf-8")
    assert "exports.default" in js_text or "default" in js_text
    assert "v1" in js_text
    assert "zh-CN" in manifest["i18n"]

    # 即使版本号未变，修改源码 1 字节，build_hash 也必须变化
    (plugin_dir / "frontend" / "ConfigPanel.vue").write_text(
        "<template><div class='box'>{{ msg }}</div></template>\n"
        "<script setup lang='ts'>import { ref } from 'vue'; const msg = ref('v2');</script>\n"
        "<style scoped>.box { color: red; }</style>\n",
        encoding="utf-8",
    )
    res2 = build_plugin_frontend(plugin_dir, plugin_id="demo_prebuilt")
    assert res2.ok
    assert res2.build_hash != res1.build_hash


def test_build_plugin_frontend_rejects_unapproved_external_dependency(tmp_path):
    plugin_dir = _create_minimal_plugin(
        tmp_path,
        "demo_bad_dep",
        "<template><div/></template>\n"
        "<script setup lang='ts'>import evil from 'not-in-host-whitelist'; console.log(evil);</script>\n",
    )
    res = build_plugin_frontend(plugin_dir, plugin_id="demo_bad_dep")
    assert res.ok is False
    assert "白名单" in res.error or "not-in-host-whitelist" in res.error


def test_backend_only_plugin_skips_frontend_build(tmp_path):
    plugin_dir = _create_minimal_plugin(tmp_path, "demo_backend_only", "", with_frontend=False)
    spec = discover_plugin_frontend_spec(plugin_dir)
    assert spec.has_frontend is False
    res = build_plugin_frontend(plugin_dir, plugin_id="demo_backend_only")
    assert res.ok is True
    assert res.has_frontend is False


@pytest.mark.django_db
def test_static_serving_blocks_raw_source_in_production_and_enforces_revocation(tmp_path):
    from src.apps.plugin.api.plugin_api import get_plugin_static

    plugin_dir = _create_minimal_plugin(
        tmp_path,
        "demo_prod_static",
        "<template><div>ok</div></template>\n<script setup>const a = 1;</script>\n",
    )
    res = build_plugin_frontend(plugin_dir, plugin_id="demo_prod_static")
    assert res.ok
    ok, manifest, _ = verify_frontend_manifest(plugin_dir, plugin_id="demo_prod_static")
    assert ok and manifest is not None
    js_rel = manifest["entries"]["ConfigPanel.vue"]["js"]

    meta = PluginStaticMeta(
        plugin_id="demo_prod_static",
        enabled=True,
        plugin_dir=str(plugin_dir),
        version="1.0.0",
        build_hash=manifest["build_hash"],
        api_compat_version="1",
        frontend_manifest=manifest,
        required_permissions_any=("plugin.demo_prod_static.view",),
        allows_any_authenticated=False,
        fetched_at=0.0,
    )

    rf = RequestFactory()
    def _make_req(path: str, user_id: int = 7, etag: str = ""):
        headers = {"HTTP_IF_NONE_MATCH": etag} if etag else {}
        req = rf.get(path, **headers)
        req.context = RequestContext(
            request_id="req-static-1",
            principal=AuthPrincipal.from_user(user_id=user_id, username="alice"),
        )
        return req

    with override_settings(DEBUG=False):
        with patch("src.apps.plugin.core.static_access_cache.get_plugin_static_meta", return_value=meta), \
             patch("src.apps.plugin.core.static_access_cache.check_user_plugin_static_permission", return_value=True):
            # 生产模式禁止直接拉取原始 .vue 源码
            raw_resp = get_plugin_static(_make_req("/api/plugins/demo_prod_static/static/ConfigPanel.vue"), "demo_prod_static", "ConfigPanel.vue")
            assert raw_resp.status_code == 404

            # 允许拉取已验证预编译产物并返回强内容指纹 ETag + 私有受控缓存
            built_resp = get_plugin_static(_make_req(f"/api/plugins/demo_prod_static/static/dist/{js_rel}"), "demo_prod_static", f"dist/{js_rel}")
            assert built_resp.status_code == 200
            etag = built_resp["ETag"]
            assert "private" in built_resp["Cache-Control"]
            built_resp.close()

            # 相同 ETag 命中 304
            not_mod = get_plugin_static(_make_req(f"/api/plugins/demo_prod_static/static/dist/{js_rel}", etag=etag), "demo_prod_static", f"dist/{js_rel}")
            assert not_mod.status_code == 304

        # 撤权后即使携带合法 ETag，服务端仍必须立即拒绝（403），缓存命中绝不代替权限检查
        with patch("src.apps.plugin.core.static_access_cache.get_plugin_static_meta", return_value=meta), \
             patch("src.apps.plugin.core.static_access_cache.check_user_plugin_static_permission", return_value=False):
            denied = get_plugin_static(_make_req(f"/api/plugins/demo_prod_static/static/dist/{js_rel}", etag=etag), "demo_prod_static", f"dist/{js_rel}")
            assert denied.status_code == 403

        # 插件禁用后立即拒绝（404）
        disabled_meta = PluginStaticMeta(**{**meta.__dict__, "enabled": False})
        with patch("src.apps.plugin.core.static_access_cache.get_plugin_static_meta", return_value=disabled_meta):
            gone = get_plugin_static(_make_req(f"/api/plugins/demo_prod_static/static/dist/{js_rel}", etag=etag), "demo_prod_static", f"dist/{js_rel}")
            assert gone.status_code == 404


def test_verify_frontend_manifest_detects_tampered_artifact(tmp_path):
    plugin_dir = _create_minimal_plugin(
        tmp_path,
        "demo_tamper",
        "<template><div>ok</div></template>\n<script setup>const x = 1;</script>\n",
    )
    res = build_plugin_frontend(plugin_dir, plugin_id="demo_tamper")
    assert res.ok
    ok, manifest, _ = verify_frontend_manifest(plugin_dir, plugin_id="demo_tamper")
    assert ok and manifest is not None
    js_rel = manifest["entries"]["ConfigPanel.vue"]["js"]
    # 篡改产物内容后必须校验失败
    (plugin_dir / "frontend" / "dist" / js_rel).write_text("console.log('tampered');", encoding="utf-8")
    ok2, _, err2 = verify_frontend_manifest(plugin_dir, plugin_id="demo_tamper", verify_hashes=True)
    assert ok2 is False
    assert "内容指纹" in err2


def test_worker_handler_registered_for_plugin_frontend_build():
    import src.apps.workers.handlers  # noqa: F401
    from src.apps.workers.task_queue import get_handler

    assert get_handler("plugin.frontend.build") is not None
    rev1 = bump_plugin_runtime_revision("demo_x")
    rev2 = bump_plugin_runtime_revision("demo_x")
    assert rev2 >= rev1
    assert check_user_plugin_static_permission(None, PluginStaticMeta("x", True, "", "", "", "1", None, (), True, 0.0)) is False
