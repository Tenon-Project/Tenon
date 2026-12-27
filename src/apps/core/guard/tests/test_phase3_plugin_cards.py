"""Guard Phase 3 插件自定义确认卡片与 SDK 预览构造器测试。"""
from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

import pytest
from django.test import override_settings
from rest_framework.test import APIClient

from src.apps.core.guard.approval.service import serialize_request
from src.apps.core.guard.contracts import (
    ActorKind,
    CodeBlock as HostCodeBlock,
    ConfirmStrength,
    Diff as HostDiff,
    FilesBlock as HostFilesBlock,
    GuardActor,
    GuardDenied,
    GuardIntent,
    GuardKindSpec,
    Headline as HostHeadline,
    ImpactBlock as HostImpactBlock,
    KeyValues as HostKeyValues,
    Outcome,
    PlanBlock as HostPlanBlock,
    PreviewBundle as HostPreviewBundle,
    RequestStatus,
    Risk,
    RiskPolicy,
    Summary as HostSummary,
    TargetsBlock as HostTargetsBlock,
    ToolArgsBlock as HostToolArgsBlock,
)
from src.apps.core.guard.models import GuardConfirmation, GuardRequest
from src.apps.core.guard.presentation import preflight_to_dict
from src.apps.core.guard.preview_schema import REDACTED_VALUE, parse_plugin_preview
from src.apps.core.guard.registry import build_registry, default_guard_registry
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.core.guard.services.plugin_cards import (
    STRICT_CSP_META,
    STRICT_CSP_POLICY,
    build_plugin_card_srcdoc,
)
from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context
from src.apps.plugin.guard_registration import (
    register_plugin_guard,
    unregister_plugin_guard,
)
from src.apps.user_manager.models import User
from src.plugin_sdk import guard as guard_sdk


@dataclass(frozen=True)
class _CardPayload:
    """测试用最小载荷 schema：仅含 name 字段。"""

    name: str


class _PlainHandlers:
    """测试用纯文本 handler 集合（无插件卡片 UI）。"""

    def summary(self, payload):
        """返回操作摘要文本。"""
        return f"op:{payload.get('name')}"

    def preview(self, payload, risk):
        """返回仅含 Summary 块的预览包。"""
        return HostPreviewBundle(blocks=(HostSummary(text="plain"),))

    def execute(self, ctx):
        """空执行器，不产生副作用。"""
        return None


def _auth_client(user: User) -> APIClient:
    """构造携带指定用户 JWT 的测试客户端。"""
    from src.util.jwtUtils import generate_access_token

    client = APIClient()
    client.credentials(
        HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id, user.userName)}"
    )
    return client


def _register_card_plugin(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    plugin_id: str,
    kind_short_id: str = "custom_op",
    ui_component: str = "frontend/card.html",
    file_content: bytes = b"<html><head><title>x</title></head><body>ok</body></html>",
):
    """在临时目录搭建带自定义确认卡片的插件并注册到 Guard 注册表。"""
    plugin_dir = tmp_path / plugin_id
    contracts_dir = plugin_dir / "contracts"
    contracts_dir.mkdir(parents=True)
    (contracts_dir / "op.json").write_text(
        json.dumps(
            {
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            }
        ),
        encoding="utf-8",
    )
    if ui_component:
        card_file = plugin_dir / ui_component
        card_file.parent.mkdir(parents=True, exist_ok=True)
        card_file.write_bytes(file_content)

    kind_decl: dict[str, object] = {
        "id": kind_short_id,
        "label": {"zh-CN": "自定义操作", "en": "Custom Op"},
        "payload_schema": "contracts/op.json",
        "base_risk": "high",
        "scope_kind": "system",
    }
    if ui_component:
        kind_decl["ui_component"] = ui_component

    manifest = {
        "api_version": 2,
        "guard": {"kinds": [kind_decl]},
    }
    token = enter_plugin_context(plugin_id, [], str(plugin_dir), True)
    try:
        @guard_sdk.summary(kind_short_id)
        def summarize(payload):
            """SDK summary 处理器：返回卡片摘要文本。"""
            return f"card:{payload['name']}"

        @guard_sdk.preview(kind_short_id)
        def preview(payload, risk):
            """SDK preview 处理器：返回带标题与摘要块的预览包字典。"""
            return guard_sdk.PreviewBundle(
                headline=guard_sdk.Headline(
                    action="custom_action",
                    object_kind="resource",
                    count=1,
                    object_label=str(payload["name"]),
                ),
                blocks=(guard_sdk.Summary(text=f"preview:{payload['name']}"),),
            ).to_dict()

        @guard_sdk.executor(kind_short_id)
        def execute(ctx):
            """SDK executor 处理器：直接返回成功结果。"""
            return guard_sdk.ExecuteResult(ok=True)
    finally:
        exit_plugin_context(token)

    monkeypatch.setattr(
        "src.apps.plugin.guard_registration.PluginSandbox.execute_safe",
        lambda self, pid, func, *args, **kwargs: func(*args),
    )
    registry = build_registry([])
    register_plugin_guard(
        plugin_id,
        manifest,
        plugin_dir=str(plugin_dir),
        permissions=(),
        sandbox_disabled=True,
        registry=registry,
    )
    return plugin_dir, registry


def test_sdk_preview_builders_roundtrip_through_parse_plugin_preview() -> None:
    """src/plugin_sdk/guard.py 全量构造器 .to_dict() 可通过 parse_plugin_preview() 往返。"""
    bundle = guard_sdk.PreviewBundle(
        version=2,
        headline=guard_sdk.Headline(
            action="deploy",
            object_kind="node",
            count=2,
            object_label="edge-cluster",
        ),
        blocks=(
            guard_sdk.Summary(text="部署前摘要"),
            guard_sdk.KeyValues(
                items=(("region", "cn-east"), ("api_token", "raw-secret")),
                redacted_keys=("custom_key",),
            ),
            guard_sdk.CodeBlock(
                code="systemctl restart app",
                language="shell",
                danger_spans=(guard_sdk.DangerSpan(start=0, end=9, reason="重启服务"),),
            ),
            guard_sdk.Diff(before="replicas: 1", after="replicas: 3"),
            guard_sdk.TargetsBlock(
                kind="node",
                total=5,
                items=(
                    guard_sdk.TargetRef(
                        id="n-1",
                        label="node-1",
                        status="online",
                        note="主节点",
                    ),
                ),
            ),
            guard_sdk.FilesBlock(
                items=(
                    guard_sdk.FileRef(
                        name="pkg.tar.gz",
                        size=4096,
                        dest_path="/opt/pkg.tar.gz",
                        overwrite=True,
                        sha256_short="abc123def456",
                    ),
                )
            ),
            guard_sdk.PlanBlock(
                strategy="rolling",
                steps=(
                    guard_sdk.PlanStep(
                        label="批次1",
                        detail="更新1台",
                        at="2027-01-01T00:00:00Z",
                        batch=1,
                    ),
                ),
            ),
            guard_sdk.ImpactBlock(
                reversible=True,
                undo_window_s=300,
                factors=(
                    guard_sdk.ImpactFactor(
                        label_key="guard.impact.restart",
                        risk=3,
                        detail="短暂中断连接",
                    ),
                ),
            ),
            guard_sdk.ToolArgsBlock(
                tool_name="cluster_exec",
                tool_title="执行命令",
                rationale="升级配置",
                args=(
                    guard_sdk.ToolArgItem(key="host", value="node-1", redacted=False),
                    guard_sdk.ToolArgItem(key="password", value="pw-123", redacted=False),
                ),
            ),
        ),
    )

    as_dict = bundle.to_dict()
    dumped = json.dumps(as_dict, ensure_ascii=False)
    parsed = parse_plugin_preview(json.loads(dumped))

    assert isinstance(parsed, HostPreviewBundle)
    assert parsed.version == 2
    assert parsed.headline == HostHeadline(
        action="deploy",
        object_kind="node",
        count=2,
        object_label="edge-cluster",
    )
    assert len(parsed.blocks) == 9
    assert isinstance(parsed.blocks[0], HostSummary)
    assert isinstance(parsed.blocks[1], HostKeyValues)
    assert dict(parsed.blocks[1].items)["api_token"] == REDACTED_VALUE
    assert "custom_key" in parsed.blocks[1].redacted_keys
    assert isinstance(parsed.blocks[2], HostCodeBlock)
    assert parsed.blocks[2].danger_spans[0].reason == "重启服务"
    assert isinstance(parsed.blocks[3], HostDiff)
    assert parsed.blocks[3].after == "replicas: 3"
    assert isinstance(parsed.blocks[4], HostTargetsBlock)
    assert parsed.blocks[4].total == 5
    assert parsed.blocks[4].items[0].label == "node-1"
    assert isinstance(parsed.blocks[5], HostFilesBlock)
    assert parsed.blocks[5].items[0].overwrite is True
    assert isinstance(parsed.blocks[6], HostPlanBlock)
    assert parsed.blocks[6].steps[0].batch == 1
    assert isinstance(parsed.blocks[7], HostImpactBlock)
    assert parsed.blocks[7].undo_window_s == 300
    assert parsed.blocks[7].factors[0].risk == Risk.HIGH
    assert isinstance(parsed.blocks[8], HostToolArgsBlock)
    assert parsed.blocks[8].args[1].value == REDACTED_VALUE
    assert parsed.blocks[8].args[1].redacted is True

    # 验证 src/plugin_sdk/guard.py 顶层无 src.apps.* 导入
    sdk_source = Path("src/plugin_sdk/guard.py").read_text(encoding="utf-8")
    tree = ast.parse(sdk_source)
    for node in tree.body:
        if isinstance(node, ast.Import):
            assert all(not alias.name.startswith("src.apps") for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("src.apps")


def test_build_plugin_card_srcdoc_html_strips_base_and_forged_csp_and_injects_strict_csp(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """HTML 卡片剥离 <base> 与伪造 CSP，并强制注入严格 CSP 到 <head> 顶部。"""
    raw_html = (
        "<!DOCTYPE html><html><HEAD lang='en'>"
        '<BASE href="https://evil.example/hijack/">'
        '<meta http-equiv="Content-Security-Policy" content="default-src * \'unsafe-eval\'">'
        "<META HTTP-EQUIV='content-security-policy-report-only' content=\"default-src *\">"
        '<meta name="viewport" content="width=device-width">'
        "</HEAD><body><div>Card</div></body></html>"
    ).encode("utf-8")
    _, registry = _register_card_plugin(
        monkeypatch,
        tmp_path,
        plugin_id="card_html_demo",
        ui_component="frontend/card.html",
        file_content=raw_html,
    )
    try:
        result = build_plugin_card_srcdoc("plugin:card_html_demo/custom_op", registry=registry)
        assert result["kind_id"] == "plugin:card_html_demo/custom_op"
        assert result["plugin_id"] == "card_html_demo"
        assert result["sha256"] == hashlib.sha256(raw_html).hexdigest()
        srcdoc = result["srcdoc"]
        assert "<BASE" not in srcdoc and "<base" not in srcdoc.lower()
        assert "unsafe-eval" not in srcdoc
        assert "content-security-policy-report-only" not in srcdoc.lower()
        assert '<meta name="viewport" content="width=device-width">' in srcdoc
        assert STRICT_CSP_META in srcdoc
        assert STRICT_CSP_POLICY in srcdoc
        head_idx = srcdoc.lower().index("<head")
        csp_idx = srcdoc.index(STRICT_CSP_META)
        viewport_idx = srcdoc.index("viewport")
        assert head_idx < csp_idx < viewport_idx
    finally:
        unregister_plugin_guard("card_html_demo", registry=registry)


def test_build_plugin_card_srcdoc_html_without_head_prepends_head_shell(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """无 <head> 的 HTML 卡片由宿主重建规范外壳并在 <head> 顶部注入严格 CSP。"""
    raw_html = b"<div id='card'>No Head Fragment</div><script>console.log(1)</script>"
    _, registry = _register_card_plugin(
        monkeypatch,
        tmp_path,
        plugin_id="card_nohead_demo",
        ui_component="frontend/fragment.html",
        file_content=raw_html,
    )
    try:
        result = build_plugin_card_srcdoc("plugin:card_nohead_demo/custom_op", registry=registry)
        srcdoc = result["srcdoc"]
        assert srcdoc.startswith('<!DOCTYPE html><html><head><meta charset="utf-8">')
        assert STRICT_CSP_META in srcdoc
        assert (
            srcdoc.index("<head>")
            < srcdoc.index(STRICT_CSP_META)
            < srcdoc.index("</head>")
            < srcdoc.index("<body>")
        )
        assert '<div id="card">No Head Fragment</div>' in srcdoc
    finally:
        unregister_plugin_guard("card_nohead_demo", registry=registry)


def test_build_plugin_card_srcdoc_js_and_mjs_wrap_and_escape_script_close(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """.js 与 .mjs 卡片包裹在最小 HTML 壳中，正确使用脚本标签并转义 </script。"""
    js_bytes = b"const s = '</script><script>alert(1)</SCRIPT>'; console.log(s);"
    _, reg_js = _register_card_plugin(
        monkeypatch,
        tmp_path / "js",
        plugin_id="card_js_demo",
        ui_component="frontend/card.js",
        file_content=js_bytes,
    )
    try:
        res_js = build_plugin_card_srcdoc("plugin:card_js_demo/custom_op", registry=reg_js)
        assert res_js["sha256"] == hashlib.sha256(js_bytes).hexdigest()
        srcdoc_js = res_js["srcdoc"]
        assert STRICT_CSP_META in srcdoc_js
        assert '<div id="app"></div>' in srcdoc_js
        assert "<script>" in srcdoc_js
        assert '<script type="module">' not in srcdoc_js
        assert r"<\/script><script>alert(1)<\/script>" in srcdoc_js
        # 确保内联文本中不再有未转义的 </script>（仅最外层闭合标签有一个）
        assert srcdoc_js.lower().count("</script>") == 1
    finally:
        unregister_plugin_guard("card_js_demo", registry=reg_js)

    mjs_bytes = b"export const init = () => '</script>';"
    _, reg_mjs = _register_card_plugin(
        monkeypatch,
        tmp_path / "mjs",
        plugin_id="card_mjs_demo",
        ui_component="frontend/card.mjs",
        file_content=mjs_bytes,
    )
    try:
        res_mjs = build_plugin_card_srcdoc("plugin:card_mjs_demo/custom_op", registry=reg_mjs)
        assert res_mjs["sha256"] == hashlib.sha256(mjs_bytes).hexdigest()
        srcdoc_mjs = res_mjs["srcdoc"]
        assert STRICT_CSP_META in srcdoc_mjs
        assert '<div id="app"></div>' in srcdoc_mjs
        assert '<script type="module">' in srcdoc_mjs
        assert r"<\/script>" in srcdoc_mjs
        assert srcdoc_mjs.lower().count("</script>") == 1
    finally:
        unregister_plugin_guard("card_mjs_demo", registry=reg_mjs)


@pytest.mark.django_db
@override_settings(
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "guard-phase3-meta-test",
        }
    }
)
def test_preflight_serialize_request_and_act_return_plugin_card_ui(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """preflight、serialize_request(detail=True) 与 act 正确返回 plugin_card_ui。"""
    _, registry = _register_card_plugin(
        monkeypatch,
        tmp_path / "with_ui",
        plugin_id="card_ui_meta",
        ui_component="frontend/card.html",
    )
    _, plain_registry = _register_card_plugin(
        monkeypatch,
        tmp_path / "no_ui",
        plugin_id="card_no_ui_meta",
        ui_component="",
    )
    try:
        user = User.objects.create(
            userName="phase3-meta-user",
            password="x",
            passwordSalt="phase3-meta-salt",
            disable=False,
        )
        actor = GuardActor(kind=ActorKind.USER, user_id=int(user.pk))
        entry = GuardEntry(registry)
        monkeypatch.setattr(
            "src.apps.core.guard.services.policy.get_preset",
            lambda: "personal",
        )
        monkeypatch.setattr(
            "src.apps.core.guard.services.routing.get_preset",
            lambda: "personal",
        )

        # 1. preflight 命中 plugin + ui_component
        pre = entry.preflight(
            GuardIntent(kind_id="plugin:card_ui_meta/custom_op", payload={"name": "box1"}),
            actor,
        )
        assert pre.outcome == Outcome.CONFIRM
        assert pre.plugin_card_ui == {
            "plugin_id": "card_ui_meta",
            "kind_id": "plugin:card_ui_meta/custom_op",
        }
        pre_dict = preflight_to_dict(pre)
        assert pre_dict["plugin_card_ui"] == {
            "plugin_id": "card_ui_meta",
            "kind_id": "plugin:card_ui_meta/custom_op",
        }

        # 无 ui_component 的插件返回 None
        pre_plain = GuardEntry(plain_registry).preflight(
            GuardIntent(kind_id="plugin:card_no_ui_meta/custom_op", payload={"name": "box2"}),
            actor,
        )
        assert pre_plain.plugin_card_ui is None
        assert preflight_to_dict(pre_plain)["plugin_card_ui"] is None

        # 内置非 plugin: kind 即使设了 ui_component 也必须为 None
        builtin_kind = GuardKindSpec(
            id="builtin.fake_ui",
            owner="guard",
            label_key="guard.kinds.fake",
            payload_schema=_CardPayload,
            base_risk=Risk.NONE,
            scope_kind="system",
            assessors=(),
            grant_match_fields=(),
            handlers=_PlainHandlers,
            ui_component="frontend/ignored.html",
        )
        builtin_reg = build_registry([builtin_kind])
        pre_builtin = GuardEntry(builtin_reg).preflight(
            GuardIntent(kind_id="builtin.fake_ui", payload={"name": "x"}),
            actor,
        )
        assert pre_builtin.plugin_card_ui is None
        assert preflight_to_dict(pre_builtin)["plugin_card_ui"] is None

        # 2. serialize_request(..., detail=True)
        req = GuardRequest.objects.create(
            kind_id="plugin:card_ui_meta/custom_op",
            requester_kind=ActorKind.USER.value,
            requester_user_id=user.pk,
            scope_kind="system",
            scope_id="sys",
            risk=int(Risk.HIGH),
            payload={"name": "box1"},
            payload_hash="a" * 64,
            policy_snapshot={},
            status=RequestStatus.PENDING.value,
            summary="card:box1",
            idempotency_key="p3-detail-ui-1",
        )
        detail = serialize_request(req, detail=True, registry=registry)
        assert detail["plugin_card_ui"] == {
            "plugin_id": "card_ui_meta",
            "kind_id": "plugin:card_ui_meta/custom_op",
        }
        detail_no_ui = serialize_request(req, detail=True, registry=plain_registry)
        assert detail_no_ui["plugin_card_ui"] is None

        # 3. GET /api/guard/act/<ticket> (act_info)
        confirmation = GuardConfirmation.objects.create(
            kind_id="plugin:card_ui_meta/custom_op",
            actor_kind="user",
            actor_user_id=user.pk,
            owner_user_id=user.pk,
            mode="async",
            strength=ConfirmStrength.CLICK.value,
            status="challenged",
            payload={"name": "box1"},
            payload_hash="b" * 64,
        )
        ticket_data = {
            "guard_id": str(confirmation.id),
            "recipient_user_id": user.pk,
            "revision": confirmation.revision,
        }
        with (
            patch("src.apps.core.guard.api.views.load_ticket", return_value=ticket_data),
            patch("src.apps.core.guard.api.views.default_guard_registry", return_value=registry),
        ):
            resp = _auth_client(user).get("/api/guard/act/p3-ticket")
        assert resp.status_code == 200
        assert resp.json()["data"]["plugin_card_ui"] == {
            "plugin_id": "card_ui_meta",
            "kind_id": "plugin:card_ui_meta/custom_op",
        }

        with (
            patch("src.apps.core.guard.api.views.load_ticket", return_value=ticket_data),
            patch(
                "src.apps.core.guard.api.views.default_guard_registry",
                return_value=builtin_reg,
            ),
        ):
            resp_none = _auth_client(user).get("/api/guard/act/p3-ticket")
        assert resp_none.status_code == 200
        assert resp_none.json()["data"]["plugin_card_ui"] is None
    finally:
        unregister_plugin_guard("card_ui_meta", registry=registry)
        unregister_plugin_guard("card_no_ui_meta", registry=plain_registry)


@pytest.mark.django_db
@override_settings(
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "guard-phase3-api-test",
        }
    }
)
def test_plugin_card_endpoint_auth_success_and_rejections(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """GET /api/guard/plugin-card 校验鉴权、成功返回、非 plugin: kind 及未声明 ui_component 拒绝。"""
    raw_html = b"<html><head></head><body>Plugin Card</body></html>"
    _, card_registry = _register_card_plugin(
        monkeypatch,
        tmp_path / "with_ui",
        plugin_id="card_api_demo",
        ui_component="frontend/card.html",
        file_content=raw_html,
    )
    _, no_ui_registry = _register_card_plugin(
        monkeypatch,
        tmp_path / "no_ui",
        plugin_id="card_api_noui",
        ui_component="",
    )
    merged_registry = build_registry(
        [
            *card_registry.kinds.values(),
            *no_ui_registry.kinds.values(),
            *default_guard_registry().kinds.values(),
        ]
    )
    try:
        user = User.objects.create(
            userName="phase3-api-user",
            password="x",
            passwordSalt="phase3-api-salt",
            disable=False,
        )
        # 未认证拒绝
        anon = APIClient()
        unauth = anon.get("/api/guard/plugin-card", {"kind_id": "plugin:card_api_demo/custom_op"})
        assert unauth.status_code == 401

        client = _auth_client(user)
        with patch(
            "src.apps.core.guard.services.plugin_cards.default_guard_registry",
            return_value=merged_registry,
        ):
            # 成功返回
            ok_resp = client.get(
                "/api/guard/plugin-card",
                {"kind_id": "plugin:card_api_demo/custom_op"},
            )
            assert ok_resp.status_code == 200
            data = ok_resp.json()["data"]
            assert data["kind_id"] == "plugin:card_api_demo/custom_op"
            assert data["plugin_id"] == "card_api_demo"
            assert data["sha256"] == hashlib.sha256(raw_html).hexdigest()
            assert STRICT_CSP_META in data["srcdoc"]

            # 非 plugin: kind 拒绝
            builtin_resp = client.get(
                "/api/guard/plugin-card",
                {"kind_id": "cluster.command.execute"},
            )
            assert builtin_resp.status_code in {400, 403}

            # 未声明 ui_component 的插件 kind 拒绝
            no_ui_resp = client.get(
                "/api/guard/plugin-card",
                {"kind_id": "plugin:card_api_noui/custom_op"},
            )
            assert no_ui_resp.status_code in {400, 403}

            # 空 kind_id 与未知参数拒绝
            empty_resp = client.get("/api/guard/plugin-card", {"kind_id": "   "})
            assert empty_resp.status_code == 400
            missing_resp = client.get("/api/guard/plugin-card")
            assert missing_resp.status_code == 400
            extra_resp = client.get(
                "/api/guard/plugin-card",
                {"kind_id": "plugin:card_api_demo/custom_op", "extra": "1"},
            )
            assert extra_resp.status_code == 400
    finally:
        unregister_plugin_guard("card_api_demo", registry=card_registry)
        unregister_plugin_guard("card_api_noui", registry=no_ui_registry)
