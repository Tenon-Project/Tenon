"""PanelClient 插件启用闭环：按失败 code 分流的分支覆盖。

真实契约（src.apps.plugin.api.plugin_api）：
- enable 失败时 ``data.unapproved_permissions`` 给出待审批权限全集
  （code=PLUGIN_PERMISSION_APPROVAL_REQUIRED）；
- approve 请求字段为 ``approved_permissions``（无独立的 pending 查询端点）；
- 协议接受（PLUGIN_AGREEMENT_REQUIRED）与级联依赖确认
  （PLUGIN_DEPENDENCY_ENABLE_CONFIRMATION_REQUIRED）为启用前置；
- 沙箱禁用确认（PLUGIN_SANDBOX_CONFIRMATION_REQUIRED）必须人工确认，
  框架绝不自动确认。
"""
from __future__ import annotations

from typing import Any

import pytest

from src.acceptance.panel import PanelClient, PanelError, PanelReply


def _reply(http: int, code: str, data: Any = None, message: str = 'm') -> PanelReply:
    """按 HTTP 状态与业务码构造面板回复。"""
    return PanelReply(http=http, envelope={
        'status': 1 if http == 200 else 0,
        'message': message, 'code': code, 'data': data,
    })


class _ScriptedClient:
    """把 PanelClient 的 request/status 换成脚本化行为，捕获调用序列。"""

    def __init__(self, script: list[PanelReply],
                 statuses: list[str] | None = None) -> None:
        """装载脚本化回复并接管客户端的请求与状态查询。

        Args:
            script: enable 请求的回复序列。
            statuses: plugin_status 的返回值序列。
        """
        self.client = PanelClient('http://127.0.0.1:1')
        self.script = list(script)
        self.statuses = list(statuses) if statuses is not None else []
        self.calls: list[dict[str, Any]] = []
        self.client.request = self._request  # type: ignore[method-assign]
        self.client.plugin_status = self._status  # type: ignore[method-assign]

    def _request(self, method: str, path: str, *, body: Any = None,
                 headers: Any = None, auth: bool = True,
                 timeout: float | None = None) -> PanelReply:
        """替身请求：记录调用序列并从脚本中取回复。"""
        self.calls.append({'method': method, 'path': path, 'body': body,
                           'timeout': timeout})
        if path.endswith('/enable'):
            if not self.script:
                raise AssertionError('enable 调用超出脚本')
            return self.script.pop(0)
        return _reply(200, 'OK')

    def _status(self, _plugin_id: str) -> str:
        """替身状态查询：按脚本返回插件状态。"""
        if self.statuses:
            return self.statuses.pop(0)
        return 'disabled'


def test_enable_default_timeout_covers_cold_venv() -> None:
    """enable 默认超时必须覆盖冷启动 venv+pip（实测 3.5 分钟）。

    真实事件：180s 旧默认在面板同步安装依赖途中掐断请求，插件被留在
    error 态、审批闭环（第二轮更大权限集）尚未走完；回归断言默认
    读超时 ≥ 600s。
    """
    client = _ScriptedClient(script=[_reply(200, 'OK')])
    client.client.plugin_enable('p1')
    enable_call = next(c for c in client.calls
                       if c['path'].endswith('/enable'))
    assert enable_call['timeout'] is not None
    assert enable_call['timeout'] >= 600


def test_enable_ok_first_round() -> None:
    """验证首轮即成功时不附加依赖启用与沙箱确认标志。"""
    client = _ScriptedClient([_reply(200, 'OK')])
    client.client.plugin_enable_with_approval('p1')
    enables = [c for c in client.calls if c['path'].endswith('/enable')]
    assert len(enables) == 1
    assert enables[0]['body']['enable_dependencies'] is False
    assert enables[0]['body']['confirm_sandbox_disable'] is False


def test_permission_required_then_approve_and_enable() -> None:
    """验证权限待审批时按 approved_permissions 契约审批后重试启用。"""
    script = [
        _reply(400, 'PLUGIN_PERMISSION_APPROVAL_REQUIRED',
               {'unapproved_permissions': ['api.read', 'database.write']}),
        _reply(200, 'OK'),
    ]
    client = _ScriptedClient(script)
    client.client.plugin_enable_with_approval('p1')
    approve = [c for c in client.calls
               if c['path'].endswith('/permissions/approve')]
    assert len(approve) == 1
    # 字段契约：approved_permissions（历史上误写 permissions 导致后端忽略）
    assert approve[0]['body'] == {
        'approved_permissions': ['api.read', 'database.write'],
        'require_required': True,
    }
    assert len([c for c in client.calls if c['path'].endswith('/enable')]) == 2


def test_agreement_required_then_accept() -> None:
    """验证协议待接受时先接受协议再重试启用。"""
    script = [
        _reply(400, 'PLUGIN_AGREEMENT_REQUIRED',
               {'agreements': [{'id': 'data-terms'}]}),
        _reply(200, 'OK'),
    ]
    client = _ScriptedClient(script)
    client.client.plugin_enable_with_approval('p1')
    accept = [c for c in client.calls if c['path'].endswith('/agreements/accept')]
    assert accept and accept[0]['body'] == {'agreement_ids': ['data-terms']}


def test_dependency_confirmation_retries_with_flag() -> None:
    """验证级联依赖确认时第二轮携带 enable_dependencies 标志。"""
    script = [
        _reply(400, 'PLUGIN_DEPENDENCY_ENABLE_CONFIRMATION_REQUIRED',
               {'dependencies': [{'id': 'dep1'}]}),
        _reply(200, 'OK'),
    ]
    client = _ScriptedClient(script)
    client.client.plugin_enable_with_approval('p1')
    enables = [c for c in client.calls if c['path'].endswith('/enable')]
    assert len(enables) == 2
    assert enables[0]['body']['enable_dependencies'] is False
    assert enables[1]['body']['enable_dependencies'] is True


def test_sandbox_confirmation_never_auto_confirmed() -> None:
    """验证沙箱禁用确认永不被框架自动通过。"""
    script = [_reply(400, 'PLUGIN_SANDBOX_CONFIRMATION_REQUIRED')]
    client = _ScriptedClient(script)
    try:
        client.client.plugin_enable_with_approval('p1')
        raise AssertionError('沙箱确认不应被自动通过')
    except PanelError as exc:
        assert '沙箱' in str(exc)
    enables = [c for c in client.calls if c['path'].endswith('/enable')]
    assert len(enables) == 1
    assert enables[0]['body']['confirm_sandbox_disable'] is False


def test_unknown_code_fails_fast() -> None:
    """验证未知业务码直接失败，不进入重试。"""
    client = _ScriptedClient([_reply(500, 'BOOM')])
    try:
        client.client.plugin_enable_with_approval('p1')
        raise AssertionError('未知 code 应直接失败')
    except PanelError as exc:
        assert 'BOOM' in str(exc)
    assert len([c for c in client.calls if c['path'].endswith('/enable')]) == 1


def test_round_budget_exhausted_raises() -> None:
    """验证轮次预算耗尽时报错而非无限重试。"""
    def always_required() -> list[PanelReply]:
        """构造恒返回待审批的回复序列。"""
        return [_reply(400, 'PLUGIN_PERMISSION_APPROVAL_REQUIRED',
                       {'unapproved_permissions': ['api.read']})
                for _ in range(10)]

    client = _ScriptedClient(always_required())
    try:
        client.client.plugin_enable_with_approval('p1', max_rounds=3)
        raise AssertionError('轮次耗尽应失败')
    except PanelError as exc:
        assert '3 轮' in str(exc)


# ── approve 内部重试（两套派生口径的差集）──────────────────────


def _scripted_approve(
        replies: list[PanelReply]) -> tuple[PanelClient, list[dict[str, Any]]]:
    """把 request 换成脚本化回复，返回 (client, approve 调用的 body 序列)。"""
    client = PanelClient('http://127.0.0.1:1')
    calls: list[dict[str, Any]] = []
    it = iter(replies)

    def fake_request(method: str, path: str, *, body: Any = None,
                     headers: Any = None, auth: bool = True,
                     timeout: float | None = None) -> PanelReply:
        """替身请求：仅记录 approve 调用并按序返回回复。"""
        if path.endswith('/permissions/approve'):
            calls.append({'method': method, 'path': path, 'body': body})
        return next(it)

    client.request = fake_request  # type: ignore[method-assign]
    return client, calls


def test_approve_locked_retries_with_required_full_set() -> None:
    """enable 的 unapproved 集 ⊊ approve 的 required_approval 超集：
    按 LOCKED 回带的全集重试。"""
    client, calls = _scripted_approve([
        _reply(400, 'PLUGIN_REQUIRED_PERMISSION_LOCKED',
               {'unapproved_permissions': ['a', 'b'],
                'required_approval': ['a', 'b', 'c', 'd']}),
        _reply(200, 'OK', {'approved_permissions': ['a', 'b', 'c', 'd']}),
    ])
    client.plugin_approve_permissions('p1', ['a', 'b'])
    assert [c['body']['approved_permissions'] for c in calls] == [
        ['a', 'b'], ['a', 'b', 'c', 'd'],
    ]


def test_approve_not_declared_drops_invalid_and_retries() -> None:
    """跨插件依赖权限混入：剔除未声明者后重试；全被剔除则静默返回。"""
    client, calls = _scripted_approve([
        _reply(400, 'PLUGIN_PERMISSION_NOT_DECLARED',
               {'invalid_permissions': ['dep.model:read']}),
        _reply(200, 'OK'),
    ])
    client.plugin_approve_permissions('p1', ['own.read', 'dep.model:read'])
    assert [c['body']['approved_permissions'] for c in calls] == [
        ['own.read', 'dep.model:read'], ['own.read'],
    ]

    client2, calls2 = _scripted_approve([
        _reply(400, 'PLUGIN_PERMISSION_NOT_DECLARED',
               {'invalid_permissions': ['x']}),
    ])
    client2.plugin_approve_permissions('p1', ['x'])  # 全被剔除 → 静默
    assert len(calls2) == 1


def test_approve_unknown_code_raises() -> None:
    """验证审批遇未知业务码时抛 PanelError。"""
    client = PanelClient('http://127.0.0.1:1')
    client.request = (lambda *a, **k: _reply(500, 'BOOM'))  # type: ignore[method-assign]
    try:
        client.plugin_approve_permissions('p1', ['a'])
        raise AssertionError('未知 code 应失败')
    except PanelError as exc:
        assert 'BOOM' in str(exc)


def test_approve_empty_seed_no_request() -> None:
    """验证待审批集为空时不发起任何审批请求。"""
    called = []
    client = PanelClient('http://127.0.0.1:1')
    client.request = (lambda *a, **k: called.append(1)
                      or _reply(200, 'OK'))  # type: ignore[method-assign]
    client.plugin_approve_permissions('p1', [])
    assert not called


# ── 令牌吊销透明重登录 / 节点在线字段 ────────────────────────────


def test_request_relogin_on_token_revoked() -> None:
    """TOKEN_REVOKED（登录设备数上限挤掉最旧会话）：透明重登录一次并重试
    原请求（真实冒烟发现的缺陷：轮询期间旧 token 被新登录吊销）。"""
    client = PanelClient('http://127.0.0.1:1')
    client._credentials = ('admin', 'pw')
    logins: list[tuple[str, str]] = []
    scripted = iter([
        _reply(401, 'TOKEN_REVOKED'),
        _reply(200, 'OK', {'x': 1}),
    ])

    def fake_login(username: str, password: str,
                   device_name: str = 'acceptance-cli') -> int:
        """替身登录：记录凭据并刷新令牌。"""
        logins.append((username, password))
        client._token = 'new.jwt.token'
        return 1

    client.login = fake_login  # type: ignore[method-assign]
    client._request_once = (lambda *a, **k: next(scripted))  # type: ignore[method-assign]
    reply = client.request('GET', '/api/nodes/')
    assert reply.ok and reply.data() == {'x': 1}
    assert logins == [('admin', 'pw')]


def test_request_no_relogin_without_credentials() -> None:
    """无登录凭据时 401 原样返回，不尝试重登录。"""
    client = PanelClient('http://127.0.0.1:1')
    client._request_once = (lambda *a, **k: _reply(401, 'TOKEN_REVOKED'))  # type: ignore[method-assign]
    reply = client.request('GET', '/api/nodes/')
    assert reply.http == 401 and reply.code == 'TOKEN_REVOKED'


def test_node_online_reads_basedata() -> None:
    """在线状态在 baseData.online（真实契约：顶层 online 恒为空）。"""
    client = PanelClient('http://127.0.0.1:1')
    client.node_list = lambda search='', page_size=100: [  # type: ignore[method-assign]
        {'uuid': 'u1', 'online': None,
         'baseData': {'online': True, 'hostname': 'h1'}},
        {'uuid': 'u2', 'online': None, 'baseData': {'online': False}},
    ]
    assert client.node_online('u1') is True
    assert client.node_online('u2') is False
    assert client.node_online('nope') is False


def test_plugin_set_config_puts_values() -> None:
    """插件设置写入走 PUT /api/plugins/<id>/config，body 为
    {"values": {...}}（真实契约：update_plugin_config 的 section 归一）。"""
    client = _ScriptedClient(script=[])
    client.client.plugin_set_config('some-plugin', {'skip_verification': True})
    assert client.calls == [
        {'method': 'PUT', 'path': '/api/plugins/some-plugin/config',
         'body': {'values': {'skip_verification': True}}, 'timeout': None}]


def test_plugin_set_config_failure_raises() -> None:
    """写入失败（如 404 插件未启用 / 400 字段非法）必须抛 PanelError。"""
    client = PanelClient('http://127.0.0.1:1')
    client.request = (lambda method, path, **k:  # type: ignore[method-assign]
                      _reply(404, 'PLUGIN_UNAVAILABLE', message='插件不可用'))
    with pytest.raises(PanelError, match='插件不可用'):
        client.plugin_set_config('some-plugin', {'a': 1})
