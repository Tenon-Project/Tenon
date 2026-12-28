"""面板运维客户端：登录、安装、插件启用、节点凭据、guard 确认。

定位说明
========

本客户端只用于**环境搭建与探测**（栈初始化、插件启用审批闭环、节点接入、
guard 挑战确认、TOTP 绑定），不承担验收断言职责——验收主体是浏览器测试。
响应壳、登录密码传输契约（pqc1 信封，RSA 兼容回落）与产品真实契约一致。
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PQC_ENVELOPE_VERSION = 'pqc1'
PQC_KEM_PUBLIC_KEY_BYTES = 1568
PQC_HKDF_INFO = b'tenon.pwd.transport.pqc1'
_KEY_ID_RE = re.compile(r'^[A-Za-z0-9_-]{8,64}$')


class PanelError(RuntimeError):
    """面板请求失败（含 HTTP 状态与统一响应码）。"""

    def __init__(self, message: str, http: int | None = None, code: str | None = None) -> None:
        """构造面板错误。

        Args:
            message: 错误描述。
            http: HTTP 状态码，可为 None。
            code: 统一响应码，可为 None。
        """
        super().__init__(message)
        self.http = http
        self.code = code


def _base64url(value: bytes) -> str:
    """输出无填充 base64url 文本。"""
    return base64.urlsafe_b64encode(value).decode('ascii').rstrip('=')


def encrypt_password(pqc_bundle: Mapping[str, Any], password: str) -> str:
    """按当前公钥包封装登录口令（pqc1 优先，RSA 兼容回落）。"""
    version = pqc_bundle.get('envelope_version')
    if version == PQC_ENVELOPE_VERSION:
        key_id = pqc_bundle.get('key_id')
        encoded = pqc_bundle.get('public_key')
        if type(key_id) is not str or not _KEY_ID_RE.fullmatch(key_id) or type(encoded) is not str:
            raise PanelError('PQC 公钥包非法')
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) != PQC_KEM_PUBLIC_KEY_BYTES:
            raise PanelError('PQC 公钥长度非法')
        public = mlkem.MLKEM1024PublicKey.from_public_bytes(raw)
        shared, kem_ct = public.encapsulate()
        aes_key = HKDF(algorithm=hashes.SHA384(), length=32,
                       salt=key_id.encode('ascii'), info=PQC_HKDF_INFO).derive(shared)
        nonce = os.urandom(12)
        aad = f'{PQC_ENVELOPE_VERSION}.{key_id}'.encode('ascii')
        ct = AESGCM(aes_key).encrypt(nonce, password.encode('utf-8'), aad)
        return '.'.join((PQC_ENVELOPE_VERSION, key_id, _base64url(kem_ct),
                         _base64url(nonce), _base64url(ct)))
    if version is None:
        pem = pqc_bundle.get('public_key')
        if type(pem) is not str:
            raise PanelError('RSA 公钥不可用')
        public = serialization.load_pem_public_key(pem.encode('ascii'))
        if not isinstance(public, rsa.RSAPublicKey) or public.key_size < 2048:
            raise PanelError('RSA 公钥非法')
        ct = public.encrypt(password.encode('utf-8'),
                            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                         algorithm=hashes.SHA256(), label=None))
        return base64.b64encode(ct).decode('ascii')
    raise PanelError(f'不支持的密码信封版本：{version}')


@dataclass(frozen=True)
class PanelReply:
    """一次面板请求的结果（保留 HTTP 状态与原始统一响应）。"""

    http: int
    envelope: Mapping[str, Any] = field(repr=False)

    @property
    def ok(self) -> bool:
        """HTTP 2xx 且业务状态码为 1 时视为成功。"""
        return self.http >= 200 and self.http < 300 and self.envelope.get('status') == 1

    def data(self) -> Any:
        """成功时取 data；失败抛 PanelError。"""
        if not self.ok:
            raise PanelError(f'HTTP {self.http} code={self.envelope.get("code", "")} '
                             f'message={self.envelope.get("message", "")}',
                             self.http, str(self.envelope.get('code') or ''))
        return self.envelope.get('data')

    @property
    def code(self) -> str:
        """统一响应码文本。"""
        return str(self.envelope.get('code') or '')

    @property
    def message(self) -> str:
        """统一响应消息文本。"""
        value = self.envelope.get('message')
        return value if type(value) is str else str(value)


class PanelClient:
    """面向真实面板的运维客户端（固定源、有界读取、凭据不可覆盖）。"""

    # 令牌失效且重登录可恢复的 401 code（面板登录设备数上限会挤掉
    # 最旧会话的令牌，TOKEN_REVOKED 是正常现象而非故障）
    _REVOKABLE_TOKEN_CODES = frozenset({
        'TOKEN_REVOKED', 'TOKEN_EXPIRED', 'TOKEN_INVALID',
    })

    def __init__(self, base_url: str, timeout: float = 30.0) -> None:
        """解析面板基址并准备会话凭据存储。

        Args:
            base_url: 面板 API 基址。
            timeout: 单次请求超时秒数。
        """
        parsed = urlsplit(base_url)
        if parsed.scheme not in {'http', 'https'} or not parsed.hostname:
            raise PanelError(f'面板地址非法：{base_url}')
        if parsed.scheme == 'http' and parsed.hostname not in {'127.0.0.1', 'localhost', '::1'}:
            raise PanelError('明文 HTTP 面板地址必须为回环')
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout
        self._token = ''
        self._credentials: tuple[str, str] | None = None
        self._session = requests.Session()
        self._session.trust_env = False

    def request(self, method: str, path: str, *, body: Any = None,
                headers: Mapping[str, str] | None = None, auth: bool = True,
                timeout: float | None = None) -> PanelReply:
        """请求固定源下 /api/ 路径；调用方不可覆盖认证头。

        已登录且令牌被面板吊销（设备数上限挤占/过期/失效）时，透明重登录
        一次并重试原请求；重登录凭据只在 :meth:`login` 成功后记录。
        """
        reply = self._request_once(method, path, body=body, headers=headers,
                                   auth=auth, timeout=timeout)
        if (auth and reply.http == 401
                and reply.code in self._REVOKABLE_TOKEN_CODES
                and self._credentials is not None):
            username, password = self._credentials
            self.login(username, password)
            return self._request_once(method, path, body=body,
                                      headers=headers, auth=auth, timeout=timeout)
        return reply

    def _request_once(self, method: str, path: str, *, body: Any = None,
                      headers: Mapping[str, str] | None = None, auth: bool = True,
                      timeout: float | None = None) -> PanelReply:
        """单次 HTTP 请求（不触发重登录重试）。"""
        if not path.startswith('/api/'):
            raise PanelError(f'路径必须位于 /api/ 之下：{path}')
        merged = dict(headers or {})
        if self._token and auth:
            merged['Authorization'] = f'Bearer {self._token}'
        effective = self.timeout if timeout is None else timeout
        try:
            response = self._session.request(method, self.base_url + path, json=body,
                                             headers=merged, timeout=(5, effective),
                                             allow_redirects=False)
        except requests.RequestException as exc:
            raise PanelError(f'面板传输失败：{exc}') from exc
        content = response.content[:4 * 1024 * 1024]
        try:
            envelope = json.loads(content)
        except ValueError as exc:
            raise PanelError(f'HTTP {response.status_code} 响应不是 JSON') from exc
        if type(envelope) is not dict:
            raise PanelError(f'HTTP {response.status_code} 响应壳非法')
        return PanelReply(response.status_code, envelope)

    def close(self) -> None:
        """关闭连接池。"""
        self._session.close()

    # ── 认证 ────────────────────────────────────────────────────

    def login(self, username: str, password: str, device_name: str = 'acceptance-cli') -> int:
        """PQC 信封登录并核对身份，返回用户 ID；需要 2FA 时抛 PanelError。"""
        bundle = self.request('GET', '/api/auth/public-key', auth=False).data()
        encrypted = encrypt_password(bundle, password)
        reply = self.request('POST', '/api/auth/login', auth=False, body={
            'username': username, 'encrypted_password': encrypted, 'device_name': device_name,
        })
        if not reply.ok:
            raise PanelError(f'登录失败：{reply.message} (code={reply.code})', reply.http, reply.code)
        result = reply.data()
        if type(result) is not dict:
            raise PanelError('登录响应 data 非法')
        user = result.get('user')
        if type(user) is not dict or type(user.get('id')) is not int:
            raise PanelError('登录响应缺少用户身份')
        token = result.get('access') or result.get('access_token')
        if type(token) is not str or len(token.split('.')) != 3:
            raise PanelError('登录响应缺少 access token')
        self._token = token
        self._credentials = (username, password)
        me = self.request('GET', '/api/users/me').data()
        if type(me) is not dict or me.get('id') != user.get('id'):
            raise PanelError('登录身份与 /api/users/me 不一致')
        return int(user['id'])

    # ── 安装 ────────────────────────────────────────────────────

    def install_state(self) -> bool:
        """读取 /api/install/state（公开端点），返回是否已安装。"""
        reply = self.request('GET', '/api/install/state', auth=False)
        if reply.http == 404:
            return False
        data = reply.data() if reply.ok else None
        if type(data) is dict:
            return bool(data.get('installed'))
        return False

    # ── 插件 ────────────────────────────────────────────────────

    def plugin_list(self) -> list[dict[str, Any]]:
        """列出插件（id/status 等字段）。"""
        data = self.request('GET', '/api/plugins/').data()
        items = data.get('list') if type(data) is dict else data
        if type(items) is not list:
            raise PanelError('插件列表响应非法')
        return [item for item in items if type(item) is dict]

    def plugin_status(self, plugin_id: str) -> str:
        """返回指定插件状态（enabled/disabled/error…）。"""
        for item in self.plugin_list():
            if item.get('id') == plugin_id or item.get('plugin_id') == plugin_id:
                return str(item.get('status') or item.get('state') or '')
        return ''

    def plugin_approve_permissions(self, plugin_id: str,
                                   permissions: list[str]) -> None:
        """批准插件权限全集（幂等；请求字段契约为 ``approved_permissions``）。

        启用检查的待审批集（``get_declared_capability_approval_ids``）与 approve
        端点的必要集（``get_permissions_requiring_approval``）派生口径不同、后者
        是超集：按 ``PLUGIN_REQUIRED_PERMISSION_LOCKED`` 回带的
        ``data.required_approval`` 全集重试；跨插件依赖权限混入
        （``PLUGIN_PERMISSION_NOT_DECLARED``）时剔除未声明者再试。
        """
        pending = [item for item in permissions if type(item) is str]
        last_code = ''
        for _ in range(4):
            if not pending:
                return
            reply = self.request('POST', f'/api/plugins/{plugin_id}/permissions/approve',
                                 body={'approved_permissions': pending,
                                       'require_required': True})
            if reply.ok:
                return
            last_code = reply.code
            data = reply.envelope.get('data')
            data = data if type(data) is dict else {}
            if reply.code == 'PLUGIN_REQUIRED_PERMISSION_LOCKED':
                full = [item for item in (data.get('required_approval') or [])
                        if type(item) is str]
                if not full:
                    break
                pending = full
            elif reply.code == 'PLUGIN_PERMISSION_NOT_DECLARED':
                invalid = {item for item in (data.get('invalid_permissions') or [])
                           if type(item) is str}
                kept = [item for item in pending if item not in invalid]
                if not kept:
                    return  # 无本插件自声明者可批，交由 enable 报错定责
                pending = kept
            else:
                break
        raise PanelError(
            f'插件权限批准失败：{reply.message} (code={last_code})',
            reply.http, last_code)

    def plugin_accept_agreements(self, plugin_id: str,
                                 agreement_ids: list[str]) -> None:
        """接受插件协议（启用前置；按 id 幂等）。"""
        if not agreement_ids:
            return
        reply = self.request('POST', f'/api/plugins/{plugin_id}/agreements/accept',
                             body={'agreement_ids': agreement_ids})
        if not reply.ok:
            raise PanelError(f'插件协议接受失败：{reply.message}', reply.http, reply.code)

    def plugin_enable(self, plugin_id: str, timeout: float = 600.0,
                      enable_dependencies: bool = False) -> PanelReply:
        """发起启用（同步慢操作），返回原始响应（失败分支由调用方按 ``code`` 处置）。

        默认 600s：首次启用在 HTTP 请求内同步完成 venv 创建 +
        requirements 安装（training-core 冷启动实测约 3.5 分钟）；180s
        旧默认会在面板处理途中掐断请求，插件被留在 error 态而
        :meth:`plugin_enable_with_approval` 的审批轮次尚未走完。
        测试栈为本地环境，长超时不放大风险。
        """
        return self.request('POST', f'/api/plugins/{plugin_id}/enable', body={
            'confirm_sandbox_disable': False,
            'enable_dependencies': enable_dependencies,
        }, timeout=timeout)

    def plugin_enable_with_approval(self, plugin_id: str, max_rounds: int = 6) -> None:
        """启用闭环：启用 → 按失败 code 分流（权限审批/协议接受/级联依赖）→ 重试。

        未批准权限全集来自 enable 响应的
        ``data.unapproved_permissions``（code=PLUGIN_PERMISSION_APPROVAL_REQUIRED）；
        沙箱禁用确认（PLUGIN_SANDBOX_CONFIRMATION_REQUIRED）绝不自动确认——
        属高风险操作，需人工评审。
        """
        confirm_dependencies = False
        last_error = ''
        for _ in range(max_rounds):
            if self.plugin_status(plugin_id) == 'enabled':
                return
            reply = self.plugin_enable(plugin_id, enable_dependencies=confirm_dependencies)
            if reply.ok:
                return
            code = reply.code
            data = reply.envelope.get('data')
            data = data if type(data) is dict else {}
            if code == 'PLUGIN_PERMISSION_APPROVAL_REQUIRED':
                unapproved = [item for item in (data.get('unapproved_permissions') or [])
                              if type(item) is str]
                self.plugin_approve_permissions(plugin_id, unapproved)
            elif code == 'PLUGIN_AGREEMENT_REQUIRED':
                agreement_ids = [str(item.get('id'))
                                 for item in (data.get('agreements') or [])
                                 if type(item) is dict and item.get('id')]
                self.plugin_accept_agreements(plugin_id, agreement_ids)
            elif code == 'PLUGIN_DEPENDENCY_ENABLE_CONFIRMATION_REQUIRED':
                confirm_dependencies = True
            elif code == 'PLUGIN_SANDBOX_CONFIRMATION_REQUIRED':
                raise PanelError(
                    f'插件 {plugin_id} 禁用了沙箱保护：需人工确认后启用，验收框架拒绝自动确认',
                    reply.http, code)
            else:
                raise PanelError(f'插件启用失败：{reply.message} (code={code})',
                                 reply.http, code)
            last_error = f'code={code}'
        raise PanelError(f'插件 {plugin_id} 启用失败（{max_rounds} 轮）：{last_error}')

    def plugin_set_config(self, plugin_id: str, values: Mapping[str, Any]) -> None:
        """写入插件设置（``PUT /api/plugins/<id>/config``，section 为
        ``plugin.<id>``）。插件必须处于 enabled 状态（否则端点 404）。"""
        reply = self.request('PUT', f'/api/plugins/{plugin_id}/config',
                             body={'values': dict(values)})
        if not reply.ok:
            raise PanelError(f'插件设置写入失败：{reply.message} (code={reply.code})',
                             reply.http, reply.code)

    # ── 节点 ────────────────────────────────────────────────────

    def node_list(self, search: str = '', page_size: int = 100) -> list[dict[str, Any]]:
        """节点列表（含 uuid/name/status 等字段）。"""
        params = f'?search={requests.utils.quote(search)}&page=1&pageSize={page_size}'
        data = self.request('GET', f'/api/nodes/{params}').data()
        if type(data) is not dict or type(data.get('list')) is not list:
            raise PanelError('节点列表响应非法')
        return [item for item in data['list'] if type(item) is dict]

    def node_uuid_by_name(self, name: str) -> str | None:
        """按名称精确匹配节点 UUID。"""
        for item in self.node_list(search=name):
            if item.get('name') == name:
                return str(item.get('uuid') or '') or None
        return None

    def node_add(self, name: str, description: str = '') -> dict[str, Any]:
        """添加节点，返回 {node_uuid, node_name, token(一次性接入密钥), server_host}。"""
        data = self.request('POST', '/api/nodes/', body={
            'node_name': name, 'node_description': description, 'node_tags': [],
        }).data()
        if type(data) is not dict or not data.get('node_uuid'):
            raise PanelError('添加节点响应缺少 node_uuid')
        return data

    def node_bootstrap_token(self, node_uuid: str) -> str:
        """按 node_uuid 签发一次性 mTLS bootstrap token。"""
        data = self.request('POST', f'/api/nodes/{node_uuid}/bootstrap-token', body={}).data()
        if type(data) is dict:
            token = data.get('token') or data.get('bootstrap_token')
            if type(token) is str and token:
                return token
        if type(data) is str and data:
            return data
        raise PanelError('bootstrap token 响应非法')

    def node_online(self, uuid: str) -> bool:
        """节点是否在线。

        真实列表契约：顶层 ``online`` 可空，在线状态位于 ``baseData.online``
        （NodeBaseDataSerializer），顶层与 baseData 都看。
        """
        for item in self.node_list(search=''):
            if item.get('uuid') == uuid:
                if item.get('online') is True:
                    return True
                status = str(item.get('status') or '').lower()
                if status in {'online', '在线', 'true', '1'}:
                    return True
                base = item.get('baseData')
                if isinstance(base, dict):
                    if base.get('online') is True:
                        return True
                    base_status = str(base.get('status') or '').lower()
                    if base_status in {'online', '在线', 'true', '1'}:
                        return True
                return False
        return False

    # ── guard ───────────────────────────────────────────────────

    def guard_confirmations(self, status: str = '', page_size: int = 50) -> list[dict[str, Any]]:
        """我的确认单列表（可按状态过滤）。"""
        query = f'?pageSize={page_size}'
        if status:
            query = f'?status={status}&pageSize={page_size}'
        data = self.request('GET', f'/api/guard/confirmations{query}').data()
        if type(data) is not dict or type(data.get('list')) is not list:
            raise PanelError('确认单列表响应非法')
        return [item for item in data['list'] if type(item) is dict]

    def guard_find_challenge(self, kind_id: str, status: str = 'challenged') -> dict[str, Any] | None:
        """按 kind_id 查找指定状态的确认单。"""
        for item in self.guard_confirmations(status=status):
            if item.get('kind_id') == kind_id:
                return item
        return None

    def guard_confirm(self, challenge_id: str, phrase: str,
                      step_up_code: str = '', step_up_method: str = '') -> None:
        """确认挑战（phrase + 可选 step_up）。"""
        body: dict[str, Any] = {'phrase': phrase}
        if step_up_code:
            body['step_up_code'] = step_up_code
        if step_up_method:
            body['step_up_method'] = step_up_method
        self.request('POST', f'/api/guard/confirm/{challenge_id}', body=body).data()

    def guard_wait_terminal(self, challenge_id: str, timeout: float = 90.0,
                            interval: float = 2.0) -> str:
        """轮询确认单至终态（outbox 异步执行），返回终态 status。"""
        terminal = {'succeeded', 'failed', 'cancelled', 'expired', 'rejected'}
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for item in self.guard_confirmations(page_size=100):
                if item.get('id') == challenge_id:
                    status = str(item.get('status') or '')
                    if status in terminal:
                        return status
            time.sleep(interval)
        raise PanelError(f'确认单 {challenge_id} 未在 {timeout:.0f}s 内到达终态')

    # ── 2FA ─────────────────────────────────────────────────────

    def two_factor_bind_start(self, method: str = 'totp') -> dict[str, Any]:
        """发起 2FA 绑定，返回含 otpauth URI/secret 的数据。"""
        data = self.request('POST', '/api/auth/2fa/bind/start', body={'method': method}).data()
        if type(data) is not dict:
            raise PanelError('2FA 绑定启动响应非法')
        return data

    def two_factor_bind_confirm(self, code: str) -> None:
        """用 TOTP 码确认绑定。"""
        self.request('POST', '/api/auth/2fa/bind/confirm', body={'code': code}).data()
