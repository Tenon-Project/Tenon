"""面向属主可靠输出的认证机密传输信封。

仅 Panel 宿主派生 X25519 私钥；Node 在既有的签名命令中收到公钥，并在交给
持久化网关传输前用全新的临时协议密钥与 GCM nonce 封存源字节。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from uuid import UUID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_VERSION = 1
_DOMAIN = b"tenon-owner-reliable-output-v1"
_OWNER_ACTION = re.compile(r"plugin:[A-Za-z0-9_.-]{1,64}:output_frame")
_HANDLE = re.compile(r"dispatch-[0-9a-f]{64}")
_HEX32 = re.compile(r"[0-9a-f]{64}")
_POS = 2**53-1
_META = ("job_id","request_id","seq","stream","stream_offset")
_FIELDS = frozenset((*_META,"version","key_id","ephemeral_public","nonce","ciphertext_b64"))
_RAW_FIELDS = frozenset((*_META,"phase","bytes_b64","overlap_b64","raw_digest","overlap_digest"))
_DELTA_FIELDS = (_RAW_FIELDS - {"overlap_b64"}) | {"tail_digest"}
_PREFIX_FIELDS = _DELTA_FIELDS | {"prefix_length"}
_GAP_FIELDS = frozenset((*_META,"phase","record_type","gap_size","observed_from_ms","observed_to_ms"))

def _valid_payload(payload, *, allow_gap=False):
    if type(payload) is not dict or payload.get("phase") != "launch":
        return False
    fields = set(payload)
    if fields in (_RAW_FIELDS, _DELTA_FIELDS):
        return True
    if not allow_gap:
        return False
    if fields == _PREFIX_FIELDS:
        prefix,offset = payload.get("prefix_length"),payload.get("stream_offset")
        return type(prefix) is int and type(offset) is int and 0 <= prefix <= min(65536,offset)
    if fields == _GAP_FIELDS:
        size,offset,first,last = (payload.get(k) for k in
                                 ("gap_size","stream_offset","observed_from_ms","observed_to_ms"))
        return (payload.get("record_type") == "gap" and all(type(x) is int for x in (size,offset,first,last))
                and 0 < size <= _POS and 0 <= offset <= _POS-size and 0 < first <= last <= _POS)
    return False


class OutputEnvelopeError(ValueError):
    """输出信封校验、加密或解密失败时抛出的错误。"""
    pass

def _canonical(value):
    """把值序列化为键排序、紧凑分隔的规范化 ASCII JSON 字节。"""
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def _uuid(value):
    """校验字符串是规范形式的 UUID 并原样返回。

    Raises:
        OutputEnvelopeError: 值不是规范 UUID 字符串时抛出。
    """
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError()
    except (ValueError,TypeError,AttributeError):
        raise OutputEnvelopeError("invalid output envelope identity") from None
    return value

def _scope(node_uuid,action,job,handle):
    """构造并校验输出信封的作用域字段（节点、动作、任务与请求标识）。

    Raises:
        OutputEnvelopeError: 动作或句柄格式非法，或标识不是规范 UUID 时抛出。
    """
    if type(action) is not str or not _OWNER_ACTION.fullmatch(action) or type(handle) is not str or not _HANDLE.fullmatch(handle):
        raise OutputEnvelopeError("invalid output envelope scope")
    return {"version":_VERSION,"node_uuid":_uuid(node_uuid),"action":action,"job_id":_uuid(job),"request_id":handle}

def _meta(node_uuid,action,value):
    """构造并校验输出信封的元数据（作用域 + 序号、流偏移与流名）。

    Raises:
        OutputEnvelopeError: 序号/偏移越界、流名非法或作用域校验失败时抛出。
    """
    scope=_scope(node_uuid,action,value.get("job_id"),value.get("request_id"))
    seq,offset,stream=value.get("seq"),value.get("stream_offset"),value.get("stream")
    if type(seq) is not int or type(offset) is not int or not 0<=seq<=_POS or not 0<=offset<=_POS or stream not in ("stdout","stderr"):
        raise OutputEnvelopeError("invalid output envelope position")
    return {**scope,"seq":seq,"stream_offset":offset,"stream":stream}

def _public(value):
    """把 64 位十六进制字符串解析为 X25519 公钥对象。

    Raises:
        OutputEnvelopeError: 值不是合法十六进制公钥时抛出。
    """
    if type(value) is not str or not _HEX32.fullmatch(value):
        raise OutputEnvelopeError("invalid output envelope public key")
    return X25519PublicKey.from_public_bytes(bytes.fromhex(value))

def _pub_bytes(key):
    """返回 X25519 公钥的原始 32 字节表示。"""
    return key.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)

def _kid(public):
    """按域分隔串与公钥字节派生密钥标识（key id）的 SHA-256 十六进制。"""
    return hashlib.sha256(_DOMAIN+b"/kid/"+_pub_bytes(public)).hexdigest()

def _derive(shared,aad):
    """用 HKDF-SHA256 从协议共享密钥与附加认证数据派生 32 字节 AES-GCM 密钥。"""
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=hashlib.sha256(_DOMAIN+b"/agreement").digest(),
                info=_DOMAIN+b"/aead/"+hashlib.sha256(aad).digest()).derive(shared)

def seal_output(node_uuid,action,payload,public_key,*,allow_gap=False):
    """用接收方公钥加密属主输出帧，返回可经网关传输的信封字典。

    Args:
        node_uuid: 目标节点 UUID。
        action: 属主输出动作标识（``plugin:<id>:output_frame`` 形式）。
        payload: 源输出帧字典，字段须与 ``_RAW_FIELDS`` 完全一致且 phase 为 launch。
        public_key: 接收方 X25519 公钥的 64 位十六进制字符串。

    Returns:
        含元数据、版本、key_id、临时公钥、nonce 与 Base64 密文的信封字典。

    Raises:
        OutputEnvelopeError: 源帧非法、超过大小上限或加密失败时抛出。
    """
    if not _valid_payload(payload,allow_gap=allow_gap):
        raise OutputEnvelopeError("invalid source output frame")
    recipient=_public(public_key)
    metadata=_meta(node_uuid,action,payload)
    ephemeral=X25519PrivateKey.generate()
    ephemeral_public=_pub_bytes(ephemeral.public_key()).hex()
    nonce=os.urandom(12)
    metadata.update(key_id=_kid(recipient),ephemeral_public=ephemeral_public,nonce=nonce.hex())
    aad=_canonical(metadata)
    raw=_canonical(payload)
    if len(raw)>110_000:
        raise OutputEnvelopeError("source output frame exceeds bound")
    try:
        key=_derive(ephemeral.exchange(recipient),aad)
        cipher=AESGCM(key).encrypt(nonce,raw,aad)
    except Exception:
        raise OutputEnvelopeError("output encryption failed") from None
    return {**{key:payload[key] for key in _META},"version":_VERSION,"key_id":metadata["key_id"],
            "ephemeral_public":ephemeral_public,"nonce":nonce.hex(),"ciphertext_b64":base64.b64encode(cipher).decode("ascii")}

def _private(secret,node_uuid,action,job,handle):
    """用宿主秘密与规范化作用域经 HKDF 派生 X25519 私钥。

    Raises:
        OutputEnvelopeError: 秘密长度不足 32 字符或作用域校验失败时抛出。
    """
    if type(secret) is not str or len(secret)<32:
        raise OutputEnvelopeError("host output envelope key unavailable")
    scope=_scope(node_uuid,action,job,handle)
    seed=HKDF(algorithm=hashes.SHA256(),length=32,salt=hashlib.sha256(_DOMAIN+b"/host-key").digest(),
              info=_DOMAIN+b"/private/"+_canonical(scope)).derive(secret.encode("utf-8"))
    return X25519PrivateKey.from_private_bytes(seed)

def host_public_key(node_uuid,action,job,handle,*,secret):
    """按宿主秘密与输出作用域派生宿主 X25519 公钥并返回十六进制。"""
    return _pub_bytes(_private(secret,node_uuid,action,job,handle).public_key()).hex()

def open_output(node_uuid,action,envelope,*,secrets,allow_gap=False):
    """校验并解密输出信封，返回源输出帧字典。

    在密钥轮换列表（1-5 个秘密）中按 key_id 找到匹配私钥后做 X25519 协议
    与 AES-GCM 解密，并复验明文结构与元数据一致性。

    Args:
        node_uuid: 节点 UUID。
        action: 属主输出动作标识。
        envelope: 加密信封字典，字段须与 ``_FIELDS`` 完全一致。
        secrets: 宿主秘密轮换列表（1-5 项）。

    Returns:
        解密后的源输出帧字典。

    Raises:
        OutputEnvelopeError: 信封格式非法、认证失败、超出边界或无可用密钥版本时抛出。
    """
    if (type(envelope) is not dict or set(envelope)!=_FIELDS or envelope.get("version")!=_VERSION
            or type(envelope.get("version")) is not int):
        raise OutputEnvelopeError("invalid encrypted output envelope")
    metadata=_meta(node_uuid,action,envelope)
    ephemeral=_public(envelope.get("ephemeral_public"))
    kid,nonce,encoded=envelope.get("key_id"),envelope.get("nonce"),envelope.get("ciphertext_b64")
    if (type(kid) is not str or not _HEX32.fullmatch(kid) or type(nonce) is not str
            or re.fullmatch(r"[0-9a-f]{24}",nonce) is None or type(encoded) is not str or len(encoded)>146_700):
        raise OutputEnvelopeError("invalid encrypted output envelope")
    try:
        ciphertext=base64.b64decode(encoded,validate=True)
        if not 17<=len(ciphertext)<=110_016 or base64.b64encode(ciphertext).decode("ascii")!=encoded:
            raise ValueError()
    except Exception:
        raise OutputEnvelopeError("invalid encrypted output frame bytes") from None
    metadata.update(key_id=kid,ephemeral_public=envelope["ephemeral_public"],nonce=nonce)
    aad=_canonical(metadata)
    if not isinstance(secrets,(tuple,list)) or not 1<=len(secrets)<=5:
        raise OutputEnvelopeError("host output key rotation configuration invalid")
    try:
        for secret in secrets:
            recipient=_private(secret,node_uuid,action,envelope["job_id"],envelope["request_id"])
            if _kid(recipient.public_key())!=kid:
                continue
            key=_derive(recipient.exchange(ephemeral),aad)
            raw=AESGCM(key).decrypt(bytes.fromhex(nonce),ciphertext,aad)
            payload=json.loads(raw)
            if (not _valid_payload(payload,allow_gap=allow_gap)
                    or any(payload[k]!=envelope[k] for k in _META) or _canonical(payload)!=raw):
                raise ValueError()
            return payload
    except Exception:
        raise OutputEnvelopeError("encrypted output authentication failed") from None
    raise OutputEnvelopeError("output key version unavailable; retained frame can retry")

def settings_public_key(node_uuid,action,job,handle):
    """用 Django settings 的 SECRET_KEY 派生宿主输出公钥（十六进制）。"""
    from django.conf import settings
    return host_public_key(node_uuid,action,job,handle,secret=settings.SECRET_KEY)

def registered_output_gap_capable(owner):
    from src.apps.core.business_logs.execution_binding import BINDING, is_gap_runner
    if not is_gap_runner(owner):
        return False
    from src.apps.plugin.core.registry import PluginRegistry
    registry = PluginRegistry()
    spec = registry.get_node_action(f"plugin:{owner}:output_batch")
    return bool(spec and spec.get("needs_signature") is True
                and spec.get("direction") == "node_to_panel" and spec.get("protocol_version") == 8
                and registry.get_plugin_api(BINDING.owner, BINDING.commit_gap))


def settings_open_output(node_uuid,action,envelope,*,allow_gap=False):
    """用 settings 主密钥与后备密钥轮换列表解密输出信封。"""
    from django.conf import settings
    keys=(settings.SECRET_KEY,*tuple(getattr(settings,"SECRET_KEY_FALLBACKS",())))
    return open_output(node_uuid,action,envelope,secrets=keys,allow_gap=allow_gap)
