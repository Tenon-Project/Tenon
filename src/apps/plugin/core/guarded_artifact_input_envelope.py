"""域隔离且有界的加密受保护输入传输：Panel 端封装加密，Node 端解封解密。"""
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

CHUNK_BYTES = 512 * 1024
MAX_ARTIFACT_BYTES = 1024 ** 3
def valid_owner(owner):
    """校验 owner 标识是否为合法字符串。"""
    return type(owner) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", owner) is not None
BINDING_FIELDS = frozenset({"node_uuid","job_id","project_id","exec_handle_id","attempt_generation","artifact_id","path","size_bytes","sha256"})
CHUNK_FIELDS = frozenset({"offset","next_offset","chunk_sha256"})
SEALED_FIELDS = frozenset({"version","key_id","ephemeral_public","nonce","ciphertext_b64"})
DOMAIN = b"tenon-guarded-artifact-input-v1"
_HEX = re.compile(r"[0-9a-f]{64}")
_HANDLE = re.compile(r"dispatch-[0-9a-f]{64}")

class GuardedInputError(ValueError):
    """安全的固定错误，绝不包含负载字节或私钥材料。"""

def canonical(value):
    """将值序列化为规范化 JSON 字节串（键排序、紧凑分隔、纯 ASCII）。"""
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def _uuid(value):
    """校验并返回规范化 UUID 字符串，非法时抛出 GuardedInputError。"""
    try:
        if type(value) is not str or str(UUID(value)) != value: raise ValueError()
    except (TypeError,ValueError,AttributeError):
        raise GuardedInputError("invalid guarded input identity") from None
    return value

def _digest(value):
    """校验并返回十六进制摘要字符串，非法时抛出 GuardedInputError。"""
    if type(value) is not str or not _HEX.fullmatch(value):
        raise GuardedInputError("invalid guarded input digest")
    return value

def path_parts(value):
    """校验路径合法性并拆分为路径段元组，非法时抛出 GuardedInputError。"""
    if (type(value) is not str or not value or len(value.encode("utf-8",errors="surrogatepass"))>512
            or any(ord(ch)<32 or ord(ch)==127 or 0xD800<=ord(ch)<=0xDFFF or ch in "\\:" for ch in value)):
        raise GuardedInputError("invalid guarded input path")
    parts=value.split("/")
    if len(parts)>16 or any(not p or p in {".",".."} or p.endswith((" ",".")) or len(p.encode("utf-8"))>255 for p in parts):
        raise GuardedInputError("invalid guarded input path")
    return tuple(parts)

def binding(owner, value):
    """校验受保护输入绑定字段并附加 owner，非法时抛出 GuardedInputError。"""
    if not valid_owner(owner) or not isinstance(value,dict) or set(value)!=BINDING_FIELDS:
        raise GuardedInputError("invalid guarded input binding")
    for field in ("node_uuid","job_id","project_id","artifact_id"):_uuid(value[field])
    if type(value["exec_handle_id"]) is not str or not _HANDLE.fullmatch(value["exec_handle_id"]):
        raise GuardedInputError("invalid guarded input execution")
    generation=value["attempt_generation"];size=value["size_bytes"]
    if type(generation) is not int or not 0<=generation<=2**53-1 or type(size) is not int or not 0<=size<=MAX_ARTIFACT_BYTES:
        raise GuardedInputError("invalid guarded input bounds")
    path_parts(value["path"]);_digest(value["sha256"])
    return {"owner":owner,**value}

def transfer_id(owner,value):
    """计算受保护输入绑定内容的传输标识哈希（SHA-256）。"""
    return hashlib.sha256(canonical(binding(owner,value))).hexdigest()

def request_id(owner,value,phase,offset=None):
    """生成受保护输入各阶段的请求标识。

    Args:
        owner: 资源属主标识。
        value: 受保护输入绑定字段。
        phase: 阶段名，取 begin、chunk 或 finish。
        offset: chunk 阶段的字节偏移，其他阶段忽略。

    Returns:
        对应阶段的请求标识字符串。

    Raises:
        GuardedInputError: 阶段或偏移非法。
    """
    token=transfer_id(owner,value)
    if phase not in ("begin","chunk","finish"):raise GuardedInputError("invalid guarded input phase")
    if phase=="chunk":
        if type(offset) is not int or not 0<=offset<=MAX_ARTIFACT_BYTES:raise GuardedInputError("invalid guarded input position")
        return f"gi-{token}-chunk-{offset}"
    return f"gi-{token}-{phase}"

def _chunk(owner,value,metadata):
    """校验分块元数据并构造带请求标识的分块作用域。"""
    scope=binding(owner,value)
    if not isinstance(metadata,dict) or set(metadata)!=CHUNK_FIELDS:
        raise GuardedInputError("invalid guarded input frame")
    offset=metadata["offset"];next_offset=metadata["next_offset"];size=scope["size_bytes"]
    if (type(offset) is not int or type(next_offset) is not int or not 0<=offset<size
            or offset%CHUNK_BYTES or next_offset!=min(offset+CHUNK_BYTES,size)):
        raise GuardedInputError("invalid guarded input chunk position")
    _digest(metadata["chunk_sha256"])
    return {**scope,**metadata,"request_id":request_id(owner,value,"chunk",offset)}

def _public(value):
    """从十六进制字符串解析 X25519 公钥，非法时抛出 GuardedInputError。"""
    try:
        if type(value) is not str or not _HEX.fullmatch(value):raise ValueError()
        return X25519PublicKey.from_public_bytes(bytes.fromhex(value))
    except Exception:raise GuardedInputError("invalid guarded input public key") from None

def _pub_bytes(key):
    """提取公钥的原始字节表示。"""
    return key.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)

def public_hex(private):
    """返回私钥对应公钥的十六进制表示。"""
    return _pub_bytes(private.public_key()).hex()

def _kid(public):
    """根据公钥计算密钥标识（kid）哈希。"""
    return hashlib.sha256(DOMAIN+b"/kid/"+_pub_bytes(public)).hexdigest()

def _derive(shared,aad):
    """基于共享秘密与附加认证数据，用 HKDF 派生 AEAD 密钥。"""
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=hashlib.sha256(DOMAIN+b"/agreement").digest(),
                info=DOMAIN+b"/aead/"+hashlib.sha256(aad).digest()).derive(shared)

def seal_input(owner,value,metadata,raw,public_key):
    """仅供 Panel 宿主使用：在分发或缓存到 Node 之前校验原始字节并加密。"""
    aad_fields=_chunk(owner,value,metadata)
    if type(raw) is not bytes or len(raw)!=metadata["next_offset"]-metadata["offset"] or hashlib.sha256(raw).hexdigest()!=metadata["chunk_sha256"]:
        raise GuardedInputError("invalid guarded input chunk bytes")
    recipient=_public(public_key)
    ephemeral=X25519PrivateKey.generate();nonce=os.urandom(12)
    header={"version":1,"key_id":_kid(recipient),"ephemeral_public":public_hex(ephemeral),"nonce":nonce.hex()}
    aad=canonical({**aad_fields,**header})
    try:
        cipher=AESGCM(_derive(ephemeral.exchange(recipient),aad)).encrypt(nonce,raw,aad)
    except Exception:raise GuardedInputError("guarded input encryption failed") from None
    return {**header,"ciphertext_b64":base64.b64encode(cipher).decode("ascii")}

def open_input(owner,value,metadata,sealed,private):
    """仅供 Node 宿主使用；仅在元数据精确匹配并通过 AEAD 校验后才返回字节。"""
    aad_fields=_chunk(owner,value,metadata)
    if type(sealed) is not dict or set(sealed)!=SEALED_FIELDS or type(sealed["version"]) is not int or sealed["version"]!=1:
        raise GuardedInputError("invalid guarded input envelope")
    try:
        if sealed["key_id"]!=_kid(private.public_key()):raise ValueError()
        ephemeral=_public(sealed["ephemeral_public"])
        nonce=sealed["nonce"]
        if type(nonce) is not str or not re.fullmatch(r"[0-9a-f]{24}",nonce):raise ValueError()
        expected=metadata["next_offset"]-metadata["offset"]+16
        body=sealed["ciphertext_b64"]
        if type(body) is not str or len(body)!=4*((expected+2)//3):raise ValueError()
        ciphertext=base64.b64decode(body,validate=True)
        if len(ciphertext)!=expected or base64.b64encode(ciphertext).decode("ascii")!=body:raise ValueError()
        header={k:v for k,v in sealed.items() if k!="ciphertext_b64"}
        aad=canonical({**aad_fields,**header})
        raw=AESGCM(_derive(private.exchange(ephemeral),aad)).decrypt(bytes.fromhex(nonce),ciphertext,aad)
        if len(raw)!=expected-16 or hashlib.sha256(raw).hexdigest()!=metadata["chunk_sha256"]:raise ValueError()
        return raw
    except Exception:raise GuardedInputError("guarded input envelope authentication failed") from None
