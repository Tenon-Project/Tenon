"""仓库专用 OpenPGP 签名；校验使用隔离公钥环，不导入系统信任库。"""
from __future__ import annotations

import os
import subprocess
import shutil
import tempfile
from pathlib import Path
from datetime import timedelta

from django.conf import settings
from src.apps.core.crypto.symmetric import SymmetricCipher

_DOMAIN="os_hosted_repo_signing_key"
_MAX=4*1024**2


def _cipher() -> SymmetricCipher:
    return SymmetricCipher(settings.SECRET_KEY.encode(),domain=_DOMAIN)


def generate_keys(name: str) -> tuple[str,str]:
    """返回公钥与仅可后台解密的私钥，密钥不会写入临时文件。"""
    from pgpy import PGPKey, PGPUID
    from pgpy.constants import CompressionAlgorithm, HashAlgorithm, KeyFlags, PubKeyAlgorithm, SymmetricKeyAlgorithm
    key=PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign,4096)
    key.add_uid(PGPUID.new(name),usage={KeyFlags.Sign,KeyFlags.Certify},hashes=[HashAlgorithm.SHA256],
        ciphers=[SymmetricKeyAlgorithm.AES256],compression=[CompressionAlgorithm.Uncompressed],key_expiration=timedelta(days=730))
    return str(key.pubkey),_cipher().encrypt(bytes(key))


def sign(text: bytes, encrypted_key: str, *, cleartext: bool=False) -> bytes:
    """签发 APT 可读签名或原始 RPM/Release 的分离签名。"""
    from pgpy import PGPKey, PGPMessage
    from pgpy.constants import HashAlgorithm
    key,_=PGPKey.from_blob(_cipher().decrypt(encrypted_key))
    if cleartext:
        msg=PGPMessage.new(text.decode("utf-8"),cleartext=True)
        msg |= key.sign(msg,hash=HashAlgorithm.SHA256)
        return str(msg).encode()
    return str(key.sign(text,hash=HashAlgorithm.SHA256)).encode()


def verified(payload: bytes, public_key: str, signature: bytes | None=None) -> bytes:
    """仅返回由指定公钥验证的内容，拒绝过期/撤销签名与弱摘要。"""
    from pgpy import PGPKey
    if not 0<len(payload)<=_MAX or not public_key.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----") or len(public_key)>512*1024:
        raise ValueError("缺少有效的仓库公钥或元数据超限")
    if signature is not None and not 0<len(signature)<=256*1024:
        raise ValueError("分离签名无效")
    with tempfile.TemporaryDirectory(prefix="tenon-osrepo-gpg-") as temp:
        root=Path(temp)
        env={"HOME":temp,"GNUPGHOME":temp,"PATH":os.defpath,"LC_ALL":"C"}
        public,_=PGPKey.from_blob(public_key)
        if not public.is_public:
            raise ValueError("只能使用仓库公钥")
        (root/"trusted.gpg").write_bytes(bytes(public))
        (root/"metadata").write_bytes(payload)
        executable=shutil.which("gpgv")
        if not executable:
            raise ValueError("系统缺少 gpgv")
        args=[executable,"--homedir",temp,"--keyring",str(root/"trusted.gpg"),"--status-fd","1",
              "--weak-digest","SHA1","--weak-digest","MD5"]
        if signature is None:
            args+=["--output",str(root/"verified"),str(root/"metadata")]
        else:
            (root/"signature").write_bytes(signature)
            args+=[str(root/"signature"),str(root/"metadata")]
        result=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                              timeout=15,env=env,check=False)
        status=[line.split() for line in result.stdout.splitlines() if line.startswith(b"[GNUPG:] ")]
        invalid={b"EXPKEYSIG",b"EXPSIG",b"REVKEYSIG",b"ERRSIG",b"BADSIG",b"KEYEXPIRED",b"SIGEXPIRED"}
        if result.returncode or any(len(s)>1 and s[1] in invalid for s in status) or not any(
                len(s)>9 and s[1]==b"VALIDSIG" and s[9] in (b"8",b"9",b"10") for s in status):
            raise ValueError("未通过仓库签名校验")
        return (root/"verified").read_bytes() if signature is None else payload
