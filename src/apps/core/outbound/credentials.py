"""不同用途的镜像口令分别加密，空口令不持久化。"""
import json
from django.conf import settings
from src.apps.core.crypto.symmetric import SymmetricCipher


def encrypt_pair(domain: str, credentials: tuple[str,str]) -> str:
    """加密账号密码对；domain 由调用方固化，不接收客户端输入。"""
    if credentials == ("", ""):
        return ""
    if not credentials[0] or not credentials[1]:
        raise ValueError("代理用户名与密码均为必填")
    payload = json.dumps(credentials, ensure_ascii=False).encode()
    return SymmetricCipher(settings.SECRET_KEY.encode(), domain=domain).encrypt(payload)


def decrypt_pair(domain: str, ciphertext: str) -> tuple[str,str]:
    """仅为选中的源解密，不将秘密附到 URL、异常或日志。"""
    values = json.loads(SymmetricCipher(settings.SECRET_KEY.encode(), domain=domain).decrypt(ciphertext))
    if not isinstance(values,list) or len(values)!=2 or not all(isinstance(v,str) and v for v in values):
        raise ValueError("代理凭证格式不正确")
    return values[0], values[1]
