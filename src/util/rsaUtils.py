import threading

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
import base64
import time

_private_key = None
_public_key_pem = None
_key_timestamp = 0
_KEY_TTL = 300
_key_lock = threading.Lock()


def get_key_pair():
    global _private_key, _public_key_pem, _key_timestamp
    with _key_lock:
        now = time.time()
        if _private_key is None or now - _key_timestamp > _KEY_TTL:
            _private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=default_backend()
            )
            _public_key_pem = _private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            _key_timestamp = now
        return _private_key, _public_key_pem


def decrypt_password(encrypted_b64: str) -> str:
    private_key, _ = get_key_pair()
    encrypted_data = base64.b64decode(encrypted_b64)
    decrypted = private_key.decrypt(
        encrypted_data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return decrypted.decode('utf-8')


def get_public_key_pem():
    _, public_key_pem = get_key_pair()
    return public_key_pem.decode('utf-8')
