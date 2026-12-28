"""在真实映射的原生 Gitea 用户上持久化平台托管的 SSH 公钥。"""
from __future__ import annotations

import base64
import hashlib
import struct
from uuid import UUID

from ..client import GiteaApiError
from ..serializers import stable_user_name


def fingerprint(public_key):
    """校验并计算 SSH 公钥的 SHA256 指纹。

    Args:
        public_key: SSH 公钥文本，形如 "<算法> <base64 数据> [注释]"。

    Returns:
        形如 "SHA256:<base64>" 的公钥指纹字符串。

    Raises:
        ValueError: 公钥长度、算法、编码或结构不合法时抛出。
    """
    if not isinstance(public_key,str) or not 1<=len(public_key)<=16384:
        raise ValueError("SSH public key is invalid")
    fields=public_key.strip().split(None,2)
    if len(fields)<2 or fields[0] not in {"ssh-ed25519","ssh-rsa","ecdsa-sha2-nistp256"}:
        raise ValueError("SSH public key type is invalid")
    raw=base64.b64decode(fields[1],validate=True)
    parts = []
    offset = 0
    while offset < len(raw):
        if offset + 4 > len(raw):
            raise ValueError("SSH public key encoding differs")
        length = struct.unpack_from(">I", raw, offset)[0]
        offset += 4
        if length <= 0 or length > len(raw) - offset or len(parts) >= 3:
            raise ValueError("SSH public key encoding differs")
        parts.append(raw[offset:offset + length])
        offset += length
    algorithm = fields[0].encode("ascii")
    if not parts or parts[0] != algorithm:
        raise ValueError("SSH public key type differs")
    valid = (
        algorithm == b"ssh-ed25519" and len(parts) == 2 and len(parts[1]) == 32
        or algorithm == b"ssh-rsa" and len(parts) == 3
        and all(value[0] < 128 and int.from_bytes(value, "big") > 0 for value in parts[1:])
        or algorithm == b"ecdsa-sha2-nistp256" and len(parts) == 3
        and parts[1] == b"nistp256" and len(parts[2]) == 65 and parts[2][0] == 4
    )
    if not valid:
        raise ValueError("SSH public key structure differs")
    return "SHA256:"+base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


class PersistentUserSshKeys:
    """在原生 Gitea 用户上持久化平台托管的 SSH 公钥。

    负责把平台侧的 SSH 公钥以确定性标题登记到对应用户名下，
    并提供确保、撤销与状态查询能力，保证平台记录与原生密钥一致。
    """

    def __init__(self,client,store):
        """初始化托管服务。

        Args:
            client: Gitea API 客户端，用于发起原生用户与密钥请求。
            store: 用户映射存储，提供平台用户到 Gitea 用户的映射查询。
        """
        self.client=client
        self.store=store

    def _username(self,user_id):
        """解析平台用户对应的原生 Gitea 用户名并校验绑定一致性。

        Args:
            user_id: 平台用户标识。

        Returns:
            经过校验的原生 Gitea 登录名。

        Raises:
            PermissionError: 用户映射缺失、状态非活跃、Gitea 用户 ID 非法，
                或远端用户与本地映射不一致时抛出。
        """
        name=stable_user_name(user_id)
        mapping=self.store.get_user_mapping(user_id)
        if (not mapping or mapping.get("username")!=name or mapping.get("state")!="active"
                or type(mapping.get("gitea_user_id")) is not int or mapping["gitea_user_id"]<=0):
            raise PermissionError("Native Git user mapping is unavailable")
        remote=self.client.request("GET",f"/users/{name}")
        if (type(remote) is not dict or remote.get("login")!=name or remote.get("id")!=mapping["gitea_user_id"]
                or remote.get("is_admin") is True):
            raise PermissionError("Native Git user binding differs")
        return name

    @staticmethod
    def _title(key_id):
        """根据平台密钥记录 ID 推导确定性的原生密钥标题。

        Args:
            key_id: 平台 SSH 密钥记录的 UUID 字符串。

        Returns:
            形如 "tenon-user-key-v1-<hex>" 的确定性标题。

        Raises:
            ValueError: 传入的 key_id 不是规范 UUID 字符串时抛出。
        """
        parsed=UUID(key_id)
        if str(parsed)!=key_id:
            raise ValueError("Platform SSH key record identity differs")
        return "tenon-user-key-v1-"+parsed.hex

    def _keys(self,name):
        """分页拉取指定原生用户的全部 SSH 公钥清单。

        Args:
            name: 原生 Gitea 登录名。

        Returns:
            原生 SSH 公钥记录字典的列表。

        Raises:
            PermissionError: 返回结构非法、单页超过上限，或超过 20 页仍未取完时抛出。
        """
        result=[]
        for page in range(1,21):
            rows=self.client.request("GET",f"/users/{name}/keys",params={"page":page,"limit":100})
            if not isinstance(rows,list) or len(rows)>100 or any(type(row) is not dict for row in rows):
                raise PermissionError("Native SSH key inventory differs")
            result.extend(rows)
            if len(rows)<100:return result
        raise PermissionError("Native SSH key inventory incomplete")

    @staticmethod
    def _native_fp(row):
        """计算单条原生公钥记录的指纹，解析失败时返回 None。

        Args:
            row: 原生 SSH 公钥记录字典。

        Returns:
            该记录的指纹字符串；无法解析时返回 None。
        """
        try:return fingerprint(row.get("key"))
        except Exception:return None

    def ensure(self,user_id,key_id,public_key,expected_fp):
        """确保平台公钥以确定性标题登记到原生 Gitea 用户名下。

        若已存在同标题的托管密钥则复用；若用户通过其它原生机制已持有
        完全相同的公钥则认领而不重复登记；否则通过管理员接口新建。

        Args:
            user_id: 平台用户标识。
            key_id: 平台 SSH 密钥记录的 UUID 字符串。
            public_key: SSH 公钥文本。
            expected_fp: 预期的公钥指纹，用于一致性校验。

        Returns:
            包含 native_key_id 与 managed 的结果字典；当发生不可恢复的
            创建冲突时返回 {"conflict": True}。

        Raises:
            PermissionError: 指纹、托管身份或读回结果不一致时抛出。
        """
        name=self._username(user_id);title=self._title(key_id)
        if fingerprint(public_key)!=expected_fp:
            raise PermissionError("Platform SSH key fingerprint differs")
        keys=self._keys(name)
        managed=[x for x in keys if x.get("title")==title]
        if len(managed)>1 or managed and self._native_fp(managed[0])!=expected_fp:
            raise PermissionError("Native managed SSH key identity conflicts")
        if managed:
            row=managed[0];owned=True
        else:
            same=[x for x in keys if self._native_fp(x)==expected_fp]
            if len(same)>1:
                raise PermissionError("Native SSH key identity conflicts")
            if same:
                # 用户已通过其它原生机制持有这把完全相同的公钥。
                # 绝不重复登记，也不声称拥有删除权。
                row=same[0];owned=False
            else:
                try:
                    row=self.client.request("POST",f"/admin/users/{name}/keys",
                        json={"key":public_key,"title":title,"read_only":False})
                except GiteaApiError as error:
                    # 此前的请求可能已在网络错误发生前提交成功。
                    # 只重新认领完全确定性的托管标题。
                    reread=[x for x in self._keys(name) if x.get("title")==title and self._native_fp(x)==expected_fp]
                    if len(reread)!=1:
                        if error.status_code in {409,422}:
                            return {"conflict": True}
                        raise
                    row=reread[0]
                owned=True
        if (type(row) is not dict or type(row.get("id")) is not int or row["id"]<=0
                or self._native_fp(row)!=expected_fp or owned and row.get("title")!=title):
            raise PermissionError("Native SSH key readback differs")
        return {"native_key_id":row["id"],"managed":owned}

    def revoke(self,user_id,key_id,expected_fp,expected_native_id):
        """撤销平台托管的 SSH 公钥并校验撤销生效。

        Args:
            user_id: 平台用户标识。
            key_id: 平台 SSH 密钥记录的 UUID 字符串。
            expected_fp: 预期的公钥指纹，用于一致性校验。
            expected_native_id: 预期的原生密钥 ID，用于身份校验。

        Returns:
            撤销结果字典：{"revoked": True} 表示已撤销或本就不存在；
            {"revoked": False, "external": True} 表示该公钥由外部原生机制持有，
            平台无权删除。

        Raises:
            PermissionError: 托管密钥数量异常、身份不一致，或撤销后仍能读到时抛出。
        """
        name=self._username(user_id);title=self._title(key_id)
        matching=[x for x in self._keys(name) if x.get("title")==title]
        if not matching:
            if any(self._native_fp(x)==expected_fp for x in self._keys(name)):
                return {"revoked":False,"external":True}
            return {"revoked":True}
        if len(matching)!=1 or self._native_fp(matching[0])!=expected_fp:
            raise PermissionError("Native managed SSH key differs")
        native_id=matching[0].get("id")
        if (type(native_id) is not int or native_id<=0 or type(expected_native_id) is not int
                or expected_native_id != native_id):
            raise PermissionError("Native SSH key identity differs")
        try:self.client.request("DELETE",f"/admin/users/{name}/keys/{native_id}")
        except GiteaApiError as error:
            if error.status_code!=404:raise
        if any(x.get("title")==title or x.get("id")==native_id for x in self._keys(name)):
            raise PermissionError("Native SSH key revocation not verified")
        return {"revoked":True}

    def status(self,user_id,key_id,expected_fp):
        """查询平台公钥在原生 Gitea 用户名下的登记状态。

        Args:
            user_id: 平台用户标识。
            key_id: 平台 SSH 密钥记录的 UUID 字符串。
            expected_fp: 预期的公钥指纹，用于一致性校验。

        Returns:
            状态字典：{"native_key_id", "managed"} 表示已登记；
            {"absent": True} 表示该公钥在原生用户上不存在。

        Raises:
            PermissionError: 托管密钥数量异常或身份冲突时抛出。
        """
        name=self._username(user_id);title=self._title(key_id)
        keys=self._keys(name)
        managed=[row for row in keys if row.get("title")==title]
        if len(managed)>1 or managed and self._native_fp(managed[0])!=expected_fp:
            raise PermissionError("Native managed SSH key identity conflicts")
        if managed:return {"native_key_id":managed[0]["id"],"managed":True}
        same=[row for row in keys if self._native_fp(row)==expected_fp]
        if len(same)>1:raise PermissionError("Native SSH key identity conflicts")
        if same:return {"native_key_id":same[0]["id"],"managed":False}
        return {"absent":True}
