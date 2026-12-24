"""Persistent platform-managed public keys on the actual mapped Gitea user."""
from __future__ import annotations

import base64
import hashlib
import struct
from uuid import UUID

from ..client import GiteaApiError
from ..serializers import stable_user_name


def fingerprint(public_key):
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
    def __init__(self,client,store):
        self.client=client
        self.store=store

    def _username(self,user_id):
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
        parsed=UUID(key_id)
        if str(parsed)!=key_id:
            raise ValueError("Platform SSH key record identity differs")
        return "tenon-user-key-v1-"+parsed.hex

    def _keys(self,name):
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
        try:return fingerprint(row.get("key"))
        except Exception:return None

    def ensure(self,user_id,key_id,public_key,expected_fp):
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
                # The user already owns this exact key through another native
                # mechanism. Never duplicate it or claim deletion authority.
                row=same[0];owned=False
            else:
                try:
                    row=self.client.request("POST",f"/admin/users/{name}/keys",
                        json={"key":public_key,"title":title,"read_only":False})
                except GiteaApiError as error:
                    # A prior request may have committed before a network error.
                    # Only re-adopt the exact deterministic managed title.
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
