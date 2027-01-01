"""Read APK v3 with upstream apk-tools inside a mandatory offline filesystem sandbox."""
from __future__ import annotations
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from .apk_metadata import ApkRow,MAX_INDEX,MAX_ROWS,named_keys

SUPERVISOR="/usr/local/libexec/tenon-apk-sandbox"
READ_MAX=MAX_INDEX*2


class IsolationUnavailable(ValueError):
    """No weaker execution mode is permitted."""


@contextmanager
def workspace(keys):
    named_keys(keys)
    with tempfile.TemporaryDirectory(prefix="tenon-apk-") as tmp:
        root=Path(tmp);(root/"keys").mkdir();(root/"out").mkdir()
        (root/"empty-repo").touch()
        for obj in keys:(root/"keys"/obj["name"]).write_text(obj["pem"],encoding="ascii")
        yield root


def run(root,args,*,data=False,repo=None,arch=None,binary_output=None):
    if not args or args[0] not in {"verify","adbdump","fetch","mkndx","adbsign"}:raise ValueError("不允许的 APK 操作")
    if not os.path.isfile(SUPERVISOR):raise IsolationUnavailable("未安装隔离 APK 工具")
    prefix=[SUPERVISOR,str(root),str(root/"out"),"--","--root",str(root),
            "--keys-dir",str(root/"keys"),"--no-network","--no-cache",
            "--repositories-file",str(repo or (root/"empty-repo"))]
    if arch:prefix+=["--arch",arch]
    if binary_output is not None:
        if data or args[:2]!=["fetch","--stdout"]:raise ValueError("APK 输出模式不匹配")
        prefix+=["--quiet"]
    # File-backed output and a hard process file size cap bound expansion.
    with tempfile.TemporaryFile() as out:
        try:
            p=subprocess.run(prefix+args,cwd=root,env={"LC_ALL":"C","HOME":str(root)},
                stdin=subprocess.DEVNULL,stdout=binary_output if binary_output is not None else (out if data else subprocess.DEVNULL),stderr=subprocess.DEVNULL,timeout=25)
        except (OSError,subprocess.TimeoutExpired) as exc:raise ValueError("APK 工具未完成") from exc
        if p.returncode==126:raise IsolationUnavailable("内核未提供 APK 工具所需的隔离")
        if p.returncode:raise ValueError("APK 签名、内容或格式校验失败")
        if not data:return None
        if out.tell()>READ_MAX:raise ValueError("APK 元数据输出超限")
        out.seek(0);return json.load(out)


def v3_index(raw,keys,*,alpine=False):
    if not 0<len(raw)<=16*1024**2 or raw[:3]!=b"ADB":raise ValueError("APK v3 索引超限或格式错误")
    with workspace(keys) as root:
        path=root/"packages.adb";path.write_bytes(raw)
        run(root,["verify",str(path)])
        meta=run(root,["adbdump","--format","json",str(path)],data=True)
        items=meta.get("packages") if isinstance(meta,dict) else None
        if not isinstance(items,list) or len(items)>MAX_ROWS:raise ValueError("APK v3 索引条目数无效")
        if meta.get("pkgname-spec") not in (None,"","$"+"{name}-$"+"{version}.apk"):raise ValueError("APK 路径模板未获准")
        for p in items:
            d=p["hashes"]
            if not isinstance(d,str) or len(d) not in (40,64) or any(c not in "0123456789abcdef" for c in d):raise ValueError("APK v3 索引身份错误")
            yield ApkRow(p["name"],p["version"],p["arch"],p["file-size"],d,"apk_v3_adb",tuple(p.get("depends",[])),tuple(p.get("provides",[])),p.get("origin",p["name"]) if alpine else p["name"])


def verify_v3_package(src,expected,raw_index,keys):
    with workspace(keys) as root:
        idx=root/"packages.adb";idx.write_bytes(raw_index)
        conf=root/"repositories";conf.write_text(str(idx)+"\n")
        pkg=root/expected.filename
        with pkg.open("xb") as dest:shutil.copyfileobj(src,dest,65536)
        if pkg.stat().st_size!=expected.size:raise ValueError("APK 大小不同")
        # apk fetch (not --link/--simulate) verifies the signed index's package
        # identity AND each payload file. The empty output cannot match a prior file.
        verified=root/"out"/expected.filename
        # Native apk validates the stream before reporting success. Hold the bytes
        # in a private file; fetch --stdout needs no link/rename filesystem rights.
        with verified.open("xb") as sink:
            run(root,["fetch","--stdout",expected.name+"="+expected.version],repo=conf,arch=expected.arch,binary_output=sink)
        if not verified.is_file() or verified.stat().st_size!=expected.size:raise ValueError("客户端未确认本包与索引相符")
        with verified.open("rb") as v,pkg.open("rb") as p:
            if hashlib.file_digest(v,"sha256").digest()!=hashlib.file_digest(p,"sha256").digest():raise ValueError("APK 验证结果与原始字节不符")
