"""Debian 版本与 RPM EVR 的无外部进程比较。"""
from __future__ import annotations
import re
from .arch import RepoFormat


def _numeric(a: str, b: str) -> int:
    a,b=a.lstrip("0"),b.lstrip("0")
    return (len(a)>len(b))-(len(a)<len(b)) or (a>b)-(a<b)


def _epoch(version: str) -> tuple[str,str]:
    if not version or len(version)>255 or not version.isascii() or any(ord(c)<=32 for c in version):
        raise ValueError("软件包版本无效")
    epoch,sep,body=version.partition(":")
    if not sep:
        return "0",version
    if not epoch.isdigit() or not body:
        raise ValueError("软件包 epoch 无效")
    return epoch,body


def _deb(a: str,b: str) -> int:
    def order(c: str) -> int:
        if c=="~": return -1
        if not c or c.isdigit(): return 0
        return ord(c) if c.isalpha() else ord(c)+256
    while a or b:
        while a and not a[0].isdigit() or b and not b[0].isdigit():
            i,j=order(a[:1]),order(b[:1])
            if i!=j:return (i>j)-(i<j)
            a,b=a[1:],b[1:]
        x=re.match(r"[0-9]*",a)[0]
        y=re.match(r"[0-9]*",b)[0]
        if cmp:=_numeric(x,y):return cmp
        a,b=a[len(x):],b[len(y):]
    return 0


def _rpm(a: str,b: str) -> int:
    while a or b:
        a=re.sub(r"^[^A-Za-z0-9~^]+","",a)
        b=re.sub(r"^[^A-Za-z0-9~^]+","",b)
        if a.startswith("~") or b.startswith("~"):
            if not a.startswith("~"):return 1
            if not b.startswith("~"):return -1
            a,b=a[1:],b[1:]
            continue
        if a.startswith("^") or b.startswith("^"):
            if not a:return -1
            if not b:return 1
            if not a.startswith("^"):return 1
            if not b.startswith("^"):return -1
            a,b=a[1:],b[1:]
            continue
        if not a or not b:return bool(a)-bool(b)
        pattern=r"[0-9]+" if a[0].isdigit() else r"[A-Za-z]+"
        x=re.match(pattern,a)[0]
        right=re.match(pattern,b)
        if not right:return 1 if a[0].isdigit() else -1
        y=right[0]
        cmp=_numeric(x,y) if a[0].isdigit() else (x>y)-(x<y)
        if cmp:return cmp
        a,b=a[len(x):],b[len(y):]
    return 0


def compare(left: str,right: str,fmt: RepoFormat) -> int:
    """对 epoch、上游版本和发行修订分别按目标生态排序。"""
    if fmt=="apk":
        from .apk_version import compare as apk_compare
        return apk_compare(left,right)
    x,left=_epoch(left); y,right=_epoch(right)
    if cmp:=_numeric(x,y):return cmp
    if fmt=="apt":
        a,sep,ar=left.rpartition("-")
        b,sep2,br=right.rpartition("-")
        return _deb(a if sep else left,b if sep2 else right) or _deb(ar if sep else "0",br if sep2 else "0")
    if fmt=="yum":
        a,_,ar=left.partition("-");b,_,br=right.partition("-")
        return _rpm(a,b) or _rpm(ar,br)
    raise ValueError("软件仓库格式无效")
