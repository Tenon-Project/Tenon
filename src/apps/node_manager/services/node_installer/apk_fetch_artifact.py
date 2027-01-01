"""Only release-image bundled apk transports may be delivered over enrolled-node SSH."""
from __future__ import annotations
import hashlib
import os
import re
import stat
from pathlib import Path

ROOT=Path("/usr/local/libexec/tenon-apk-fetch")

def descriptor(arch, directory=ROOT):
    if arch in ("x86_64","amd64"): machine="amd64"
    elif re.fullmatch(r"(?:aarch64|arm64)(?:_[a-zA-Z0-9_-]{1,64})?",arch): machine="arm64"
    elif arch in ("armv7","armv7l") or re.fullmatch(r"arm_cortex-a(?:5|7|8|9|15)(?:[+_a-z0-9-]{0,32})",arch): machine="armv7"
    elif arch=="riscv64" or arch.startswith("riscv64_"): machine="riscv64"
    elif arch in ("loong64","loongarch64"): machine="loong64"
    elif re.fullmatch(r"mipsel_(?:24kc|74kc|1004kc|mips32)",arch): machine="mipsle"
    elif re.fullmatch(r"mips_(?:24kc|74kc|mips32)",arch): machine="mips"
    else: raise ValueError("发行物不支持此 APK 架构")
    if directory.resolve()!=directory:raise ValueError("发行目录无效")
    def bundled(file,maximum):
        with os.fdopen(os.open(directory/file,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW),"rb") as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or not 0<st.st_size<=maximum:
                raise ValueError("APK 传输组件不是可信发行物")
            return stream.read(maximum+1)
    try:
        name="wget-"+machine
        rows=[s.split() for s in bundled("SHA256SUMS",4096).decode("ascii").splitlines()]
        want=[h for h,n in rows if n==name and re.fullmatch(r"[a-f0-9]{64}",h)]
        binary=bundled(name,8*1024**2)
        if len(want)!=1 or not binary.startswith(b"\x7fELF") or hashlib.sha256(binary).hexdigest()!=want[0]:
            raise ValueError("APK 传输组件发行校验失败")
        return binary,want[0]
    except (OSError,UnicodeError) as exc:raise ValueError("未安装对应架构的受信 APK 传输组件") from exc
