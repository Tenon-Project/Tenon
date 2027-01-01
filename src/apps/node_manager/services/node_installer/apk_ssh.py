"""OpenWrt/Alpine 无 Python、无 SFTP 的受控包源：只在已认证 SSH 会话内使用。"""
from __future__ import annotations

import re
import secrets
import shlex
from contextlib import asynccontextmanager
from urllib.parse import urlsplit
from src.apps.os_package_proxy.services.apk_metadata import named_keys
from src.apps.os_package_proxy.services.routing import checked_slug,components
from src.apps.core.outbound.transport import origin as checked_origin

def render(bundle,trust):
    """仅生成固定文件和已登记的 APK URL；身份只由 TLS 客户端读取。"""
    origin=bundle.origin.rstrip("/");checked_origin(origin);u=urlsplit(origin)
    if u.path or u.query or u.fragment or not 1<=len(bundle.entries)<=32 or bundle.format!="apk":raise ValueError("无效 APK 源")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}",bundle.username) or not re.fullmatch(r"task_[A-Za-z0-9_-]{24,240}",bundle.password):
        raise ValueError("必须使用服务器生成的短期会话")
    out={};urls=[];families=set()
    for e in bundle.entries:
        checked_slug(e.slug)
        families.add(e.apk_os)
        if e.apk_os not in ("alpine","openwrt") or not e.package_signature_required or not 1<=len(e.apk_paths)<=64:raise ValueError("APK 信任策略错误")
        keys=[{"name":k,"pem":v} for k,v in e.apk_public_keys.items()]
        named_keys(keys)
        for k,value in e.apk_public_keys.items():
            name="keys/"+k
            if name in out and out[name]!=value:raise ValueError("APK 公钥名称冲突")
            out[name]=value
        for path in e.apk_paths:
            parts=components(path)
            if len(parts)>9 or e.apk_os=="openwrt" and parts[-1]!="packages.adb":raise ValueError("APK 路径不匹配")
            urls.append(f"{origin}/apk/{e.slug}/{path}")
    if len(families)!=1:raise ValueError("APK 配置不能混用系统布局")
    out["repositories"]="\n".join(dict.fromkeys(urls))+"\n"
    out["netrc"]=f"machine {u.hostname} login {bundle.username} password {bundle.password}\n"
    if trust:
        if len(trust)>262144 or "PRIVATE KEY" in trust or not trust.startswith("-----BEGIN CERTIFICATE-----"):raise ValueError("无效受信 CA")
        out["panel-ca.pem"]=trust
    return out

def dir_ok(path):
    return bool(re.fullmatch(r"/(?:run|tmp)/tenon-osrepo-[0-9a-f]{32}",path))

@asynccontextmanager
async def stage(ssh,bundle,trust):
    out=render(bundle,trust)
    # sudo 需要口令的连接不把两个秘密复用同一 stdin。仅允许已固定主机身份的 root/免密 sudo 通道。
    if ssh.elevated and ssh.sudo_password:
        raise ValueError("APK 单次 SSH 要求直接 root 或免密 sudo；不混合密码和包源输入")
    label=secrets.token_hex(16)
    check=await ssh.run("os_repo_tmpfs",
        """[ "$(id -u)" = 0 ] || exit 1; for p in /run /tmp; do [ -d "$p" ] && [ ! -L "$p" ] && awk -v p="$p" '$2==p && $3=="tmpfs" {ok=1} END {exit !ok}' /proc/mounts && { printf '%s' "$p"; exit 0; }; done; exit 1""",timeout=10)
    if not check.success or check.log.strip() not in ("/run","/tmp"):raise ValueError("没有独立的内存临时目录")
    root=check.log.strip()+"/tenon-osrepo-"+label
    if not dir_ok(root):raise ValueError("APK 临时目录无效")
    made=await ssh.run("os_repo_prepare",f"umask 077; mkdir -m 700 {root} && mkdir {root}/keys {root}/cache {root}/bin",timeout=10)
    if not made.success:raise ValueError("无法准备临时目录")
    try:
        if any(e.apk_os=="openwrt" for e in bundle.entries):
            # An execvp search can silently skip a noexec directory and invoke
            # stock wget. Never remount /tmp or weaken TLS to work around it.
            base=root.rsplit("/",1)[0]
            flags=await ssh.run("os_repo_tmp_flags","awk -v p="+shlex.quote(base)+" '$2==p && $3==\"tmpfs\" {print $4}' /proc/mounts",timeout=10)
            if not flags.success or not flags.log.strip():raise ValueError("无法验证临时挂载属性")
            if "noexec" not in flags.log.strip().split(","):
                await ssh.put_apk_transport(root,bundle.arch)
            else:
                from .apk_fetch_artifact import descriptor
                import asyncio
                _,digest=await asyncio.to_thread(descriptor,bundle.arch)
                installed="/opt/node-client/libexec/tenon-apk"
                verify=("for p in /opt /opt/node-client /opt/node-client/libexec "+installed+" "+installed+"/wget; do "
                        "[ ! -L \"$p\" ] && ls -ldn \"$p\" | awk 'NR==1 && $3==0 && substr($1,6,1)!=\"w\" && substr($1,9,1)!=\"w\" {ok=1} END {exit !ok}' || exit 1; done; "
                        +"[ -x "+installed+"/wget ] && printf '%s  %s\\n' "+digest+" "+installed+"/wget | sha256sum -c - >/dev/null && : > "+root+"/release-tool")
                if not (await ssh.run("os_repo_release_tool",verify,timeout=20)).success:
                    raise ValueError("临时目录禁止执行，且未安装受信 APK 传输组件；未修改任何挂载或系统 wget")
        for name,value in out.items():
            # 文件名来自固定枚举或 named_keys() 的 ASCII 单段；stdin 不会出现在 argv 中。
            target=shlex.quote(root+"/"+name)
            cmd=f"umask 077; set -C; cat > {target}"
            res=await ssh.run_stdin("os_repo_write",ssh._wrap_command(cmd),value.rstrip("\n"),timeout=10)
            if not res.success:raise ValueError("无法写入临时包源")
        yield root
    finally:
        await ssh.run("os_repo_release",f"rm -rf -- {root}",timeout=10)

def command(root,bundle,kind,packages=(),query="",*,has_ca=False):
    """只接收结构化操作；不把用户脚本、凭证、替代仓库选项拼入命令。"""
    if not dir_ok(root) or not bundle or bundle.format!="apk":raise ValueError("APK 单次配置无效")
    if len(packages)>32 or any(not isinstance(x,str) or not re.fullmatch(r"[a-z0-9][a-z0-9.+_-]{0,126}",x) for x in packages):
        raise ValueError("包名无效")
    if kind=="refresh_package_metadata" and not packages and not query:action=["update"]
    elif kind=="search_packages" and not packages and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,125}",query):action=["search","--exact",query]
    elif kind=="get_package_info" and packages and not query:action=["policy",*packages]
    elif kind=="install_packages" and packages and not query:action=["add",*packages]
    elif kind=="upgrade_packages" and packages and not query:action=["add","--upgrade",*packages]
    else:raise ValueError("不允许该单次 APK 操作")
    argv=["apk","--repositories-file",root+"/repositories","--keys-dir",root+"/keys","--cache-dir",root+"/cache","--no-cache",*action]
    # 只传 netrc 路径，清除任何继承的通配 HTTP 认证或代理环境变量。
    clean="unset HTTP_AUTH HTTP_PROXY_AUTH HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; "
    scope=(f"b={root}/bin; if [ -f {root}/release-tool ]; then b=/opt/node-client/libexec/tenon-apk; fi; [ -x \"$b/wget\" ] || exit 78; PATH=\"$b:/usr/sbin:/usr/bin:/sbin:/bin\" TENON_APK_SOURCES={root}/repositories ") if any(e.apk_os=="openwrt" for e in bundle.entries) else ""
    return clean+scope+"NETRC="+root+"/netrc "+("SSL_CERT_FILE="+root+"/panel-ca.pem " if has_ca else "")+shlex.join(argv)
