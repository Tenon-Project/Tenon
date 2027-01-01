"""Run native package managers as isolated clients against the real, loopback-only Go/Django/RustFS fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import re
from urllib.parse import urlsplit

def production_fixture(fixture, filename):
    marker=fixture/"qa-run.json"
    for path in [fixture,marker,fixture/filename]:
        if path.is_symlink() or path.stat().st_mode & 0o077 or path.stat().st_uid!=os.getuid():
            raise ValueError("验收夹具必须属当前账户且仅属主可读")
    info=json.loads(marker.read_text())
    if not re.fullmatch(r"qa-osrepo-[a-z0-9-]{1,48}",info["run_id"]):raise ValueError("非专用验收 ID")
    u=urlsplit(info["origin"])
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.path not in ("","/") or u.query or u.fragment:
        raise ValueError("须提供实际生产 HTTPS origin")
    return info,u


def main():
    a=argparse.ArgumentParser()
    a.add_argument("testdir",type=Path);a.add_argument("kit",type=Path);a.add_argument("apkfixtures",type=Path)
    a.add_argument("--client",choices=["debian","ubuntu","rocky","alpine","openwrt","openwrt-hosted"],required=True)
    a.add_argument("--test-case",choices=["positive","bad-ca","revoked"],default="positive")
    a.add_argument('--production',action='store_true',help='使用独立 QA 源和已有权限签发的测试租约；不创建或接管任何节点')
    args=a.parse_args();kind=args.client
    fixture=args.testdir.resolve()
    cen="host.docker.internal";cert=fixture/"loopback.crt";prod={}
    if args.production:
        prod,url=production_fixture(fixture,"leases.json")
        endpoint=prod["origin"].rstrip("/");cen=url.hostname
        cert=fixture/"panel-ca.crt"
    else:
        if fixture.name!="gateway-native-r1" or not cert.is_file():raise SystemExit("需要专用回环测试目录")
        endpoint="https://host.docker.internal:19393"
    rt="apt" if kind in ("debian","ubuntu") else "yum" if kind=="rocky" else kind
    r=(json.loads((fixture/"hosted-openwrt-lease.json").read_text()) if kind=="openwrt-hosted" and not args.production else json.loads((fixture/"leases.json").read_text())[kind if args.production else rt]);slug=r["slug"]
    if args.production:
        if kind=="openwrt" and r.get("inert_marker") is not True:raise ValueError("正式 OpenWrt 验收须使用独立签名 Hosted 用户态样例验证实际安装，不运行固件/驱动脚本")
        if kind=="openwrt-hosted":raise SystemExit("生产验收仅使用五个分离的系统配置")
        r=json.loads((fixture/"leases.json").read_text())[kind];slug=r["slug"]
        if not re.fullmatch(r"[a-z0-9-]{1,100}",slug) or not slug.startswith(prod["run_id"]+"-"):raise ValueError("不使用现有或未标记 QA 的仓库")
        if not re.fullmatch(r"[a-f0-9]{64}",r["sha256"]) or r["user"] not in ("tenon-node","tenon-session") or not re.fullmatch(r"(?:node|task)_[A-Za-z0-9_-]{43}",r["password"]):raise ValueError("租约或摘要不正确")
        if rt not in ("apt","yum"):
            if not re.fullmatch(r"[A-Za-z0-9._+/@-]+",r["input"]) or ".." in r["input"] or r["input"].startswith("/") or not re.fullmatch(r"[A-Za-z0-9.+_-]+",r["package"]) or not re.fullmatch(r"[A-Za-z0-9.+=_~-]+",r["ver"]):raise ValueError("无效的已签名包清单")
    if args.test_case!="positive" and kind!="openwrt-hosted":raise SystemExit("否定验收只使用专用可撤销的令牌")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="native-"+kind+"-",dir=fixture) as t:
        out=Path(t);shutil.copyfile(cert,out/"ca.crt")
        if args.test_case=="bad-ca":
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Unrelated Isolated Test CA","-keyout",str(out/"wrong.key"),"-out",str(out/"ca.crt")],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);(out/"wrong.key").unlink()
        if args.test_case!="positive":(out/"negative").touch()
        if kind=="openwrt-hosted" or (args.production and kind=="openwrt" and r.get("inert_marker") is True):(out/"inert").touch()
        if rt=="apt":
            code=r"""
install -m 0644 /fixture/ca.crt /tmp/ca.crt
install -m 0644 /fixture/repo-key.gpg /tmp/repo-key.gpg
install -m 0644 /fixture/sources.list /tmp/sources.list
install -m 0600 /fixture/auth /tmp/auth
mkdir -p /tmp/lists/partial /tmp/archives/partial /tmp/pkgs
chown _apt /tmp/pkgs
opts() { apt-get -o Dir::Etc::sourcelist=/tmp/sources.list -o Dir::Etc::sourceparts=- -o Dir::Etc::netrc=/tmp/auth -o Dir::Etc::netrcparts=- -o Acquire::https::CaInfo=/tmp/ca.crt -o Dir::State::lists=/tmp/lists -o Dir::Cache::archives=/tmp/archives -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= "$@"; }
opts update; cd /tmp/pkgs; opts download tenon-native-fixture; sha256sum -c /fixture/sha
mkdir -p /tmp/apt-test-root/var/lib/dpkg/updates
touch /tmp/apt-test-root/var/lib/dpkg/status
dpkg --root=/tmp/apt-test-root --install ./tenon-native-fixture_1.0-1_all.deb
test "$(dpkg-query --admindir=/tmp/apt-test-root/var/lib/dpkg -W -f='${Status} ${Version}' tenon-native-fixture)" = "install ok installed 1.0-1"
"""
            shutil.copyfile(args.kit/"repo-key.gpg",out/"repo-key.gpg")
            url=endpoint+"/apt/"+slug+"/"
            (out/"auth").write_text("machine "+url+" login "+r["user"]+" password "+r["password"]+"\n")
            (out/"sources.list").write_text("deb [signed-by=/tmp/repo-key.gpg] "+url+" stable main\n")
            (out/"sha").write_text(r["sha256"]+"  tenon-native-fixture_1.0-1_all.deb\n")
            image="debian:bookworm-slim" if kind=="debian" else "ubuntu:24.04"
        elif rt=="yum":
            code=r"""
mkdir /tmp/repos; cp /fixture/tenon.repo /tmp/repos/tenon.repo
rpmkeys --import /fixture/rpm-key.asc
options() { dnf -y --setopt=reposdir=/tmp/repos --setopt=cachedir=/tmp/cache --setopt=keepcache=1 "$@"; }
options makecache
if rpm -q which >/dev/null; then action=reinstall; else action=install; fi
options "$action" which
rpm -q which
f=$(find /tmp/cache -type f -name 'which-*.rpm' | head -1); test -n "$f"; rpmkeys --checksig "$f"; sha256sum "$f" | cut -d ' ' -f 1 >/tmp/result; test "$(cat /tmp/result)" = "$(cat /fixture/sha)"
"""
            for n in ("rpm-key.asc","repo-key.asc"):shutil.copyfile(args.kit/n,out/n)
            (out/"tenon.repo").write_text("[tenon]\nname=Tenon\nbaseurl="+endpoint+"/yum/"+slug+"/\nenabled=1\nsslverify=1\nsslcacert=/fixture/ca.crt\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file:///fixture/repo-key.asc file:///fixture/rpm-key.asc\nusername="+r["user"]+"\npassword="+r["password"]+"\n")
            (out/"sha").write_text(r["sha256"]+"\n");image="tenon-osrepo-test/rocky:9.9"
        else:
            code=r"""
mkdir -p /tmp/apk-test/keys /tmp/apk-test/cache; cp /fixture/keys/* /tmp/apk-test/keys/
export NETRC=/fixture/netrc SSL_CERT_FILE=/fixture/ca.crt
unset HTTP_AUTH HTTP_PROXY_AUTH http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
if [ -f /fixture/bin/wget ]; then export PATH=/fixture/bin:/usr/sbin:/usr/bin:/sbin:/bin TENON_APK_SOURCES=/fixture/repositories; fi
read -r pkg </fixture/pkg
mkdir -p /tmp/apk-test/download
apk --print-arch; apk --version
arch=$(cat /fixture/arch)
mkdir -p /tmp/apk-test/root/etc/apk
opts() { apk --root /tmp/apk-test/root --arch "$arch" --keys-dir /tmp/apk-test/keys --cache-dir /tmp/apk-test/cache --no-cache --repositories-file /fixture/repositories "$@"; }
apk --root /tmp/apk-test/root --arch "$arch" --no-network --repositories-file /dev/null add --initdb
if [ -e /fixture/negative ]; then if opts update; then exit 95; fi; if opts --quiet fetch --stdout "$pkg" > /tmp/rejected; then exit 96; fi; test ! -s /tmp/rejected; echo NATIVE_TLS_DENIED; exit 0; fi
opts -vv update
opts policy "${pkg%%=*}"
opts list -a "${pkg%%=*}"
opts --quiet fetch --stdout "${pkg%%=*}" >/tmp/apk-test/result.apk
if [ ! -f /fixture/bin/wget ] || [ -f /fixture/inert ]; then opts --no-scripts add "$pkg"; opts info -e "${pkg%%=*}"; fi
if [ -f /fixture/inert ]; then grep -Fx tenon-signed-acceptance /tmp/apk-test/root/usr/share/tenon-fixture/verified.txt; fi
cd /tmp/apk-test; sha256sum -c /fixture/sha
"""
            arch=r.get("arch","aarch64_generic" if kind.startswith("openwrt") else "aarch64")
            if not re.fullmatch(r"[A-Za-z0-9_+-]{1,40}",arch):raise ValueError("未知发行版架构")
            (out/"arch").write_text(arch+"\n")
            if kind.startswith("openwrt"):
                (out/"bin").mkdir();shutil.copyfile(fixture/("transport/wget-client" if args.production else "transport/wget-arm64"),out/"bin/wget");(out/"bin/wget").chmod(0o555)
            (out/"netrc").write_text("machine "+cen+" login "+r["user"]+" password "+r["password"]+"\n")
            (out/"repositories").write_text(endpoint+"/apk/"+slug+"/"+r["input"]+"\n")
            shutil.copytree(fixture/"hosted-openwrt-keys" if kind=="openwrt-hosted" else args.apkfixtures/("alpine-keys" if kind=="alpine" else "openwrt-keys"),out/"keys")
            (out/"pkg").write_text(r["package"]+"="+r["ver"]+"\n");(out/"sha").write_text(r["sha256"]+"  result.apk\n")
            image="alpine:3.23" if kind=="alpine" else "openwrt/rootfs:aarch64_generic-25.12.5"
        if args.production:
            image=prod["images"][kind]
            if not re.fullmatch(r"(?:sha256:|[a-z0-9./:_-]+@sha256:)[0-9a-f]{64}",image):raise ValueError("生产测试客户端镜像必须用已核验的不可变 SHA256")
        flags=["--read-only"] if rt!="yum" else []
        # These configurations contain no other package repositories. Servers are disposable
        # loopback endpoints, exposed to Docker Desktop solely at host.docker.internal.
        res=subprocess.run(["docker","run","--pull=never","--rm","--security-opt","no-new-privileges","--memory","512m","--cpus","1.5","--pids-limit","128",*flags,
                "--tmpfs","/tmp:rw,nosuid,nodev", "--mount","type=bind,src="+str(out)+",dst=/fixture,ro",
                "--entrypoint","/bin/sh",image,"-eu","-c",code],capture_output=True,timeout=150)
        msg=(res.stdout+res.stderr).decode(errors="replace")
        if r["password"] in msg:raise SystemExit("敏感信息误入客户端日志；原始日志不输出")
        print(msg[-2600:],flush=True)
        if res.returncode:raise SystemExit(res.returncode)
        print("NATIVE_HTTPS_OK",kind,args.test_case,r["sha256"])
if __name__=="__main__":main()
