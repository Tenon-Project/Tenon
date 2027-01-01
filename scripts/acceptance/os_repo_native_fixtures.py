"""Generate a tiny script-free .deb and sign hosted metadata for native-client acceptance.

Operate only on a new, explicitly selected fixture directory. No repository,
database or host package manager state is changed. For RPM, supply a trusted
publisher-signed .rpm from the distribution and verify with its original key.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import sys
import tarfile
from pathlib import Path

def archive(name: str, content: bytes) -> bytes:
    dest = io.BytesIO()
    with tarfile.open(mode="w", fileobj=dest) as writer:
        f = tarfile.TarInfo(name); f.size = len(content); f.mode = 0o644
        writer.addfile(f, io.BytesIO(content))
    return gzip.compress(dest.getvalue(), mtime=0)

def deb() -> bytes:
    fields = b"Package: tenon-native-fixture\nVersion: 1.0-1\nArchitecture: all\nMaintainer: Tenon <packages@localhost>\nDescription: script-free native metadata test\n"
    values = {"debian-binary":b"2.0\n", "control.tar.gz":archive("./control", fields),
              "data.tar.gz":archive("./usr/share/doc/tenon-native-fixture/result", b"verified\n")}
    result = bytearray(b"!<arch>\n")
    for name, value in values.items():
        result += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(value):<10}".encode() + bytes([96,10]) + value
        if len(value)%2:result += b"\n"
    return bytes(result)

def main():
    args=argparse.ArgumentParser()
    args.add_argument("out",type=Path)
    args.add_argument("--signed-rpm",type=Path);args.add_argument("--rpm-key",type=Path)
    ns=args.parse_args();out=ns.out.resolve()
    if bool(ns.signed_rpm) != bool(ns.rpm_key):args.error("supply both signed RPM and publisher public key")
    out.mkdir(parents=False,exist_ok=False)
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
    import django
    os.environ.setdefault("DJANGO_SETTINGS_MODULE","Tenon.settings");django.setup()
    from src.apps.os_package_proxy.services import hosted_builder as hb,pgp_signer as sig
    from src.apps.os_package_proxy.services.metadata import Package
    from pgpy import PGPKey
    pub,key=sig.generate_keys("Tenon disposable native client fixture")
    (out/"repo-key.asc").write_text(pub);(out/"repo-key.gpg").write_bytes(bytes(PGPKey.from_blob(pub)[0]))
    def put(path,blob):
        path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(blob)
    raw=deb();h=hb.deb_header(io.BytesIO(raw))
    path="pool/main/tenon-native-fixture_1.0-1_all.deb";sha=hashlib.sha256(raw).hexdigest()
    p=Package(h["package"],h["version"],h["architecture"],path,sha,len(raw),(),())
    put(out/"apt"/path,raw);(out/"apt-package.sha256").write_text(sha+"  tenon-native-fixture_1.0-1_all.deb\n")
    base=out/"apt/dists/stable"
    files,release=hb.apt_objects("stable","main",("amd64","arm64"),[p])
    for name,body in files.items():
        put(base/name,body);put((base/name).parent/"by-hash/SHA256"/hashlib.sha256(body).hexdigest(),body)
    put(base/"Release",release);put(base/"Release.gpg",sig.sign(release,key));put(base/"InRelease",sig.sign(release,key,cleartext=True))
    if ns.signed_rpm:
        raw=ns.signed_rpm.read_bytes();h=hb.rpm_header(io.BytesIO(raw));sha=hashlib.sha256(raw).hexdigest()
        path="Packages/"+ns.signed_rpm.name;p=Package(h["package"],h["version"],h["architecture"],path,sha,len(raw),
            tuple(x for x in h["depends"].split(", ") if x),tuple(x for x in h["provides"].split(", ") if x),rpm_details=h["rpm_details"])
        (out/"rpm-key.asc").write_bytes(ns.rpm_key.read_bytes());put(out/"yum"/path,raw)
        files,meta=hb.yum_objects([p])
        for name,body in files.items():put(out/"yum"/name,body)
        put(out/"yum/repodata/repomd.xml",meta);put(out/"yum/repodata/repomd.xml.asc",sig.sign(meta,key))
        (out/"rpm-name").write_text(p.name);(out/"rpm-package.sha256").write_text(sha+"  "+ns.signed_rpm.name+"\n")
    print("fixture ready:",out)
if __name__=="__main__":main()
