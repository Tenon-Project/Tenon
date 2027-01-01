"""Build an inert, signed v3 package; exercise the production multipart & signed-index path in isolation."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json,hashlib,os,secrets,subprocess,sys
from urllib.parse import urlsplit
from uuid import uuid4

def main():
    dsn=urlsplit(os.environ.get("DATABASE_URL",""))
    if (dsn.hostname,dsn.port,dsn.path)!=("host.docker.internal",19382,"/osrepo") or not Path("/.dockerenv").exists():
        raise SystemExit("需要隔离 Linux 验收 Worker")
    sys.path.insert(0,"/app")
    import django
    django.setup()
    from django.conf import settings
    from src.apps.os_package_proxy.models import RepoGroup,Repository,RepoGroupMembership,PackageIndexEntry
    from src.apps.os_package_proxy.services import apk_hosted,hosted,sessions
    from src.apps.user_manager.models import User
    from src.apps.node_manager.models import Node
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    if not settings.S3["ENDPOINT"].endswith(":19484"):raise SystemExit("需要隔离的对象存储")
    out=Path("/new-fixture");os.umask(0o077)
    ident=uuid4().hex[:10];slug="test-hosted-"+ident
    node=Node.objects.create(name="apk-fixture-"+ident,token_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),token_salt=ident)
    actor=User.objects.create(userName="apk-test-"+ident,realName="apk-test-"+ident,email=ident+"@example.test",password="not-a-login",passwordSalt=ident)
    group=RepoGroup.objects.create(name=slug,group_id=slug,os_family="openwrt")
    signer=ec.generate_private_key(ec.SECP256R1())
    pkg_key={"name":"fixture-package.pem","pem":signer.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
    idx_key,enc=apk_hosted.make_keys(slug,"v3")
    repo=Repository.objects.create(name=slug,repo_slug=slug,repo_mode="hosted",format="apk",apk_layout="openwrt_target",apk_schema="v3",architectures=["aarch64_generic"],allowed_arches=["aarch64_generic"],allowed_branches=["25.12.5"],allowed_targets=["armsr/armv8"],signing_public_keys_json=[idx_key,pkg_key],encrypted_signing_key=enc)
    RepoGroupMembership.objects.create(repository=repo,group=group)
    with TemporaryDirectory() as temp:
        build=Path(temp);files=build/"root";p=files/"usr/share/tenon-fixture"/"verified.txt"
        p.parent.mkdir(parents=True);p.write_text("tenon-signed-acceptance\n")
        private=build/"package.pem"
        private.write_bytes(signer.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        package=build/"tenon-native-fixture-1.0-r0.apk"
        subprocess.run(["/usr/local/libexec/tenon-apk.static","--no-network","mkpkg","-I","name:tenon-native-fixture","-I","version:1.0-r0","-I","arch:noarch","-I","license:MIT","--files",str(files),"--sign-key",str(private),"-o",str(package)],check=True,timeout=15)
        blob=package.read_bytes();sha=hashlib.sha256(blob).hexdigest()
    u=hosted.begin(repo.pk,str(actor.pk),package.name,len(blob),sha)
    assert hosted.chunk(u.pk,str(actor.pk),0,blob);hosted.finish(u.pk,str(actor.pk))
    assert hosted.process_upload({"upload":str(u.pk)})["status"]=="ready"
    assert hosted.build({"repository":str(repo.pk)})["releases"]
    entry=PackageIndexEntry.objects.get(repository=repo,package_name="tenon-native-fixture")
    assert entry.expected_sha256==sha
    lease=sessions.issue_session(group,node=node,actor=str(actor.pk),task=ident,ttl=3600,repositories=(slug,))
    folder=out/"hosted-openwrt-keys";folder.mkdir(exist_ok=True)
    for key in (idx_key,pkg_key):(folder/key["name"]).write_text(key["pem"])
    (out/"hosted-openwrt-lease.json").write_text(json.dumps(dict(slug=slug,user=lease.username,password=lease.password,group=str(group.pk),node=str(node.pk),actor=str(actor.pk),task=ident,sha256=sha,input="25.12.5/targets/armsr/armv8/packages/packages.adb",package="tenon-native-fixture",ver="1.0-r0")))
    print("HOSTED_APK_OK",sha,len(blob),flush=True)
if __name__=="__main__":main()
