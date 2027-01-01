"""Exercise the exact scoped SSH transport against ONE disposable local OpenWrt instance. Never accept a host argument."""
import asyncio,base64,hashlib,json,os,sys
from pathlib import Path
from urllib.parse import urlsplit

async def run():
    from asgiref.sync import sync_to_async
    from src.apps.node_manager.services.node_installer.apk_ssh import stage,command
    from src.apps.node_manager.services.node_installer.ssh_executor import SshExecutor
    from src.apps.node_manager.services.node_installer.contracts import PlainSshCredential
    from src.apps.os_package_proxy.services import sessions
    from src.gen.tenon_proto.tenon.node.v1 import system_operation_pb2 as pb
    from src.apps.os_package_proxy.models import RepoGroup
    from src.apps.node_manager.models import Node
    f=Path("/new-fixture");c=json.loads((f/"hosted-openwrt-lease.json").read_text())
    pub=(f/"ssh-test/host.pub").read_text().split()
    fp="SHA256:"+base64.b64encode(hashlib.sha256(base64.b64decode(pub[1])).digest()).decode().rstrip("=")
    ssh=await SshExecutor().connect(PlainSshCredential(host="host.docker.internal",port=19394,username="root",auth_method=2,private_key=(f/"ssh-test/client").read_text(),host_key_sha256=fp),allow_unknown_host=False)
    def issue():
        g=RepoGroup.objects.get(pk=c["group"],group_id=c["slug"]);n=Node.objects.get(pk=c["node"])
        return sessions.issue_session(g,node=n,actor=c["actor"],task="ssh-fixture-"+c["task"],ttl=240,repositories=[c["slug"]])
    token=await sync_to_async(issue)()
    try:
        cfg=pb.ManagedRepoBundle(origin="https://host.docker.internal:19393",format="apk",arch="aarch64_generic",username=token.username,password=token.password,entries=[pb.ManagedRepoEntry(slug=c["slug"],apk_os="openwrt",apk_paths=[c["input"]],package_signature_required=True,apk_public_keys={k.name:k.read_text() for k in (f/"hosted-openwrt-keys").glob("*.pem")})])
        check="sha256sum /bin/uclient-fetch /usr/bin/apk; readlink /usr/bin/wget; for p in /etc/apk/repositories /etc/apk/repositories.d/*; do [ ! -f \"$p\" ] || sha256sum \"$p\"; done; command -v python3 || :"
        before=await ssh.run("layout",check,timeout=10)
        assert before.success and "/bin/uclient-fetch" in before.log and "python3" not in before.log
        async with stage(ssh,cfg,(f/"loopback.crt").read_text()) as base:
            for op,pkgs in [("refresh_package_metadata",()),("install_packages",["tenon-native-fixture"])]:
                args=command(base,cfg,op,pkgs,has_ca=True);assert token.password not in args
                r=await ssh.run("pkg",args,timeout=60)
                assert token.password not in r.log and r.success,(op,r.log.replace(token.password,"[redacted]")[-350:])
            assert (await ssh.run("check_install","grep -Fx tenon-signed-acceptance /usr/share/tenon-fixture/verified.txt",timeout=10)).success
            changed=await sync_to_async(sessions.revoke_task)("ssh-fixture-"+c["task"]);assert changed
            r=await ssh.run("denied",command(base,cfg,"refresh_package_metadata",has_ca=True),timeout=30)
            assert not r.success and token.password not in r.log and ("401" in r.log or "403" in r.log),r.log.replace(token.password,"[redacted]")[-300:]
        assert (await ssh.run("released","test ! -e "+base,timeout=10)).success
        after=await ssh.run("layout",check,timeout=10);assert after.success and after.log==before.log
        print("OPENWRT_SSH_OK: pinned host; no Python or SFTP; private CA; update+add; revoke denied; temp files gone; system wget, apk and all original sources unchanged",flush=True)
    finally:
        try:await sync_to_async(sessions.revoke_task)("ssh-fixture-"+c["task"])
        finally:await ssh.close()

if __name__=="__main__":
    u=urlsplit(os.environ.get("DATABASE_URL",""))
    if (u.hostname,u.port,u.path)!=("host.docker.internal",19382,"/osrepo") or not Path("/.dockerenv").exists():raise SystemExit("需要指定的独立测试容器")
    sys.path.insert(0,"/app");import django;django.setup()
    asyncio.run(run())
