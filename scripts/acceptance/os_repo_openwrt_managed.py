"""Real, isolated OpenWrt managed-source lifecycle. Fixed local gateway, database and image; never targets an enrolled host."""
from pathlib import Path
from uuid import uuid4
import hashlib,json,os,subprocess,sys,time
from urllib.parse import urlsplit

def worker(action):
    import shutil
    if not Path("/.dockerenv").exists() or (lambda u:(u.hostname,u.port,u.path))(urlsplit(os.environ.get("DATABASE_URL","")))!=("host.docker.internal",19382,"/osrepo"):
        raise SystemExit("requires the isolated acceptance database")
    sys.path.insert(0,"/app");sys.path.append("/app/node")
    import django
    django.setup()
    from src.apps.os_package_proxy.models import RepoGroup,NodeRepoBinding
    from src.apps.node_manager.models import Node
    from src.apps.os_package_proxy.services import sessions
    from src.gen.tenon_proto.tenon.node.v1 import system_operation_pb2 as pb
    from node_agent.services.managed_repos import Manager,CA_REL
    from node_agent.services.openwrt_apk_scope import TOOLS,SCOPE,WRAPPER
    os.umask(0o077)
    f=Path("/new-fixture");root=Path("/rootfs")
    item=json.loads((f/"hosted-openwrt-lease.json").read_text())
    assert item["slug"].startswith("test-hosted-")
    state=root/"acceptance-state";snap=root/"acceptance-snapshot";rotation=root/"rotation-identity"
    g=RepoGroup.objects.get(pk=item["group"],group_id=item["slug"])
    if action=="prepare":
        mark=uuid4().hex
        node=Node.objects.create(name="managed-apk-fixture-"+mark,token_hash=hashlib.sha256(mark.encode()).hexdigest(),token_salt=mark)
        binding=NodeRepoBinding.objects.create(node=node,group=g,config_state="active")
        state.write_text(str(binding.pk));snap.write_text(str(uuid4()))
        tools=root/TOOLS;tools.mkdir(parents=True,mode=0o755)
        source=f/"transport/wget-arm64";sha=hashlib.file_digest(source.open("rb"),"sha256").hexdigest()
        assert (f/"transport/SHA256SUMS").read_text().strip()==sha+"  wget-arm64"
        shutil.copyfile(source,tools/"wget");(tools/"wget").chmod(0o555)
        (tools/"SHA256SUMS").write_text(sha+"  wget\n");(tools/"SHA256SUMS").chmod(0o444)
        ca=root/CA_REL;ca.parent.mkdir(parents=True);shutil.copyfile(f/"loopback.crt",ca);ca.chmod(0o644)
    if not state.exists():return
    binding=NodeRepoBinding.objects.get(pk=state.read_text(),group=g,node__name__startswith="managed-apk-fixture-")
    mgr=Manager(root)
    if action in ("prepare","rotate"):
        token=sessions.rotate_binding(binding.pk);rotation.write_text(token.password);rotation.chmod(0o600)
    if action in ("prepare","apply_rotated"):
        keys={p.name:p.read_text() for p in (f/"hosted-openwrt-keys").glob("*.pem")}
        conf=pb.ManagedRepoBundle(origin="https://host.docker.internal:19393",format="apk",arch="aarch64_generic",username="tenon-node",password=rotation.read_text(),entries=[pb.ManagedRepoEntry(slug=item["slug"],apk_os="openwrt",apk_paths=[item["input"]],apk_public_keys=keys,package_signature_required=True)])
        result=mgr.apply(conf,conf.origin,snap.read_text() if action=="prepare" else str(uuid4()),1 if action=="prepare" else 2)
        assert result["state"]=="active" and result["snapshot_id"]==snap.read_text()
        assert ((root/SCOPE)/"netrc").stat().st_mode&0o777==0o600
        rotation.unlink()
    elif action in ("revoke","restore"):
        sessions.revoke_binding(binding.pk)
        if action=="restore":
            if mgr.status()["state"]!="unmanaged":assert mgr.restore(snap.read_text())["state"]=="unmanaged"
            assert not (root/WRAPPER).exists() and not ((root/SCOPE)/"netrc").exists()
            rotation.unlink(missing_ok=True)
    else:
        assert action=="rotate"


def drive(path):
    f=Path(path).resolve();assert f.name=="gateway-native-r1" and (f/"loopback.crt").is_file()
    repo=Path(__file__).resolve().parents[2]
    suffix=uuid4().hex[:14];vol="tenon-apk-test-"+suffix;client="tenon-apk-test-client-"+suffix
    def cmd(*args,cap=False):return subprocess.run(list(args),check=True,capture_output=cap,text=cap,timeout=85)
    def manage(action):
        cmd("docker","run","--rm","--env-file",str(f/"worker.env"),"--tmpfs","/app/logs:mode=0755","--mount","type=bind,src="+str(f.parent/"deps")+",dst=/opt/fixture-py,ro","--mount","type=bind,src="+str(repo)+",dst=/app,ro","--mount","type=bind,src="+str(f)+",dst=/new-fixture,ro","--mount","type=volume,src="+vol+",dst=/rootfs","--entrypoint","python","tenon-osrepo-combined-worker:20261231","/app/scripts/acceptance/os_repo_openwrt_managed.py","worker",action)
    def run(*args):return cmd("docker","exec",client,*args,cap=True).stdout
    chk="sha256sum /bin/uclient-fetch /usr/bin/apk; readlink /usr/bin/wget; for p in /etc/apk/repositories /etc/apk/repositories.d/*; do [ ! -f \"$p\" ] || sha256sum \"$p\"; done"
    def deny():
        result=run("sh","-ec","p=$(mktemp); if /usr/local/bin/tenon-apk update >\"$p\" 2>&1; then exit 95; fi; grep -Eq '401|403' \"$p\"; ! grep -Eq 'node_[A-Za-z0-9_-]{43}' \"$p\"; rm -f \"$p\"; echo DENIED")
        assert "DENIED" in result
    cmd("docker","volume","create","--label","tenon.fixture=osrepo-managed-e2e",vol,cap=True)
    try:
        manage("prepare")
        mounts=[]
        for sub,target in (("etc/tenon-node","/etc/tenon-node"),("usr/local/bin","/usr/local/bin"),("opt/node-client","/opt/node-client")):
            mounts+=["--mount","type=volume,source="+vol+",target="+target+",volume-subpath="+sub+",readonly"]
        cmd("docker","run","--detach","--rm","--label","tenon.fixture=osrepo-managed-e2e","--name",client,*mounts,"--entrypoint","/bin/sh","openwrt/rootfs:aarch64_generic-25.12.5","-c","exec sleep 600",cap=True)
        before=run("sh","-ec",chk)
        run("/usr/local/bin/tenon-apk","update");run("/usr/local/bin/tenon-apk","add","tenon-native-fixture")
        assert run("cat","/usr/share/tenon-fixture/verified.txt").strip()=="tenon-signed-acceptance"
        manage("rotate");deny();manage("apply_rotated");run("/usr/local/bin/tenon-apk","update")
        manage("revoke");deny();manage("restore")
        run("sh","-ec","test ! -e /usr/local/bin/tenon-apk && test ! -e /etc/tenon-node/managed-apk/netrc")
        assert run("sh","-ec",chk)==before
        print("OPENWRT_MANAGED_OK: update+add; rotation denies old then accepts new; revoked denied; restored; native apk,wget,sources unchanged")
    finally:
        try:manage("restore")
        finally:
            if subprocess.run(["docker","inspect","--format","{{index .Config.Labels \"tenon.fixture\"}}",client],capture_output=True,text=True).stdout.strip()=="osrepo-managed-e2e":cmd("docker","stop","-t","1",client,cap=True)
            if cmd("docker","volume","inspect","--format","{{index .Labels \"tenon.fixture\"}}",vol,cap=True).stdout.strip()=="osrepo-managed-e2e":
                for _ in range(25):
                    removed=subprocess.run(["docker","volume","rm",vol],capture_output=True,text=True,timeout=10)
                    if removed.returncode==0:break
                    time.sleep(.25)
                else:raise RuntimeError("专用测试卷未释放")

if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="worker":worker(sys.argv[2])
    elif len(sys.argv)==2:drive(sys.argv[1])
    else:raise SystemExit("usage: os_repo_openwrt_managed.py TESTDIR")
