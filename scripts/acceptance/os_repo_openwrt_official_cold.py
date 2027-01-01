"""Real official OpenWrt feed: unique DB namespace, no local index seed and no network mocks.

Run only in the disposable Linux acceptance Worker, with the normal resolver and the
usual strict upstream TLS/SSRF checks. A reserved address is a BLOCKED result; never
overrule it with a hosts file. This tests a userspace feed, not a router or kmod ABI.
"""
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4
import hashlib,ipaddress,json,os,socket,sys,time

ORIGIN="https://downloads.openwrt.org"
BASE=ORIGIN+"/releases"
ENTRY="25.12.5/packages/aarch64_generic/base"
INDEX=ENTRY+"/packages.adb"
KEY_SHA="27d61d827d64ccf2f46dce5f52aec6279404d4a00686dafb22f52f3b4ee675f8"



def check_transit_https(member,item,want,td):
    """Run the real Go handler and Django private bridge on loopback. No open host ports."""
    import base64,contextlib,secrets,subprocess,ssl,threading,datetime,urllib.error,urllib.request
    from wsgiref.simple_server import make_server,WSGIRequestHandler
    from django.core.wsgi import get_wsgi_application
    from django.test import override_settings
    from src.apps.os_package_proxy.services import sessions
    from src.apps.user_manager.models import User
    from src.apps.node_manager.models import Node
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    f=Path("/qa/osrepo-native-gateway.test")
    if not f.is_file():raise ValueError("Required production handler harness not installed")
    tmp=Path(td)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    nm=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"osrepo-loopback-test-only")])
    now=datetime.datetime.now(datetime.timezone.utc)
    cert=x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(hours=1)).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(key,hashes.SHA256())
    crt=tmp/"test.crt";priv=tmp/"test.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    with priv.open("xb") as out:
        os.fchmod(out.fileno(),0o600)
        out.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    class Quiet(WSGIRequestHandler):
        def log_message(self,*_):pass
    old=os.environ.get("TENON_GATEWAY_INTERNAL_SECRET");os.environ["TENON_GATEWAY_INTERNAL_SECRET"]=secrets.token_urlsafe(32)
    marker=uuid4().hex[:14]
    actor=User.objects.create(userName="qa-transit-"+marker,realName="temporary QA",email=marker+"@example.test",password="not-a-login",passwordSalt=marker)
    node=Node.objects.create(name="qa-transit-"+marker,token_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),token_salt=marker)
    grant=sessions.issue_session(member.group,node=node,actor=str(actor.pk),task=marker,ttl=300,repositories=(member.repository.repo_slug,))
    env=dict(os.environ,OSREPO_FIXTURE_CERT=str(crt),OSREPO_FIXTURE_KEY=str(priv),OSREPO_FIXTURE_DONE=str(tmp/"finished"))
    url="https://127.0.0.1:19393/apk/"+member.repository.repo_slug+"/"+item.relative_path
    client=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(crt))))
    token="Basic "+base64.b64encode((grant.username+":"+grant.password).encode()).decode()
    def query(h):
        req=urllib.request.Request(url,headers=h)
        try:resp=client.open(req,timeout=6)
        except urllib.error.HTTPError as e:resp=e
        with resp:return resp.status,resp.headers,resp.read(item.size_bytes+1)
    try:
        with override_settings(ALLOWED_HOSTS=["127.0.0.1"]),make_server("127.0.0.1",19392,get_wsgi_application(),handler_class=Quiet) as server:
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            with subprocess.Popen([str(f),"-test.run","^TestServeNativeClients$"],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as gw:
                try:
                    for _ in range(32):
                        try:v=query({});break
                        except OSError:time.sleep(.1)
                    else:raise ValueError("Go loopback HTTPS did not start")
                    assert v[0]==401,v[0]
                    full=query({"Authorization":token});assert full[0]==200 and hashlib.sha256(full[2]).hexdigest()==want,full[0]
                    v=query({"Range":"bytes=0-15","Authorization":token})
                    assert v[0]==206 and v[2]==full[2][:16],v[0]
                    etag=full[1]["ETag"];assert etag
                    assert query({"If-None-Match":etag,"Authorization":token})[0]==304
                    assert sessions.revoke_task(marker)==1
                    assert query({"If-None-Match":etag,"Authorization":token})[0]==401
                    print("OFFICIAL_TRANSIT_GO_DJANGO_HTTPS_OK",json.dumps({"full":200,"range":206,"not_modified":304,"anonymous":401,"revoked_conditional":401,"sha256":want}),flush=True)
                finally:
                    (tmp/"finished").touch()
                    try:gw.wait(3)
                    except subprocess.TimeoutExpired:gw.terminate()
                    server.shutdown();t.join(3)
    finally:
        if old is None:os.environ.pop("TENON_GATEWAY_INTERNAL_SECRET",None)
        else:os.environ["TENON_GATEWAY_INTERNAL_SECRET"]=old

def check_full_cache(member,registry):
    """One real cold package under a 1-byte persistent budget, no missing digest exemptions."""
    from src.apps.os_package_proxy.models import CachePolicy,OsArtifact
    from src.apps.os_package_proxy.services import catalog,transit
    from src.apps.workers.runner import WorkerRunner
    import tempfile,threading
    repo=member.repository
    item=repo.releases.get(is_current=True).packages.get(package_name="6in4")
    assert not item.expected_sha256 and item.size_bytes>1
    policy,_=CachePolicy.objects.get_or_create(pk=1)
    previous=policy.max_cache_bytes,policy.online_fallback_on_full
    policy.max_cache_bytes=1;policy.online_fallback_on_full=True;policy.save()
    with tempfile.TemporaryDirectory(prefix="qa-verified-transit-") as td:
        previous_root=os.environ.get("TENON_OS_REPO_TRANSIT_ROOT")
        os.environ["TENON_OS_REPO_TRANSIT_ROOT"]=td
        try:
            assert catalog.resolve(member,item.relative_path)["state"]=="pending"
            runner=WorkerRunner("package_download",registry,poll_timeout=1)
            worker=threading.Thread(target=runner.run,daemon=True,name="official-cold-transit-worker");worker.start()
            try:
                for _ in range(200):
                    item.refresh_from_db()
                    if item.expected_sha256:break
                    if not worker.is_alive():raise RuntimeError("Worker stopped before a verified package was available")
                    time.sleep(.5)
            finally:
                runner.stop();worker.join(5)
            want="2d499bcad9a734a1d26f9195e15a2f60849a2f54d3531d163335477c3aed57ad"
            assert item.expected_sha256==want,(item.relative_path,item.expected_sha256)
            actual=catalog.resolve(member,item.relative_path)
            assert actual["state"]=="transit" and actual["sha256"]==want,actual["state"]
            with transit.open_verified(repo.pk,want,item.size_bytes) as verified:
                assert hashlib.file_digest(verified,"sha256").hexdigest()==want
            assert not OsArtifact.objects.filter(repository=repo,status="ready",expected_sha256=want).exists()
            check_transit_https(member,item,want,td)
            policy.online_fallback_on_full=False;policy.save(update_fields=["online_fallback_on_full"])
            assert transit.status(repo.pk,want,item.size_bytes) is None
            print("OPENWRT_OFFICIAL_FULL_CACHE_TRANSIT_OK",json.dumps({"package":item.relative_path,"size":item.size_bytes,"sha256":want,"cache_limit_bytes":1,"durable_ready_artifact":False,"cold":"pending","result":"transit","policy_disabled":"denied"}),flush=True)
        finally:
            if previous_root is None:os.environ.pop("TENON_OS_REPO_TRANSIT_ROOT",None)
            else:os.environ["TENON_OS_REPO_TRANSIT_ROOT"]=previous_root
            policy.max_cache_bytes,policy.online_fallback_on_full=previous;policy.save()

def main():
    db=urlsplit(os.environ.get("DATABASE_URL",""))
    target=(db.hostname,db.port,db.path)
    if target not in {("host.docker.internal",19382,"/osrepo"),("osrepo-test-pg",5432,"/tenon_osrepo_fixture")} or not Path("/.dockerenv").exists() or os.environ.get("S3_BUCKET")!="osrepo-fixture":
        raise SystemExit("Requires dedicated acceptance DB and bucket, never production")
    sys.path.insert(0,"/app")
    import django
    django.setup()
    from django.db import connection
    from src.apps.core.outbound.transport import resolve_target
    from src.apps.os_package_proxy.models import RepoGroup,Repository,RepoMirror,RepoGroupMembership
    from src.apps.os_package_proxy.services import catalog,storage,apk_native
    from src.apps.os_package_proxy import tasks  # register the real Worker handlers
    from src.apps.workers.runner import WorkerRunner
    from src.apps.workers.task_queue import get_all_handlers
    from src.util.s3Utils import get_s3_client,get_s3_bucket
    with connection.cursor() as cursor:
        cursor.execute("select current_database()")
        assert cursor.fetchone()[0] in ("osrepo","tenon_osrepo_fixture")
    bucket=get_s3_bucket();assert bucket=='osrepo-fixture'
    obj=get_s3_client()
    if not obj.bucket_exists(bucket):obj.make_bucket(bucket)
    pem=Path(os.environ.get("OSREPO_FIXTURE_PUBLIC_KEY","/apk-native/openwrt-keys/openwrt-25.12.pem")).read_bytes()
    assert hashlib.sha256(pem).hexdigest()==KEY_SHA
    # A network-block outcome is reported before production-policy rejection, never treated as a pass.
    ips=sorted({x[4][0] for x in socket.getaddrinfo("downloads.openwrt.org",443,type=socket.SOCK_STREAM)})
    if not ips or any(not ipaddress.ip_address(a).is_global for a in ips):
        print("OFFICIAL_COLD_DNS_BLOCKED",ips,flush=True);return 78
    resolve_target(BASE+"/"+INDEX)
    pk=uuid4().hex[:14]
    name="official-cold-"+pk
    group=RepoGroup.objects.create(name=name,group_id=name,os_family="openwrt")
    keys=[{"name":"openwrt-25.12.pem","pem":pem.decode("ascii")}]
    repo=Repository.objects.create(name=name,repo_slug=name,format="apk",repo_mode="proxy",
        metadata_hosts=[ORIGIN],package_hosts=[ORIGIN],architectures=["aarch64_generic"],
        apk_layout="openwrt_feed",apk_schema="v3",allowed_branches=["25.12.5"],
        allowed_arches=["aarch64_generic"],allowed_feeds=["base"],signing_public_keys_json=keys,metadata_ttl_seconds=3600)
    mirror=RepoMirror.objects.create(repository=repo,base_url=BASE)
    member=RepoGroupMembership.objects.create(group=group,repository=repo)
    assert not repo.releases.exists()
    # Use normal cold admission, a real queue consumer and the same warm lookup as Panel/Worker;
    # separate whole-HTTP/Go client gate covers the transport; no unverified bytes are seeded.
    s0=catalog.resolve(member,INDEX)
    assert s0 and s0["state"]=="pending",s0 and s0.get("state")
    t=time.monotonic()
    import threading
    registry=get_all_handlers();assert "os_package_proxy:refresh" in registry
    runner=WorkerRunner("package_index",registry,poll_timeout=1)
    worker=threading.Thread(target=runner.run,daemon=True,name="official-cold-fixture-worker");worker.start()
    try:
        for _ in range(160):
            if repo.releases.filter(is_current=True,entry_key=ENTRY,upstream_mirror=mirror).exists():break
            if not worker.is_alive():raise RuntimeError("Isolated worker stopped before signed index became ready")
            time.sleep(.5)
        rel=repo.releases.get(is_current=True,entry_key=ENTRY,upstream_mirror=mirror)
    finally:
        runner.stop();worker.join(5)
    warm=catalog.resolve(member,INDEX)
    assert warm["state"]=="ready" and rel.raw_objects
    info=rel.raw_objects["packages.adb"]
    with storage.read(info["key"]) as inp: raw=inp.read(16*1024*1024+1)
    sha=hashlib.sha256(raw).hexdigest()
    rows=list(apk_native.v3_index(raw,keys));assert rows and len(rows)==rel.packages.count() and warm["sha256"]==sha
    assert any(x.name=="6in4" for x in rows)
    assert repo.releases.count()==1 and catalog.resolve(member,INDEX)["sha256"]==sha
    print("OPENWRT_OFFICIAL_COLD_WARM_OK",json.dumps({"official_index":BASE+"/"+INDEX,"cold":"pending","warm":"ready","bytes":len(raw),"sha256":sha,"verified_rows":len(rows),"duration_s":round(time.monotonic()-t,3),"repo":name,"source":"normal DNS, TLS, signature-checked official Worker fetch"},sort_keys=True),flush=True)
    if os.environ.get("TENON_QA_OSREPO_FULL_CACHE")=="1":
        check_full_cache(member,registry)
    return 0

if __name__=="__main__":sys.exit(main())
