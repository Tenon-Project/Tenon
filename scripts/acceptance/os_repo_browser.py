"""真实浏览器回环验收，独立 PostgreSQL 数据库专用。运行前启动 dev server 和 Panel。"""
import json,os,secrets,subprocess,sys
from pathlib import Path
from urllib.parse import urlsplit
def main():
    root=Path(__file__).resolve().parents[2];sys.path.insert(0,str(root))
    u=urlsplit(os.environ["DATABASE_URL"])
    if (u.hostname,u.port,u.path)!=("127.0.0.1",19382,"/osrepo") or os.environ.get("REDIS_URL")!="redis://127.0.0.1:19381/0":
        raise SystemExit("仅支持指定的隔离测试实例")
    import django
    django.setup()
    from django.db import connection
    from src.apps.permission_manager.models import PermissionGroup,UserGroupMembership
    from src.apps.permission_manager.services import PermissionSeedService
    from src.apps.user_manager.models import User
    from src.util.jwtUtils import generate_access_token,generate_refresh_token
    with connection.cursor() as c:
        c.execute("select current_database()")
        if c.fetchone()[0]!="osrepo":raise RuntimeError("不是预期的验证库")
    PermissionSeedService().sync_tables()
    role=PermissionGroup.objects.get(key="super_admin")
    actor,_=User.objects.get_or_create(userName="osrepo-e2e-browser",defaults={
        "realName":"OS repo browser fixture","email":"osrepo@example.test","password":secrets.token_hex(32),
        "passwordSalt":secrets.token_hex(16),"disable":False,"isNewUser":False})
    UserGroupMembership.objects.get_or_create(user=actor,group=role)
    env={"a":generate_access_token(actor.pk,actor.userName),"r":generate_refresh_token(actor.pk,actor.userName)}
    if "--timings" in sys.argv:
        import concurrent.futures,statistics,time
        from urllib.request import Request,urlopen
        phases=[]
        def read(_):
            t=time.perf_counter()
            port=int(os.environ.get("OS_REPO_BENCH_TEST_PORT","19386"))
            if port not in (19386,19392,19395):raise RuntimeError("必须使用隔离端口")
            req=Request(f"http://127.0.0.1:{port}/api/os-package-proxy/groups",headers={"Authorization":"Bearer "+env["a"]})
            with urlopen(req,timeout=15) as res:
                received=time.perf_counter_ns();entered=int(res.headers.get("X-Fixture-Asgi-Enter",0));sent=int(res.headers.get("X-Fixture-Asgi-Response",0))
                assert res.status==200 and isinstance(json.load(res)["data"]["items"],list)
                if entered and sent:phases.append(tuple(max(0,v)/1e6 for v in (entered-t*1e9,sent-entered,received-sent)))
            return (time.perf_counter()-t)*1000
        read(0)
        for n in (1,8,16,32,64):
            phases.clear();count=max(24,n*3);t=time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:values=sorted(pool.map(read,range(count)))
            elapsed=time.perf_counter()-t
            if phases:
                print(json.dumps({"phase_n":n,"phase_p95_ms":{k:round(sorted(v[i] for v in phases)[(95*len(phases)+99)//100-1],2) for i,k in enumerate(("client_to_asgi","asgi_to_headers","headers_to_client"))}}),flush=True)
            print(json.dumps({"concurrency":n,"requests":count,"errors":0,"rps":round(count/elapsed,2),
                "p50_ms":round(statistics.median(values),2),"p95_ms":round(values[(95*count+99)//100-1],2),
                "p99_ms":round(values[(99*count+99)//100-1],2),"max_ms":round(values[-1],2)}),flush=True)
        return 0
    runner=root/"web_develop/scripts/os-repo-browser.mjs"
    return subprocess.run(["node",str(runner)],cwd=runner.parents[1],input=json.dumps(env),text=True,timeout=175).returncode
if __name__=="__main__":
    sys.exit(main())
