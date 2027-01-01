"""Non-production per-request timing. Aggregate only: never print queries, keys, users or headers."""
import collections,contextvars,json,os,statistics,sys,time
from pathlib import Path
from urllib.parse import urlsplit
root=Path(__file__).resolve().parents[2];sys.path.insert(0,str(root))
live=contextvars.ContextVar("osrepo_timing",default=None)
rows=[]
clock=time.perf_counter_ns
def instrument(owner,method,label):
    old=getattr(owner,method)
    def timed(*args,**kwargs):
        rec=live.get()
        if rec is None:return old(*args,**kwargs)
        t=clock()
        try:return old(*args,**kwargs)
        finally:
            rec["n"][label]+=1;rec["ns"][label]+=clock()-t
    setattr(owner,method,timed)

def isolated_shared_redis():
    """A/B only. Share connections, never results, identities, tokens or serializer state."""
    from threading import Lock
    from django.core.cache.backends.redis import RedisCacheClient
    old=RedisCacheClient._get_connection_pool
    lock=Lock();pools={}
    def shared(self,write):
        # Leave every other endpoint, DB, credentials and TLS configuration untouched.
        idx=self._get_connection_pool_index(write)
        url=self._servers[idx]
        if url!="redis://127.0.0.1:19381/0":return old(self,write)
        opts=dict(self._pool_options)
        key=(os.getpid(),self._pool_class,url,tuple(sorted(opts.items())))
        with lock:
            if key not in pools:
                opts["max_connections"]=min(16,opts.get("max_connections",16))
                pools[key]=self._pool_class.from_url(url,**opts)
            return pools[key]
    RedisCacheClient._get_connection_pool=shared

def instrument_redis_commands():
    from redis.client import Redis
    from redis.connection import Connection,ConnectionPool
    old=Redis.execute_command
    def timed(self,*args,**kwargs):
        rec=live.get()
        if rec is None:return old(self,*args,**kwargs)
        cmd=str(args[0]).upper() if args else ""
        label="redis."+(cmd if cmd in ("GET","MGET","EXISTS","PTTL","TTL","SET","HGET","HMGET","HGETALL","EVALSHA") else "other")
        t=clock()
        try:return old(self,*args,**kwargs)
        finally:rec["n"][label]+=1;rec["ns"][label]+=clock()-t
    Redis.execute_command=timed
    for owner,method,label in ((ConnectionPool,"make_connection","redis.new_connection"),(Connection,"_connect","redis.tcp_connect")):
        instrument(owner,method,label)
def instrument_sql():
    from django.db.backends.utils import CursorWrapper
    old=CursorWrapper._execute
    def timed(self,sql,*args,**kwargs):
        rec=live.get()
        if rec is None:return old(self,sql,*args,**kwargs)
        # Only controlled category labels are published. SQL text and params never leave memory.
        s=str(sql).lower()
        label=next((x for x,tables in (("sql.groups",("os_package_proxy_repogroup",)),("sql.auth",("auth_","users","permission_")),("sql.savepoint",("savepoint","release savepoint"))) if any(term in s for term in tables)),"sql.other")
        t=clock()
        try:return old(self,sql,*args,**kwargs)
        finally:rec["ns"]["sql.total"]+=clock()-t;rec["n"]["sql.total"]+=1;rec["ns"][label]+=clock()-t;rec["n"][label]+=1
    CursorWrapper._execute=timed

async def application(scope,receive,send):
    from Tenon.asgi import application as inner
    if scope.get("type")!="http" or scope.get("path")!="/api/os-package-proxy/groups":return await inner(scope,receive,send)
    rec=dict(n=collections.Counter(),ns=collections.Counter(),start=clock(),admitted=0,queue_ms=0)
    tok=live.set(rec)
    async def measured(m):
        if m["type"]=="http.response.start":
            rec["headers"]=clock();rec["status"]=m["status"];rows.append(rec)
        await send(m)
    try:return await inner(scope,receive,measured)
    finally:live.reset(tok)

def main():
    u=urlsplit(os.environ["DATABASE_URL"]);assert (u.hostname,u.port,u.path)==("127.0.0.1",19382,"/osrepo")
    import django,threading
    if os.environ.get('OSREPO_FIXTURE_SHARED_REDIS')=='1':isolated_shared_redis()
    django.setup()
    from src.apps.performance.http_admission import HttpAdmission
    old=HttpAdmission._invoke_with_trace
    async def admitted(self,trace,scope,receive,send,diag):
        r=live.get()
        if r is not None:r["admitted"]=clock();r["queue_ms"]=trace.asgi_queue_ms
        return await old(self,trace,scope,receive,send,diag)
    HttpAdmission._invoke_with_trace=admitted
    from django.db.backends.base.base import BaseDatabaseWrapper
    from django.db.backends.postgresql.base import DatabaseWrapper
    from redis.client import Redis
    from rest_framework.views import APIView
    from src.apps.os_package_proxy.views import GroupsView
    import src.apps.auth.service as auth
    from src.apps.core.authz.service import AuthorizationService
    from django.db.models.sql.compiler import SQLCompiler
    instrument_sql()
    instrument_redis_commands()
    for owner,name,label in ((BaseDatabaseWrapper,"connect","pg.checkout"),(Redis,"execute_command","redis.total"),(APIView,"dispatch","drf.dispatch"),(GroupsView,"get","view.incl_permission"),(AuthorizationService,"check_principal","authz.check_principal"),(auth,"_read_authoritative_versions","auth.versions"),(SQLCompiler,"execute_sql","orm.execute_sql")):
        instrument(owner,name,label)
    from rest_framework.renderers import JSONRenderer
    instrument(JSONRenderer,"render","json.render")
    def summary():
        done=Path(os.environ["OSREPO_PROFILE_DONE"])
        for _ in range(300):
            if done.exists():break
            time.sleep(.5)
        batch=[r for r in rows if r.get("status")==200][-192:]
        if len(batch)!=192:print("INCOMPLETE",len(batch),flush=True);os._exit(2)
        def stats(v):
            v=sorted(v);return dict(p50=round(statistics.median(v),3),p95=round(v[(95*len(v)+99)//100-1],3),mean=round(statistics.mean(v),3),max=round(max(v),3))
        out={"sample":len(batch),"pool_max":os.environ.get("TENON_ASGI_PG_POOL_SIZE"),"ms":{"asgi.total":stats([(r["headers"]-r["start"])/1e6 for r in batch]),"admission.queue":stats([r["queue_ms"] for r in batch]),"admitted.to.headers":stats([(r["headers"]-r["admitted"])/1e6 for r in batch])},"calls":{}}
        for k in sorted({k for r in batch for k in r["n"]}):
            out["ms"][k]=stats([r["ns"][k]/1e6 for r in batch]);out["calls"][k]=stats([r["n"][k] for r in batch])
        print("OSREPO_STAGE_PROFILE",json.dumps(out,sort_keys=True),flush=True);os._exit(0)
    threading.Thread(target=summary,daemon=True).start()
    from daphne.cli import CommandLineInterface
    sys.modules["os_repo_stage_profile"]=sys.modules[__name__]
    CommandLineInterface().run(["-b","127.0.0.1","-p","19395","os_repo_stage_profile:application"])
if __name__=="__main__":main()
