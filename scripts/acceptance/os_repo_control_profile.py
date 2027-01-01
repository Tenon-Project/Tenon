"""Aggregate stacks/waits from a dedicated local ASGI fixture only; captures no locals, requests, or SQL text."""
import collections,os,sys,threading,time
from pathlib import Path
from urllib.parse import urlsplit

# Exposed only by this temporary loopback benchmark process.
async def application(scope,receive,send):
    from Tenon.asgi import application as inner
    entered=time.perf_counter_ns()
    async def measured(msg):
        if msg["type"]=="http.response.start":
            msg={**msg,"headers":[*msg.get("headers",[]),(b"x-fixture-asgi-enter",str(entered).encode()),(b"x-fixture-asgi-response",str(time.perf_counter_ns()).encode())]}
        await send(msg)
    return await inner(scope,receive,measured)

def main():
    src=Path(__file__).resolve().parents[2];sys.path.insert(0,str(src))
    u=urlsplit(os.environ.get("DATABASE_URL",""))
    if (u.hostname,u.port,u.path)!=("127.0.0.1",19382,"/osrepo"):raise SystemExit("必须使用独立数据库")
    from django import setup
    setup()
    from django.db.backends.base.base import BaseDatabaseWrapper
    import psycopg2
    totals=collections.Counter();stacks=collections.Counter();waits=collections.Counter();ended=threading.Event();admission=[]
    from src.apps.performance.http_admission import HttpAdmission
    invoke=HttpAdmission._invoke_with_trace
    async def sampled(self,trace,scope,receive,send,diag):
        if scope.get("path")=="/api/os-package-proxy/groups":admission.append((trace.lane,trace.asgi_queue_ms,trace.active_in_lane,trace.waiting_in_lane))
        return await invoke(self,trace,scope,receive,send,diag)
    HttpAdmission._invoke_with_trace=sampled
    lock=threading.Lock()
    def patch(cls,method):
        fn=getattr(cls,method)
        def traced(self,*args,**kwargs):
            t=time.perf_counter_ns()
            try:return fn(self,*args,**kwargs)
            finally:
                dt=time.perf_counter_ns()-t
                with lock:totals[(method,"calls")]+=1;totals[(method,"nanoseconds")]+=dt
        setattr(cls,method,traced)
    from django.db.backends.utils import CursorWrapper
    patch(BaseDatabaseWrapper,"connect");patch(CursorWrapper,"_execute")
    def sample():
        with psycopg2.connect(os.environ["DATABASE_URL"]) as connection, connection.cursor() as db:
            connection.autocommit=True
            while not ended.wait(.025):
                for frame in sys._current_frames().values():
                    phase=[]
                    while frame:
                        f=frame.f_code
                        path=f.co_filename.replace("\\","/")
                        if not (path.startswith("<") or "site-packages" not in path and "/src/" not in path and "python3" not in path):phase.append((path.rsplit("/",2)[-2]+"/"+path.rsplit("/",1)[-1]+":"+f.co_name) if "/" in path else f.co_name)
                        frame=frame.f_back
                    if any("get_response" in s or "base.py:_get_response" in s or "asgiref" in s for s in phase) and phase:
                        stacks[" > ".join(phase[:6])]+=1
                db.execute("select coalesce(wait_event_type,'CPU'),coalesce(wait_event,''),count(*) from pg_stat_activity where datname=current_database() and state='active' and pid<>pg_backend_pid() group by 1,2")
                for a,b,n in db.fetchall():
                    waits[(a,b)]+=n
    t=threading.Thread(target=sample,daemon=True);t.start()
    def timer():
        duration=0
        while duration<90 and not Path(os.environ["OSREPO_PROFILE_DONE"]).exists():
            time.sleep(.25);duration+=.25
        ended.set();t.join(2)
        print("SQL_PROFILE",dict(totals),flush=True);print("ACTIVE_DB_WAITS",dict(waits),flush=True)
        if len(admission)>=192:
            entries=admission[-192:];print("LAST_64_LANE",dict(collections.Counter(e[0] for e in entries)),"queue_p95_ms",round(sorted(e[1] for e in entries)[182],2),"max_active",max(e[2] for e in entries),"max_waiting",max(e[3] for e in entries),flush=True)
        for stack,n in stacks.most_common(15):print("REQUEST_STACK",n,stack,flush=True)
        os._exit(0)
    threading.Thread(target=timer,daemon=True).start()
    from daphne.cli import CommandLineInterface
    CommandLineInterface().run(["-b","127.0.0.1","-p","19395","os_repo_control_profile:application"])
if __name__=="__main__":main()
