"""Explicit bounded cache-bypass spool. Only fully verified bytes ever enter a readable gateway slot."""
from __future__ import annotations
import fcntl,hashlib,os,re,stat,time
from pathlib import Path
from uuid import UUID
from django.core.cache import cache
from src.apps.workers.task_queue import task_handler
from ..models import CachePolicy,MetadataFileEntry,MetadataRelease,PackageIndexEntry,Repository
from . import health
from .metadata import digest

SLOTS=4
TTL=75
RETAIN=120
MAX=128*1024**2

def configured():
    return bool(os.environ.get("TENON_OS_REPO_TRANSIT_ROOT",""))

def enabled():
    return configured() and CachePolicy.objects.filter(pk=1,online_fallback_on_full=True).exists()

def degraded():
    if not configured():return False
    from src.apps.s3_storage.state import current_mode
    return current_mode().use_local

def token(repo_id,sha):
    return hashlib.sha256((str(UUID(str(repo_id)))+":"+digest(sha)).encode()).hexdigest()

def status(repo_id,sha,size):
    if not configured():return None
    k=token(repo_id,sha)
    fact=cache.get("osrepo:transit:"+k)
    if fact==size and enabled():return {"state":"transit","sha256":sha,"size":size,"transit_id":k}
    if cache.get("osrepo:full:"+k):return {"state":"capacity"}
    return None

def capacity_known(repo_id,sha):
    return bool(cache.get("osrepo:full:"+token(repo_id,sha)))

def capacity(repo_id,sha):
    cache.set("osrepo:full:"+token(repo_id,sha),1,timeout=30)

def enqueue(kind,pk,name="",*,size=0):
    if not enabled() or not 0<=size<=MAX:return {"state":"capacity"}
    from .catalog import _queue
    _queue("transit",{"kind":kind,"id":str(pk),"name":name},kind+":"+str(pk)+":"+name)
    return {"state":"pending"}

def _root():
    value=os.environ.get("TENON_OS_REPO_TRANSIT_ROOT","")
    if not value:raise ValueError("未配置限额临时包中转")
    p=Path(value)
    if not p.is_absolute() or p==Path("/") or p.resolve()!=p:raise ValueError("中转目录无效")
    st=p.stat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o022:raise ValueError("中转目录不受当前服务独占")
    return p

def publish(repo_id,sha,size,source):
    """Four fixed slots, max 128 MiB each. Coalesce same digest before opening upstream."""
    if not enabled() or size>MAX or size<0:raise ValueError("未开启或超过临时中转限额")
    k=token(repo_id,sha);slot=int(k[:2],16)%SLOTS
    root=_root();d=root/str(slot);d.mkdir(mode=0o755,exist_ok=True)
    if d.is_symlink() or not d.is_dir() or d.stat().st_mode&0o022 or d.stat().st_uid!=os.geteuid():raise ValueError("中转槽无效")
    lock=os.open(d/".lock",os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return {"status":"shared"}
        now=time.time()
        dest=d/(k+".blob")
        if dest.exists():
            st=dest.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_size!=size or st.st_mode&0o222:raise ValueError("中转文件异常")
            os.utime(dest,None,follow_symlinks=False)
            cache.set("osrepo:transit:"+k,size,timeout=TTL)
            return {"status":"available"}
        for other in d.iterdir():
            if other.name in (".lock",".part"):continue
            if not re.fullmatch("[a-f0-9]{64}\\.blob",other.name) or not stat.S_ISREG(other.lstat().st_mode):raise ValueError("中转槽中存在非受管文件")
            if now-other.lstat().st_mtime<RETAIN:return {"status":"busy"}
            other.unlink()
        tmp=d/".part"
        tmp.unlink(missing_ok=True) # exclusively held slot; discard its own interrupted generation
        try:
            fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            h=hashlib.sha256();count=0
            with os.fdopen(fd,"wb") as out:
                for chunk in source():
                    count+=len(chunk)
                    if count>size:raise ValueError("上游超出已签名长度")
                    out.write(chunk);h.update(chunk)
                if count!=size or h.hexdigest()!=sha:raise ValueError("中转未通过完整摘要校验")
                out.flush();os.fchmod(out.fileno(),0o444);os.fsync(out.fileno())
            os.replace(tmp,dest)
        finally:tmp.unlink(missing_ok=True)
        cache.set("osrepo:transit:"+k,size,timeout=TTL)
        return {"status":"available"}
    finally:os.close(lock)

def open_verified(repo_id,sha,size):
    """Worker-only, immutable slot; stable fd survives later unlink."""
    key=token(repo_id,sha);path=_root()/str(int(key[:2],16)%SLOTS)/(key+".blob")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    st=os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size!=size or st.st_mode&0o222:
        os.close(fd);raise ValueError("中转槽不是已验证文件")
    return os.fdopen(fd,"rb")

def clean_expired():
    if not configured():return
    root=_root()
    for slot in range(SLOTS):
        d=root/str(slot)
        if not d.is_dir() or d.is_symlink():continue
        lock=os.open(d/".lock",os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
        try:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:continue
            for f in d.iterdir():
                if (f.name==".part" or re.fullmatch("[a-f0-9]{64}\\.blob",f.name)) and stat.S_ISREG(f.lstat().st_mode) and time.time()-f.lstat().st_mtime>RETAIN:f.unlink()
        finally:os.close(lock)

@task_handler("os_package_proxy:transit")
def transfer(payload):
    from ..tasks import _route
    if set(payload)!={"kind","id","name"} or not enabled():raise ValueError("临时中转入口无效")
    pk=UUID(payload["id"]);kind=payload["kind"];name=payload["name"]
    if kind=="top":
        release=MetadataRelease.objects.select_related("repository").get(pk=pk)
        item=release.raw_objects.get(name)
        if not item or "/" in name:raise ValueError("未知快照")
        repo=release.repository;path="/".join(filter(None,(release.entry_key,name)));sha=item["sha256"];size=item["size"]
    elif kind=="meta" and not name:
        m_meta=MetadataFileEntry.objects.select_related("release__repository").get(pk=pk)
        repo=m_meta.release.repository;path=m_meta.relative_path;sha=m_meta.expected_sha256;size=m_meta.size_bytes
    elif kind=="package" and not name:
        p=PackageIndexEntry.objects.select_related("repository").get(pk=pk)
        if not p.releases.exists():raise ValueError("软件包不在任何已验签代次中")
        repo=p.repository;path=p.relative_path;sha=digest(p.expected_sha256);size=p.size_bytes
    else:raise ValueError("不受支持的中转类型")
    if repo.repo_mode!="proxy" or not repo.memberships.filter(enabled=True,group__enabled=True).exists():
        raise ValueError("不能使用上游")
    import httpx
    for m in health.ranked(repo):
        def chunks():
            with health.fetch(m,_route(repo,path),package=kind=="package") as rsp:yield from rsp.iter_raw(65536)
        try:
            result=publish(repo.pk,sha,size,chunks)
            if kind=="meta" and result["status"]=="available" and m_meta.parse_status=="pending":
                from .catalog import _queue
                _queue("parse",{"metadata":str(m_meta.pk)},str(m_meta.pk))
            return result
        except (httpx.HTTPError,ValueError):continue
    raise ValueError("无可用的、完整验证的临时软件包")
