"""Capacity fallback is explicitly bounded and never publishes unverified bytes."""
import hashlib,os,time
from uuid import uuid4
import pytest
from src.apps.os_package_proxy.models import CachePolicy
from src.apps.os_package_proxy.services import transit
@pytest.mark.django_db
def test_verified_transit_spool(tmp_path,monkeypatch):
    root=tmp_path/"transit";root.mkdir(mode=0o700);monkeypatch.setenv("TENON_OS_REPO_TRANSIT_ROOT",str(root))
    c,_=CachePolicy.objects.get_or_create(pk=1);c.online_fallback_on_full=True;c.save()
    data=b"isolated file";sha=hashlib.sha256(data).hexdigest();repo=uuid4()
    def broken():yield b"wrong"
    with pytest.raises(ValueError):transit.publish(repo,sha,len(data),broken)
    assert not list(root.rglob("*.blob")) and not list(root.rglob(".part"))
    fetched=[]
    def read():fetched.append(1);yield data
    assert transit.publish(repo,sha,len(data),read)=={"status":"available"}
    assert transit.publish(repo,sha,len(data),read)=={"status":"available"} and fetched==[1]
    d=transit.status(repo,sha,len(data));assert d["state"]=="transit" and d["sha256"]==sha
    assert transit.status(uuid4(),sha,len(data)) is None
    file=next(root.rglob("*.blob"));assert file.read_bytes()==data and file.stat().st_mode&0o222==0
    c.online_fallback_on_full=False;c.save();assert transit.status(repo,sha,len(data)) is None
    with pytest.raises(ValueError):transit.publish(repo,sha,len(data),read)
    os.utime(file,(time.time()-121,)*2);transit.clean_expired();assert not file.exists()
