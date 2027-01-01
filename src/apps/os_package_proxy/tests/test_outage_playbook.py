"""Signed snapshot failover and typed playbook dispatch use independent, target-bound evidence."""
from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4
import ssl
from unittest.mock import Mock
import httpx,pytest
from asgiref.sync import async_to_sync
from django.utils import timezone
from src.apps.os_package_proxy.models import Repository,RepoGroup,RepoGroupMembership,RepoMirror,MetadataRelease,CachePolicy,ManagedPlaybookPackageReceipt
from src.apps.os_package_proxy.services import catalog,health,playbook_package as pb
from src.apps.os_package_proxy.tasks import refresh
from src.apps.node_manager.models import Node

@pytest.mark.django_db
def test_validated_outage_only_for_same_repo_generation_and_all_enabled_mirrors(monkeypatch):
    ident=uuid4().hex;part="dists/stable";now=timezone.now()
    g=RepoGroup.objects.create(group_id=ident,name=ident,os_family="debian")
    r=Repository.objects.create(repo_slug=ident,name=ident,format="apt",suites=["stable"],metadata_hosts=["https://mirror.example.test"])
    m=RepoGroupMembership.objects.create(repository=r,group=g)
    old=MetadataRelease.objects.create(repository=r,entry_key=part,content_sha256="6"*64,expires_at=now-timedelta(seconds=12),is_current=True,raw_objects={"InRelease":dict(key="fake-key",sha256="5"*64,size=44)})
    sources=[RepoMirror.objects.create(repository=r,base_url="https://mirror.example.test/"+s) for s in ("a","b")]
    monkeypatch.setattr(catalog,"_queue",lambda *args:None);monkeypatch.setattr(catalog.storage,"signed_url",lambda k:"fixture")
    resolve=lambda:catalog.resolve(m,part+"/InRelease")["state"]
    assert resolve()=="pending"
    error={s.pk:httpx.ReadTimeout("temporary") for s in sources}
    def read(repo,source,part,name):
        raise error[source.pk]
    monkeypatch.setattr("src.apps.os_package_proxy.tasks._top",read)
    def run():
        with pytest.raises(ValueError,match="没有可用"):
            refresh({"repository":str(r.pk),"entry_key":part})
    run();assert resolve()=="ready" and not health.outage_snapshot(r,part,uuid4()) and not health.outage_snapshot(r,"dists/other",old.pk)
    nope=httpx.ConnectError("TLS handshake failed");nope.__cause__=ssl.SSLError("certificate rejected")
    error[sources[0].pk]=nope;run();assert resolve()=="pending"
    error[sources[0].pk]=ValueError("signature failed");run();assert resolve()=="pending"
    error[sources[0].pk]=httpx.HTTPStatusError("absent",request=httpx.Request("GET","https://mirror.example.test"),response=httpx.Response(404));run();assert resolve()=="pending"
    error[sources[0].pk]=httpx.ReadTimeout("temporary");run();assert resolve()=="ready"
    sources[0].enabled=False;sources[0].save();assert resolve()=="pending"
    run();assert resolve()=="ready"
    p,_=CachePolicy.objects.get_or_create(pk=1);p.stale_if_error_max_seconds=1;p.save();assert resolve()=="pending"
    # Frozen exact snapshots do not invoke the live-network outage policy.
    g.is_frozen=True;g.save();m.pinned_releases_json={part:str(old.pk)};m.save()
    assert resolve()=="ready"

def test_typed_package_parse_does_not_transform_untyped_playbooks():
    assert pb.parse("echo ordinary") is None
    valid=pb.MARKER+'\n{"operation":"install_packages","packages":["demo"]}'
    assert pb.parse(valid).packages==("demo",)
    for bad in [valid.replace("demo","bad option"),valid.replace("demo","--test"),valid.replace('"packages"','"packages":[],"packages"'),pb.MARKER+'\n{"operation":"install_packages","packages":["a"],"unrecognized":true}']:
        with pytest.raises(ValueError):pb.parse(bad)

@pytest.mark.django_db(transaction=True)
def test_guard_exact_action_refuses_other_actor_and_replay(monkeypatch):
    from src.apps.core.guard.models import GuardRequest
    ident=uuid4().hex
    n=Node.objects.create(name="fixture-"+ident,token_hash=ident,token_salt=ident)
    run=SimpleNamespace(uuid=uuid4(),target_group_id=18,started_by_id=22)
    step=SimpleNamespace(uuid=uuid4(),order=1)
    selection=SimpleNamespace(nodes=[n])
    text=pb.MARKER+'\n{"transport":"openwrt_ssh","operation":"install_packages","packages":["demo"]}'
    binding=dict(run_uuid=str(run.uuid),step_uuid=str(step.uuid),step_order=1,operation="execute",target_group_id=18,node_uuids=[str(n.pk)])
    now=timezone.now()
    guard=GuardRequest.objects.create(kind_id="cluster.playbook.run",scope_kind="group",scope_id="18",requester_user_id=22,decided_at=now,status="approved",payload={"shell":text,**binding},payload_hash="2"*64)
    call=lambda actor=22,b=binding,t=text:pb.exact_guard(guard.pk,actor=actor,group=18,binding=b,text=t)
    assert call() and not call(actor=23) and not call(b={**binding,"node_uuids":[str(uuid4())]}) and not call(t=text+" ")
    GuardRequest.objects.filter(pk=guard.pk).update(decided_at=now-timedelta(minutes=35))
    assert not call()
    GuardRequest.objects.filter(pk=guard.pk).update(decided_at=now)
    monkeypatch.setattr(pb,"access",lambda *a:None)
    def dispatch():return async_to_sync(pb.dispatch)(run,step,selection,"execute",text,guard.pk)
    async def preflight_refusal(*args):raise PermissionError("preflight fixture")
    monkeypatch.setattr(pb,"ssh_action",preflight_refusal)
    with pytest.raises(PermissionError,match="preflight"):dispatch()
    first=ManagedPlaybookPackageReceipt.objects.get(node=n)
    assert first.status=="failed_preflight"
    with pytest.raises(ValueError):dispatch()
    # A different explicitly approved step can proceed after known non-execution.
    step.uuid=uuid4();binding["step_uuid"]=str(step.uuid)
    GuardRequest.objects.filter(pk=guard.pk).update(payload={**binding,"shell":text})
    calls=[]
    async def completed(*args):calls.append(1)
    monkeypatch.setattr(pb,"ssh_action",completed)
    assert dispatch()==dispatch() and calls==[1]
    GuardRequest.objects.filter(pk=guard.pk).update(status="cancelled")
    with pytest.raises(PermissionError):dispatch()
