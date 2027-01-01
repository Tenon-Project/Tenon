"""Actual Playbook -> Guard -> scoped SSH -> native APK in the enrolled loopback fixture only."""
import asyncio,base64,hashlib,json,os,secrets,sys,uuid
from pathlib import Path
from urllib.parse import urlsplit

def prepare():
    from django.db import connection
    from src.apps.permission_manager.models import PermissionGroup,UserGroupMembership
    from src.apps.permission_manager.services import PermissionSeedService
    from src.apps.user_manager.models import User
    from src.apps.group.manager.models import Node_Group,NodeGroupMembership,GroupAccessPolicy
    from src.apps.group.playbook.models import Playbook,PlaybookRun,PlaybookStep,CommandTemplate
    from src.apps.node_manager.models import Node
    from src.apps.node_manager.services.node_installer.credential_store import upsert_credential
    from src.apps.node_manager.services.node_installer.contracts import PlainSshCredential
    from src.apps.os_package_proxy.models import RepoGroup,RepoGroupRule
    with connection.cursor() as c:
        c.execute("select current_database()")
        assert c.fetchone()[0]=="osrepo"
    f=Path("/new-fixture");fixture=json.loads((f/"hosted-openwrt-lease.json").read_text())
    assert fixture["slug"].startswith("test-hosted-") and fixture["package"]=="tenon-native-fixture"
    group=RepoGroup.objects.get(pk=fixture["group"],os_family="openwrt")
    key=uuid.uuid4().hex[:10]
    PermissionSeedService().sync_tables()
    role=PermissionGroup.objects.get(key="super_admin")
    users=[]
    for scope in ("operator","reviewer"):
        u=User.objects.create(userName="pb-"+scope+"-"+key,realName="PB "+scope+" "+key,email=scope+key+"@example.test",password=secrets.token_hex(32),passwordSalt=secrets.token_hex(12))
        UserGroupMembership.objects.create(user=u,group=role);users.append(u)
    actor,reviewer=users
    cluster=Node_Group.objects.create(name="osrepo-pb-"+key,leader=actor)
    n=Node.objects.create(name="osrepo-pb-node-"+key,creator=actor,group=cluster,token_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),token_salt=key,safe_flags={"system_maintenance":True})
    NodeGroupMembership.objects.create(node=n,group=cluster,primary=True);GroupAccessPolicy.objects.create(group=cluster,user=actor)
    pub=(f/"ssh-test/host.pub").read_text().split()
    fp="SHA256:"+base64.b64encode(hashlib.sha256(base64.b64decode(pub[1])).digest()).decode().rstrip("=")
    upsert_credential(n,PlainSshCredential(host="host.docker.internal",port=19394,username="root",auth_method=2,private_key=(f/"ssh-test/client").read_text(),host_key_sha256=fp),host_key_sha256=fp)
    rule,_=RepoGroupRule.objects.get_or_create(group=group,package_manager="apk",linux_id="openwrt",version_pattern="25.12.5",architecture="aarch64_generic",defaults={"priority":0})
    assert not RepoGroupRule.objects.filter(enabled=True,priority=0,linux_id="openwrt").exclude(group=group).exists()
    text='#!tenon/package-v1\n{"transport":"openwrt_ssh","operation":"install_packages","packages":["tenon-native-fixture"]}'
    t=CommandTemplate.objects.create(name="osrepo-pb-t-"+key,body=text,owner=actor)
    play=Playbook.objects.create(name="osrepo-pb-p-"+key,owner=actor)
    step=PlaybookStep.objects.create(playbook=play,order=1,template=t,name="verify signed inert test package")
    run=PlaybookRun.objects.create(playbook=play,target_group=cluster,started_by=actor)
    return run,reviewer.pk,n.pk

def test():
    from asgiref.sync import async_to_sync
    from django.test import Client
    from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
    from src.apps.group.playbook.models import PlaybookRunStep
    from src.apps.core.guard.models import GuardRequest,GuardConfirmation
    from src.apps.os_package_proxy.models import ManagedPlaybookPackageReceipt
    from src.apps.user_manager.models import User
    from src.util.jwtUtils import generate_access_token
    run,reviewer,node_pk=prepare()
    def load_run():
        from src.apps.group.playbook.models import PlaybookRun
        return PlaybookRun.objects.select_related("playbook","target_group","started_by").get(pk=run.pk)
    result=async_to_sync(PlaybookRunner(load_run()).execute)()
    assert result.status=="blocked",(result.status, list(PlaybookRunStep.objects.filter(run=run).values("status"))[-1:])
    assert not ManagedPlaybookPackageReceipt.objects.filter(node_id=node_pk).exists()
    row=GuardRequest.objects.filter(kind_id="cluster.playbook.run",payload__run_uuid=str(run.pk)).first()
    confirmation=GuardConfirmation.objects.filter(kind_id="cluster.playbook.run",payload__run_uuid=str(run.pk)).first()
    assert (row is None)!=(confirmation is None)
    actor=run.started_by if confirmation else User.objects.get(pk=reviewer)
    client=Client(HTTP_AUTHORIZATION="Bearer "+generate_access_token(actor.pk,actor.userName),HTTP_HOST="localhost")
    challenge=confirmation or row
    if confirmation:
        print("GUARD_STAGE",confirmation.strength,bool(confirmation.step_up_required),flush=True)
        from src.apps.core.guard.services.entry import confirmation_phrase,default_guard_registry
        from src.apps.auth.services.two_factor import start_two_factor_bind,confirm_two_factor_bind
        from rest_framework.request import Request
        from rest_framework.test import APIRequestFactory
        import time,pyotp
        action="/api/guard/confirm/"+str(challenge.pk)
        payload={"phrase":confirmation_phrase(default_guard_registry().get_kind(confirmation.kind_id),confirmation.payload)}
        if confirmation.step_up_required:
            req=Request(APIRequestFactory().get("/api/auth/2fa/bind/verify-email",HTTP_HOST="localhost"));req.user=actor
            # A synthetic local user enrolls its own authenticator with the real provider; no OTP or
            # provisioning URI is written to logs, fixtures, or production. Never forge a step-up method.
            from src.apps.plugin.core.manager import plugin_manager
            # Only through the regular plugin manager: never grant permissions, disable the sandbox,
            # fabricate an authenticator or weaken the approval policy.
            plugin_manager.enable_plugin("2fa-totp")
            registered=start_two_factor_bind(actor,request=req)
            if not registered.get("success") or not registered.get("qrcode"):
                raise RuntimeError("Isolated tenant lacks a configured 2FA provider; no permission or receipt was forged.")
            otp=pyotp.parse_uri(registered["qrcode"]);assert isinstance(otp,pyotp.TOTP)
            assert confirm_two_factor_bind(actor,otp.now(),request=req).get("success")
            time.sleep(otp.interval-time.time()%otp.interval+1)
            payload.update(step_up_code=otp.now(),step_up_method="totp")
    else:
        print("GUARD_STAGE",row.status,flush=True)
        action="/api/guard/requests/"+str(challenge.pk)+"/vote";payload={"decision":"approve"}
    response=client.post(action,data=payload,content_type="application/json")
    if response.status_code!=200:
        print("GUARD_HTTP",response.status_code,flush=True);raise RuntimeError("Fixture approval requires a real configured factor/reviewer; no receipt forged.")
    checked=async_to_sync(PlaybookRunner(load_run(),approval_request_uuid=str(challenge.pk)).execute)()
    rows=list(ManagedPlaybookPackageReceipt.objects.filter(node_id=node_pk).values_list("status",flat=True))
    assert checked.status=="completed" and rows==["succeeded"],(checked.status,rows)
    print("OPENWRT_PLAYBOOK_GUARD_OK: first blocked; real bound approval; one native SSH action; durable terminal receipt",flush=True)

if __name__=="__main__":
    u=urlsplit(os.environ.get("DATABASE_URL",""))
    assert u.hostname=="host.docker.internal" and u.port==19382 and u.path=="/osrepo"
    assert os.environ["TENON_OS_REPO_PUBLIC_ORIGIN"]=="https://host.docker.internal:19393"
    import django
    django.setup();test()
