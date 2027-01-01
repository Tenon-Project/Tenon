"""Terminal audit real database and deterministic live cast transport."""
import json
import os
import tempfile
import uuid
from pathlib import Path
from unittest.mock import patch

from django.apps import apps
from django.test import override_settings
from src.tests.base import TransactionBaseTestCase
from src.apps.node_manager.models import Node_TerminalRecord
from src.apps.node_manager.workers.gateway_terminal_handlers import handle_terminal_session_created,handle_terminal_session_closed
from src.apps.node_manager.services.terminal_audit_live import _tail_tick
from src.apps.node_manager.services.terminal_record_io import read_cast_chunk
from src.apps.user_manager.models import User


def decode(frame):
    text=frame.decode() if isinstance(frame,bytes) else frame
    lines=text.splitlines()
    return lines[0].removeprefix("event: "),json.loads(lines[1].removeprefix("data: "))


@override_settings(CACHES={"default":{"BACKEND":"django.core.cache.backends.locmem.LocMemCache"}})
class TerminalAuditLiveTests(TransactionBaseTestCase):
    def setUp(self):
        super().setUp()
        self.auth_client()
        self.node=self.create_node("terminal-live-a")
        self.session=str(uuid.uuid4())
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        config=apps.get_app_config("node_manager")
        patcher=patch.object(config,"terminal_record_save_dir",root.name);patcher.start()
        self.addCleanup(patcher.stop)
        self.root=Path(root.name)
        self.path=self.root/str(self.node.uuid)/(self.session+".cast")
        self.path.parent.mkdir()
        self.header=b'{"version":2,"width":80,"height":24}\n'
        self.path.write_bytes(self.header)

    def _start(self):
        handle_terminal_session_created(str(self.node.uuid),{"session_id":self.session,"user_id":self.admin_user.id})
    def _ticket(self,offset=0):
        res=self.client.post("/api/audit/terminal-records/live/ticket",{"mode":"session","node_uuid":str(self.node.uuid),
            "session_uuid":self.session,"offset":offset},format="json")
        self.assertEqual(res.status_code,200,res.content)
        return res.json()["data"]["url"]
    def _close(self):
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue"):
            handle_terminal_session_closed(str(self.node.uuid),{"session_id":self.session,"user_id":self.admin_user.id})

    def test_active_tree_cast_increment_resume_and_close(self):
        self._start()
        session=Node_TerminalRecord.objects.get(node=self.node,session_id=self.session)
        self.assertIsNotNone(session.opened_at);self.assertIsNone(session.ended_at)
        listing=self.client.get("/api/audit/terminal-records/sessions",{"node_uuid":str(self.node.uuid),"user_id":self.admin_user.id})
        self.assertEqual(listing.json()["data"][0]["status"],"active")
        with self.path.open("ab") as f:f.write(b'[0.1,"o","hello"]\n')
        original=self.path.read_bytes()
        live=self.client.get(self._ticket())
        self.assertEqual(live.status_code,200)
        reader=iter(live.streaming_content)
        self.assertEqual(decode(next(reader))[0],"ready")
        event,data=decode(next(reader))
        self.assertEqual(event,"cast");self.assertEqual(data["lines"],original.decode())
        offset=data["next_offset"];self.assertEqual(offset,len(original))
        with self.path.open("ab") as f:f.write(b'[0.2,"o","partial')
        self.assertEqual(decode(next(reader))[0],"keep-alive")
        with self.path.open("ab") as f:f.write(b'"]\n')
        event,data=decode(next(reader));self.assertEqual(event,"cast")
        self.assertEqual(data["offset"],offset);self.assertEqual(data["lines"],'[0.2,"o","partial"]\n')
        offset=data["next_offset"];live.close()
        resumed=self.client.get(self._ticket(offset))
        reader=iter(resumed.streaming_content)
        self.assertEqual(decode(next(reader))[1]["offset"],offset)
        with self.path.open("ab") as f:f.write(b'[0.3,"o","tail"]\n')
        event,data=decode(next(reader));self.assertEqual(event,"cast");self.assertEqual(data["lines"],'[0.3,"o","tail"]\n')
        self._close()
        self.assertEqual(decode(next(reader))[0],"closed")
        resumed.close()
        session.refresh_from_db();self.assertIsNotNone(session.ended_at)
        listing=self.client.get("/api/audit/terminal-records/sessions",{"node_uuid":str(self.node.uuid),"user_id":self.admin_user.id})
        self.assertEqual(listing.json()["data"][0]["status"],"closed")
        response=self.client.get(f"/api/audit/terminal-records/{self.session}/cast",{"node_uuid":str(self.node.uuid)})
        self.assertIn("tail",response.json()["data"]["cast"])

    def test_ticket_is_one_time_and_disabled_actor_cannot_receive_new_bytes(self):
        self._start()
        url=self._ticket()
        live=self.client.get(url);reader=iter(live.streaming_content)
        self.assertEqual(decode(next(reader))[0],"ready")
        self.assertEqual(decode(next(reader))[0],"cast")
        other=self.client.get(url);self.assertEqual(other.status_code,403)
        User.objects.filter(pk=self.admin_user.pk).update(disable=True)
        with self.path.open("ab") as f:f.write(b'[0.1,"o","forbidden-after-revoke"]\n')
        event,data=decode(next(reader))
        self.assertEqual(event,"revoked");self.assertEqual(data,{})
        live.close()

    def test_out_of_order_close_cannot_reopen_or_change_session_owner(self):
        self._close();self._start()
        handle_terminal_session_created(str(self.node.uuid),{"session_id":self.session,"user_id":self.regular_user.id})
        handle_terminal_session_closed(str(self.node.uuid),{"session_id":self.session,"user_id":self.regular_user.id})
        record=Node_TerminalRecord.objects.get(node=self.node,session_id=self.session)
        self.assertIsNone(record.opened_at)
        self.assertIsNotNone(record.ended_at)
        self.assertEqual(record.user_id,self.admin_user.id)

    def test_current_cast_path_does_not_follow_symlink_or_invalid_offset(self):
        self._start()
        with self.assertRaises(ValueError):read_cast_chunk(str(self.node.uuid),self.session,1)
        target=self.root/"outside.cast";target.write_text("outside-private")
        self.path.unlink();self.path.symlink_to(target)
        with self.assertRaises(OSError):read_cast_chunk(str(self.node.uuid),self.session,0)
        event,data=_tail_tick(self.admin_user.id,str(self.node.uuid),self.session,self.admin_user.id,0)
        self.assertEqual(event,"unavailable");self.assertEqual(data,{})
        res=self.client.get(f"/api/audit/terminal-records/{self.session}/cast",{"node_uuid":str(self.node.uuid)})
        self.assertEqual(res.status_code,403)

    def test_cross_node_and_session_identity_rejected(self):
        self._start()
        other=self.create_node("terminal-other-node")
        res=self.client.post("/api/audit/terminal-records/live/ticket",{"mode":"session","node_uuid":str(other.uuid),
            "session_uuid":self.session,"offset":0},format="json")
        self.assertEqual(res.status_code,403)
        event,data=_tail_tick(self.admin_user.id,str(self.node.uuid),self.session,self.regular_user.id,0)
        self.assertEqual(event,"revoked");self.assertEqual(data,{})


    def test_tree_event_subscribed_before_ready_and_node_scoped(self):
        from src.apps.node_manager.services.terminal_audit_live import node_channel,LIFECYCLE_EVENT
        from src.util.sse_stream import publish_sse_event
        self._start()
        response=self.client.post("/api/audit/terminal-records/live/ticket",{"mode":"tree"},format="json")
        self.assertEqual(response.status_code,200)
        with patch("src.apps.node_manager.services.terminal_audit_live.ensure_sse_bridge_listener"):
            live=self.client.get(response.json()["data"]["url"])
            reader=iter(live.streaming_content)
            self.assertEqual(decode(next(reader))[0],"ready")
            other=str(uuid.uuid4())
            publish_sse_event(node_channel(other),LIFECYCLE_EVENT,{"node_uuid":other})
            publish_sse_event(node_channel(str(self.node.uuid)),LIFECYCLE_EVENT,{"node_uuid":str(self.node.uuid)})
            event,data=decode(next(reader))
            self.assertEqual(event,"changed");self.assertEqual(data,{"node_uuid":str(self.node.uuid)})
            User.objects.filter(pk=self.admin_user.pk).update(disable=True)
            publish_sse_event(node_channel(str(self.node.uuid)),LIFECYCLE_EVENT,{"node_uuid":str(self.node.uuid)})
            self.assertEqual(decode(next(reader)),("revoked",{}))
            live.close()

    def test_audit_permission_revoked_while_actor_remains_enabled(self):
        from src.apps.auth.service import invalidate_all
        from src.apps.permission_manager.models import GroupPermissionNode
        self._start()
        role=self.create_role("audit-live-limited",permissions=["audit.read"])
        actor=self.create_user("audit-live-reader",role=role)
        own_node=self.create_node("audit-reader-owned",creator=actor)
        own_session=str(uuid.uuid4())
        handle_terminal_session_created(str(own_node.uuid),{"session_id":own_session,"user_id":actor.id})
        node_dir=self.root/str(own_node.uuid);node_dir.mkdir()
        (node_dir/(own_session+".cast")).write_bytes(self.header)
        invalidate_all()
        event,_=_tail_tick(actor.id,str(own_node.uuid),own_session,actor.id,0)
        self.assertEqual(event,"cast")
        event,data=_tail_tick(actor.id,str(self.node.uuid),self.session,self.admin_user.id,0)
        self.assertEqual((event,data),("revoked",{}))
        GroupPermissionNode.objects.filter(group=role,node="audit.read").delete()
        invalidate_all()
        event,data=_tail_tick(actor.id,str(own_node.uuid),own_session,actor.id,0)
        self.assertEqual((event,data),("revoked",{}))
        actor.refresh_from_db();self.assertFalse(actor.disable)

    def test_browser_without_bearer_and_real_login_device_revocation(self):
        from django.utils import timezone
        from rest_framework.test import APIClient
        from src.apps.auth.models import UserLoginDevice
        from src.util.jwtUtils import generate_access_token
        self._start()
        login=UserLoginDevice.objects.create(user=self.admin_user,device_name="terminal fixture",
            access_jti=str(uuid.uuid4()),refresh_jti=str(uuid.uuid4()))
        token=generate_access_token(self.admin_user.id,self.admin_user.userName,
            session_id=str(login.session_id),jti=login.access_jti)
        self.auth_client(token)
        url=self._ticket()
        browser=APIClient()
        live=browser.get(url);self.assertEqual(live.status_code,200)
        reader=iter(live.streaming_content)
        self.assertEqual(decode(next(reader))[0],"ready")
        self.assertEqual(decode(next(reader))[0],"cast")
        self.assertEqual(browser.get(url).status_code,403)
        UserLoginDevice.objects.filter(pk=login.pk).update(revoked_at=timezone.now(),revoked_reason="logout")
        with self.path.open("ab") as f:f.write(b'[0.1,"o","private-revoked-device"]\n')
        self.assertEqual(decode(next(reader)),("revoked",{}))
        live.close()
        self.admin_user.refresh_from_db();self.assertFalse(self.admin_user.disable)

    def test_legacy_access_token_blacklist_closes_live_stream(self):
        from rest_framework.test import APIClient
        from src.util.jwtUtils import blacklist_token,verify_token
        self._start()
        url=self._ticket()
        live=APIClient().get(url)
        reader=iter(live.streaming_content)
        self.assertEqual(decode(next(reader))[0],"ready")
        self.assertEqual(decode(next(reader))[0],"cast")
        blacklist_token(verify_token(self.admin_token, token_type="access").jti)
        self.assertEqual(decode(next(reader)),("revoked",{}))
        live.close()

    def test_closed_history_legacy_txt_and_archive_prefixes(self):
        from io import BytesIO
        self._close()
        legacy=self.path.with_suffix(".txt")
        self.path.rename(legacy)
        route=f"/api/audit/terminal-records/{self.session}/cast"
        scope={"node_uuid":str(self.node.uuid)}
        response=self.client.get(route,scope)
        self.assertEqual(response.json()["data"]["cast"],self.header.decode())
        legacy.unlink()
        canonical=f"node_terminal_records/{self.node.uuid}/{self.session}.cast"
        old=f"terminal_session_record/{self.node.uuid}/{self.session}.cast"
        with patch("src.util.s3Utils.open_s3_read_stream",return_value=BytesIO(self.header)) as read:
            response=self.client.get(route,scope)
            self.assertEqual(response.json()["data"]["cast"],self.header.decode())
            read.assert_called_once_with(canonical)
        with patch("src.util.s3Utils.open_s3_read_stream",side_effect=[None,BytesIO(self.header)]) as read:
            response=self.client.get(route,scope)
            self.assertEqual(response.json()["data"]["cast"],self.header.decode())
            self.assertEqual([call.args[0] for call in read.call_args_list],[canonical,old])
