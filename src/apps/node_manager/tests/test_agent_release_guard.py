"""Registered-node-release artifact identity and dispatch guard regressions."""
import contextlib
import io
import json
import os
import pathlib
import tarfile
import tempfile
from unittest.mock import patch, Mock

from django.test import SimpleTestCase
from src.apps.node_manager.services.node_installer import artifacts as a
from src.apps.node_manager.services.node_installer import installer_service as installer
from src.apps.node_manager.services.agent_upgrade import AgentUpgradeService, AgentUpgradeRequest, AgentUpgradeError

class AgentReleaseGuardTests(SimpleTestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.mock=patch.object(a,"_base_artifact_root",return_value=self.root); self.mock.start(); self.addCleanup(self.mock.stop)
        self.urls=patch.object(a,"presign_existing_artifact",side_effect=lambda key,**kw:"https://fixture.invalid/bucket/"+key+"?signature=canonical"); self.urls.start(); self.addCleanup(self.urls.stop)
        self.make("1.0.13"); self.make("1.0.16",protected=True)
    def make(self,ver,protected=False):
        path=self.root/ver/"linux"/"x86_64"; path.mkdir(parents=True)
        with tarfile.open(path/"node-source.tar.gz","w:gz") as f:
            for name in ["release/main.py"]+(["release/node_agent/plugins/identity_policy.py"] if protected else []):
                info=tarfile.TarInfo(name); info.size=3; f.addfile(info,io.BytesIO(b"abc"))
        (path/"requirements.txt").write_text("dependency")
        (path/"wheelhouse.tar.gz").write_bytes(b"wheel")
        return path
    def payload(self,ver="1.0.13"):
        target=self.root/ver/"linux"/"x86_64"; out={"version":ver}
        for key,name in [("source","node-source.tar.gz"),("requirements","requirements.txt"),("wheelhouse","wheelhouse.tar.gz")]:
            out[key+"_sha256"]=a.sha256_file(target/name)
            out[key+"_url"]="https://fixture.invalid/bucket/"+a.artifact_object_name(ver,"linux","x86_64",name)+"?signature=request"
        return out
    def test_ordinary_release_registered(self):
        a.require_registered_agent_upgrade(self.payload())
    def test_unauthorized_raw_and_digest(self):
        payload=self.payload(); payload["source_sha256"]="a"*64
        with self.assertRaises(a.AgentReleaseGuardError): a.require_registered_agent_upgrade(payload)
        payload=self.payload(); payload["version"]="1.0.17"
        with self.assertRaises(a.AgentReleaseGuardError): a.require_registered_agent_upgrade(payload)
    def test_protected_no_metadata(self):
        self.assertRaises(a.AgentReleaseGuardError,a.require_registered_agent_upgrade,self.payload("1.0.16"))
    def test_same_hash_ordinary_version_alias_refused(self):
        payload=self.payload("1.0.16"); payload["version"]="1.0.13"
        self.assertRaises(a.AgentReleaseGuardError,a.require_registered_agent_upgrade,payload)
    def test_url_alias_and_dependency_mismatch(self):
        payload=self.payload(); payload["source_url"]=payload["source_url"].replace("fixture.invalid","external.invalid")
        self.assertRaises(a.AgentReleaseGuardError,a.require_registered_agent_upgrade,payload)
        payload=self.payload(); payload["requirements_url"]=payload["source_url"]
        self.assertRaises(a.AgentReleaseGuardError,a.require_registered_agent_upgrade,payload)
        payload=self.payload(); payload["requirements_sha256"]="b"*64
        self.assertRaises(a.AgentReleaseGuardError,a.require_registered_agent_upgrade,payload)
    def test_forged_metadata_and_corrupt_archive(self):
        path=self.root/"1.0.16"/"linux"/"x86_64"
        (path/"release-policy.json").write_text(json.dumps({"schema":1,"requires_managed_identity_policy":False,"source_sha256":a.sha256_file(path/"node-source.tar.gz")}))
        self.assertRaises(a.AgentReleaseGuardError,a.require_ordinary_agent_release,"1.0.16")
        path=self.root/"1.0.13"/"linux"/"x86_64"
        (path/"release-policy.json").write_text(json.dumps({"schema":1,"requires_managed_identity_policy":False,"source_sha256":"c"*64}))
        self.assertRaises(a.AgentReleaseGuardError,a.require_ordinary_agent_release,"1.0.13")
        (path/"release-policy.json").unlink(); (path/"node-source.tar.gz").write_bytes(b"invalid")
        self.assertRaises(a.AgentReleaseGuardError,a.require_ordinary_agent_release,"1.0.13")
    def test_actual_raw_create_rejects_before_database(self):
        payload=self.payload("1.0.16"); payload["target_version"]=payload.pop("version"); payload["idempotency_key"]="fixture-00001"
        with patch("src.apps.node_manager.services.agent_upgrade.transaction.atomic") as atomic:
            with self.assertRaises(AgentUpgradeError): AgentUpgradeService.create(node_uuid="fixture",command=AgentUpgradeRequest(**payload),actor=object())
            atomic.assert_not_called()
    def test_ssh_worker_artifact_entry_rejects_default_and_explicit(self):
        with patch.object(installer,"resolve_artifacts") as resolve, patch.dict(os.environ,{"TENON_NODE_INSTALLER_VERSION":""}):
            self.assertRaises(a.AgentReleaseGuardError,installer._load_artifacts,"linux","x86_64",None)
            self.assertRaises(a.AgentReleaseGuardError,installer._load_artifacts,"linux","x86_64","1.0.16")
            resolve.assert_not_called()
            installer._load_artifacts("linux","x86_64","1.0.13")
            resolve.assert_called_once_with("linux","x86_64",version="1.0.13")
    def test_dispatch_does_not_lock_during_hash_and_never_sends_changed_payload(self):
        from src.apps.node_manager.services import agent_upgrade as service
        payload=self.payload()
        candidate_q=Mock()
        candidate_q.values.return_value.first.return_value={"payload":payload}
        locked_q=Mock()
        operation=Mock()
        operation.payload={**payload,"source_sha256":"c"*64}
        locked_q.filter.return_value.first.return_value=operation
        fake_atomic=Mock()
        fake_atomic.return_value=contextlib.nullcontext()
        def verify(value):
            self.assertEqual(value,payload)
            fake_atomic.assert_not_called()
        with patch.object(service.NodeAgentUpgradeOperation.objects,"filter",return_value=candidate_q), patch.object(service.NodeAgentUpgradeOperation.objects,"select_for_update",return_value=locked_q), patch.object(service.transaction,"atomic",fake_atomic),patch.object(service.transaction,"on_commit"), patch.object(a,"require_registered_agent_upgrade",side_effect=verify),patch.object(service.default_lifecycle_control_rpc,"trigger_agent_upgrade") as send:
            AgentUpgradeService.dispatch("fixture")
            send.assert_not_called()
            self.assertEqual(operation.status,service.NodeAgentUpgradeOperation.Status.FAILED)
            self.assertEqual(operation.error_code,"AGENT_UPGRADE_ARTIFACT_UNVERIFIED")

    def test_dispatch_rechecks_pending_after_validation(self):
        from src.apps.node_manager.services import agent_upgrade as service
        payload=self.payload()
        candidate_q=Mock()
        candidate_q.values.return_value.first.return_value={"payload":payload}
        locked_q=Mock()
        locked_q.filter.return_value.first.return_value=None
        with patch.object(service.NodeAgentUpgradeOperation.objects,"filter",return_value=candidate_q),patch.object(service.NodeAgentUpgradeOperation.objects,"select_for_update",return_value=locked_q),patch.object(service.transaction,"atomic",return_value=contextlib.nullcontext()),patch.object(service.default_lifecycle_control_rpc,"trigger_agent_upgrade") as send:
            AgentUpgradeService.dispatch("fixture")
            send.assert_not_called()

    def test_local_ticket_identity_bound(self):
        from src.apps.s3_storage.tickets import OBJECT_PROXY_PREFIX, issue_ticket
        payload=self.payload()
        def ticket_url(key): return "https://fixture.invalid"+OBJECT_PROXY_PREFIX+issue_ticket(op="get",bucket="fixture",key=key,expires=60)
        for key,name in [("source","node-source.tar.gz"),("requirements","requirements.txt"),("wheelhouse","wheelhouse.tar.gz")]:
            payload[key+"_url"]=ticket_url(a.artifact_object_name("1.0.13","linux","x86_64",name))
        with patch.object(a,"presign_existing_artifact",side_effect=ticket_url),patch("src.util.s3Utils.get_s3_bucket",return_value="fixture"):
            a.require_registered_agent_upgrade(payload)
            payload["source_url"]=payload["requirements_url"]
            self.assertRaises(a.AgentReleaseGuardError,a.require_registered_agent_upgrade,payload)
