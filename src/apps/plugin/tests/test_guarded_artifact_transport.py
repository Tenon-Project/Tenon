import base64
import hashlib
import json

import pytest
from django.test import override_settings
from src.apps.node_manager.services import artifact_chunk_envelope as envelope
from src.apps.plugin.core import port_adapters
from src.apps.plugin.core.registry import PluginRegistry

NODE="11111111-1111-4111-8111-111111111111"
JOB="22222222-2222-4222-8222-222222222222"
TRACK="33333333-3333-4333-8333-333333333333"
HANDLE="dispatch-"+"a"*64
TRANSFER="b"*32
OWNER="training-runner-venv"
ACTION=f"plugin:{OWNER}:collect_chunk"
SECRET="isolated guarded artifact host secret 123456789"


@override_settings(SECRET_KEY=SECRET,SECRET_KEY_FALLBACKS=[])
def test_synchronous_artifact_response_decryption_without_generic_cache(monkeypatch):
    raw=b"protected artifact response canary"
    req={"request_id":"one-chunk","job_id":JOB,"attempt_id":HANDLE,"attempt_generation":7,
         "artifact_attempt_id":TRACK,"transfer_id":TRANSFER,"index":0,"offset":0,"length":len(raw)}
    calls=[]
    monkeypatch.setattr(PluginRegistry,"get_node_action",lambda *_:{"direction":"panel_to_node","needs_signature":True,"timeout_seconds":30})
    monkeypatch.setattr(port_adapters.cache,"set",lambda *_args,**_kwargs:pytest.fail("raw artifact operation must never enter Redis cache"))
    def invoke(node_uuid,**kwargs):
        payload=kwargs["payload"];calls.append(dict(payload))
        assert node_uuid==NODE and payload["artifact_envelope_key"]==envelope.host_public_key(NODE,ACTION,req,secret=SECRET)
        result={**{k:req[k] for k in ("job_id","attempt_id","attempt_generation","artifact_attempt_id","transfer_id","index","offset")},
                "protocol":"guarded_chunk_v1","size_bytes":len(raw),"chunk_sha256":hashlib.sha256(raw).hexdigest(),"body_b64":base64.b64encode(raw).decode()}
        sealed=envelope.seal_chunk(NODE,ACTION,payload,result,payload["artifact_envelope_key"])
        assert result["body_b64"] not in json.dumps(sealed)
        return {"ok":True,"plugin_id":OWNER,"action":ACTION,"request_id":req["request_id"],"result":sealed}
    monkeypatch.setattr(port_adapters.default_plugin_rpc,"invoke",invoke)
    adapter=port_adapters.HostOpsPortAdapter(OWNER)
    result=adapter.dispatch_node_action({"user_id":42},NODE,ACTION,req)
    assert result["status"]=="completed" and base64.b64decode(result["result"]["result"]["body_b64"])==raw
    with pytest.raises(PermissionError):
        adapter.dispatch_node_action({"user_id":42},NODE,ACTION,{**req,"artifact_envelope_key":"1"*64})
    assert len(calls)==1
