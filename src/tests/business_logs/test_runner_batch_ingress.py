"""Contract between either installed runner, durable batch ingress and the single cumulative ACK."""
import base64
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from uuid import uuid4

import pytest


def _module(kind, name):
    path = Path(__file__).resolve().parents[2] / "plugins" / "training" / f"training-runner-{kind}" / "backend" / "services" / (name+".py")
    spec = spec_from_file_location(f"test_{kind}_{name}", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("kind", ["venv", "docker"])
def test_eight_ordered_frames_are_one_core_call_and_verified_node_ack(kind):
    job, node, handle = str(uuid4()), str(uuid4()), "dispatch-"+"1"*64
    plugin_id, chunks = "training-runner-"+kind, [b"epoch=", b"1 ", b"tok", b"en", b" done", b"\r", b"OK", b"\n"]
    action = f"plugin:{plugin_id}:output_batch"
    history, frames = b"", []
    for seq, raw in enumerate(chunks):
        previous = history
        history += raw
        frames.append(dict(job_id=job, request_id=handle, phase="launch", seq=seq, stream="stdout",
            stream_offset=len(previous), bytes_b64=base64.b64encode(raw).decode(),tail_digest=sha256(history).hexdigest(),
            raw_digest=sha256(raw).hexdigest(),overlap_digest=sha256(previous).hexdigest()))
    execution = dict(job_id=job, node_uuid=node, handle_id=handle, reliable_output=True, actor_context={"user_id":7})
    redactor = _module(kind, "log_redactor").LogRedactor((b"token",))
    calls, acks = [], []
    class Host:
        def call_plugin_api(self, owner, method, jid, **kwargs):
            assert (owner,method,jid)==("training-core","training.logs.commit_batch",job)
            assert kwargs["exec_handle_id"]==handle
            calls.append(kwargs["frames"])
            return {"ack_global_seq":7}
        def host_dispatch_node_action(self, actor, node_id, action_name, params):
            assert actor=={"user_id":7} and node_id==node
            assert action_name==f"plugin:{plugin_id}:output_ack"
            assert params["through_seq"]==7
            acks.append(7)
            req=params["request_id"]
            return dict(status="completed", action=action_name,request_id=req,result=dict(ok=True, plugin_id=plugin_id,
                action=action_name,request_id=req,result=dict(ack_global_seq=7, acknowledged=True, ack_seq=7)))
    result = _module(kind,"reliable_log_ingress").on_output_frame(Host(),{"frames":frames},batch=True,
        origin=(node,action), load_execution=lambda *_:execution,load_redactor=lambda *_:redactor)
    assert len(calls)==1 and [i["sequence"] for i in calls[0]] == list(range(8))
    assert acks==[7] and result=={"ack_global_seq":7}
    assert b"".join(base64.b64decode(i["data_base64"]) for i in calls[0]) == b"epoch=1 ***** done\rOK\n"

def test_venv_accepts_only_measured_single_gap_and_exact_subsequent_prefix():
    mod = _module("venv","reliable_log_ingress")
    job,node,handle = str(uuid4()),str(uuid4()),"dispatch-"+"2"*64
    act = "plugin:training-runner-venv:output_batch"
    info = dict(job_id=job,node_uuid=node,handle_id=handle,reliable_output=True,actor_context={})
    claims,acks=[],[]
    class Host:
        def call_plugin_api(self, owner, method, jid, **kwargs):
            assert owner=="training-core" and jid==job and kwargs["exec_handle_id"]==handle
            if method=="training.logs.commit_gap":
                assert kwargs["gap"]==dict(record_type="gap", sequence=3, stream="stderr",stream_offset=42,
                                           gap_size=5,observed_from_ms=10,observed_to_ms=12)
                claims.append("gap");return {"ack_global_seq":3}
            assert method=="training.logs.commit_batch" and kwargs["frames"][0]["prefix_length"]==0
            claims.append("frame");return {"ack_global_seq":4}
        def host_dispatch_node_action(self, actor, node_id, action, params):
            req=params["request_id"];a=params["through_seq"];acks.append(a)
            return dict(status="completed",action=action,request_id=req,result=dict(ok=True,
                plugin_id="training-runner-venv",action=action, request_id=req,result=dict(ack_global_seq=a,acknowledged=True,ack_seq=a)))
    def send(items):
        return mod.on_output_frame(Host(),{"frames":items},batch=True,origin=(node,act),
            load_execution=lambda *_:info,load_redactor=lambda *_:_module("venv","log_redactor").LogRedactor(()))
    gap=dict(job_id=job,request_id=handle,phase="launch",seq=3,stream="stderr",stream_offset=42,
             record_type="gap",gap_size=5,observed_from_ms=10,observed_to_ms=12)
    for bad in ([gap,gap],[{**gap,"gap_size":0}],[{**gap,"observed_to_ms":9}],[{**gap,"bytes_b64":""}]):
        with pytest.raises(ValueError):send(bad)
    assert not acks
    assert send([gap])=={"ack_global_seq":3}
    raw=b"ok";empty=sha256(b"").hexdigest()
    frame=dict(job_id=job,request_id=handle,phase="launch",seq=4,stream="stderr",stream_offset=47,
               bytes_b64=base64.b64encode(raw).decode(),raw_digest=sha256(raw).hexdigest(),
               tail_digest=sha256(raw).hexdigest(),overlap_digest=empty,prefix_length=0)
    assert send([frame])=={"ack_global_seq":4}
    assert claims==["gap","frame"] and acks==[3,4]
    with pytest.raises(ValueError):mod.parse_frame(frame)
