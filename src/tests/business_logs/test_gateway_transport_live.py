"""Opt-in real mTLS/Redis/PG integration; inject the runner dispatch at its callback boundary."""
import asyncio
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from uuid import uuid4, uuid5, NAMESPACE_URL

from asgiref.sync import sync_to_async
from django.test import override_settings
import pytest
from redis import Redis

from src.apps.core.business_logs.contracts import LogEventV1, LogQueryFilter, LogScope
from src.apps.core.business_logs.routing import ensure_default_routing
from src.apps.core.business_logs.service import BusinessLogService
from src.apps.core.business_logs.stream_consumer import BusinessLogStreamConsumer
from src.apps.node_manager.services.output_envelope import settings_public_key
from src.apps.plugin.core.manager import plugin_manager
from src.util.cache_keys import CACHE_GROUP_BUSINESS_LOGS, CACHE_STREAM_BUSINESS_LOGS

NODE = "ffabf327-8940-478f-aa17-e3d3d59212f9"
ACTION = "plugin:training-runner-venv:output_frame"


@pytest.mark.django_db(transaction=True)
def test_node_journal_gateway_redis_and_worker(tmp_path, monkeypatch):
    if os.environ.get("TENON_LOCAL_LOG_BATCH_E2E") != "1":
        pytest.skip("requires dedicated loopback Redis and Go test transport")
    port = int(os.environ["TENON_LOCAL_LOG_REDIS_PORT"])
    r = Redis(host="127.0.0.1", port=port, db=11, decode_responses=True)
    assert r.dbsize() == 0, "use an empty dedicated Redis db11"
    ensure_default_routing()
    root = Path(__file__).resolve().parents[3]
    monkeypatch.syspath_prepend(str(root / "node"))
    monkeypatch.setenv("TENON_NODE_DISABLE_FILE_LOG", "1")
    from node_agent.plugins.reliable_output import DurableOutputSpool, Execution, ReliableProcessOutput
    from node_agent.plugins.runtime_port import NodePluginRuntimePort
    job = str(uuid4())
    handle = "dispatch-" + uuid4().hex + uuid4().hex
    execution = Execution("training-runner-venv", job, handle)
    spool_dir = tmp_path / "spool"
    spool_dir.mkdir(mode=0o700)
    spool = DurableOutputSpool(spool_dir, execution, max_unacked=1048576)
    scope = LogScope("training-core", "isolated-transport-test", ("output",), allowed_resource_ids=(job,))
    final = []
    svc = BusinessLogService()
    def persist(action, batch, *, authenticated_node_uuid):
        assert authenticated_node_uuid == NODE and action == ACTION.replace("output_frame","output_batch")
        events = []
        for frame in batch["frames"]:
            ts = datetime.now(timezone.utc)
            body = base64.b64decode(frame["bytes_b64"], validate=True)
            ev = LogEventV1(event_id=str(uuid5(NAMESPACE_URL, f"{job}:{frame['seq']}")), owner=scope.owner,
                scope_id=scope.scope_id, kind="output", occurred_at=ts, accepted_at=ts, resource_type="training_job",
                resource_id=job, execution_id=frame["request_id"], stream=frame["stream"], seq=frame["seq"],
                source_offset=frame["stream_offset"], stored_offset=frame["stream_offset"], record_type="fragment", body=body)
            events.append(ev)
        result = svc.append_batch(scope, events)
        assert result.all_durable_or_staged
        final.extend(event.seq for event in events)
        return {"ack_global_seq": frame["seq"]}
    monkeypatch.setattr(plugin_manager, "handle_plugin_action", sync_to_async(persist, thread_sensitive=True))
    result = subprocess.run([sys.executable, "-c", """import sys
w=0.
xs=(1,2,3,4,5)
for i in range(30):
    loss=sum(((w*x)-(3*x))**2 for x in xs)/len(xs)
    w-=0.01*sum(2*x*((w*x)-(3*x)) for x in xs)/len(xs)
print(f"weight={w:.4f}")
print(f"loss={loss:.7f}",file=sys.stderr)
assert abs(w-3)<0.01
"""], capture_output=True, check=True, timeout=15)
    try:
        expected = [("stdout",result.stdout), ("stderr",result.stderr)] * 4
        spool.append_many(expected)
        frames = spool.replay()
        assert len(frames) == 8
        payloads = [ReliableProcessOutput._payload(SimpleNamespace(identity=execution), f) for f in frames]
        packet = {}
        async def record_wire(message):
            packet.update(message)
        with override_settings(SECRET_KEY="ephemeral-integration-"+str(uuid4()), SECRET_KEY_FALLBACKS=[]):
            from node_agent.protocol.actions import register_plugin_actions, unregister_plugin_actions
            from node_agent.rpc.context import GrpcOutboundBridge
            bridge = GrpcOutboundBridge(lambda: NODE)
            bridge.set_output_batch_session("isolated-transport")
            monkeypatch.setattr(bridge, "websocket_send_json", record_wire)
            owner = "training-runner-venv"
            register_plugin_actions(owner, ({"name":"output_batch", "direction":"node_to_panel",
                "critical":True, "protocol_version":8, "channel":"command"},))
            harness = NodePluginRuntimePort(plugin_id=owner, websocket=bridge, root=tmp_path/"runtime",
                config_getter=lambda:{"server":{"node_uuid":NODE}}, permissions=("runtime.process","runtime.workspace"),
                capabilities=("process.reliable_output","process.managed","workspace"))
            try:
                harness.bind_output_envelope(job, handle, settings_public_key(NODE, ACTION, job, handle), batch_protocol=1)
                asyncio.run(harness._emit_reliable_batch(ACTION, payloads))
            finally:
                asyncio.run(harness.close())
                unregister_plugin_actions(owner)
            input_path = tmp_path / "batch.json"
            input_path.write_text(json.dumps({"Node": NODE, "Action": packet["action"], "Data": packet["data"]}))
            run = subprocess.run(["go", "test", "./internal/tunnel", "-run", "^TestBusinessLogLoopback$", "-count=1"],
                cwd=root/"gateway", env={**os.environ,"TENON_LOCAL_LOG_BATCH_FILE":str(input_path)},
                capture_output=True, text=True, timeout=150)
            assert run.returncode == 0, run.stderr + run.stdout
            spool.mark_batch_sent(frames)
            assert spool.replay() == frames, "transport queue acceptance is not durable ACK"
            consumer = BusinessLogStreamConsumer()
            consumer._ensure_group(r)
            [(stream, entries)] = r.xreadgroup(CACHE_GROUP_BUSINESS_LOGS, "local-fixture", {CACHE_STREAM_BUSINESS_LOGS: ">"}, count=10)
            assert stream == CACHE_STREAM_BUSINESS_LOGS and len(entries) == 1
            assert consumer.process_entries(r, entries) == 1 and final == list(range(8))
            stored = svc.query(scope,LogQueryFilter(execution_id=handle,direction="newer"),limit=10)
            assert [(row.stream, row.body) for row in stored.items] == expected
            spool.acknowledge(execution, final[-1])
            assert not spool.replay() and r.xlen(CACHE_STREAM_BUSINESS_LOGS) == 0
    finally:
        spool.close_db()
        r.delete(CACHE_STREAM_BUSINESS_LOGS)
        r.close()
