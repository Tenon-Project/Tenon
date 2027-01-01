from unittest.mock import MagicMock, patch

import pytest
from django.test import SimpleTestCase

from src.apps.core.realtime.gateway_client import GatewayRpcError, map_grpc_status_code
from src.apps.plugin.core.port_adapters import HostOpsPortAdapter
from src.apps.plugin.core.registry import PluginRegistry
from src.apps.node_manager.rpc.plugin import PluginRpcClient
from src.gen.tenon_proto.tenon.node.v1 import plugin_pb2

OWNER = "training-runner-venv"
NODE = "11111111-1111-1111-1111-111111111111"
JOB = "22222222-2222-2222-2222-222222222222"
HANDLE = "dispatch-" + "a"*64
ACTION = f"plugin:{OWNER}:launch"
PAYLOAD = {"job_id": JOB, "request_id": HANDLE + "-launch", "attempt_id": HANDLE, "reliable_output": True}


class TestOutputBatchNegotiation(SimpleTestCase):
    def test_missing_old_or_uncertain_gateway_never_adds_marker(self):
        def action_info(action):
            return {"needs_signature": True, "direction": "node_to_panel" if action.endswith("output_frame") else "panel_to_node", "protocol_version": 8}
        adapter = HostOpsPortAdapter(OWNER)
        with patch.object(PluginRegistry, "get_node_action", side_effect=action_info), patch.object(PluginRegistry, "get_plugin_api", return_value={"ready": True}), patch.object(adapter, "_node_supports_output_batch", return_value=None), patch("src.apps.plugin.core.port_adapters.cache"), patch("src.apps.plugin.core.port_adapters.default_plugin_rpc.invoke", return_value={"ok": True}) as invoke:
            adapter.dispatch_node_action({"user_id": 1}, NODE, ACTION, PAYLOAD)
            self.assertNotIn("output_batch_protocol", invoke.call_args.kwargs["payload"])
            self.assertNotIn("output_batch_gateway", invoke.call_args.kwargs)

    def test_guarded_retry_only_if_gateway_certifies_not_sent(self):
        def action_info(action):
            return {"needs_signature": True, "direction": "node_to_panel" if action.endswith(("output_frame","output_batch")) else "panel_to_node", "protocol_version": 8}
        adapter = HostOpsPortAdapter(OWNER)
        with patch.object(PluginRegistry, "get_node_action", side_effect=action_info), patch.object(PluginRegistry, "get_plugin_api", return_value={"ready": True}), patch.object(adapter, "_node_supports_output_batch", return_value="gateway:18444"), patch.object(adapter,"_node_supports_output_gap",return_value=None), patch("src.apps.plugin.core.port_adapters.cache"), patch("src.apps.plugin.core.port_adapters.default_plugin_rpc.invoke", side_effect=[GatewayRpcError("OUTPUT_BATCH_PROTOCOL_MISMATCH_BEFORE_SEND","not sent"), {"ok": True}]) as invoke:
            adapter.dispatch_node_action({"user_id": 1}, NODE, ACTION, PAYLOAD)
            a,b = invoke.call_args_list
            self.assertEqual(a.kwargs["payload"]["output_batch_protocol"], 1)
            self.assertEqual(a.kwargs["output_batch_gateway"], "gateway:18444")
            self.assertNotIn("output_batch_protocol", b.kwargs["payload"])
            self.assertEqual(a.kwargs["request_id"], b.kwargs["request_id"])
        with patch.object(PluginRegistry, "get_node_action", side_effect=action_info), patch.object(PluginRegistry, "get_plugin_api", return_value={"ready": True}), patch.object(adapter, "_node_supports_output_batch", return_value="gateway:18444"), patch.object(adapter,"_node_supports_output_gap",return_value=None), patch("src.apps.plugin.core.port_adapters.cache"), patch("src.apps.plugin.core.port_adapters.default_plugin_rpc.invoke", side_effect=GatewayRpcError("NODE_RPC_TIMEOUT","ambiguous")) as invoke:
            with self.assertRaises(GatewayRpcError):
                adapter.dispatch_node_action({"user_id": 1}, NODE, ACTION, PAYLOAD)
            self.assertEqual(invoke.call_count,1)
        with patch.object(PluginRegistry, "get_node_action", side_effect=action_info), patch("src.apps.plugin.core.port_adapters.default_plugin_rpc.invoke") as invoke:
            with self.assertRaises(PermissionError):
                adapter.dispatch_node_action({"user_id": 1}, NODE, ACTION, {**PAYLOAD, "output_batch_protocol": 1})
            invoke.assert_not_called()

    def test_guarded_plugin_rpc_uses_internal_header_and_payload(self):
        client = MagicMock()
        client.invoke_unary_sync.return_value = MagicMock(ok=True, message=plugin_pb2.PluginInvokeResponse(ok=True))
        plugin_rpc = PluginRpcClient(client)
        with self.assertRaises(ValueError):
            plugin_rpc.invoke(NODE, plugin_id=OWNER, action=ACTION, payload={"output_batch_protocol": 1})
        plugin_rpc.invoke(NODE, plugin_id=OWNER, action=ACTION,
                          payload={"output_batch_protocol": 1}, output_batch_gateway="node-gateway")
        args, kwargs = client.invoke_unary_sync.call_args
        self.assertEqual(kwargs["gateway_addr"], "node-gateway")
        self.assertEqual(kwargs["extra_metadata"], {"!tenon-internal-output-batch-min-version": "31"})
        self.assertIn(b'"output_batch_protocol":1', args[2].payload_json)
        self.assertEqual(map_grpc_status_code(9, "tenon-output-batch-guard: node protocol mismatch before send"),
                         "OUTPUT_BATCH_PROTOCOL_MISMATCH_BEFORE_SEND")
        self.assertNotEqual(map_grpc_status_code(9, "other"), "OUTPUT_BATCH_PROTOCOL_MISMATCH_BEFORE_SEND")


    def test_gap_marker_is_independent_of_batch_and_requires_node32(self):
        def action_info(action):
            return {"needs_signature": True, "direction": "node_to_panel" if action.endswith(("output_frame","output_batch")) else "panel_to_node", "protocol_version": 8}
        adapter=HostOpsPortAdapter(OWNER)
        with patch.object(PluginRegistry,"get_node_action",side_effect=action_info), patch.object(PluginRegistry,"get_plugin_api",return_value={"ready":True}), patch.object(adapter,"_node_supports_output_gap",return_value="gateway:18444"), patch.object(adapter,"_node_supports_output_batch",return_value=None), patch("src.apps.plugin.core.port_adapters.cache"), patch("src.apps.plugin.core.port_adapters.default_plugin_rpc.invoke",return_value={"ok":True}) as invoke:
            adapter.dispatch_node_action({"user_id":1},NODE,ACTION,PAYLOAD)
            self.assertEqual(invoke.call_args.kwargs["payload"]["output_gap_protocol"],1)
            self.assertEqual(invoke.call_args.kwargs["payload"]["output_batch_protocol"],1)
        client=MagicMock()
        client.invoke_unary_sync.return_value=MagicMock(ok=True,message=plugin_pb2.PluginInvokeResponse(ok=True))
        PluginRpcClient(client).invoke(NODE,plugin_id=OWNER,action=ACTION,output_batch_gateway="gateway",payload={"output_batch_protocol":1,"output_gap_protocol":1})
        self.assertEqual(client.invoke_unary_sync.call_args.kwargs["extra_metadata"],{"!tenon-internal-output-batch-min-version":"32"})


    def test_probe_epoch_atomic_guard_and_unmarked_safe_retry(self):
        epoch="1767000000000-4-123456ab"
        def action_info(action):
            return {"needs_signature": True,"direction":"node_to_panel" if action.endswith("output_batch") else "panel_to_node","protocol_version":8}
        adapter=HostOpsPortAdapter(OWNER)
        action=f"plugin:{OWNER}:probe"
        payload={"job_id":JOB,"handle_id":HANDLE,"request_id":"probe-1","pid":101}
        key="isolated-probe-key"
        with patch.object(PluginRegistry,"get_node_action",side_effect=action_info),patch.object(PluginRegistry,"get_plugin_api",return_value={"ready":True}),patch.object(adapter,"_gap_probe_route",return_value=("gateway:18444",epoch,key)),patch("src.apps.plugin.core.port_adapters.cache"),patch("src.apps.plugin.core.port_adapters.default_plugin_rpc.invoke",side_effect=[GatewayRpcError("OUTPUT_BATCH_PROTOCOL_MISMATCH_BEFORE_SEND","not sent"),{"ok":True}]) as invoke:
            adapter.dispatch_node_action({"user_id":1},NODE,action,payload)
            a,b=invoke.call_args_list
            self.assertEqual(a.kwargs["payload"]["output_gap_conn_epoch"],epoch)
            self.assertEqual(a.kwargs["payload"]["output_gap_protocol"],1)
            self.assertIn("output_envelope_key",a.kwargs["payload"])
            self.assertEqual(b.kwargs["payload"],payload)
        client=MagicMock()
        client.invoke_unary_sync.return_value=MagicMock(ok=True,message=plugin_pb2.PluginInvokeResponse(ok=True))
        PluginRpcClient(client).invoke(NODE,plugin_id=OWNER,action=action,output_batch_gateway="gateway",
            payload={"output_batch_protocol":1,"output_gap_protocol":1,"output_gap_conn_epoch":epoch})
        self.assertEqual(client.invoke_unary_sync.call_args.kwargs["extra_metadata"],
                         {"!tenon-internal-output-batch-min-version":"32:"+epoch})

    def test_probe_guard_only_on_current_route_and_rate_limited(self):
        from unittest.mock import AsyncMock
        from src.apps.core.realtime.gateway_client import default_gateway_client
        adapter=HostOpsPortAdapter(OWNER)
        route={"internal_grpc_addr":"gateway:18444","conn_epoch":"1767000000000-1-123456ab"}
        with patch("src.apps.core.realtime.gateway_client._read_gateway_route_from_redis",return_value=route),patch.object(default_gateway_client,"output_batch_gateway",new_callable=AsyncMock,return_value="gateway:18444") as stats,patch("src.apps.plugin.core.port_adapters.cache") as c:
            c.add.side_effect=[True,False]
            a=adapter._gap_probe_route(NODE,JOB,HANDLE)
            b=adapter._gap_probe_route(NODE,JOB,HANDLE)
            self.assertEqual(a[:2],("gateway:18444",route["conn_epoch"]))
            self.assertIsNone(b)
            self.assertEqual(stats.call_count,1)
            self.assertEqual(stats.call_args.kwargs,{"minimum_protocol":32,"probe_guard":True})
