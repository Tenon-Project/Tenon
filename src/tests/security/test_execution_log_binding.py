import json
from dataclasses import asdict
from types import SimpleNamespace
from uuid import uuid4

import pytest

from src.apps.core.business_logs import execution_binding as bindings


def test_gap_requires_authorized_process_and_exact_node():
    from src.apps.core.business_logs.execution_output import _node_identity, stream_offset
    from src.apps.plugin.core.invocation import bind_authenticated_node_action, create_invocation_context

    spec = bindings.BINDING
    for caller, kind, node in ((spec.container_runner, "docker", "one"),
                               (spec.process_runner, "venv", "two"),
                               (spec.process_runner, "venv", "one")):
        invocation = create_invocation_context(caller_plugin_id=caller, target_plugin_id=spec.owner,
                                               capability="plugin.api", callable_name=spec.commit_gap)
        cursor = SimpleNamespace(node_uuid="one", runner_kind=kind, exec_handle_id="run",
                                 stdout_offset=12, stderr_offset=7)
        job = SimpleNamespace(runner_kind=kind, runner_exec_handle="run", assigned_node_uuids_json=["one"])
        with bind_authenticated_node_action(node, f"plugin:{caller}:output_batch"):
            if caller == spec.process_runner and node == "one":
                _node_identity(invocation, cursor, job)
            else:
                with pytest.raises(PermissionError):
                    _node_identity(invocation, cursor, job)
    assert stream_offset(cursor, "stdout") == 12
    assert stream_offset(cursor, "stderr") == 7
    with pytest.raises(ValueError):
        stream_offset(cursor, "other")


def test_event_path_is_bound_to_owner_job_and_search():
    spec = bindings.BINDING
    job = str(uuid4())
    path = spec.path.replace("<uuid:job_id>", job) + "/searches/" + uuid4().hex + "/events"
    assert bindings.is_event_path(spec.owner, path)
    assert not bindings.is_event_path("other", path)
    assert not bindings.is_event_path(spec.owner, path.replace(job, "-" * 36))
    assert not bindings.is_event_path(spec.owner, path + "/other")
    assert not bindings.is_gap_runner(spec.container_runner)
    assert not bindings.is_gap_runner("other")


def test_declarations_cannot_change_identity_or_escape_root(tmp_path):
    spec = bindings.BINDING
    root = tmp_path / "builtin"
    provider = root / spec.owner
    provider.mkdir(parents=True)
    (provider / "plugin.yaml").touch()
    assert bindings.load_binding(root) is None
    declaration = provider / "execution_logs.json"
    outside = tmp_path / "external.json"
    outside.write_text(json.dumps(asdict(spec)))
    declaration.symlink_to(outside)
    with pytest.raises(ValueError):
        bindings.load_binding(root)
    declaration.unlink()
    for invalid in ({"owner": "other"}, {"extra": "unknown"}, {"permission": "allowAny"},
                    {"process_runner": spec.container_runner}, {"events": spec.cancel},
                    {"path": "../<uuid:job_id>/logs"}, {"process_runner": "other:action"}):
        declaration.write_text(json.dumps({**asdict(spec), **invalid}))
        with pytest.raises(ValueError):
            bindings.load_binding(root)
    declaration.write_text(outside.read_text())
    assert bindings.load_binding(root) == spec
    duplicate = root / "other"
    duplicate.mkdir()
    (duplicate / "plugin.yaml").touch()
    (duplicate / "execution_logs.json").write_text(outside.read_text())
    with pytest.raises(ValueError):
        bindings.load_binding(root)
