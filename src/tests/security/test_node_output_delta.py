import pytest
from src.apps.node_manager.services.output_envelope import (
    OutputEnvelopeError, host_public_key, open_output, seal_output,
)


def test_output_delta_scope_and_wire_schema():
    node = "11111111-1111-1111-1111-111111111111"
    job = "22222222-2222-2222-2222-222222222222"
    handle = "dispatch-" + "a" * 64
    action = "plugin:fixture:output_frame"
    secret = "synthetic output delta integration fixture"
    key = host_public_key(node, action, job, handle, secret=secret)
    frame = dict(job_id=job, request_id=handle, seq=4, stream="stdout", stream_offset=65536,
                 phase="launch", bytes_b64="YQ==", tail_digest="a"*64,
                 raw_digest="b"*64, overlap_digest="c"*64)
    sealed = seal_output(node, action, frame, key)
    assert open_output(node, action, sealed, secrets=[secret]) == frame
    with pytest.raises(OutputEnvelopeError):
        seal_output(node, action, dict(frame, overlap_b64=""), key)
    with pytest.raises(OutputEnvelopeError):
        open_output(node, action, dict(sealed, stream_offset=0), secrets=[secret])
    with pytest.raises(OutputEnvelopeError):
        open_output(job, action, sealed, secrets=[secret])
