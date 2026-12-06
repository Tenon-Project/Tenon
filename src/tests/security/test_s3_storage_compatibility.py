from types import SimpleNamespace

from src.util import s3Utils


class _Response:
    def __init__(self):
        self.closed = False
        self.released = False

    def close(self):
        self.closed = True

    def release_conn(self):
        self.released = True


def test_server_side_copy_falls_back_to_streaming_and_filters_response_headers(monkeypatch):
    response = _Response()
    calls = {}

    def copy_object(*args, **kwargs):
        raise RuntimeError("copy unsupported")

    def put_object(bucket, target, stream, length, **kwargs):
        calls.update(
            bucket=bucket,
            target=target,
            stream=stream,
            length=length,
            **kwargs,
        )

    client = SimpleNamespace(
        copy_object=copy_object,
        stat_object=lambda *args: SimpleNamespace(
            size=7,
            content_type="text/plain",
            metadata={
                "content-type": "text/plain",
                "etag": "etag",
                "x-amz-meta-owner": "project-a",
            },
        ),
        get_object=lambda *args: response,
        put_object=put_object,
    )
    monkeypatch.setattr(s3Utils, "get_s3_client", lambda: client)
    monkeypatch.setattr(s3Utils, "get_s3_bucket", lambda: "bucket")
    # 本用例验证 S3 分支的「copy 失败后回退流式拷贝」。未配置 S3_ENDPOINT 时
    # _prefer_local_write 为真，会把调用导向本地存储、绕过注入的客户端。
    monkeypatch.setattr(s3Utils, "_prefer_local_write", lambda *_: False)
    monkeypatch.setattr(s3Utils, "_has_current_local", lambda *_: False)

    assert s3Utils.copy_s3_object("source.txt", "target.txt") is True
    assert response.closed is True
    assert response.released is True
    assert calls["bucket"] == "bucket"
    assert calls["target"] == "target.txt"
    assert calls["length"] == 7
    assert calls["content_type"] == "text/plain"
    assert calls["metadata"] == {"x-amz-meta-owner": "project-a"}
