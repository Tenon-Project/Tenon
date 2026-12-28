"""S3 存储兼容层的兼容性行为测试。"""

from types import SimpleNamespace

from src.util import s3Utils


class _Response:
    """模拟 urllib3 响应对象，用于记录连接释放行为。"""

    def __init__(self):
        """初始化未关闭、未释放连接的状态标记。"""
        self.closed = False
        self.released = False

    def close(self):
        """标记响应体已关闭。"""
        self.closed = True

    def release_conn(self):
        """标记底层连接已归还连接池。"""
        self.released = True


def test_server_side_copy_falls_back_to_streaming_and_filters_response_headers(monkeypatch):
    """验证服务端拷贝失败后回退流式拷贝，且仅保留白名单内的响应头。"""
    response = _Response()
    calls = {}

    def copy_object(*args, **kwargs):
        """模拟对象存储不支持服务端拷贝的场景。"""
        raise RuntimeError("copy unsupported")

    def put_object(bucket, target, stream, length, **kwargs):
        """记录回退流式拷贝时实际传入的参数。"""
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
