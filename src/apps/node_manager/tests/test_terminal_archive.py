"""终端录制归档 Worker 的单元测试：上传共享记录文件与输入校验。"""
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.apps.node_manager.workers.terminal_archive import archive_terminal_record


def test_terminal_archive_uploads_the_shared_record_file(tmp_path) -> None:
    """验证归档 Worker 把节点录制文件上传到约定的对象键。"""
    node_uuid = "11111111-1111-1111-1111-111111111111"
    session_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    node_dir = tmp_path / node_uuid
    node_dir.mkdir()
    record_path = node_dir / f"{session_id}.cast"
    record_path.write_text('{"version":2}\n', encoding="utf-8")
    config = SimpleNamespace(terminal_record_save_dir=str(tmp_path))
    uploaded: list[bytes] = []

    def upload(stream, _object_key, **_kwargs):
        """模拟 S3 上传：记录流内容并返回成功。"""
        uploaded.append(stream.read())
        return True

    with patch("src.apps.node_manager.workers.terminal_archive.apps.get_app_config", return_value=config), patch(
        "src.apps.node_manager.workers.terminal_archive.s3Utils.upload_stream_to_s3",
        side_effect=upload,
    ) as upload:
        result = archive_terminal_record({"node_uuid": node_uuid, "session_id": session_id})

    assert result == {"object_key": f"node_terminal_records/{node_uuid}/{session_id}.cast"}
    upload.assert_called_once()
    assert upload.call_args.args[1] == f"node_terminal_records/{node_uuid}/{session_id}.cast"
    assert upload.call_args.kwargs["length"] == record_path.stat().st_size
    assert uploaded == [record_path.read_bytes()]


def test_terminal_archive_rejects_extra_task_fields() -> None:
    """验证归档 Worker 拒绝包含多余字段的非法载荷。"""
    with pytest.raises(ValueError, match="载荷无效"):
        archive_terminal_record({"node_uuid": "a", "session_id": "b", "path": "/tmp/forged"})


def test_terminal_archive_rejects_symlinked_node_directory(tmp_path) -> None:
    """验证节点目录为符号链接时归档被拒绝以防路径穿越。"""
    node_uuid = "11111111-1111-1111-1111-111111111111"
    session_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    outside = tmp_path.parent / f"terminal-record-{session_id}"
    outside.mkdir()
    (outside / f"{session_id}.cast").write_text("sensitive", encoding="utf-8")
    (tmp_path / node_uuid).symlink_to(outside, target_is_directory=True)
    config = SimpleNamespace(terminal_record_save_dir=str(tmp_path))

    with patch("src.apps.node_manager.workers.terminal_archive.apps.get_app_config", return_value=config):
        with pytest.raises(OSError):
            archive_terminal_record({"node_uuid": node_uuid, "session_id": session_id})
