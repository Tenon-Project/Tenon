"""S3 降级链路失败语义与状态一致性回归测试。

覆盖经审计并在真机复现过的缺陷：

1. ``upload_stream_to_s3`` 在 S3 上传失败后复用已耗尽的流写本地兜底。
2. ``delete_file_from_s3`` 遗留本地副本与登记行，导致已删对象在回迁时复活。
3. ``S3_LOCAL_ROOT`` 丢失时把本地缺失文件无条件标为 ``MIGRATED``。
4. ``reconcile_registrations`` 把 ``migrated`` 或 ``failed`` 重置回 ``pending``。
5. ``_degrade_and_retry_local`` 在 ``AccessDenied`` 等非连接错误下也触发全局降级。
"""

from __future__ import annotations

import tempfile
from io import BytesIO
from unittest.mock import MagicMock, patch

import pytest
from django.test import override_settings

from src.apps.s3_storage import local_backend
from src.apps.s3_storage.models import S3FallbackObject
from src.util import s3Utils

BUCKET = 'test-bucket'


def _s3_settings(root: str) -> dict:
    """构造一份已配置 S3 端点的 ``settings.S3`` 测试字典。

    Args:
        root: 本地降级存储根目录路径。

    Returns:
        dict: 用于测试覆盖的 S3 配置字典。
    """
    return {
        'ENDPOINT': 's3.example.test:9000',
        'BUCKET': BUCKET,
        'ACCESS_KEY': 'a',
        'SECRET_KEY': 's',
        'SECURE': False,
        'LOCAL_ROOT': root,
    }


class _NonSeekableStream:
    """不可回退的流：模拟 MinIO 抛错前已将流读空的场景。"""

    def __init__(self, data: bytes) -> None:
        """使用原始字节初始化单次可读流。

        Args:
            data: 首次调用 ``read()`` 返回的字节数据。
        """
        self._buf = BytesIO(data)
        self._consumed = False

    def read(self, size: int = -1) -> bytes:
        """仅允许读取一次，后续调用返回空字节串。

        Args:
            size: 兼容文件接口的未使用参数。

        Returns:
            bytes: 首次调用返回完整缓冲内容，后续返回空字节串。
        """
        if self._consumed:
            return b''
        self._consumed = True
        return self._buf.read()


@pytest.mark.django_db
class TestUploadStreamNoEmptyOverwrite:
    """确保 S3 失败后绝不会用已耗尽的流覆盖本地文件。"""

    def test_non_seekable_stream_fails_instead_of_writing_empty(self):
        """验证不可回退流返回 ``False`` 且完全不写入本地。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            stream = _NonSeekableStream(b'A' * 1000)

            def _consume_then_fail(*args, **kwargs):
                """模拟 MinIO 读空流后抛出连接异常。"""
                stream.read()          # 模拟 MinIO 内部读空流。
                raise RuntimeError('S3 down')

            mode = MagicMock(use_local=False, configured=True)
            with patch.object(s3Utils, '_s3_mode', return_value=mode), \
                 patch.object(s3Utils, 'get_s3_client',
                              return_value=MagicMock(put_object=_consume_then_fail)), \
                 patch.object(s3Utils, 'ensure_bucket_exists'), \
                 patch.object(s3Utils, '_local') as local:
                local.return_value.exists.return_value = False
                put_bytes = MagicMock()
                local.return_value.put_bytes = put_bytes
                ok = s3Utils.upload_stream_to_s3(stream, 'obj/a.bin', length=1000)

        assert ok is False, '不可回退的流必须失败，不能写空对象'
        assert put_bytes.called is False, '不得用已消耗的流写本地'

    def test_seekable_stream_fallback_writes_full_payload(self):
        """验证可回退流在本地兜底时写入完整内容。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            stream = BytesIO(b'B' * 1000)

            def _consume_then_fail(*args, **kwargs):
                """读空可回退流后抛出模拟的 S3 异常。"""
                stream.read()
                raise RuntimeError('S3 down')

            mode = MagicMock(use_local=False, configured=True)
            with patch.object(s3Utils, '_s3_mode', return_value=mode), \
                 patch.object(s3Utils, 'get_s3_client',
                              return_value=MagicMock(put_object=_consume_then_fail)), \
                 patch.object(s3Utils, 'ensure_bucket_exists'), \
                 patch.object(s3Utils, '_local') as local:
                put_stream = MagicMock(
                    return_value=MagicMock(size=1000, sha256='x', content_type='text/plain'),
                )
                local.return_value.put_stream = put_stream
                ok = s3Utils.upload_stream_to_s3(stream, 'obj/b.bin', length=1000)

        assert ok is True
        chunks = put_stream.call_args[0][2]
        written = b''.join(chunks) if not isinstance(chunks, bytes) else chunks
        assert len(written) == 1000, '兜底必须写入完整内容，不能截断'
        assert written == b'B' * 1000

    def test_partially_consumed_seekable_stream_rewinds_and_streams_chunks(self):
        """验证部分消费后的可回退流会回绕并分块写入完整内容。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            stream = BytesIO(b'A' * 5000)

            def _partial_then_fail(*args, **kwargs):
                """模拟 MinIO 分块部分读取后抛出异常。"""
                stream.read(3000)      # 模拟 MinIO 分块读取部分数据。
                raise RuntimeError('S3 down')

            mode = MagicMock(use_local=False, configured=True)
            with patch.object(s3Utils, '_s3_mode', return_value=mode), \
                 patch.object(s3Utils, 'get_s3_client',
                              return_value=MagicMock(put_object=_partial_then_fail)), \
                 patch.object(s3Utils, 'ensure_bucket_exists'), \
                 patch.object(s3Utils, '_local') as local:
                put_stream = MagicMock(
                    return_value=MagicMock(size=5000, sha256='x', content_type='text/plain'),
                )
                local.return_value.put_stream = put_stream
                ok = s3Utils.upload_stream_to_s3(stream, 'obj/c.bin', length=5000)

        assert ok is True
        chunks = put_stream.call_args[0][2]
        written = b''.join(chunks) if not isinstance(chunks, bytes) else chunks
        assert len(written) == 5000, '必须回绕后读满，不能写被消费后的残片'
        assert written == b'A' * 5000

    def test_local_fallback_streams_without_full_buffering(self):
        """验证本地兜底传递块迭代器而非整块缓冲字节。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            stream = BytesIO(b'Z' * (3 * 1024 * 1024))  # 3 MiB
            mode = MagicMock(use_local=True, configured=True)
            with patch.object(s3Utils, '_s3_mode', return_value=mode), \
                 patch.object(s3Utils, 'get_s3_bucket', return_value=BUCKET), \
                 patch.object(s3Utils, '_local') as local:
                put_stream = MagicMock(
                    return_value=MagicMock(size=3 * 1024 * 1024, sha256='x', content_type='t'),
                )
                local.return_value.put_stream = put_stream
                ok = s3Utils.upload_stream_to_s3(stream, 'obj/big.bin', length=-1)

        assert ok is True
        chunks = put_stream.call_args[0][2]
        assert not isinstance(chunks, (bytes, bytearray)), (
            '必须传块迭代器而不是整体 bytes（否则大对象 OOM）'
        )
        total = sum(len(chunk) for chunk in chunks)
        assert total == 3 * 1024 * 1024


@pytest.mark.django_db
class TestDeletePurgesLocalCopy:
    """确保 S3 模式删除会同步清理本地副本和登记行。"""

    def test_delete_removes_local_copy_and_registration(self):
        """验证删除键时会同时移除本地文件与 pending 登记行。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            info = local_backend.put_bytes(BUCKET, 'obj/x.bin', b'payload')
            S3FallbackObject.objects.create(
                bucket=BUCKET, object_key='obj/x.bin',
                size=info.size, sha256=info.sha256,
            )
            mode = MagicMock(use_local=False, configured=True)
            with patch.object(s3Utils, '_s3_mode', return_value=mode), \
                 patch.object(s3Utils, 'get_s3_client',
                              return_value=MagicMock(remove_object=MagicMock())), \
                 patch.object(s3Utils, 'get_s3_bucket', return_value=BUCKET):
                ok = s3Utils.delete_file_from_s3('obj/x.bin')

        assert ok is True
        assert local_backend.exists(BUCKET, 'obj/x.bin') is False, (
            '本地副本必须删除，否则下一轮回迁会让已删对象复活'
        )
        assert not S3FallbackObject.objects.filter(object_key='obj/x.bin').exists()

    def test_prefix_delete_purges_registrations(self):
        """验证前缀删除也会同步清理匹配的登记行。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            local_backend.put_bytes(BUCKET, 'tmp/a.bin', b'a')
            S3FallbackObject.objects.create(
                bucket=BUCKET, object_key='tmp/a.bin', size=1, sha256='a' * 64,
            )
            mode = MagicMock(use_local=False, configured=True)
            client = MagicMock()
            client.list_objects.return_value = [MagicMock(object_name='tmp/a.bin')]
            with patch.object(s3Utils, '_s3_mode', return_value=mode), \
                 patch.object(s3Utils, 'get_s3_client', return_value=client), \
                 patch.object(s3Utils, 'get_s3_bucket', return_value=BUCKET):
                ok = s3Utils.delete_s3_objects_by_prefix('tmp/')

        assert ok is True
        assert not S3FallbackObject.objects.filter(object_key='tmp/a.bin').exists()


@pytest.mark.django_db
class TestReconcileKeepsTerminalStates:
    """确保对账不会把 ``migrated`` 或 ``failed`` 状态重置回 ``pending``。"""

    def test_failed_and_migrated_rows_keep_status(self):
        """验证 ``failed`` 保留重试次数且 ``migrated`` 保持终态。"""
        from src.apps.s3_storage import recovery

        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            local_backend.put_bytes(BUCKET, 'obj/failed.bin', b'x')
            local_backend.put_bytes(BUCKET, 'obj/migrated.bin', b'y')
            S3FallbackObject.objects.create(
                bucket=BUCKET, object_key='obj/failed.bin',
                size=1, sha256='a' * 64, status=S3FallbackObject.STATUS_FAILED, attempts=5,
            )
            S3FallbackObject.objects.create(
                bucket=BUCKET, object_key='obj/migrated.bin',
                size=1, sha256='b' * 64, status=S3FallbackObject.STATUS_MIGRATED, attempts=1,
            )

            recovery.reconcile_registrations()

            failed = S3FallbackObject.objects.get(object_key='obj/failed.bin')
            migrated = S3FallbackObject.objects.get(object_key='obj/migrated.bin')

        assert failed.status == S3FallbackObject.STATUS_FAILED, '熔断状态必须稳定存在'
        assert failed.attempts == 5
        assert migrated.status == S3FallbackObject.STATUS_MIGRATED


@pytest.mark.django_db
class TestDegradeClassification:
    """确保仅连接类故障会标记全局降级。"""

    def test_permission_error_does_not_mark_global_degraded(self):
        """验证 ``AccessDenied`` 仍写本地兜底但不切换全局降级状态。"""
        from minio.error import S3Error

        from src.apps.s3_storage import state

        state._cache_clear_degraded()
        denied = S3Error(
            code='AccessDenied', message='denied', resource='/b/k',
            request_id='r', host_id='h', response=None,
        )
        with patch.object(state, 'mark_degraded') as mark:
            ret = s3Utils._degrade_and_retry_local('上传失败', exc=denied)

        assert ret is True, '仍要写本地兜底（数据不能丢）'
        mark.assert_not_called()

    def test_connection_error_marks_global_degraded(self):
        """验证连接类错误会触发全局降级标记。"""
        from src.apps.s3_storage import state

        state._cache_clear_degraded()
        with patch.object(state, 'mark_degraded') as mark:
            ret = s3Utils._degrade_and_retry_local(
                '上传失败', exc=ConnectionResetError('reset by peer'),
            )

        assert ret is True
        mark.assert_called_once()


@pytest.mark.django_db
class TestRegisterResetsAttempts:
    """确保重新写入同一键时会把重试次数归零。"""

    def test_register_resets_attempts_of_failed_row(self):
        """验证重新登记 ``failed`` 行时重试次数归零且状态回到 ``pending``。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            S3FallbackObject.objects.create(
                bucket=BUCKET, object_key='obj/re.bin',
                size=1, sha256='a' * 64,
                status=S3FallbackObject.STATUS_FAILED, attempts=5,
            )
            mode = MagicMock(use_local=True, configured=True)
            with patch.object(s3Utils, '_s3_mode', return_value=mode), \
                 patch.object(s3Utils, 'get_s3_bucket', return_value=BUCKET):
                s3Utils._register_fallback_object('obj/re.bin', 2, 'c' * 64, 'text/plain')

            row = S3FallbackObject.objects.get(object_key='obj/re.bin')

        assert row.status == S3FallbackObject.STATUS_PENDING
        assert row.attempts == 0, '新内容必须从 0 计起'
        assert row.content_type == 'text/plain', 'content_type 必须保留供回迁使用'


class TestDeleteFailurePropagatesToBusiness:
    """确保本地副本残留时业务门面如实返回失败。"""

    def test_delete_file_returns_false_when_local_copy_remains(self):
        """验证本地清理失败时 ``delete_file_from_s3`` 返回 ``False``。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            local_backend.put_bytes(BUCKET, 'keep/x.bin', b'payload')
            mode = MagicMock(use_local=False, configured=True)
            with patch.object(s3Utils, '_s3_mode', return_value=mode), \
                 patch.object(s3Utils, 'get_s3_client',
                              return_value=MagicMock(remove_object=MagicMock())), \
                 patch.object(s3Utils, 'get_s3_bucket', return_value=BUCKET), \
                 patch.object(s3Utils, '_purge_local_copy', return_value=False):
                ok = s3Utils.delete_file_from_s3('keep/x.bin')

        assert ok is False, '本地副本未删干净时必须返回 False'

    def test_prefix_delete_continues_after_single_failure(self):
        """验证单个键失败不中断整批清理且整体返回 ``False``。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            for name in ('pfx/a.bin', 'pfx/b.bin', 'pfx/c.bin'):
                local_backend.put_bytes(BUCKET, name, b'x')
            cleaned: list[str] = []

            def fake_delete(name):
                """模拟 ``b.bin`` 删除失败并记录其余成功删除的键。

                Args:
                    name: 待删除的对象键。

                Returns:
                    bool: 非 ``b.bin`` 返回 ``True``，否则返回 ``False``。
                """
                if name.endswith('b.bin'):
                    return False
                cleaned.append(name)
                return True

            mode = MagicMock(use_local=True, configured=False)
            with patch.object(s3Utils, '_s3_mode', return_value=mode), \
                 patch.object(s3Utils, 'get_s3_bucket', return_value=BUCKET), \
                 patch.object(s3Utils, 'delete_file_from_s3', side_effect=fake_delete):
                ok = s3Utils.delete_s3_objects_by_prefix('pfx/')

        assert ok is False, '有键失败时整体必须报 False'
        assert len(cleaned) == 2, f'其余键必须仍被处理，实际 {cleaned}'

    def test_prefix_delete_covers_historical_root(self):
        """验证前缀删除也会移除仅存在于历史根中的匹配对象。"""
        root = tempfile.mkdtemp()
        hist = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            local_backend.put_bytes(BUCKET, 'hist/only.bin', b'old')
            local_backend.record_previous_root(hist)
            # 将对象移入历史根，模拟根目录切换后的状态。
            import shutil as _shutil
            source = local_backend.local_root() / BUCKET / 'hist' / 'only.bin'
            target = local_backend.Path(hist) / BUCKET / 'hist' / 'only.bin'
            target.parent.mkdir(parents=True, exist_ok=True)
            _shutil.move(str(source), str(target))

            mode = MagicMock(use_local=True, configured=False)
            with patch.object(s3Utils, '_s3_mode', return_value=mode), \
                 patch.object(s3Utils, 'get_s3_bucket', return_value=BUCKET):
                ok = s3Utils.delete_s3_objects_by_prefix('hist/')

        assert ok is True
        assert not target.exists(), '历史根独有对象未被前缀删除'
