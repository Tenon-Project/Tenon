"""S3 降级链路的失败语义与状态一致性回归测试。

背景（独立审计发现、真机复现过的缺陷）：

1. ``upload_stream_to_s3`` 在 S3 上传失败后复用**已耗尽**的流写本地兜底，
   实测「写入 0 字节 + 返回 True」——用空文件覆盖原副本还谎报成功。
2. ``delete_file_from_s3`` 在 S3 模式删除后不清理本地副本与登记行，导致
   已删除对象在下一轮回迁时**复活**。
3. 本地文件缺失一律标 MIGRATED：``S3_LOCAL_ROOT`` 卷丢失时整批积压被
   静默"回迁成功"（数据丢失伪装成成功）。
4. ``reconcile_registrations`` 把 migrated/failed 重置回 pending，使
   ``MAX_ATTEMPTS`` 熔断失效、无限重传。
5. ``_degrade_and_retry_local`` 无异常分类：任何 S3 错误（含权限拒绝）
   都把全局状态切成降级。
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
    """构造一份"已配置 S3"的 settings.S3。"""
    return {
        'ENDPOINT': 's3.example.test:9000',
        'BUCKET': BUCKET,
        'ACCESS_KEY': 'a',
        'SECRET_KEY': 's',
        'SECURE': False,
        'LOCAL_ROOT': root,
    }


class _NonSeekableStream:
    """不可回退的流：模拟 minio 已把流读空后抛错的场景。"""

    def __init__(self, data: bytes) -> None:
        self._buf = BytesIO(data)
        self._consumed = False

    def read(self, size: int = -1) -> bytes:
        """只允许读一次；后续返回空（与真实 socket 行为一致）。"""
        if self._consumed:
            return b''
        self._consumed = True
        return self._buf.read()


@pytest.mark.django_db
class TestUploadStreamNoEmptyOverwrite:
    """S3 失败后绝不能用已消耗的流写本地（否则写入空对象并报成功）。"""

    def test_non_seekable_stream_fails_instead_of_writing_empty(self):
        """不可回退的流 → 返回 False，且完全不写本地。

        这一层由两道独立防线共同保证（任一道生效都安全）：
        ① ``_stream_is_replayable`` 判定流不可复位 → 直接拒绝本地兜底；
        ② ``_read_stream_payload`` 检测到短读 → 抛错，被外层转成 False。
        两道都存在的意义是：即使某个 SDK 的流声称可 seek 但实际读不满，
        第二道仍会拦住"写截断对象"。
        """
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            stream = _NonSeekableStream(b'A' * 1000)

            def _consume_then_fail(*args, **kwargs):
                stream.read()          # minio 内部读空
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
        """可回退的流 → 允许本地兜底，且写入完整内容（分块流式）。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            stream = BytesIO(b'B' * 1000)

            def _consume_then_fail(*args, **kwargs):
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
        """可回退的流被部分消费后 → 回绕并按分块流式写满（put_stream 路径）。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            stream = BytesIO(b'A' * 5000)

            def _partial_then_fail(*args, **kwargs):
                stream.read(3000)      # 只消费一部分（真实 minio 分块读）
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
        """本地兜底必须分块写入，不能把整个对象读成一个 bytes。"""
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
    """S3 模式删除必须清掉本地副本与登记行，否则对象会"复活"。"""

    def test_delete_removes_local_copy_and_registration(self):
        """删除后本地文件与 pending 登记行都不存在。"""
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
        """前缀删除同样要清掉前缀下所有登记行。"""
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
    """对账进程不得把 migrated/failed 重置回 pending。"""

    def test_failed_and_migrated_rows_keep_status(self):
        """failed 保留 attempts、migrated 保持终态。"""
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
    """只有连接类失败才置全局降级；非连接类仍写本地但不改全局状态。"""

    def test_permission_error_does_not_mark_global_degraded(self):
        """AccessDenied 这类错误不应把全系统切到本地。"""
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
        """连接类错误必须置全局降级。"""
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
    """同一 key 重新写入时必须重置 attempts，否则新对象一次失败即熔断。"""

    def test_register_resets_attempts_of_failed_row(self):
        """对已 failed（attempts=5）的 key 重新写入 → 归零、回 pending。"""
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
    """业务层必须把"本地副本删不掉"报成失败（Codex 34 轮 33-04/33-06）。

    底层已改为抛 ``LocalStorageError``，但业务层原先捕获后仍返回 True，
    调用方以为删干净了，历史副本让对象重新可见。
    """

    def test_delete_file_returns_false_when_local_copy_remains(self):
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
        """单个键失败不得中断整批，最终整体报 False。"""
        root = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            for name in ('pfx/a.bin', 'pfx/b.bin', 'pfx/c.bin'):
                local_backend.put_bytes(BUCKET, name, b'x')
            cleaned: list[str] = []

            def fake_delete(name):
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
        """历史根独有的同前缀对象也必须被前缀删除覆盖。"""
        root = tempfile.mkdtemp()
        hist = tempfile.mkdtemp()
        with override_settings(S3=_s3_settings(root)):
            local_backend.put_bytes(BUCKET, 'hist/only.bin', b'old')
            local_backend.record_previous_root(hist)
            # 把对象搬到历史根，模拟"切换后当前根没有它"。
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
