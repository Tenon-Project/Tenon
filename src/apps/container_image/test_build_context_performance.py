"""Build Context 流式归档及轻量列表契约回归。"""
import hashlib
import io
import json
import lzma
import tarfile
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.db import connection
from django.test import RequestFactory, SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext

from src.apps.container_image.api import image_manager
from src.apps.container_image.models import ContainerImage, ContainerImageBuildContext, ContainerImageBuildContextVersion, ContainerImageBuildTask
from src.apps.container_image.services import build_context_service as service
from src.apps.core.contracts.auth import AuthPrincipal
from src.util.permissions import PERM_MANAGE_CONTAINER_IMAGE


def _tar(entries: list[tuple[tarfile.TarInfo, bytes]], mode: str = 'w') -> bytes:
    """生成真实 tar 归档。"""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for entry, data in entries:
            archive.addfile(entry, io.BytesIO(data) if data else None)
    return buffer.getvalue()


def _file(name: str, data: bytes) -> tuple[tarfile.TarInfo, bytes]:
    """构造常规文件条目。"""
    entry = tarfile.TarInfo(name)
    entry.size = len(data)
    return entry, data


class _BoundedResponse(io.BytesIO):
    """模拟对象存储的真实顺序字节流，并拒绝整包读取。"""

    released = False

    def read(self, size: int = -1) -> bytes:
        """强制调用者只读有限大小的块。"""
        if size < 0 or size > 1024 * 1024:
            raise AssertionError(f'unbounded read: {size}')
        return super().read(size)

    def release_conn(self) -> None:
        """记录连接回收。"""
        self.released = True


class BuildContextStreamingTests(SimpleTestCase):
    """输入流、增量摘要、边界拒绝与清理。"""

    def test_nonseekable_archive_reads_each_member_sequentially(self):
        """压缩归档顺序读取也必须得到完整文件，不能先 getmembers 再倒退。"""
        data = _tar([_file('Dockerfile', b'FROM scratch\n'), _file('nested/test.txt', b'hello')], 'w:gz')
        with tempfile.TemporaryDirectory() as root, tarfile.open(fileobj=_BoundedResponse(data), mode='r|*') as archive:
            manifest = service._safe_extract_tar(archive, Path(root))
            self.assertEqual(manifest, [{'path': 'Dockerfile', 'size': 13}, {'path': 'nested/test.txt', 'size': 5}])
            self.assertEqual((Path(root) / 'nested/test.txt').read_bytes(), b'hello')

    def test_streaming_materialization_closes_response_on_success_and_failure(self):
        """对象流无整包读取；成功和非法路径均关闭并释放连接。"""
        for invalid in (False, True):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as root:
                response = _BoundedResponse(_tar([_file('../escape' if invalid else 'Dockerfile', b'FROM scratch\n')]))
                with patch('src.util.s3Utils.get_s3_client', return_value=SimpleNamespace(get_object=lambda *args: response)), patch('src.util.s3Utils.get_s3_bucket',return_value='fixture'):
                    if invalid:
                        with self.assertRaises(service.BuildContextError):
                            service._extract_directory_source('object', Path(root))
                    else:
                        self.assertEqual(service._extract_directory_source('object', Path(root)), [{'path':'Dockerfile','size':13}])
                    self.assertTrue(response.closed)
                    self.assertTrue(response.released)

    def test_compressed_sources_use_bounded_decoded_reader(self):
        """常用压缩格式兼容，超限数据在读取阶段拒绝。"""
        content = b'x' * 65536
        for mode in ('w:gz', 'w:bz2', 'w:xz'):
            data = _tar([_file('payload', content)], mode)
            for cap in (service.MAX_ARCHIVE_SOURCE_BYTES, 8192):
                with self.subTest(mode=mode, cap=cap), tempfile.TemporaryDirectory() as root:
                    response = _BoundedResponse(data)
                    with patch('src.util.s3Utils.get_s3_client', return_value=SimpleNamespace(get_object=lambda *args: response)), patch('src.util.s3Utils.get_s3_bucket', return_value='fixture'), patch.object(service, 'MAX_ARCHIVE_SOURCE_BYTES', cap):
                        if cap < len(content):
                            with self.assertRaises(service.BuildContextError):
                                service._extract_directory_source('object', Path(root))
                        else:
                            self.assertEqual(service._extract_directory_source('object', Path(root)), [{'path': 'payload', 'size': len(content)}])
                            self.assertEqual((Path(root) / 'payload').read_bytes(), content)
                    self.assertTrue(response.released)

    def test_lzma_alone_presets_and_custom_properties_with_fragmented_input(self):
        """LZMA-alone 没有固定魔数；兼容不同字典及属性、未知和已知解压大小。"""
        content = bytes(range(256)) * 1024
        archive = _tar([_file("Dockerfile", b"FROM scratch\n"), _file("payload", content)])
        sources = [
            lzma.compress(archive, format=lzma.FORMAT_ALONE, preset=preset)
            for preset in (0, 3, 6, 9)
        ]
        custom = lzma.compress(archive, format=lzma.FORMAT_ALONE, filters=[{
            "id": lzma.FILTER_LZMA1, "dict_size": 1024 * 1024, "lc": 2, "lp": 1, "pb": 1,
        }])
        sources.extend([custom, custom[:5] + len(archive).to_bytes(8, "little") + custom[13:]])
        sources.append(lzma.compress(archive[:1024]) + lzma.compress(archive[1024:]))
        sources.append(_tar([_file("BZh-prefix", content)], mode="w"))

        class FragmentedResponse(_BoundedResponse):
            def read(self, size: int = -1) -> bytes:
                return super().read(min(size, 7))

        for index, data in enumerate(sources):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as root:
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as before:
                    expected = [(item.name, before.extractfile(item).read()) for item in before.getmembers()]
                response = FragmentedResponse(data)
                with patch("src.util.s3Utils.get_s3_client", return_value=SimpleNamespace(get_object=lambda *args: response)), patch("src.util.s3Utils.get_s3_bucket", return_value="fixture"):
                    manifest = service._extract_directory_source("object", Path(root))
                self.assertEqual(manifest, [{"path": name, "size": len(body)} for name, body in expected])
                for name, body in expected:
                    self.assertEqual((Path(root) / name).read_bytes(), body)
                self.assertTrue(response.closed)
                self.assertTrue(response.released)

    def test_lzma_xz_decoder_memory_limit_and_malicious_dictionary(self):
        """高字典声明不可绕过内存预算；两种压缩格式共用受限解码器。"""
        archive = _tar([_file("payload", b"x" * 65536)])
        alone = lzma.compress(archive, format=lzma.FORMAT_ALONE, preset=0)
        xz = lzma.compress(archive, format=lzma.FORMAT_XZ, preset=0)
        malicious = alone[:1] + (1 << 30).to_bytes(4, "little") + alone[5:]
        for data, cap in ((alone, 128), (xz, 128), (malicious, service.MAX_ARCHIVE_LZMA_MEMORY_BYTES)):
            with self.subTest(cap=cap, magic=data[:5]), tempfile.TemporaryDirectory() as root:
                response = _BoundedResponse(data)
                with patch("src.util.s3Utils.get_s3_client", return_value=SimpleNamespace(get_object=lambda *args: response)), patch("src.util.s3Utils.get_s3_bucket", return_value="fixture"), patch.object(service, "MAX_ARCHIVE_LZMA_MEMORY_BYTES", cap):
                    with self.assertRaises(service.BuildContextError) as failure:
                        service._extract_directory_source("object", Path(root))
                self.assertIsInstance(failure.exception.__cause__, lzma.LZMAError)
                self.assertIn("Memory usage limit", str(failure.exception.__cause__))
                self.assertTrue(response.closed)
                self.assertTrue(response.released)
                self.assertEqual(list(Path(root).iterdir()), [])

    def test_archive_hash_matches_uploaded_bytes_without_full_read(self):
        """增量摘要应与实际上传文件字节一致，归档文件清理。"""
        with tempfile.TemporaryDirectory() as root:
            worktree = Path(root)
            (worktree / 'Dockerfile').write_bytes(b'FROM scratch\n')
            (worktree / 'payload.bin').write_bytes(b'Z' * 1024 * 1024)
            (worktree / '.git').mkdir()
            (worktree / '.git' / 'config').write_bytes(b'hidden')
            uploaded = {}

            def upload(path, name, **kwargs):
                """记录上传归档的真实摘要及清单。"""
                with open(path,'rb') as blob:
                    uploaded['sha'] = hashlib.file_digest(blob,'sha256').hexdigest()
                with tarfile.open(path) as archive:
                    uploaded['entries'] = archive.getnames()
                uploaded['path'] = Path(path)
                uploaded['size'] = Path(path).stat().st_size
                return True

            with patch.object(service, 'upload_file_to_s3', side_effect=upload), patch.object(Path, 'read_bytes', side_effect=AssertionError('whole archive reread')):
                size, digest = service._archive_worktree(worktree,'object')
            self.assertEqual(size,uploaded['size'])
            self.assertEqual(digest,uploaded['sha'])
            self.assertCountEqual(uploaded['entries'],['Dockerfile','payload.bin'])
            self.assertFalse(uploaded['path'].exists())

    def test_limits_reject_valid_entries_over_file_and_byte_caps(self):
        """文件数量、解压字节、空归档和越界路径仍 fail closed。"""
        cases = (
            ([_file('a',b'12'),_file('b',b'34')],{'MAX_REPO_FILES':1}),
            ([_file('a',b'1234')],{'MAX_REPO_BYTES':3}),
            ([],{}),
            ([_file('../escape',b'x')],{}),
        )
        for entries, limits in cases:
            with self.subTest(limits=limits,entries=len(entries)), tempfile.TemporaryDirectory() as root, patch.multiple(service, **limits) if limits else patch.object(service,'MAX_REPO_FILES',service.MAX_REPO_FILES):
                with tarfile.open(fileobj=io.BytesIO(_tar(entries)),mode='r|*') as archive:
                    with self.assertRaises(service.BuildContextError):
                        service._safe_extract_tar(archive,Path(root))

    def test_tar_metadata_and_non_file_entries_are_bounded(self):
        """归档扩展头和被跳过的条目也受资源限制。"""
        long = tarfile.TarInfo('nested/' + 'a' * 200)
        long.size = 1
        data = _tar([(long, b'x')])
        with tempfile.TemporaryDirectory() as root, patch.object(service, 'MAX_ARCHIVE_METADATA_BYTES', 100):
            response = _BoundedResponse(data)
            with patch('src.util.s3Utils.get_s3_client', return_value=SimpleNamespace(get_object=lambda *args: response)), patch('src.util.s3Utils.get_s3_bucket', return_value='fixture'):
                with self.assertRaises(service.BuildContextError):
                    service._extract_directory_source('object', Path(root))
            self.assertTrue(response.released)
        directory = tarfile.TarInfo('empty-dir')
        directory.type = tarfile.DIRTYPE
        with tempfile.TemporaryDirectory() as root, patch.object(service, 'MAX_ARCHIVE_MEMBERS', 1):
            with tarfile.open(fileobj=io.BytesIO(_tar([(directory, b''), _file('Dockerfile', b'x')])), mode='r|*') as archive:
                with self.assertRaises(service.BuildContextError):
                    service._safe_extract_tar(archive, Path(root))


class BuildContextSummaryTests(TestCase):
    """分页摘要不读取正文列，权限和历史详情契约不变。"""

    @classmethod
    def setUpTestData(cls):
        """建立有大型正文的 50 个版本及不同上下文。"""
        cls.context=ContainerImageBuildContext.objects.create(name='fixture')
        cls.other=ContainerImageBuildContext.objects.create(name='another')
        versions=[ContainerImageBuildContextVersion(context=cls.context,version=f'v{n}',status='ready',dockerfile_content='FROM scratch\n',manifest={'text_files':{'source.txt':'x'*(256*1024)}}) for n in range(50)]
        ContainerImageBuildContextVersion.objects.bulk_create(versions)
        cls.version=versions[-1]
        cls.context.latest_version=cls.version
        cls.context.save(update_fields=['latest_version'])

    def _request(self, params: dict, authorized: bool=True):
        """构造已鉴权主体及分页参数。"""
        req=RequestFactory().get('/',params)
        req.query_params=req.GET
        req.principal=AuthPrincipal.from_user(user_id=1,username='fixture',permissions=(PERM_MANAGE_CONTAINER_IMAGE,) if authorized else ())
        return req

    def test_summary_body_and_sql_exclude_large_columns_but_detail_preserved(self):
        """50 版本 summary 的传输与 SQL 均不得访问大字段。"""
        with CaptureQueriesContext(connection) as queries:
            summary=image_manager.list_build_context_versions(self._request({'summary':'true','pageSize':50}),str(self.context.id)).data['data']['list']
        self.assertEqual(len(summary),50)
        payload=json.dumps(summary,default=str).encode()
        self.assertLess(len(payload),100000)
        self.assertFalse(any('manifest' in q['sql'].lower() or 'dockerfile_content' in q['sql'].lower() for q in queries))
        self.assertTrue(all('manifest' not in row and 'dockerfile_content' not in row for row in summary))
        detail=image_manager.get_build_context_version(self._request({}),str(self.context.id),str(self.version.id)).data['data']
        self.assertEqual(detail['dockerfile_content'],'FROM scratch\n')
        self.assertEqual(len(detail['manifest']['text_files']['source.txt']),256*1024)
        legacy=image_manager.list_build_context_versions(self._request({'pageSize':50}),str(self.context.id)).data['data']['list']
        self.assertEqual(len(legacy),50)
        self.assertGreater(len(json.dumps(legacy,default=str).encode()),13_000_000)

    def test_context_latest_summary_and_permissions(self):
        """上下文列表的嵌套最新版本同样摘要化，未授权与跨上下文仍拒绝。"""
        with patch.object(image_manager.default_audit_publisher,'write_access_log') as audit,CaptureQueriesContext(connection) as queries:
            rows=image_manager.list_build_contexts(self._request({'summary':'true'})).data['data']['list']
        audit.assert_not_called()
        row=next(r for r in rows if r['id']==str(self.context.id))
        self.assertEqual(row['latest_version_id'],str(self.version.id))
        self.assertNotIn('manifest',row['latest_version'])
        self.assertNotIn('dockerfile_content',row['latest_version'])
        self.assertFalse(any('manifest' in q['sql'].lower() or 'dockerfile_content' in q['sql'].lower() for q in queries))
        self.assertEqual(image_manager.list_build_contexts(self._request({'summary':'true'},False)).status_code,403)
        self.assertEqual(image_manager.list_build_context_versions(self._request({'summary':'true'},False),str(self.context.id)).status_code,403)
        self.assertEqual(image_manager.get_build_context_version(self._request({}),str(self.other.id),str(self.version.id)).status_code,404)

    def test_query_audit_omits_metadata_but_keeps_operation_and_sensitive_access(self):
        """普通列表不写审计，原始签名地址、漏洞结果与镜像创建仍留痕。"""
        image = ContainerImage.objects.create(name='read-fixture', repository='fixture/image', tag='latest', architecture='x86_64')
        signed_url = 'https://example.invalid/path.tar?signature=test-only'
        ContainerImageBuildTask.objects.create(context_url=signed_url, target_repository='fixture/task', build_context_version=self.version)
        with patch.object(image_manager.default_audit_publisher, 'write_access_log') as access, patch.object(image_manager.default_audit_publisher, 'write_audit') as operation:
            routes = (
                lambda: image_manager.list_images(self._request({})),
                lambda: image_manager.get_image_detail(self._request({}), str(image.id)),
                lambda: image_manager.list_build_target_nodes(self._request({})),
                lambda: image_manager.list_build_target_groups(self._request({})),
                lambda: image_manager.list_build_contexts(self._request({'summary':'true'})),
            )
            for route in routes:
                self.assertEqual(route().status_code, 200)
            with patch.object(image_manager, 'ensure_bucket_exists'), patch.object(image_manager, 'get_s3_client'):
                self.assertEqual(image_manager.get_registry_info(self._request({})).status_code, 200)
            with CaptureQueriesContext(connection) as queries:
                tasks = image_manager.list_build_tasks(self._request({'summary':'true'})).data['data']['list']
            self.assertEqual(len(tasks), 1)
            self.assertEqual(tasks[0]['context_url'], '')
            self.assertNotIn('manifest', tasks[0]['build_context_version'])
            self.assertTrue(all('."manifest"' not in q['sql'].lower() and '."dockerfile_content"' not in q['sql'].lower() for q in queries))
            access.assert_not_called()
            operation.assert_not_called()
            legacy_tasks = image_manager.list_build_tasks(self._request({})).data['data']['list']
            self.assertEqual(legacy_tasks[0]['context_url'], signed_url)
            access.assert_called_once()
            self.assertNotIn('test-only', repr(access.call_args))
            self.assertEqual(image_manager.get_scan_results(self._request({}),str(image.id)).status_code,200)
            self.assertEqual(access.call_count, 2)
            req = self._request({})
            req.validated_data = {'name': 'created-fixture', 'repository':'fixture/created', 'tag':'latest', 'architecture':'x86_64'}
            self.assertEqual(image_manager.create_image(req).status_code,200)
            self.assertTrue(ContainerImage.objects.filter(repository='fixture/created').exists())
            operation.assert_called_once()
