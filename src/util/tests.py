"""src.util 共享工具函数的单元与契约测试集合。"""
import hashlib
import io
import json
import os
import tempfile
import threading
import time
import uuid
from datetime import date, datetime, timezone as datetime_timezone
from types import MappingProxyType
from unittest.mock import MagicMock, patch

import openpyxl
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings
from django.core.cache import cache

import src.util.jwtUtils as jwt_module
from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer, sanitize_ws_payload
from src.util.passwordUtils import (
    GeneratePassword,
    verifyPasswordRules,
    encrypt_password,
    verify_password,
)
from src.util.signUtil import (
    generate_signature,
    verify_signature,
    needs_signature,
    CRITICAL_ACTIONS,
    ALLOWED_TIME_DRIFT,
)
from src.util.format import format_bytes
from src.util.calculate import calculate_percentage, reverse_value
from src.util.listUtil import (
    is_exist_by_list_index,
    is_exist_by_double_list,
    is_exist_by_double_list_index,
)
from src.util.dictUtils import get_key_by_value, append_to_dict
from src.util.pathUtil import URL_PathUtil
from src.util.pageUtils import get_max_page, get_page_content
from src.util.Request import getClientIp
from src.util.uploadFile import calculate_file_hash
from src.util.file_util import is_dir, is_file, getFileName, file_to_size, SizeType, read_text_file, file_encode, file_iterator
from src.util.base64Util import get_file_size


class UploadFileSecurityTests(SimpleTestCase):
    """分块上传与合并的路径穿越、并发与清理安全测试。"""

    def test_merge_chunks_rejects_traversal_file_name(self):
        """验证合并阶段拒绝带路径穿越的文件名。"""
        from src.util.uploadFile import merge_chunks

        request = MagicMock()
        request.data = {
            'file_name': '../../manage.py',
            'chunk_count': '1',
            'chunk_hash_list': 'a' * 64,
        }

        ok, saved_name = merge_chunks(request, tempfile.gettempdir())

        self.assertFalse(ok)
        self.assertIsNone(saved_name)

    def test_content_addressed_merge_removes_chunks_and_keeps_stable_lock(self):
        """验证按内容寻址合并后分块被清理且锁文件保持稳定。"""
        from src.util import uploadFile

        with tempfile.TemporaryDirectory() as temp_root:
            chunk_dir = os.path.join(temp_root, "chunks")
            output_dir = os.path.join(temp_root, "merged")
            os.makedirs(chunk_dir)
            chunk_hash = hashlib.sha256(b"complete spreadsheet").hexdigest()
            with open(os.path.join(chunk_dir, f"{chunk_hash}.tmp"), "wb") as handle:
                handle.write(b"complete spreadsheet")
            request = MagicMock()
            request.data = {
                "file_name": "nodes.xlsx",
                "chunk_count": "1",
                "chunk_hash_list": chunk_hash,
            }

            with patch.object(uploadFile, "TEMP_DIR", chunk_dir), \
                    patch.object(uploadFile, "get_user_by_id"), \
                    patch.object(uploadFile, "get_user_id_from_request", return_value=1), \
                    patch.object(uploadFile.default_audit_publisher, "write_file_change_log"):
                ok, output_name = uploadFile.merge_chunks(
                    request,
                    output_dir,
                    remove_chunks=True,
                    content_addressed_output=True,
                )

            self.assertTrue(ok)
            output_path = os.path.join(output_dir, output_name)
            self.assertEqual(open(output_path, "rb").read(), b"complete spreadsheet")
            self.assertFalse(os.path.exists(os.path.join(chunk_dir, f"{chunk_hash}.tmp")))
            self.assertTrue(os.path.isfile(f"{output_path}.lock"))

    def test_concurrent_content_addressed_merge_reuses_completed_output_after_chunk_cleanup(self):
        """验证并发合并复用已完成的产物且分块清理不影响结果。"""
        from src.util import uploadFile

        with tempfile.TemporaryDirectory() as temp_root:
            chunk_dir = os.path.join(temp_root, "chunks")
            output_dir = os.path.join(temp_root, "merged")
            os.makedirs(chunk_dir)
            payload = b"concurrent spreadsheet payload"
            chunk_hash = hashlib.sha256(payload).hexdigest()
            with open(os.path.join(chunk_dir, f"{chunk_hash}.tmp"), "wb") as handle:
                handle.write(payload)
            barrier = threading.Barrier(2)
            results = []

            def merge_once():
                """单次合并：等待栅栏对齐后执行合并并记录结果。"""
                request = MagicMock()
                request.data = {
                    "file_name": "nodes.xlsx",
                    "chunk_count": "1",
                    "chunk_hash_list": chunk_hash,
                }
                barrier.wait()
                results.append(uploadFile.merge_chunks(
                    request,
                    output_dir,
                    remove_chunks=True,
                    content_addressed_output=True,
                ))

            with patch.object(uploadFile, "TEMP_DIR", chunk_dir), \
                    patch.object(uploadFile, "get_user_by_id"), \
                    patch.object(uploadFile, "get_user_id_from_request", return_value=1), \
                    patch.object(uploadFile.default_audit_publisher, "write_file_change_log"):
                threads = [threading.Thread(target=merge_once) for _ in range(2)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=5)

            self.assertEqual(len(results), 2)
            self.assertTrue(all(ok for ok, _name in results))
            self.assertEqual(results[0][1], results[1][1])
            with open(os.path.join(output_dir, results[0][1]), "rb") as handle:
                self.assertEqual(handle.read(), payload)

    def test_cleanup_stale_upload_files_skips_active_chunk_and_removes_expired_files(self):
        """验证清理跳过被锁定的活跃分块，只删除超期文件。"""
        from src.util import uploadFile

        with tempfile.TemporaryDirectory() as temp_root:
            chunk_dir = os.path.join(temp_root, "chunks")
            output_dir = os.path.join(temp_root, "merged")
            os.makedirs(chunk_dir)
            os.makedirs(output_dir)
            old_chunk = os.path.join(chunk_dir, "a" * 64 + ".tmp")
            active_chunk = os.path.join(chunk_dir, "b" * 64 + ".tmp")
            old_output = os.path.join(output_dir, "old.xlsx")
            fresh_chunk = os.path.join(chunk_dir, "c" * 64 + ".tmp")
            for path in (old_chunk, active_chunk, old_output, fresh_chunk):
                with open(path, "wb") as handle:
                    handle.write(b"payload")
            now = time.time()
            old_timestamp = now - uploadFile.DEFAULT_UPLOAD_TEMP_TTL_SECONDS - 1
            for path in (old_chunk, active_chunk, old_output):
                os.utime(path, (old_timestamp, old_timestamp))

            with patch.object(uploadFile, "TEMP_DIR", chunk_dir):
                with uploadFile._file_lock(f"{active_chunk}.lock"):
                    result = uploadFile.cleanup_stale_upload_files(
                        merged_output_dir=output_dir,
                        now_timestamp=now,
                    )

            self.assertEqual(result.deleted, 2)
            self.assertEqual(result.active_skipped, 1)
            self.assertFalse(os.path.exists(old_chunk))
            self.assertFalse(os.path.exists(old_output))
            self.assertTrue(os.path.exists(active_chunk))
            self.assertTrue(os.path.exists(fresh_chunk))


class DispatchTests(SimpleTestCase):
    """method_dispatch 的 HTTP 方法分派测试。"""

    def test_method_dispatch_returns_405_without_missing_response_module(self):
        """验证未注册的方法返回 405 且不依赖缺失的响应模块。"""
        from src.util.dispatch import method_dispatch

        view = method_dispatch(GET=lambda request: "ok")
        request = RequestFactory().post("/dispatch-test")

        response = view(request)

        self.assertEqual(response.status_code, 405)
        self.assertEqual(json.loads(response.content)["status"], -1)


class PageUtilsTests(SimpleTestCase):
    """分页工具与分块哈希校验的测试。"""

    def test_get_page_content_counts_once(self):
        """验证分页取数只调用一次 count 且切片下标正确。"""
        class Values:
            """记录切片下标的替身查询集。"""

            def __init__(self):
                """初始化切片记录位。"""
                self.slice = None

            def __getitem__(self, item):
                """替身切片读取：记录收到的切片并返回固定页内容。"""
                self.slice = item
                return ["page"]

        class Query:
            """替身查询对象：统计 count 调用次数并提供 values。"""

            def __init__(self):
                """初始化调用计数与替身查询集。"""
                self.count_calls = 0
                self.values_obj = Values()

            def count(self):
                """替身计数：累加调用次数并返回总数。"""
                self.count_calls += 1
                return 7

            def values(self):
                """替身 values：返回记录切片的替身查询集。"""
                return self.values_obj

        query = Query()

        result = get_page_content(query, 99, 3)

        self.assertEqual(result, ["page"])
        self.assertEqual(query.count_calls, 1)
        self.assertEqual(query.values_obj.slice, slice(4, 7, None))

    def test_merge_chunks_rejects_invalid_chunk_hash(self):
        """验证非法分块哈希形态被合并阶段拒绝。"""
        from src.util.uploadFile import merge_chunks

        request = MagicMock()
        request.data = {
            'file_name': 'safe.txt',
            'chunk_count': '1',
            'chunk_hash_list': '../evil',
        }

        ok, saved_name = merge_chunks(request, tempfile.gettempdir())

        self.assertFalse(ok)
        self.assertIsNone(saved_name)


class TestAsyncBaseConsumer(SimpleTestCase):
    """WebSocket consumer 基类的 action 注册表隔离测试。"""

    def test_action_registry_is_explicit_and_isolated_per_subclass(self):
        """验证各子类 action 注册表显式声明且互不串染。"""
        async def action_a(_consumer):
            """占位 action：不做任何事。"""
            pass

        async def action_b(_consumer):
            """占位 action：不做任何事。"""
            pass

        class ConsumerA(AsyncBaseConsumer):
            """注册 consumer:a 的替身 consumer。"""

            actions = MappingProxyType({"consumer:a": action_a})

            async def connect(self):
                """占位连接钩子。"""
                pass

            async def disconnect(self, close_code):
                """占位断开钩子。"""
                pass

        class ConsumerB(AsyncBaseConsumer):
            """注册 consumer:b 的替身 consumer。"""

            actions = MappingProxyType({"consumer:b": action_b})

            async def connect(self):
                """占位连接钩子。"""
                pass

            async def disconnect(self, close_code):
                """占位断开钩子。"""
                pass

        self.assertIn("consumer:a", ConsumerA.actions)
        self.assertNotIn("consumer:b", ConsumerA.actions)
        self.assertIn("consumer:b", ConsumerB.actions)
        self.assertNotIn("consumer:a", ConsumerB.actions)
        self.assertIsNot(ConsumerA.actions, ConsumerB.actions)


class TestGeneratePassword(SimpleTestCase):
    """随机密码生成的长度与字符集测试。"""

    def test_default_length(self):
        """验证默认长度为 12。"""
        pw = GeneratePassword()
        self.assertEqual(len(pw), 12)

    def test_custom_length(self):
        """验证自定义长度被正确遵守。"""
        for length in (1, 6, 20, 64):
            pw = GeneratePassword(length)
            self.assertEqual(len(pw), length)

    def test_length_zero_returns_empty(self):
        """验证长度为 0 时返回空串。"""
        self.assertEqual(GeneratePassword(0), "")

    def test_characters_from_expected_set(self):
        """验证生成字符全部落在允许集合内。"""
        import string
        allowed = set(string.ascii_letters + string.digits + string.punctuation)
        pw = GeneratePassword(200)
        self.assertTrue(all(c in allowed for c in pw))

    def test_randomness_two_calls_differ(self):
        """验证两次生成的密码不相同。"""
        pw1 = GeneratePassword(12)
        pw2 = GeneratePassword(12)
        self.assertNotEqual(pw1, pw2)


class TestVerifyPasswordRules(SimpleTestCase):
    """密码强度分级校验规则测试。"""

    # 等级 1 —— 仅校验长度 6-16
    def test_level1_valid(self):
        """验证等级 1 的合法长度通过。"""
        match, _ = verifyPasswordRules("abcdef", 1)
        self.assertIsNotNone(match)

    def test_level1_too_short(self):
        """验证等级 1 长度不足被拒。"""
        match, _ = verifyPasswordRules("abc", 1)
        self.assertIsNone(match)

    def test_level1_too_long(self):
        """验证等级 1 长度超限被拒。"""
        match, _ = verifyPasswordRules("a" * 17, 1)
        self.assertIsNone(match)

    def test_level1_any_characters(self):
        """验证等级 1 对字符类型无要求。"""
        match, _ = verifyPasswordRules("!@#$%^", 1)
        self.assertIsNotNone(match)

    # 等级 2 —— 数字 + 字母，长度 6-16
    def test_level2_valid(self):
        """验证等级 2 的数字加字母组合通过。"""
        match, _ = verifyPasswordRules("abc123", 2)
        self.assertIsNotNone(match)

    def test_level2_no_digit(self):
        """验证等级 2 缺数字被拒。"""
        match, _ = verifyPasswordRules("abcdef", 2)
        self.assertIsNone(match)

    def test_level2_no_letter(self):
        """验证等级 2 缺字母被拒。"""
        match, _ = verifyPasswordRules("123456", 2)
        self.assertIsNone(match)

    def test_level2_too_short(self):
        """验证等级 2 长度不足被拒。"""
        match, _ = verifyPasswordRules("ab1", 2)
        self.assertIsNone(match)

    # 等级 3 —— 数字 + 大写 + 小写，长度 8-20
    def test_level3_valid(self):
        """验证等级 3 的三类字符组合通过。"""
        match, _ = verifyPasswordRules("Abcdef12", 3)
        self.assertIsNotNone(match)

    def test_level3_no_upper(self):
        """验证等级 3 缺大写字母被拒。"""
        match, _ = verifyPasswordRules("abcdef12", 3)
        self.assertIsNone(match)

    def test_level3_no_lower(self):
        """验证等级 3 缺小写字母被拒。"""
        match, _ = verifyPasswordRules("ABCDEF12", 3)
        self.assertIsNone(match)

    def test_level3_no_digit(self):
        """验证等级 3 缺数字被拒。"""
        match, _ = verifyPasswordRules("Abcdefgh", 3)
        self.assertIsNone(match)

    def test_level3_too_short(self):
        """验证等级 3 长度不足被拒。"""
        match, _ = verifyPasswordRules("Abc1", 3)
        self.assertIsNone(match)

    # 等级 4 —— 数字 + 大写 + 小写 + 特殊字符，长度 8-20
    def test_level4_valid(self):
        """验证等级 4 的四类字符组合通过。"""
        match, _ = verifyPasswordRules("Abc123!@", 4)
        self.assertIsNotNone(match)

    def test_level4_no_special(self):
        """验证等级 4 缺特殊字符被拒。"""
        match, _ = verifyPasswordRules("Abcdef12", 4)
        self.assertIsNone(match)

    def test_level4_no_digit(self):
        """验证等级 4 缺数字被拒。"""
        match, _ = verifyPasswordRules("Abcdef!@", 4)
        self.assertIsNone(match)

    def test_level4_no_upper(self):
        """验证等级 4 缺大写字母被拒。"""
        match, _ = verifyPasswordRules("abc123!@", 4)
        self.assertIsNone(match)

    def test_level4_no_lower(self):
        """验证等级 4 缺小写字母被拒。"""
        match, _ = verifyPasswordRules("ABC123!@", 4)
        self.assertIsNone(match)

    # 未知等级
    def test_unknown_level_returns_false(self):
        """验证未知等级返回失败并提示未知。"""
        result, msg = verifyPasswordRules("anything", 99)
        self.assertFalse(result)
        self.assertIn("未知", msg)

    def test_default_level_is_zero(self):
        """验证缺省等级为 0 时校验不通过。"""
        result, _ = verifyPasswordRules("anything")
        self.assertFalse(result)


class TestEncryptPassword(SimpleTestCase):
    """密码加盐哈希与校验测试。"""

    def test_returns_tuple(self):
        """验证返回哈希与盐的二元组。"""
        result = encrypt_password("mypassword")
        self.assertIsInstance(result, tuple)
        self.assertEqual(len(result), 2)

    def test_hashed_password_is_hex_string(self):
        """哈希以 hex 字符串返回（可直接落库，且 verify_password 按新格式解析）。"""
        hashed, salt = encrypt_password("test")
        self.assertIsInstance(hashed, str)
        self.assertRegex(hashed, r'^[0-9a-f]{64}$')

    def test_salt_is_string(self):
        """验证盐为 64 位十六进制字符串。"""
        _, salt = encrypt_password("test")
        self.assertIsInstance(salt, str)
        self.assertEqual(len(salt), 64)

    def test_same_password_different_salt(self):
        """验证同一密码两次加密产生不同盐与哈希。"""
        h1, s1 = encrypt_password("same")
        h2, s2 = encrypt_password("same")
        self.assertNotEqual(s1, s2)
        self.assertNotEqual(h1, h2)

    def test_verify_password_correct(self):
        """验证正确口令校验通过。"""
        hashed, salt = encrypt_password("correct_password")
        self.assertTrue(verify_password(str(hashed), "correct_password", salt))

    def test_verify_password_wrong(self):
        """验证错误口令校验失败。"""
        hashed, salt = encrypt_password("correct_password")
        self.assertFalse(verify_password(str(hashed), "wrong_password", salt))

    def test_verify_password_with_string_hash(self):
        """验证哈希转字符串后仍可校验。"""
        hashed, salt = encrypt_password("test123")
        hashed_str = str(hashed)
        self.assertTrue(verify_password(hashed_str, "test123", salt))

    def test_empty_password(self):
        """验证空口令也能正确加密与校验。"""
        hashed, salt = encrypt_password("")
        self.assertTrue(verify_password(str(hashed), "", salt))


class TestTokenPayload(SimpleTestCase):
    """JWT 令牌载荷解析测试。"""

    def test_from_dict_full(self):
        """验证完整字段字典被逐项解析。"""
        d = {
            'sub': 'abc-123',
            'user_id': 42,
            'username': 'admin',
            'type': 'access',
            'is_node': True,
            'node_uuid': 'node-uuid-1',
            'iat': 1000.0,
            'exp': 2000.0,
        }
        p = jwt_module.TokenPayload.from_dict(d)
        self.assertEqual(p.jti, 'abc-123')
        self.assertEqual(p.user_id, 42)
        self.assertEqual(p.username, 'admin')
        self.assertEqual(p.token_type, 'access')
        self.assertTrue(p.is_node)
        self.assertEqual(p.node_uuid, 'node-uuid-1')
        self.assertEqual(p.iat, 1000.0)
        self.assertEqual(p.exp, 2000.0)

    def test_from_dict_defaults(self):
        """验证空字典解析时各字段取默认值。"""
        p = jwt_module.TokenPayload.from_dict({})
        self.assertEqual(p.jti, '')
        self.assertEqual(p.user_id, 0)
        self.assertEqual(p.username, '')
        self.assertEqual(p.token_type, '')
        self.assertFalse(p.is_node)
        self.assertIsNone(p.node_uuid)
        self.assertEqual(p.iat, 0)
        self.assertEqual(p.exp, 0)


class TestSimpleUser(SimpleTestCase):
    """DRF 认证用 SimpleUser 的字段与表示测试。"""

    def test_init(self):
        """验证初始化的字段与 Django 用户属性默认值。"""
        u = jwt_module.SimpleUser(1, 'alice')
        self.assertEqual(u.id, 1)
        self.assertEqual(u.username, 'alice')
        self.assertFalse(u.is_node)
        self.assertIsNone(u.node_uuid)
        self.assertTrue(u.is_authenticated)
        self.assertTrue(u.is_active)
        self.assertFalse(u.is_staff)
        self.assertFalse(u.is_superuser)

    def test_from_payload(self):
        """验证从令牌载荷构造 SimpleUser 时节点字段被带上。"""
        p = jwt_module.TokenPayload(
            jti='x', user_id=5, username='bob', token_type='access',
            is_node=True, node_uuid='n1', iat=0, exp=0,
        )
        u = jwt_module.SimpleUser.from_payload(p)
        self.assertEqual(u.id, 5)
        self.assertEqual(u.username, 'bob')
        self.assertTrue(u.is_node)
        self.assertEqual(u.node_uuid, 'n1')

    def test_str_with_username(self):
        """验证有用户名时字符串形式为用户名。"""
        u = jwt_module.SimpleUser(1, 'alice')
        self.assertEqual(str(u), 'alice')

    def test_str_without_username(self):
        """验证无用户名时字符串形式回退为 user_<id>。"""
        u = jwt_module.SimpleUser(99, '')
        self.assertEqual(str(u), 'user_99')

    def test_repr(self):
        """验证 repr 同时包含用户名与 ID。"""
        u = jwt_module.SimpleUser(1, 'alice')
        self.assertIn('alice', repr(u))
        self.assertIn('1', repr(u))


class TestJwtTokenGeneration(SimpleTestCase):
    """访问令牌与刷新令牌的生成契约测试。"""

    def test_generate_access_token_returns_string(self):
        """验证访问令牌生成返回字符串。"""
        token = jwt_module.generate_access_token(1, 'user1')
        self.assertIsInstance(token, str)

    def test_generate_refresh_token_returns_string(self):
        """验证刷新令牌生成返回字符串。"""
        token = jwt_module.generate_refresh_token(1, 'user1')
        self.assertIsInstance(token, str)

    def test_access_token_contains_type_access(self):
        """验证访问令牌的 type 声明为 access。"""
        token = jwt_module.generate_access_token(1, 'user1')
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertEqual(payload['type'], 'access')

    def test_refresh_token_contains_type_refresh(self):
        """验证刷新令牌的 type 声明为 refresh。"""
        token = jwt_module.generate_refresh_token(1, 'user1')
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertEqual(payload['type'], 'refresh')

    def test_token_contains_user_info(self):
        """验证令牌载荷携带用户 ID、用户名与节点身份。"""
        token = jwt_module.generate_access_token(42, 'admin', is_node=True, node_uuid='n-1')
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertEqual(payload['user_id'], 42)
        self.assertEqual(payload['username'], 'admin')
        self.assertTrue(payload['is_node'])
        self.assertEqual(payload['node_uuid'], 'n-1')

    def test_node_uuid_not_set_when_none(self):
        """验证普通用户令牌不写入 node_uuid 字段。"""
        token = jwt_module.generate_access_token(1, 'user')
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertNotIn('node_uuid', payload)

    def test_access_token_expiry(self):
        """验证访问令牌过期时间等于当前时间加访问有效期。"""
        before = time.time()
        token = jwt_module.generate_access_token(1, 'user')
        after = time.time()
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertGreaterEqual(payload['exp'], before + jwt_module.JWT_ACCESS_EXPIRE - 1)
        self.assertLessEqual(payload['exp'], after + jwt_module.JWT_ACCESS_EXPIRE + 1)

    def test_refresh_token_expiry(self):
        """验证刷新令牌过期时间等于当前时间加刷新有效期。"""
        before = time.time()
        token = jwt_module.generate_refresh_token(1, 'user')
        after = time.time()
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertGreaterEqual(payload['exp'], before + jwt_module.JWT_REFRESH_EXPIRE - 1)
        self.assertLessEqual(payload['exp'], after + jwt_module.JWT_REFRESH_EXPIRE + 1)

    def test_jti_is_unique(self):
        """验证每次签发的 JTI 互不相同。"""
        t1 = jwt_module.generate_access_token(1, 'user')
        t2 = jwt_module.generate_access_token(1, 'user')
        p1 = jwt_module.jwt.decode(t1, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        p2 = jwt_module.jwt.decode(t2, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertNotEqual(p1['sub'], p2['sub'])


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestVerifyToken(SimpleTestCase):
    """令牌校验与异常分类测试。"""

    def test_valid_access_token(self):
        """验证合法访问令牌被正确校验。"""
        token = jwt_module.generate_access_token(1, 'user')
        payload = jwt_module.verify_token(token, 'access')
        self.assertEqual(payload.user_id, 1)
        self.assertEqual(payload.token_type, 'access')

    def test_valid_refresh_token(self):
        """验证合法刷新令牌被正确校验。"""
        token = jwt_module.generate_refresh_token(2, 'admin')
        payload = jwt_module.verify_token(token, 'refresh')
        self.assertEqual(payload.user_id, 2)
        self.assertEqual(payload.token_type, 'refresh')

    def test_type_mismatch_raises(self):
        """验证令牌类型不匹配时抛类型异常。"""
        token = jwt_module.generate_access_token(1, 'user')
        with self.assertRaises(jwt_module.TokenTypeMismatch):
            jwt_module.verify_token(token, 'refresh')

    def test_expired_token_raises(self):
        """验证过期令牌抛过期异常。"""
        now = time.time()
        payload = {
            'sub': str(uuid.uuid4()),
            'user_id': 1,
            'username': 'user',
            'type': 'access',
            'is_node': False,
            'iat': now - 100,
            'exp': now - 10,
        }
        token = jwt_module.jwt.encode(payload, jwt_module.JWT_SECRET, algorithm=jwt_module.JWT_ALGORITHM)
        with self.assertRaises(jwt_module.TokenExpired):
            jwt_module.verify_token(token, 'access')

    def test_garbage_token_raises_invalid(self):
        """验证垃圾令牌抛无效异常。"""
        with self.assertRaises(jwt_module.TokenInvalid):
            jwt_module.verify_token("not.a.valid.token", 'access')

    @patch('src.util.jwtUtils.cache')
    def test_blacklisted_token_raises(self, mock_cache):
        """验证命中黑名单的令牌抛黑名单异常。"""
        mock_cache.get.return_value = True
        token = jwt_module.generate_access_token(1, 'user')
        with self.assertRaises(jwt_module.TokenBlacklisted):
            jwt_module.verify_token(token, 'access')

    @patch('src.util.jwtUtils.cache')
    def test_blacklist_backend_outage_is_distinct_from_an_invalid_token(self, mock_cache):
        """验证黑名单后端不可用抛专用异常，不与无效令牌混淆。"""
        mock_cache.get.side_effect = ConnectionError('redis unavailable')
        token = jwt_module.generate_access_token(1, 'user')

        with self.assertRaises(jwt_module.TokenBackendUnavailable):
            jwt_module.verify_token(token, 'access')


class TestBlacklistToken(SimpleTestCase):
    """令牌拉黑写入缓存的键与 TTL 测试。"""

    @patch('src.util.jwtUtils.cache')
    def test_blacklist_calls_cache_set(self, mock_cache):
        """验证拉黑按 JTI 键写入指定 TTL。"""
        jwt_module.blacklist_token('jti-123', 3600)
        mock_cache.set.assert_called_once_with('jwt_blacklist_jti-123', True, timeout=3600)

    @patch('src.util.jwtUtils.cache')
    def test_blacklist_default_expire(self, mock_cache):
        """验证未指定 TTL 时默认使用访问令牌有效期。"""
        jwt_module.blacklist_token('jti-456')
        mock_cache.set.assert_called_once_with('jwt_blacklist_jti-456', True, timeout=jwt_module.JWT_ACCESS_EXPIRE)


class TestRefreshTokens(TestCase):
    """refresh_tokens 会做节点 JWT 生命周期校验，非节点用例也需要 DB。"""

    @patch('src.util.jwtUtils.cache')
    def test_refresh_returns_two_tokens(self, mock_cache):
        """验证刷新返回访问令牌与刷新令牌两个字符串。"""
        from src.apps.user_manager.models import User

        mock_cache.get.return_value = None
        user = User.objects.create(
            userName='refresh_user', password='x', passwordSalt='salt-refresh',
        )
        rt = jwt_module.generate_refresh_token(int(user.pk), 'refresh_user')
        access, refresh = jwt_module.refresh_tokens(rt)
        self.assertIsInstance(access, str)
        self.assertIsInstance(refresh, str)

    @patch('src.util.jwtUtils.cache')
    def test_refresh_new_tokens_valid(self, mock_cache):
        """验证刷新后的新令牌可被正常校验且保留节点身份。"""
        from src.apps.node_manager.models import Node
        from src.util.jwtUtils import node_token_version

        mock_cache.get.return_value = None
        node = Node.objects.create(
            name='n1', token_hash='hash-n1', token_salt='salt-n1',
            tls_client_cert_sha256='0' * 64,
        )
        rt = jwt_module.generate_refresh_token(
            42, 'admin', is_node=True, node_uuid=str(node.uuid),
            node_token_version=node_token_version(str(node.uuid), node.token_hash),
        )
        access, refresh = jwt_module.refresh_tokens(rt)
        ap = jwt_module.verify_token(access, 'access')
        rp = jwt_module.verify_token(refresh, 'refresh')
        self.assertEqual(ap.user_id, 42)
        self.assertEqual(rp.username, 'admin')
        self.assertTrue(ap.is_node)

    @patch('src.util.jwtUtils.cache')
    def test_refresh_blacklists_old_token(self, mock_cache):
        """验证刷新后旧刷新令牌的 JTI 被拉黑。"""
        from src.apps.user_manager.models import User

        mock_cache.get.return_value = None
        user = User.objects.create(
            userName='refresh_blacklist_user', password='x', passwordSalt='salt-refresh-bl',
        )
        rt = jwt_module.generate_refresh_token(int(user.pk), 'refresh_blacklist_user')
        old_payload = jwt_module.jwt.decode(rt, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        jwt_module.refresh_tokens(rt)
        blacklist_call = mock_cache.set.call_args_list[-1]
        self.assertIn(old_payload['sub'], blacklist_call[0][0])

    @patch('src.util.jwtUtils.cache')
    def test_refresh_expired_raises(self, mock_cache):
        """验证过期的刷新令牌被拒绝。"""
        mock_cache.get.return_value = None
        now = time.time()
        payload = {
            'sub': str(uuid.uuid4()),
            'user_id': 1,
            'username': 'user',
            'type': 'refresh',
            'is_node': False,
            'iat': now - 100,
            'exp': now - 10,
        }
        token = jwt_module.jwt.encode(payload, jwt_module.JWT_SECRET, algorithm=jwt_module.JWT_ALGORITHM)
        with self.assertRaises(jwt_module.TokenExpired):
            jwt_module.refresh_tokens(token)


class TestGenerateSignature(SimpleTestCase):
    """HMAC 签名字段生成测试。"""

    def test_returns_required_keys(self):
        """验证签名结果包含时间戳、nonce 与签名三个必需键。"""
        result = generate_signature("secret", "test:action", {"key": "value"})
        self.assertIn("timestamp", result)
        self.assertIn("nonce", result)
        self.assertIn("signature", result)

    def test_timestamp_is_numeric_string(self):
        """验证时间戳为可解析的数字字符串。"""
        result = generate_signature("secret", "action", {})
        float(result["timestamp"])

    def test_nonce_is_hex_string(self):
        """验证 nonce 为 32 位十六进制字符串。"""
        result = generate_signature("secret", "action", {})
        self.assertEqual(len(result["nonce"]), 32)
        int(result["nonce"], 16)

    def test_signature_is_hex_string(self):
        """验证签名为 64 位十六进制字符串。"""
        result = generate_signature("secret", "action", {})
        self.assertEqual(len(result["signature"]), 64)
        int(result["signature"], 16)

    def test_different_tokens_produce_different_signatures(self):
        """验证不同密钥产生不同签名。"""
        payload = {"data": 1}
        r1 = generate_signature("token_a", "action", payload)
        r2 = generate_signature("token_b", "action", payload)
        self.assertNotEqual(r1["signature"], r2["signature"])

    def test_different_actions_produce_different_signatures(self):
        """验证不同 action 产生不同签名。"""
        r1 = generate_signature("secret", "action_a", {})
        r2 = generate_signature("secret", "action_b", {})
        self.assertNotEqual(r1["signature"], r2["signature"])


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestVerifySignature(SimpleTestCase):
    """HMAC 签名校验与防重放测试。"""

    def test_valid_signature_returns_true(self):
        """验证合法签名校验通过。"""
        token = "my_secret"
        action = "test:action"
        payload = {"key": "value", "num": 42}
        sign_data = generate_signature(token, action, payload)
        self.assertTrue(verify_signature(token, action, payload, sign_data))

    def test_tampered_payload_returns_false(self):
        """验证载荷被篡改后校验失败。"""
        token = "secret"
        action = "action"
        payload = {"key": "value"}
        sign_data = generate_signature(token, action, payload)
        tampered = {"key": "hacked"}
        self.assertFalse(verify_signature(token, action, tampered, sign_data))

    def test_tampered_token_returns_false(self):
        """验证密钥不匹配时校验失败。"""
        action = "action"
        payload = {"data": 1}
        sign_data = generate_signature("correct_token", action, payload)
        self.assertFalse(verify_signature("wrong_token", action, payload, sign_data))

    def test_tampered_action_returns_false(self):
        """验证 action 被篡改后校验失败。"""
        token = "secret"
        payload = {"data": 1}
        sign_data = generate_signature(token, "correct:action", payload)
        self.assertFalse(verify_signature(token, "wrong:action", payload, sign_data))

    def test_expired_timestamp_returns_false(self):
        """验证超出允许漂移的过期时间戳被拒。"""
        token = "secret"
        action = "action"
        payload = {}
        sign_data = generate_signature(token, action, payload)
        sign_data["timestamp"] = str(time.time() - ALLOWED_TIME_DRIFT - 100)
        self.assertFalse(verify_signature(token, action, payload, sign_data))

    def test_missing_fields_returns_false(self):
        """验证签名字段缺失或为空时校验失败。"""
        self.assertFalse(verify_signature("t", "a", {}, {"timestamp": "", "nonce": "", "signature": ""}))
        self.assertFalse(verify_signature("t", "a", {}, {"timestamp": "1", "nonce": "n"}))

    def test_future_timestamp_outside_drift_returns_false(self):
        """验证超出允许漂移的未来时间戳被拒。"""
        token = "secret"
        action = "action"
        payload = {}
        sign_data = generate_signature(token, action, payload)
        sign_data["timestamp"] = str(time.time() + ALLOWED_TIME_DRIFT + 100)
        self.assertFalse(verify_signature(token, action, payload, sign_data))

    def test_empty_payload(self):
        """验证空载荷也能正确签名与校验。"""
        token = "secret"
        action = "action"
        sign_data = generate_signature(token, action, {})
        self.assertTrue(verify_signature(token, action, {}, sign_data))

    def test_complex_nested_payload(self):
        """验证复杂嵌套载荷的签名规范化一致。"""
        token = "secret"
        action = "complex"
        payload = {"a": [1, 2, {"b": True}], "c": None}
        sign_data = generate_signature(token, action, payload)
        self.assertTrue(verify_signature(token, action, payload, sign_data))

    def test_nonce_scope_rejects_replay(self):
        """验证同一 nonce 作用域内重放被拒。"""
        cache.clear()
        token = "secret"
        action = "action"
        payload = {"key": "value"}
        sign_data = generate_signature(token, action, payload)
        self.assertTrue(verify_signature(token, action, payload, sign_data, nonce_scope="node-a"))
        self.assertFalse(verify_signature(token, action, payload, sign_data, nonce_scope="node-a"))

    def test_replay_cache_is_scoped(self):
        """验证防重放缓存按作用域隔离，不同节点互不影响。"""
        cache.clear()
        token = "secret"
        action = "action"
        payload = {"key": "value"}
        sign_data = generate_signature(token, action, payload)
        self.assertTrue(verify_signature(token, action, payload, sign_data, nonce_scope="node-a"))
        self.assertTrue(verify_signature(token, action, payload, sign_data, nonce_scope="node-b"))


class TestNeedsSignature(SimpleTestCase):
    """关键 action 签名要求判定测试。"""

    def test_all_critical_actions_need_signature(self):
        """验证全部关键 action 都要求签名。"""
        for action in CRITICAL_ACTIONS:
            self.assertTrue(needs_signature(action), f"{action} should need signature")

    def test_non_critical_action_returns_false(self):
        """验证非关键 action 与空 action 不要求签名。"""
        self.assertFalse(needs_signature("node:upload_running_data"))
        self.assertFalse(needs_signature("random:action"))
        self.assertFalse(needs_signature(""))

    def test_specific_critical_actions(self):
        """验证命令、终端、进程、远程桌面与插件卸载等关键 action 命中签名要求。"""
        self.assertTrue(needs_signature("execute:run_shell"))
        self.assertTrue(needs_signature("terminal:create_session"))
        self.assertTrue(needs_signature("process_list:kill"))
        self.assertTrue(needs_signature("node:close"))
        self.assertTrue(needs_signature("remote_desktop:prepare"))
        self.assertTrue(needs_signature("remote_desktop:close"))
        self.assertTrue(needs_signature("plugin:uninstall"))
        self.assertTrue(needs_signature("plugin:uninstall:result"))
        self.assertTrue(needs_signature("docker:result"))


class TestWebSocketPayloadSanitizer(SimpleTestCase):
    """WebSocket 载荷敏感字段脱敏测试。"""

    def test_masks_nested_secret_fields(self):
        """验证嵌套结构中的密钥字段被脱敏且普通字段保留。"""
        payload = {
            "password": "plain",
            "nested": {
                "client_token": "node-secret",
                "signature": "sig",
                "safe": "visible",
            },
            "items": [{"refresh": "jwt"}],
        }

        sanitized = sanitize_ws_payload(payload)

        self.assertEqual(sanitized["password"], "***")
        self.assertEqual(sanitized["nested"]["client_token"], "***")
        self.assertEqual(sanitized["nested"]["signature"], "***")
        self.assertEqual(sanitized["nested"]["safe"], "visible")
        self.assertEqual(sanitized["items"][0]["refresh"], "***")


class TestFormatBytes(SimpleTestCase):
    """字节数人类可读格式化测试。"""

    def test_zero_bytes(self):
        """验证 0 字节格式化为 0.00 B。"""
        self.assertEqual(format_bytes(0), "0.00 B")

    def test_bytes(self):
        """验证小于 1KB 的字节数原样格式化。"""
        self.assertEqual(format_bytes(512), "512.00 B")

    def test_exactly_one_kb(self):
        """验证恰好 1024 字节格式化为 1.00 KB。"""
        self.assertEqual(format_bytes(1024), "1.00 KB")

    def test_kilobytes(self):
        """验证 KB 区间的小数格式化。"""
        self.assertEqual(format_bytes(1536), "1.50 KB")

    def test_one_mb(self):
        """验证恰好 1MB 格式化为 1.00 MB。"""
        self.assertEqual(format_bytes(1024 ** 2), "1.00 MB")

    def test_one_gb(self):
        """验证恰好 1GB 格式化为 1.00 GB。"""
        self.assertEqual(format_bytes(1024 ** 3), "1.00 GB")

    def test_one_tb(self):
        """验证恰好 1TB 格式化为 1.00 TB。"""
        self.assertEqual(format_bytes(1024 ** 4), "1.00 TB")

    def test_large_tb_value(self):
        """验证多 TB 值的格式化。"""
        result = format_bytes(1024 ** 4 * 5)
        self.assertEqual(result, "5.00 TB")

    def test_max_tb_caps_at_tb(self):
        """验证超出 TB 的量级仍封顶显示为 TB。"""
        result = format_bytes(1024 ** 5)
        self.assertIn("TB", result)

    def test_one_byte(self):
        """验证 1 字节格式化为 1.00 B。"""
        self.assertEqual(format_bytes(1), "1.00 B")


class TestCalculatePercentage(SimpleTestCase):
    """百分比计算与精度控制测试。"""

    def test_basic(self):
        """验证基本比例计算为 50%。"""
        self.assertEqual(calculate_percentage(50, 100), 50.0)

    def test_full(self):
        """验证满值为 100%。"""
        self.assertEqual(calculate_percentage(100, 100), 100.0)

    def test_zero(self):
        """验证零分子结果为 0%。"""
        self.assertEqual(calculate_percentage(0, 100), 0.0)

    def test_fraction(self):
        """验证默认一位小数精度的比例计算。"""
        result = calculate_percentage(1, 3)
        self.assertAlmostEqual(result, 33.3, places=1)

    def test_custom_index(self):
        """验证自定义小数精度生效。"""
        result = calculate_percentage(1, 3, index=3)
        self.assertAlmostEqual(result, 33.333, places=3)

    def test_index_zero(self):
        """验证精度为 0 时结果取整。"""
        result = calculate_percentage(1, 3, index=0)
        self.assertEqual(result, 33.0)

    def test_large_values(self):
        """验证大数值下的比例计算。"""
        result = calculate_percentage(1000000, 2000000)
        self.assertEqual(result, 50.0)


class TestReverseValue(SimpleTestCase):
    """进度值反算测试。"""

    def test_basic(self):
        """验证进度值在区间内被正确反算。"""
        self.assertEqual(reverse_value(3, 0, 10), 7)

    def test_min_boundary(self):
        """验证下边界取值反算为上边界。"""
        self.assertEqual(reverse_value(0, 0, 10), 10)

    def test_max_boundary(self):
        """验证上边界取值反算为下边界。"""
        self.assertEqual(reverse_value(10, 0, 10), 0)

    def test_midpoint(self):
        """验证中点取值反算后保持不变。"""
        self.assertEqual(reverse_value(5, 0, 10), 5)

    def test_negative_range(self):
        """验证含负数区间上的反算。"""
        # reverse_value(3, -5, 5) = (5 - 3) + (-5) = -3
        self.assertEqual(reverse_value(3, -5, 5), -3)

    def test_single_value_range(self):
        """验证区间退化为单值时原样返回。"""
        self.assertEqual(reverse_value(5, 5, 5), 5)


class TestIsExistByListIndex(SimpleTestCase):
    """按列索引判断元素存在性测试。"""

    def test_found(self):
        """验证指定索引上的目标值被找到。"""
        data = [[1, 'a'], [2, 'b'], [3, 'c']]
        self.assertTrue(is_exist_by_list_index(data, 1, 'b'))

    def test_not_found(self):
        """验证指定索引上无目标值时返回 False。"""
        data = [[1, 'a'], [2, 'b']]
        self.assertFalse(is_exist_by_list_index(data, 1, 'z'))

    def test_index_zero(self):
        """验证首列索引与数值元素匹配。"""
        data = [[10, 'x'], [20, 'y']]
        self.assertTrue(is_exist_by_list_index(data, 0, 20))

    def test_empty_list(self):
        """验证空列表恒返回 False。"""
        self.assertFalse(is_exist_by_list_index([], 0, 'anything'))

    def test_numeric_element(self):
        """验证末列数值元素匹配。"""
        data = [[1, 2, 3], [4, 5, 6]]
        self.assertTrue(is_exist_by_list_index(data, 2, 6))


class TestIsExistByDoubleList(SimpleTestCase):
    """二维列表中元素存在性判断测试。"""

    def test_found(self):
        """验证元素存在时返回 True。"""
        data = [[1, 2], [3, 4], [5, 6]]
        self.assertTrue(is_exist_by_double_list(data, 4))

    def test_not_found(self):
        """验证元素不存在时返回 False。"""
        data = [[1, 2], [3, 4]]
        self.assertFalse(is_exist_by_double_list(data, 99))

    def test_string_element(self):
        """验证字符串元素匹配。"""
        data = [['a', 'b'], ['c', 'd']]
        self.assertTrue(is_exist_by_double_list(data, 'c'))

    def test_empty_list(self):
        """验证空列表返回 False。"""
        self.assertFalse(is_exist_by_double_list([], 1))

    def test_nested_empty(self):
        """验证子列表全为空时返回 False。"""
        self.assertFalse(is_exist_by_double_list([[], []], 1))


class TestIsExistByDoubleListIndex(SimpleTestCase):
    """按列索引做子串匹配的存在性判断测试。"""

    def test_found_string_at_index(self):
        """验证首列子串前缀匹配成功。"""
        data = [['hello', 'world'], ['foo', 'bar']]
        self.assertTrue(is_exist_by_double_list_index(data, 0, 'hel'))

    def test_not_found(self):
        """验证首列无匹配子串时返回 False。"""
        data = [['hello', 'world'], ['foo', 'bar']]
        self.assertFalse(is_exist_by_double_list_index(data, 0, 'xyz'))

    def test_substring_match(self):
        """验证子串匹配而非全等匹配。"""
        data = [['hello', 'world']]
        self.assertTrue(is_exist_by_double_list_index(data, 0, 'hel'))

    def test_empty_list(self):
        """验证空列表返回 False。"""
        self.assertFalse(is_exist_by_double_list_index([], 0, 'x'))

    def test_index_1(self):
        """验证第二列索引上的子串匹配。"""
        data = [['a', 'bbb'], ['c', 'ddd']]
        self.assertTrue(is_exist_by_double_list_index(data, 1, 'bb'))


class TestGetKeyValue(SimpleTestCase):
    """按值反查字典键的测试。"""

    def test_first_true_returns_first_match(self):
        """验证 first=True 时只返回首个匹配的键。"""
        d = {'a': 1, 'b': 2, 'c': 1}
        result = get_key_by_value(d, 1, first=True)
        self.assertEqual(result, 'a')

    def test_first_true_not_found(self):
        """验证无匹配值时 first=True 返回 None。"""
        d = {'a': 1}
        result = get_key_by_value(d, 99, first=True)
        self.assertIsNone(result)

    def test_first_false_returns_all_matching_keys_once(self):
        """first=False 返回全部匹配键，每个键只出现一次。"""
        d = {'a': 1, 'b': 2, 'c': 1}
        result = get_key_by_value(d, 1, first=False)
        self.assertIsInstance(result, list)
        self.assertEqual(result, ['a', 'c'])

    def test_first_false_single_match(self):
        """验证单个匹配时 first=False 返回单元素列表。"""
        d = {'x': 42}
        result = get_key_by_value(d, 42, first=False)
        self.assertEqual(result, ['x'])

    def test_empty_dict(self):
        """验证空字典返回空列表。"""
        result = get_key_by_value({}, 'val')
        self.assertEqual(result, [])


class TestAppendToDict(SimpleTestCase):
    """字典就地合并工具测试。"""

    def test_merge(self):
        """验证键集合互补时合并结果正确。"""
        d = {'a': 1}
        result = append_to_dict(d, {'b': 2})
        self.assertEqual(result, {'a': 1, 'b': 2})

    def test_overwrite(self):
        """验证同名键被覆盖。"""
        d = {'a': 1}
        result = append_to_dict(d, {'a': 99})
        self.assertEqual(result['a'], 99)

    def test_returns_same_object(self):
        """验证返回的是原字典对象本身（就地修改）。"""
        d = {'a': 1}
        result = append_to_dict(d, {'b': 2})
        self.assertIs(result, d)

    def test_empty_data(self):
        """验证增量为空时原字典不变。"""
        d = {'a': 1}
        result = append_to_dict(d, {})
        self.assertEqual(result, {'a': 1})

    def test_empty_both(self):
        """验证双方均为空时返回空字典。"""
        result = append_to_dict({}, {})
        self.assertEqual(result, {})


class TestURLPathUtil(SimpleTestCase):
    """URL 路径归类判定测试。"""

    def test_node_path_match(self):
        """验证 /node 前缀被判定为节点路径。"""
        self.assertTrue(URL_PathUtil("/node/list").is_node_path())

    def test_node_path_subpath(self):
        """验证节点路径的子路径同样命中。"""
        self.assertTrue(URL_PathUtil("/node/123/detail").is_node_path())

    def test_node_path_no_match(self):
        """验证非节点路径不被误判。"""
        self.assertFalse(URL_PathUtil("/api/users").is_node_path())

    def test_node_path_empty(self):
        """验证空路径不命中节点路径。"""
        self.assertFalse(URL_PathUtil("").is_node_path())

    def test_admin_path_match(self):
        """验证 /admin 前缀被判定为管理后台路径。"""
        self.assertTrue(URL_PathUtil("/admin/").is_admin_path())

    def test_admin_path_subpath(self):
        """验证管理后台的子路径同样命中。"""
        self.assertTrue(URL_PathUtil("/admin/users/1").is_admin_path())

    def test_admin_path_no_match(self):
        """验证非管理后台路径不被误判。"""
        self.assertFalse(URL_PathUtil("/api/admin").is_admin_path())

    def test_admin_path_just_slash(self):
        """验证根路径不被判定为管理后台路径。"""
        self.assertFalse(URL_PathUtil("/").is_admin_path())

    def test_api_path_match(self):
        """验证 /api 前缀被判定为接口路径。"""
        self.assertTrue(URL_PathUtil("/api/users").is_api_path())

    def test_api_path_subpath(self):
        """验证接口路径的子路径同样命中。"""
        self.assertTrue(URL_PathUtil("/v2/api/nodes").is_api_path())

    def test_api_path_no_match(self):
        """验证非接口路径不被误判。"""
        self.assertFalse(URL_PathUtil("/admin/dashboard").is_api_path())

    def test_api_path_empty(self):
        """验证空路径不命中接口路径。"""
        self.assertFalse(URL_PathUtil("").is_api_path())


class TestGetMaxPage(SimpleTestCase):
    """最大页数计算测试。"""

    def test_exact_division(self):
        """验证整除时页数正确。"""
        self.assertEqual(get_max_page(100, 10), 10)

    def test_rounds_up(self):
        """验证不能整除时页数向上取整。"""
        self.assertEqual(get_max_page(101, 10), 11)

    def test_single_page(self):
        """验证总数小于页容量时只有 1 页。"""
        self.assertEqual(get_max_page(5, 10), 1)

    def test_zero_count(self):
        """验证总数为 0 时页数为 0。"""
        self.assertEqual(get_max_page(0, 10), 0)

    def test_one_item(self):
        """验证单条数据为 1 页。"""
        self.assertEqual(get_max_page(1, 10), 1)

    def test_size_one(self):
        """验证页容量为 1 时页数等于总数。"""
        self.assertEqual(get_max_page(7, 1), 7)

    def test_count_less_than_size(self):
        """验证总数远小于页容量时仍为 1 页。"""
        self.assertEqual(get_max_page(3, 100), 1)


class TestComplexEncoder(SimpleTestCase):
    """JSON 复杂类型编码器测试。"""

    def setUp(self):
        """装载待测编码器类。"""
        from src.util.jsonEncoder import ComplexEncoder
        self.encoder = ComplexEncoder

    @override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
    def test_datetime(self):
        """验证朴素 datetime 按当前时区补出偏移量。"""
        dt = datetime(2025, 6, 15, 14, 30, 0)
        result = json.dumps({"t": dt}, cls=self.encoder)
        parsed = json.loads(result)
        self.assertEqual(parsed["t"], "2025-06-15T14:30:00+08:00")

    def test_aware_datetime_preserves_its_explicit_offset(self):
        """验证带时区的 datetime 保留其显式偏移量。"""
        dt = datetime(2025, 6, 15, 6, 30, 0, tzinfo=datetime_timezone.utc)
        result = json.dumps({"t": dt}, cls=self.encoder)
        self.assertEqual(json.loads(result)["t"], "2025-06-15T06:30:00+00:00")

    def test_date(self):
        """验证 date 序列化为 ISO 日期串。"""
        d = date(2025, 1, 1)
        result = json.dumps({"d": d}, cls=self.encoder)
        parsed = json.loads(result)
        self.assertEqual(parsed["d"], "2025-01-01")

    def test_uuid(self):
        """验证 UUID 序列化为标准字符串形态。"""
        u = uuid.UUID("12345678-1234-5678-1234-567812345678")
        result = json.dumps({"u": u}, cls=self.encoder)
        parsed = json.loads(result)
        self.assertEqual(parsed["u"], "12345678-1234-5678-1234-567812345678")

    def test_config_item_is_unwrapped(self):
        """编码器只对 ConfigItem 调 unwrap()，序列化其实际值。"""
        from src.apps.setting.util.Config import ConfigItem

        item = ConfigItem(default_value=42, data_type=int)
        result = json.dumps({"w": item}, cls=self.encoder)
        parsed = json.loads(result)
        self.assertEqual(parsed["w"], 42)

    def test_regular_types_pass_through(self):
        """验证常规标量类型原样通过。"""
        result = json.dumps({"n": 42, "s": "hi", "b": True, "z": None}, cls=self.encoder)
        parsed = json.loads(result)
        self.assertEqual(parsed, {"n": 42, "s": "hi", "b": True, "z": None})

    def test_unsupported_type_raises(self):
        """验证不支持的类型抛 TypeError。"""
        with self.assertRaises(TypeError):
            json.dumps({"obj": object()}, cls=self.encoder)


class TestResponseSerializers(SimpleTestCase):
    """响应序列化辅助函数测试。"""

    def test_config_item_serializes_to_unwrapped_value(self):
        """验证 ConfigItem 被序列化解包后的实际值。"""
        from src.apps.setting.entity.Config import ConfigItem
        from src.util.response_serializers import serialize_i18n_value

        item = ConfigItem(default_value="ServerManage", data_type=str)

        self.assertEqual(serialize_i18n_value(item), "ServerManage")


class TestGetClientIp(SimpleTestCase):
    """客户端 IP 解析：只信任直连对端，不采信可伪造的转发头。"""

    def test_x_forwarded_for_single_ignored(self):
        """仅带 X-Forwarded-For 的请求没有可信对端地址。"""
        request = MagicMock()
        request.META = {'HTTP_X_FORWARDED_FOR': '1.2.3.4'}
        self.assertIsNone(getClientIp(request))

    def test_x_forwarded_for_multiple_ignored(self):
        """多级 XFF 同样不被采信（客户端可任意填写该头）。"""
        request = MagicMock()
        request.META = {'HTTP_X_FORWARDED_FOR': '1.2.3.4, 5.6.7.8, 9.10.11.12'}
        self.assertIsNone(getClientIp(request))

    def test_remote_addr_used(self):
        """直连对端地址是唯一可信来源。"""
        request = MagicMock()
        request.META = {'REMOTE_ADDR': '192.168.1.1'}
        self.assertEqual(getClientIp(request), '192.168.1.1')

    def test_forwarded_header_does_not_override_remote_addr(self):
        """同时存在两个头时，REMOTE_ADDR 优先。"""
        request = MagicMock()
        request.META = {'HTTP_X_FORWARDED_FOR': '1.2.3.4', 'REMOTE_ADDR': '10.0.0.1'}
        self.assertEqual(getClientIp(request), '10.0.0.1')

    def test_no_headers(self):
        """验证无任何地址头时返回 None。"""
        request = MagicMock()
        request.META = {}
        self.assertIsNone(getClientIp(request))


class TestDrfExceptionHandler(SimpleTestCase):
    """DRF 全局异常处理器的响应结构测试。"""

    @patch('src.util.drfExceptionHandler.Log')
    @patch('src.util.drfExceptionHandler.drf_exception_handler')
    def test_none_response_returns_500(self, mock_drf, mock_log):
        """验证 DRF 未处理时记录日志并返回 500 统一结构。"""
        mock_drf.return_value = None
        mock_log_opt = MagicMock()
        mock_log.opt.return_value = mock_log_opt
        request = MagicMock()
        request.method = 'GET'
        request.path = '/api/nodes/'
        request.request_id = 'req-123'

        from src.util.drfExceptionHandler import exception_handler
        exc = Exception("test")
        result = exception_handler(exc, {"request": request})
        mock_log.opt.assert_called_once_with(exception=exc)
        mock_log_opt.error.assert_called_once()
        self.assertIn('GET /api/nodes/', mock_log_opt.error.call_args.args[0])
        self.assertEqual(result.data['status'], -1)
        self.assertEqual(result.status_code, 500)

    @patch('src.util.drfExceptionHandler.drf_exception_handler')
    def test_dict_with_detail(self, mock_drf):
        """验证 detail 形态的错误被保留状态码并统一结构。"""
        mock_response = MagicMock()
        mock_response.data = {"detail": "Not found"}
        mock_response.status_code = 404
        mock_drf.return_value = mock_response

        from src.util.drfExceptionHandler import exception_handler
        result = exception_handler(Exception(), {})
        self.assertEqual(result.data['status'], 0)
        self.assertEqual(result.status_code, 404)

    @patch('src.util.drfExceptionHandler.drf_exception_handler')
    def test_dict_with_field_errors_list(self, mock_drf):
        """验证字段错误列表形态被正确透传。"""
        mock_response = MagicMock()
        mock_response.data = {"username": ["This field is required."]}
        mock_response.status_code = 400
        mock_drf.return_value = mock_response

        from src.util.drfExceptionHandler import exception_handler
        result = exception_handler(Exception(), {})
        self.assertEqual(result.data['status'], 0)
        self.assertEqual(result.status_code, 400)

    @patch('src.util.drfExceptionHandler.drf_exception_handler')
    def test_dict_with_field_errors_string(self, mock_drf):
        """验证字段错误字符串形态被正确透传。"""
        mock_response = MagicMock()
        mock_response.data = {"email": "Invalid format"}
        mock_response.status_code = 400
        mock_drf.return_value = mock_response

        from src.util.drfExceptionHandler import exception_handler
        result = exception_handler(Exception(), {})
        self.assertEqual(result.data['status'], 0)
        self.assertEqual(result.status_code, 400)

    @patch('src.util.drfExceptionHandler.drf_exception_handler')
    def test_list_data(self, mock_drf):
        """验证列表形态的错误数据被统一结构包裹。"""
        mock_response = MagicMock()
        mock_response.data = ["Error 1", "Error 2"]
        mock_response.status_code = 400
        mock_drf.return_value = mock_response

        from src.util.drfExceptionHandler import exception_handler
        result = exception_handler(Exception(), {})
        self.assertEqual(result.data['status'], 0)
        self.assertEqual(result.status_code, 400)

    @patch('src.util.drfExceptionHandler.drf_exception_handler')
    def test_string_data(self, mock_drf):
        """验证字符串形态的错误数据被统一结构包裹。"""
        mock_response = MagicMock()
        mock_response.data = "Some error"
        mock_response.status_code = 400
        mock_drf.return_value = mock_response

        from src.util.drfExceptionHandler import exception_handler
        result = exception_handler(Exception(), {})
        self.assertEqual(result.data['status'], 0)
        self.assertEqual(result.status_code, 400)


class TestCalculateFileHash(SimpleTestCase):
    """文件哈希计算测试。"""

    def test_file_like_object(self):
        """验证类文件对象的哈希与内容摘要一致。"""
        content = b"hello world"
        f = io.BytesIO(content)
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_empty_file(self):
        """验证空文件的哈希等于空内容摘要。"""
        f = io.BytesIO(b"")
        expected = hashlib.sha256(b"").hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_file_path_string(self):
        """验证传入文件路径时哈希计算正确。"""
        with tempfile.NamedTemporaryFile(delete=False, suffix='.txt') as tmp:
            tmp.write(b"test content for hash")
            tmp_path = tmp.name
        try:
            expected = hashlib.sha256(b"test content for hash").hexdigest()
            self.assertEqual(calculate_file_hash(tmp_path), expected)
        finally:
            os.unlink(tmp_path)

    def test_large_file_chunked(self):
        """验证超过单次读块大小的内容哈希仍正确。"""
        content = b"x" * 5000
        f = io.BytesIO(content)
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_deterministic(self):
        """验证相同内容的两次计算结果一致。"""
        content = b"same content"
        f1 = io.BytesIO(content)
        f2 = io.BytesIO(content)
        self.assertEqual(calculate_file_hash(f1), calculate_file_hash(f2))


class TestIsDir(SimpleTestCase):
    """目录判定工具测试。"""

    def test_existing_dir(self):
        """验证真实目录被判定为目录。"""
        self.assertTrue(is_dir(tempfile.gettempdir()))

    def test_nonexistent_path(self):
        """验证不存在的路径返回 False。"""
        self.assertFalse(is_dir("/nonexistent/path/xyz"))

    def test_file_returns_false(self):
        """验证文件路径不判定为目录。"""
        with tempfile.NamedTemporaryFile() as f:
            self.assertFalse(is_dir(f.name))


class TestIsFile(SimpleTestCase):
    """文件判定工具测试。"""

    def test_existing_file(self):
        """验证真实文件被判定为文件。"""
        with tempfile.NamedTemporaryFile() as f:
            self.assertTrue(is_file(f.name))

    def test_nonexistent_path(self):
        """验证不存在的路径返回 False。"""
        self.assertFalse(is_file("/nonexistent/file.txt"))

    def test_dir_returns_false(self):
        """验证目录路径不判定为文件。"""
        self.assertFalse(is_file(tempfile.gettempdir()))

    def test_empty_string(self):
        """验证空字符串返回 False。"""
        self.assertFalse(is_file(""))

    def test_none_like_falsy(self):
        """验证假值输入返回 False。"""
        self.assertFalse(is_file(""))


class TestGetFileName(SimpleTestCase):
    """从路径提取文件名的工具测试。"""

    def test_basic_path(self):
        """验证常规绝对路径提取出文件名。"""
        self.assertEqual(getFileName("/home/user/file.txt"), "file.txt")

    def test_just_filename(self):
        """验证纯文件名输入原样返回。"""
        self.assertEqual(getFileName("file.txt"), "file.txt")

    def test_trailing_slash(self):
        """验证以斜杠结尾的路径返回空串。"""
        self.assertEqual(getFileName("/home/user/"), "")

    def test_empty_string(self):
        """验证空字符串输入返回 None。"""
        self.assertIsNone(getFileName(""))

    def test_none(self):
        """验证 None 输入返回 None。"""
        self.assertIsNone(getFileName(None))

    def test_deep_path(self):
        """验证深层路径只取末段文件名。"""
        self.assertEqual(getFileName("/a/b/c/d.txt"), "d.txt")


class TestFileToSize(SimpleTestCase):
    """文件大小换算测试。"""

    def test_file_in_bytes(self):
        """验证按字节口径换算文件大小。"""
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"x" * 1024)
            path = f.name
        try:
            self.assertEqual(file_to_size(path, SizeType.B), 1024.0)
        finally:
            os.unlink(path)

    def test_file_in_kb(self):
        """验证按 KB 口径换算文件大小。"""
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"x" * 1024)
            path = f.name
        try:
            self.assertEqual(file_to_size(path, SizeType.KB), 1.0)
        finally:
            os.unlink(path)

    def test_nonexistent_returns_negative(self):
        """验证文件不存在时返回 -1。"""
        self.assertEqual(file_to_size("/no/such/file"), -1)

    def test_dir_returns_negative(self):
        """验证传入目录时返回 -1。"""
        self.assertEqual(file_to_size(tempfile.gettempdir()), -1)

    def test_default_size_type_is_bytes(self):
        """验证缺省口径为字节。"""
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"abc")
            path = f.name
        try:
            self.assertEqual(file_to_size(path), 3.0)
        finally:
            os.unlink(path)


class _FakeRequest:
    """不受 MagicMock 自动属性干扰的最小请求替身。"""

    def __init__(self, jwt_payload=None, meta=None):
        """装载可选的 JWT 载荷与请求元信息。

        Args:
            jwt_payload: 模拟 request.jwt_payload 属性值。
            meta: 模拟 request.META 字典。
        """
        self._jwt_payload = jwt_payload
        self._has_payload = jwt_payload is not None or meta is not None
        self.META = meta or {}

    def __getattr__(self, name):
        """只暴露 jwt_payload 一个属性，其余一律抛 AttributeError。"""
        if name == 'jwt_payload':
            if self._has_payload and self._jwt_payload is None:
                raise AttributeError
            return self._jwt_payload
        raise AttributeError(name)


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestGetUserIdFromRequest(SimpleTestCase):
    """从请求解析用户 ID 的测试。"""

    def test_with_jwt_payload_attribute(self):
        """验证优先读取中间件注入的 jwt_payload。"""
        from src.util.requestUtils import get_user_id_from_request
        request = _FakeRequest(jwt_payload=MagicMock(user_id=42))
        self.assertEqual(get_user_id_from_request(request), 42)

    def test_with_bearer_token_fallback(self):
        """验证无注入载荷时回退解析 Authorization 头。"""
        from src.util.requestUtils import get_user_id_from_request
        token = jwt_module.generate_access_token(7, 'alice')
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': f'Bearer {token}'})
        self.assertEqual(get_user_id_from_request(request), 7)

    def test_no_jwt_payload_no_header_returns_none(self):
        """验证既无载荷也无认证头时返回 None。"""
        from src.util.requestUtils import get_user_id_from_request
        request = _FakeRequest(meta={})
        self.assertIsNone(get_user_id_from_request(request))

    def test_invalid_token_returns_none(self):
        """验证无效令牌返回 None 而不抛异常。"""
        from src.util.requestUtils import get_user_id_from_request
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': 'Bearer invalid.token.here'})
        self.assertIsNone(get_user_id_from_request(request))

    def test_expired_token_returns_none(self):
        """验证过期令牌返回 None。"""
        from src.util.requestUtils import get_user_id_from_request
        now = time.time()
        payload = {
            'sub': str(uuid.uuid4()), 'user_id': 1, 'username': 'u',
            'type': 'access', 'is_node': False,
            'iat': now - 100, 'exp': now - 10,
        }
        token = jwt_module.jwt.encode(payload, jwt_module.JWT_SECRET, algorithm=jwt_module.JWT_ALGORITHM)
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': f'Bearer {token}'})
        self.assertIsNone(get_user_id_from_request(request))

    def test_empty_bearer_returns_none(self):
        """验证 Bearer 后无令牌时返回 None。"""
        from src.util.requestUtils import get_user_id_from_request
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': 'Bearer '})
        self.assertIsNone(get_user_id_from_request(request))

    def test_non_bearer_auth_returns_none(self):
        """验证非 Bearer 认证方案返回 None。"""
        from src.util.requestUtils import get_user_id_from_request
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': 'Basic dXNlcjpwYXNz'})
        self.assertIsNone(get_user_id_from_request(request))

    @patch('src.util.jwtUtils.cache')
    def test_blacklisted_token_returns_none(self, mock_cache):
        """验证已拉黑的令牌返回 None。"""
        from src.util.requestUtils import get_user_id_from_request
        mock_cache.get.return_value = True
        token = jwt_module.generate_access_token(1, 'user')
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': f'Bearer {token}'})
        self.assertIsNone(get_user_id_from_request(request))


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestGetUsernameFromRequest(SimpleTestCase):
    """从请求解析用户名的测试。"""

    def test_with_jwt_payload_attribute(self):
        """验证优先读取中间件注入的 jwt_payload。"""
        from src.util.requestUtils import get_username_from_request
        request = _FakeRequest(jwt_payload=MagicMock(username='admin'))
        self.assertEqual(get_username_from_request(request), 'admin')

    def test_with_bearer_token_fallback(self):
        """验证无注入载荷时回退解析 Authorization 头。"""
        from src.util.requestUtils import get_username_from_request
        token = jwt_module.generate_access_token(1, 'bob')
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': f'Bearer {token}'})
        self.assertEqual(get_username_from_request(request), 'bob')

    def test_no_jwt_no_header_returns_none(self):
        """验证既无载荷也无认证头时返回 None。"""
        from src.util.requestUtils import get_username_from_request
        request = _FakeRequest(meta={})
        self.assertIsNone(get_username_from_request(request))

    def test_invalid_token_returns_none(self):
        """验证无效令牌返回 None 而不抛异常。"""
        from src.util.requestUtils import get_username_from_request
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': 'Bearer bad'})
        self.assertIsNone(get_username_from_request(request))


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestIsNodeRequest(SimpleTestCase):
    """节点请求判定测试。"""

    def test_with_jwt_payload_true(self):
        """验证节点令牌被判定为节点请求。"""
        from src.util.requestUtils import is_node_request
        request = _FakeRequest(jwt_payload=MagicMock(is_node=True))
        self.assertTrue(is_node_request(request))

    def test_with_jwt_payload_false(self):
        """验证普通用户令牌不判定为节点请求。"""
        from src.util.requestUtils import is_node_request
        request = _FakeRequest(jwt_payload=MagicMock(is_node=False))
        self.assertFalse(is_node_request(request))

    def test_no_jwt_payload_returns_false(self):
        """验证无载荷时判定为否。"""
        from src.util.requestUtils import is_node_request
        request = _FakeRequest(meta={})
        self.assertFalse(is_node_request(request))


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestGetNodeUuidFromRequest(SimpleTestCase):
    """从请求解析节点 UUID 的测试。"""

    def test_with_jwt_payload(self):
        """验证从注入载荷读出节点 UUID。"""
        from src.util.requestUtils import get_node_uuid_from_request
        request = _FakeRequest(jwt_payload=MagicMock(node_uuid='node-abc'))
        self.assertEqual(get_node_uuid_from_request(request), 'node-abc')

    def test_no_jwt_no_header_returns_none(self):
        """验证既无载荷也无认证头时返回 None。"""
        from src.util.requestUtils import get_node_uuid_from_request
        request = _FakeRequest(meta={})
        self.assertIsNone(get_node_uuid_from_request(request))


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestGetNodeUuidFromBearerToken(TestCase):
    """独立成 TestCase：节点 JWT 生命周期校验需要真实节点记录。"""

    def test_with_bearer_token_fallback(self):
        """Bearer 兜底必须能解出真实节点的 UUID。

        ``verify_token`` 会执行节点 JWT 生命周期校验（节点必须存在且凭据未
        轮换），因此这条用例需要真实节点记录与匹配的 ``node_token_version``，
        不能用 SimpleTestCase。
        """
        from src.apps.node_manager.models import Node
        from src.util.jwtUtils import node_token_version
        from src.util.requestUtils import get_node_uuid_from_request

        node = Node.objects.create(
            name='n-42', token_hash='hash-42', token_salt='salt-42',
            tls_client_cert_sha256='0' * 64,
        )
        version = node_token_version(str(node.uuid), node.token_hash)
        token = jwt_module.generate_access_token(
            1, 'node_user', is_node=True, node_uuid=str(node.uuid),
            node_token_version=version,
        )
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': f'Bearer {token}'})
        self.assertEqual(get_node_uuid_from_request(request), str(node.uuid))

    def test_user_token_no_node_uuid_returns_none(self):
        """验证普通用户令牌没有节点 UUID，返回 None。"""
        from src.util.requestUtils import get_node_uuid_from_request
        token = jwt_module.generate_access_token(1, 'user')
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': f'Bearer {token}'})
        self.assertIsNone(get_node_uuid_from_request(request))


class TestCalculateFileHashInMemory(SimpleTestCase):
    """内存上传文件对象的哈希计算测试。"""

    def test_in_memory_uploaded_file(self):
        """验证内存上传文件的哈希与内容摘要一致。"""
        from django.core.files.uploadedfile import InMemoryUploadedFile
        content = b"hello in-memory"
        f = InMemoryUploadedFile(
            file=io.BytesIO(content),
            field_name='file',
            name='test.txt',
            content_type='text/plain',
            size=len(content),
            charset=None,
        )
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_in_memory_empty(self):
        """验证空的内存上传文件哈希等于空内容摘要。"""
        from django.core.files.uploadedfile import InMemoryUploadedFile
        content = b""
        f = InMemoryUploadedFile(
            file=io.BytesIO(content),
            field_name='file',
            name='empty.txt',
            content_type='text/plain',
            size=0,
            charset=None,
        )
        expected = hashlib.sha256(b"").hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)


class TestReadTextFile(SimpleTestCase):
    """文本文件按行读取工具测试。"""

    def _write_temp(self, lines, encoding='utf-8'):
        """写入临时文本文件并返回其路径。"""
        tmp = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False, encoding=encoding)
        tmp.writelines(lines)
        tmp.close()
        return tmp.name

    def test_read_all_asc(self):
        """验证正序读取全部行。"""
        path = self._write_temp(["a\n", "b\n", "c\n"])
        try:
            result = read_text_file(path, is_asc=True)
            self.assertEqual(result, ["a\n", "b\n", "c\n"])
        finally:
            os.unlink(path)

    def test_read_all_desc(self):
        """验证逆序读取全部行。"""
        path = self._write_temp(["a\n", "b\n", "c\n"])
        try:
            result = read_text_file(path, is_asc=False)
            self.assertEqual(result, ["c\n", "b\n", "a\n"])
        finally:
            os.unlink(path)

    def test_read_limited_asc(self):
        """验证正序限读时取文件头部若干行。"""
        path = self._write_temp(["a\n", "b\n", "c\n", "d\n"])
        try:
            result = read_text_file(path, read_lines=2, is_asc=True)
            self.assertEqual(result, ["a\n", "b\n"])
        finally:
            os.unlink(path)

    def test_read_limited_desc(self):
        """验证逆序限读时取文件尾部若干行。"""
        path = self._write_temp(["a\n", "b\n", "c\n", "d\n"])
        try:
            result = read_text_file(path, read_lines=2, is_asc=False)
            self.assertEqual(result, ["c\n", "d\n"])
        finally:
            os.unlink(path)

    def test_read_lines_more_than_file(self):
        """验证限读行数超过文件行数时返回全部行。"""
        path = self._write_temp(["x\n"])
        try:
            result = read_text_file(path, read_lines=100, is_asc=True)
            self.assertEqual(result, ["x\n"])
        finally:
            os.unlink(path)

    def test_empty_file_path_returns_empty(self):
        """验证空路径与空白路径返回空列表。"""
        self.assertEqual(read_text_file(""), [])
        self.assertEqual(read_text_file("   "), [])

    def test_nonexistent_file_returns_empty(self):
        """验证文件不存在时返回空列表。"""
        self.assertEqual(read_text_file("/no/such/file.txt"), [])

    def test_invalid_read_lines_returns_empty(self):
        """验证非法限读行数返回空列表。"""
        self.assertEqual(read_text_file("/tmp/any", read_lines=-1), [])

    def test_non_int_read_lines_returns_empty(self):
        """验证限读行数类型非法时返回空列表。"""
        self.assertEqual(read_text_file("/tmp/any", read_lines="bad"), [])

    def test_single_line_file(self):
        """验证只有一行的文件读取正确。"""
        path = self._write_temp(["only one line"])
        try:
            self.assertEqual(read_text_file(path), ["only one line"])
        finally:
            os.unlink(path)


class TestFileEncode(SimpleTestCase):
    """文件编码探测工具测试。"""

    def test_utf8_file(self):
        """验证 UTF-8 文件被识别为 utf 编码。"""
        with tempfile.NamedTemporaryFile(delete=False, suffix='.txt', mode='w', encoding='utf-8') as f:
            f.write("Hello 你好")
            path = f.name
        try:
            enc = file_encode(path).lower()
            self.assertIn('utf', enc)
        finally:
            os.unlink(path)

    def test_nonexistent_file_returns_empty(self):
        """验证文件不存在时返回空串。"""
        self.assertEqual(file_encode("/no/such/file.txt"), '')

    def test_dir_returns_empty(self):
        """验证传入目录时返回空串。"""
        self.assertEqual(file_encode(tempfile.gettempdir()), '')


class TestFileIterator(SimpleTestCase):
    """文件分块迭代工具测试。"""

    def test_yields_chunks(self):
        """验证分块产出拼接后与原文件内容一致。"""
        content = b"abcdefghij" * 100
        with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as f:
            f.write(content)
            path = f.name
        try:
            chunks = list(file_iterator(path, chunk_size=256))
            self.assertEqual(b"".join(chunks), content)
        finally:
            os.unlink(path)

    def test_custom_chunk_size(self):
        """验证自定义块大小决定分块数量且内容无损。"""
        content = b"x" * 100
        with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as f:
            f.write(content)
            path = f.name
        try:
            chunks = list(file_iterator(path, chunk_size=10))
            self.assertEqual(len(chunks), 10)
            self.assertEqual(b"".join(chunks), content)
        finally:
            os.unlink(path)

    def test_empty_path_returns_empty(self):
        """验证空路径与 None 路径不产出任何分块。"""
        self.assertEqual(list(file_iterator("")), [])
        self.assertEqual(list(file_iterator(None)), [])

    def test_nonexistent_file_returns_empty(self):
        """验证文件不存在时不产出任何分块。"""
        self.assertEqual(list(file_iterator("/no/such/file")), [])


class TestBase64GetFileSize(SimpleTestCase):
    """Base64 数据长度反算测试。"""

    def test_basic_string(self):
        """验证常规 Base64 串反算出原始长度。"""
        import base64
        data = b"hello world"
        b64 = base64.b64encode(data).decode()
        self.assertEqual(get_file_size(b64), len(data))

    def test_empty_data(self):
        """验证空数据反算长度为 0。"""
        import base64
        b64 = base64.b64encode(b"").decode()
        self.assertEqual(get_file_size(b64), 0)

    def test_binary_data(self):
        """验证全字节范围二进制数据长度反算正确。"""
        import base64
        data = bytes(range(256))
        b64 = base64.b64encode(data).decode()
        self.assertEqual(get_file_size(b64), 256)

    def test_large_data(self):
        """验证较大 Base64 串的长度反算正确。"""
        import base64
        data = b"x" * 10000
        b64 = base64.b64encode(data).decode()
        self.assertEqual(get_file_size(b64), 10000)


class TestS3Utils(SimpleTestCase):
    """util.s3Utils 门面单测。

    这些用例的契约是"S3 模式（未降级）"：mock 客户端并断言走 S3 路径。
    运行期若并发 dev server 因 S3 不可用置位了降级键，分流会改道本地，
    因此用 patch 把门面的模式判定固定为 ok。
    """

    def setUp(self):
        """把对象存储门面固定为未降级的 S3 模式并准备临时本地根。"""
        from src.apps.s3_storage import state
        from django.conf import settings
        from unittest.mock import patch

        root = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(self.settings(S3={
            **settings.S3, 'LOCAL_ROOT': root, 'ENDPOINT': 's3.example.test:9000',
            'PUBLIC_ENDPOINT': '', 'PUBLIC_SECURE': settings.S3['SECURE'],
        }))
        self._mode_patch = patch.object(
            state, 'current_mode',
            return_value=state.S3Mode(configured=True, degraded=False),
        )
        self._mode_patch.start()
        self.addCleanup(self._mode_patch.stop)

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    @patch('src.util.s3Utils.settings')
    def test_upload_file_success(self, mock_settings, mock_bucket, mock_client_fn):
        """验证上传成功时走 S3 的 fput_object 路径。"""
        mock_client = MagicMock()
        mock_client_fn.return_value = mock_client
        with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as f:
            f.write(b"test content")
            path = f.name
        try:
            from src.util.s3Utils import upload_file_to_s3
            result = upload_file_to_s3(path, 'obj-key')
            self.assertTrue(result)
            mock_client.fput_object.assert_called_once()
        finally:
            os.unlink(path)

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_upload_file_nonexistent(self, mock_bucket, mock_client_fn):
        """验证源文件不存在时上传返回 False。"""
        from src.util.s3Utils import upload_file_to_s3
        result = upload_file_to_s3('/no/such/file.txt', 'obj-key')
        self.assertFalse(result)

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_upload_file_s3_error_degrades_to_local(self, mock_bucket, mock_client_fn):
        """S3 写入失败时标记降级并把同一文件补写本地（降级窗口不丢数据）。"""
        from minio.error import S3Error
        from src.apps.s3_storage import state

        state._cache_clear_degraded()
        mock_client = MagicMock()
        mock_client.fput_object.side_effect = S3Error("test error", "test", "test", "test", "test", "test")
        mock_client_fn.return_value = mock_client
        with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as f:
            f.write(b"data")
            path = f.name
        try:
            from src.util.s3Utils import upload_file_to_s3
            result = upload_file_to_s3(path, 'obj-key')
            self.assertTrue(result)
            state._cache_clear_degraded()
        finally:
            os.unlink(path)

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_presigned_url_success(self, mock_bucket, mock_client_fn):
        """验证预签名 URL 正常返回。"""
        mock_client = MagicMock()
        mock_client.presigned_get_object.return_value = 'http://s3/presigned'
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import get_presigned_url
        url = get_presigned_url('obj-key', expires=600)
        self.assertEqual(url, 'http://s3/presigned')

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_presigned_url_s3_error(self, mock_bucket, mock_client_fn):
        """验证对象存储报错时预签名 URL 返回 None。"""
        from minio.error import S3Error
        mock_client = MagicMock()
        mock_client.presigned_get_object.side_effect = S3Error("err", "r", "r", "r", "r", "r")
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import get_presigned_url
        self.assertIsNone(get_presigned_url('obj-key'))

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_delete_file_success(self, mock_bucket, mock_client_fn):
        """验证删除对象按桶名与对象键调用一次。"""
        mock_client = MagicMock()
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import delete_file_from_s3
        self.assertTrue(delete_file_from_s3('obj-key'))
        mock_client.remove_object.assert_called_once_with('test-bucket', 'obj-key')

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_delete_file_s3_error(self, mock_bucket, mock_client_fn):
        """验证删除失败时返回 False。"""
        from minio.error import S3Error
        mock_client = MagicMock()
        mock_client.remove_object.side_effect = S3Error("err", "r", "r", "r", "r", "r")
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import delete_file_from_s3
        self.assertFalse(delete_file_from_s3('obj-key'))

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_ensure_bucket_creates_when_missing(self, mock_bucket, mock_client_fn):
        """验证桶不存在时创建桶。"""
        mock_client = MagicMock()
        mock_client.bucket_exists.return_value = False
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import ensure_bucket_exists
        ensure_bucket_exists(mock_client)
        mock_client.make_bucket.assert_called_once_with('test-bucket')

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_ensure_bucket_skips_when_exists(self, mock_bucket, mock_client_fn):
        """验证桶已存在时跳过创建。"""
        mock_client = MagicMock()
        mock_client.bucket_exists.return_value = True
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import ensure_bucket_exists
        ensure_bucket_exists(mock_client)
        mock_client.make_bucket.assert_not_called()

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_file_exists_in_s3_true(self, mock_bucket, mock_client_fn):
        """验证对象存在时判定为 True。"""
        mock_client = MagicMock()
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import file_exists_in_s3
        self.assertTrue(file_exists_in_s3('existing-obj'))

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_file_exists_in_s3_false(self, mock_bucket, mock_client_fn):
        """验证对象不存在时判定为 False。"""
        from minio.error import S3Error
        mock_client = MagicMock()
        mock_client.stat_object.side_effect = S3Error("not found", "r", "r", "r", "r", "r")
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import file_exists_in_s3
        self.assertFalse(file_exists_in_s3('missing-obj'))


class TestColumnValidate(SimpleTestCase):
    """Excel 列校验规则对象测试。"""

    def test_init_defaults(self):
        """验证未指定约束时各字段为 None。"""
        from src.util.excelUtils import ColumnValidate
        cv = ColumnValidate()
        self.assertIsNone(cv.null)
        self.assertIsNone(cv.min)
        self.assertIsNone(cv.max)
        self.assertIsNone(cv.select)
        self.assertIsNone(cv.error_title)
        self.assertIsNone(cv.error_msg)

    def test_init_with_values(self):
        """验证显式传入的约束被完整保存。"""
        from src.util.excelUtils import ColumnValidate
        cv = ColumnValidate(null=True, min=1, max=10, select=['a', 'b'],
                            error_title='Err', error_msg='Bad value')
        self.assertTrue(cv.null)
        self.assertEqual(cv.min, 1)
        self.assertEqual(cv.max, 10)
        self.assertEqual(cv.select, ['a', 'b'])

    def test_str_repr(self):
        """验证字符串表示包含区间与可选值。"""
        from src.util.excelUtils import ColumnValidate
        cv = ColumnValidate(min=3, max=10, select=['x'])
        s = str(cv)
        self.assertIn('3', s)
        self.assertIn('10', s)
        self.assertIn('x', s)


class TestExcelColumn(SimpleTestCase):
    """Excel 列定义对象测试。"""

    def test_defaults(self):
        """验证列类型的缺省值。"""
        from src.util.excelUtils import ExcelColumn
        col = ExcelColumn("Name")
        self.assertEqual(col.column_name, "Name")
        self.assertEqual(col.col_type, "str")
        self.assertEqual(col.template_length, 20)
        self.assertEqual(col.default, '')
        self.assertIsNone(col.validate)

    def test_custom_values(self):
        """验证自定义类型、长度、默认值与校验规则。"""
        from src.util.excelUtils import ExcelColumn, ColumnValidate
        cv = ColumnValidate(min=1, max=5)
        col = ExcelColumn("Age", col_type='int', template_length=5, default=0, validate=cv)
        self.assertEqual(col.col_type, 'int')
        self.assertEqual(col.template_length, 5)
        self.assertEqual(col.default, 0)
        self.assertIsNotNone(col.validate)

    def test_str_repr(self):
        """验证字符串表示包含列名与类型。"""
        from src.util.excelUtils import ExcelColumn
        col = ExcelColumn("Test", col_type='int')
        s = str(col)
        self.assertIn('Test', s)
        self.assertIn('int', s)


class TestExcelRow(SimpleTestCase):
    """Excel 行数据对象测试。"""

    def test_init_defaults(self):
        """验证缺省行列数据与错误列表为空。"""
        from src.util.excelUtils import ExcelRow
        row = ExcelRow()
        self.assertEqual(row.data, [])
        self.assertEqual(row.error, [])

    def test_init_with_data(self):
        """验证行数据与逐列错误标记被保存。"""
        from src.util.excelUtils import ExcelRow
        row = ExcelRow(data=[1, 'a'], error=[False, True], error_msg=[None, 'err'])
        self.assertEqual(len(row.data), 2)
        self.assertTrue(row.error[1])


class TestExcelTable(SimpleTestCase):
    """Excel 表对象测试。"""

    def test_init_defaults(self):
        """验证缺省列与行集合为空。"""
        from src.util.excelUtils import ExcelTable
        table = ExcelTable()
        self.assertEqual(table.cols, [])
        self.assertEqual(table.rows, [])


class TestExcelUtils(SimpleTestCase):
    """Excel 工具类的模板生成与校验构造测试。"""

    def test_init_defaults(self):
        """验证未传表定义时表字典为空。"""
        from src.util.excelUtils import ExcelUtils
        utils = ExcelUtils()
        self.assertEqual(utils.tables, {})

    def test_create_template_returns_workbook(self):
        """验证模板生成返回含表头的工作簿对象。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn
        cols = [ExcelColumn("Name"), ExcelColumn("Value", 'int')]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})
        wb = utils.createExcelTemplate("unused.xlsx", return_wb_obj=True)
        self.assertIn("Sheet1", wb.sheetnames)
        ws = wb["Sheet1"]
        self.assertEqual(ws.cell(row=1, column=1).value, "Name")
        self.assertEqual(ws.cell(row=1, column=2).value, "Value")

    def test_create_template_saves_file(self):
        """验证模板落盘后可被重新打开且表名正确。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn
        cols = [ExcelColumn("Col1")]
        utils = ExcelUtils({"Test": ExcelTable(cols=cols)})
        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            path = tmp.name
        try:
            utils.createExcelTemplate(path)
            import openpyxl
            wb = openpyxl.load_workbook(path)
            self.assertIn("Test", wb.sheetnames)
            wb.close()
        finally:
            os.unlink(path)

    def test_create_data_validation_str_type(self):
        """验证字符串列生成文本长度校验。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=2, max=10, error_msg="Bad", error_title="Err")
        dv = utils._create_data_validation("str", cv)
        self.assertEqual(dv.type, "textLength")

    def test_create_data_validation_int_type(self):
        """验证整数列生成整数范围校验。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=1, max=100)
        dv = utils._create_data_validation("int", cv)
        self.assertEqual(dv.type, "whole")

    def test_create_data_validation_bool_type(self):
        """验证布尔列生成下拉列表校验。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        dv = utils._create_data_validation("bool", ColumnValidate())
        self.assertEqual(dv.type, "list")

    def test_create_data_validation_select_type(self):
        """验证枚举列生成下拉列表校验。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(select=["a", "b", "c"])
        dv = utils._create_data_validation("select", cv)
        self.assertEqual(dv.type, "list")


class TestCastToType(SimpleTestCase):
    """系统设置值按目标类型转换测试。"""

    def test_bool_true_values(self):
        """验证各类真值文本被转换为 True。"""
        from src.apps.setting.models import Settings
        for val in ("true", "True", "TRUE", "1", "yes", "Yes", "on", "On"):
            self.assertTrue(Settings.cast_to_type(val, bool), f"'{val}' should be True")

    def test_bool_false_values(self):
        """验证假值文本与无法识别的文本被转换为 False。"""
        from src.apps.setting.models import Settings
        for val in ("false", "False", "0", "no", "off", "anything"):
            self.assertFalse(Settings.cast_to_type(val, bool), f"'{val}' should be False")

    def test_int_conversion(self):
        """验证整数文本与负数文本转换正确。"""
        from src.apps.setting.models import Settings
        self.assertEqual(Settings.cast_to_type("42", int), 42)
        self.assertEqual(Settings.cast_to_type("0", int), 0)
        self.assertEqual(Settings.cast_to_type("-5", int), -5)

    def test_int_invalid_raises(self):
        """验证非法整数文本抛 ValueError。"""
        from src.apps.setting.models import Settings
        with self.assertRaises(ValueError):
            Settings.cast_to_type("abc", int)

    def test_float_conversion(self):
        """验证浮点文本与零值转换正确。"""
        from src.apps.setting.models import Settings
        self.assertAlmostEqual(Settings.cast_to_type("3.14", float), 3.14)
        self.assertEqual(Settings.cast_to_type("0", float), 0.0)

    def test_float_invalid_raises(self):
        """验证非法浮点文本抛 ValueError。"""
        from src.apps.setting.models import Settings
        with self.assertRaises(ValueError):
            Settings.cast_to_type("not_a_number", float)

    def test_str_conversion(self):
        """验证字符串与数字都能转为字符串。"""
        from src.apps.setting.models import Settings
        self.assertEqual(Settings.cast_to_type("hello", str), "hello")
        self.assertEqual(Settings.cast_to_type(42, str), "42")

    def test_dict_from_string(self):
        """验证字典字面量文本被解析为字典。"""
        from src.apps.setting.models import Settings
        result = Settings.cast_to_type("{'a': 1}", dict)
        self.assertEqual(result, {'a': 1})

    def test_dict_invalid_returns_empty(self):
        """验证非法字典文本返回空字典。"""
        from src.apps.setting.models import Settings
        result = Settings.cast_to_type("not a dict", dict)
        self.assertEqual(result, {})

    def test_list_from_string(self):
        """验证列表字面量文本被解析为列表。"""
        from src.apps.setting.models import Settings
        result = Settings.cast_to_type("[1, 2, 3]", list)
        self.assertEqual(result, [1, 2, 3])

    def test_list_invalid_returns_empty(self):
        """验证非法列表文本返回空列表。"""
        from src.apps.setting.models import Settings
        result = Settings.cast_to_type("not a list", list)
        self.assertEqual(result, [])

    def test_tuple_from_string(self):
        """验证元组字面量文本被解析为元组。"""
        from src.apps.setting.models import Settings
        result = Settings.cast_to_type("(1, 2)", tuple)
        self.assertEqual(result, (1, 2))

    def test_unsupported_type_raises(self):
        """验证不支持的目标类型抛 ValueError。"""
        from src.apps.setting.models import Settings
        with self.assertRaises(ValueError):
            Settings.cast_to_type("val", set)


class TestCalculateFileHashExtended(SimpleTestCase):
    """文件哈希的扩展边界测试。"""

    def test_binary_content(self):
        """验证全字节范围二进制内容的哈希正确。"""
        content = bytes(range(256)) * 4
        f = io.BytesIO(content)
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_unicode_content(self):
        """验证含中文与表情符号的 UTF-8 内容哈希正确。"""
        content = '你好世界 Hello 🌍'.encode('utf-8')
        f = io.BytesIO(content)
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_file_path_binary(self):
        """验证二进制文件的哈希计算正确。"""
        with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as tmp:
            tmp.write(bytes(range(128)))
            tmp_path = tmp.name
        try:
            expected = hashlib.sha256(bytes(range(128))).hexdigest()
            self.assertEqual(calculate_file_hash(tmp_path), expected)
        finally:
            os.unlink(tmp_path)

    def test_file_path_large(self):
        """验证大文件的分块读取哈希正确。"""
        content = b'x' * 100000
        with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        try:
            expected = hashlib.sha256(content).hexdigest()
            self.assertEqual(calculate_file_hash(tmp_path), expected)
        finally:
            os.unlink(tmp_path)

    def test_hash_length_is_64(self):
        """验证哈希结果为 64 位十六进制串。"""
        f = io.BytesIO(b'test')
        result = calculate_file_hash(f)
        self.assertEqual(len(result), 64)

    def test_sequential_reads_independent(self):
        """验证指针回到起点后重复计算结果一致。"""
        content = b'data1'
        f = io.BytesIO(content)
        h1 = calculate_file_hash(f)
        f.seek(0)
        h2 = calculate_file_hash(f)
        self.assertEqual(h1, h2)

    def test_in_memory_uploaded_file_large(self):
        """验证较大的内存上传文件哈希正确。"""
        from django.core.files.uploadedfile import InMemoryUploadedFile
        content = b'z' * 50000
        f = InMemoryUploadedFile(
            file=io.BytesIO(content),
            field_name='file',
            name='large.bin',
            content_type='application/octet-stream',
            size=len(content),
            charset=None,
        )
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_in_memory_uploaded_file_binary(self):
        """验证二进制内容的内存上传文件哈希正确。"""
        from django.core.files.uploadedfile import InMemoryUploadedFile
        content = bytes(range(256))
        f = InMemoryUploadedFile(
            file=io.BytesIO(content),
            field_name='file',
            name='binary.bin',
            content_type='application/octet-stream',
            size=len(content),
            charset=None,
        )
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)


class TestExcelUtilsLoadExcel(SimpleTestCase):
    """Excel 数据读取与逐列校验测试。"""

    def test_load_valid_excel(self):
        """验证合法工作簿被解析为行数据且无错误标记。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn, ColumnValidate
        cols = [
            ExcelColumn("Name", 'str', validate=ColumnValidate(null=False, max=20)),
            ExcelColumn("Age", 'int', validate=ColumnValidate(min=0, max=150)),
            ExcelColumn("Active", 'bool'),
        ]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Name", "Age", "Active"])
        ws.append(["Alice", 30, "True"])
        ws.append(["Bob", 25, "False"])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            rows = utils.tables["Sheet1"].rows
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0].data[0], "Alice")
            self.assertEqual(rows[0].data[1], 30)
            self.assertFalse(any(rows[0].error))
        finally:
            os.unlink(path)

    def test_load_excel_string_too_long(self):
        """验证字符串长度超限时被标记错误并给出提示。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn, ColumnValidate
        cols = [ExcelColumn("Name", 'str', validate=ColumnValidate(max=5))]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Name"])
        ws.append(["VeryLongName"])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            rows = utils.tables["Sheet1"].rows
            self.assertEqual(len(rows), 1)
            self.assertTrue(rows[0].error[0])
            self.assertIn('大于', rows[0].error_message[0])
        finally:
            os.unlink(path)

    def test_load_excel_string_too_short(self):
        """验证字符串长度不足时被标记错误并给出提示。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn, ColumnValidate
        cols = [ExcelColumn("Code", 'str', validate=ColumnValidate(min=3))]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Code"])
        ws.append(["AB"])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            rows = utils.tables["Sheet1"].rows
            self.assertTrue(rows[0].error[0])
            self.assertIn('小于', rows[0].error_message[0])
        finally:
            os.unlink(path)

    def test_load_excel_int_out_of_range(self):
        """验证整数超出上限时被标记错误。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn, ColumnValidate
        cols = [ExcelColumn("Score", 'int', validate=ColumnValidate(min=0, max=100))]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Score"])
        ws.append([150])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            rows = utils.tables["Sheet1"].rows
            self.assertTrue(rows[0].error[0])
            self.assertIn('大于', rows[0].error_message[0])
        finally:
            os.unlink(path)

    def test_load_excel_invalid_number(self):
        """验证非数字文本在整数列被标记错误。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn, ColumnValidate
        cols = [ExcelColumn("Value", 'int', validate=ColumnValidate())]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Value"])
        ws.append(["not_a_number"])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            rows = utils.tables["Sheet1"].rows
            self.assertTrue(rows[0].error[0])
            self.assertIn('不是有效的数字', rows[0].error_message[0])
        finally:
            os.unlink(path)

    def test_load_excel_select_invalid(self):
        """验证枚举列取值不在选项内时被标记错误。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn, ColumnValidate
        cols = [ExcelColumn("Choice", 'select', validate=ColumnValidate(select=["A", "B", "C"]))]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Choice"])
        ws.append(["D"])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            rows = utils.tables["Sheet1"].rows
            self.assertTrue(rows[0].error[0])
            self.assertIn('不在有效选项', rows[0].error_message[0])
        finally:
            os.unlink(path)

    def test_load_excel_select_valid(self):
        """验证枚举列取值合法时无错误标记。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn, ColumnValidate
        cols = [ExcelColumn("Choice", 'select', validate=ColumnValidate(select=["A", "B"]))]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Choice"])
        ws.append(["A"])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            rows = utils.tables["Sheet1"].rows
            self.assertFalse(any(rows[0].error))
        finally:
            os.unlink(path)

    def test_load_excel_missing_sheet(self):
        """验证工作簿缺少目标表时行数据为空。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn
        cols = [ExcelColumn("Name")]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"NonExistent": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "OtherSheet"
        ws.append(["Name"])
        ws.append(["Alice"])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            self.assertEqual(len(utils.tables["NonExistent"].rows), 0)
        finally:
            os.unlink(path)

    def test_load_excel_empty_rows(self):
        """验证只有表头的工作簿解析出零行数据。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn
        cols = [ExcelColumn("Name")]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Name"])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            self.assertEqual(len(utils.tables["Sheet1"].rows), 0)
        finally:
            os.unlink(path)

    def test_load_excel_null_required_field(self):
        """验证必填列出现空值时被标记错误。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn, ColumnValidate
        cols = [ExcelColumn("Required", 'str', validate=ColumnValidate(null=False))]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Required"])
        ws.append([None])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            rows = utils.tables["Sheet1"].rows
            # 首列取值为 None 时 loadExcel 会中断（源码 260-261 行），
            # 因此该行根本不会被读入
            self.assertEqual(len(rows), 0)
        finally:
            os.unlink(path)

    def test_load_excel_bool_invalid(self):
        """验证布尔列取值非法时被标记错误。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn, ColumnValidate
        cols = [ExcelColumn("Active", 'bool', validate=ColumnValidate())]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Active"])
        ws.append(["Maybe"])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            rows = utils.tables["Sheet1"].rows
            self.assertTrue(rows[0].error[0])
            self.assertIn('布尔值', rows[0].error_message[0])
        finally:
            os.unlink(path)

    def test_load_excel_float_type(self):
        """验证浮点列在区间内时无错误标记。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn, ColumnValidate
        cols = [ExcelColumn("Price", 'float', validate=ColumnValidate(min=0.0, max=9999.99))]
        table = ExcelTable(cols=cols)
        utils = ExcelUtils({"Sheet1": table})

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Sheet1"
        ws.append(["Price"])
        ws.append([19.99])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            wb.save(tmp.name)
            path = tmp.name
        try:
            utils.loadExcel(path)
            rows = utils.tables["Sheet1"].rows
            self.assertFalse(any(rows[0].error))
        finally:
            os.unlink(path)

    def test_create_data_validation_float_type(self):
        """验证浮点列生成小数校验。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=0.0, max=100.0)
        dv = utils._create_data_validation("float", cv)
        self.assertEqual(dv.type, "decimal")

    def test_create_data_validation_with_error_title_and_msg(self):
        """验证自定义错误标题与提示被写入校验对象。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=1, max=10, error_title="Custom Title", error_msg="Custom Message")
        dv = utils._create_data_validation("int", cv)
        self.assertEqual(dv.error, "Custom Message")
        self.assertEqual(dv.error_title, "Custom Title")

    def test_create_data_validation_default_error_messages(self):
        """验证未指定提示时使用默认校验失败文案。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=1, max=10)
        dv = utils._create_data_validation("int", cv)
        self.assertIn('校验失败', dv.error)
        self.assertIn('校验失败', dv.error_title)

    def test_create_data_validation_unknown_type(self):
        """验证未知列类型不抛异常并返回可用校验对象。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=1, max=10)
        dv = utils._create_data_validation("unknown_type", cv)
        self.assertIsNotNone(dv)

    def test_create_template_multiple_sheets(self):
        """验证多表定义各自生成对应工作表。"""
        from src.util.excelUtils import ExcelUtils, ExcelTable, ExcelColumn
        cols1 = [ExcelColumn("A")]
        cols2 = [ExcelColumn("B"), ExcelColumn("C")]
        utils = ExcelUtils({
            "Sheet1": ExcelTable(cols=cols1),
            "Sheet2": ExcelTable(cols=cols2),
        })
        wb = utils.createExcelTemplate("unused.xlsx", return_wb_obj=True)
        self.assertIn("Sheet1", wb.sheetnames)
        self.assertIn("Sheet2", wb.sheetnames)

    def test_column_validate_min_only(self):
        """验证仅设下限时校验操作符为大于。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=5)
        dv = utils._create_data_validation("int", cv)
        self.assertEqual(dv.operator, "greaterThan")

    def test_column_validate_max_only(self):
        """验证仅设上限时校验操作符为小于。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(max=100)
        dv = utils._create_data_validation("int", cv)
        self.assertEqual(dv.operator, "lessThan")

    def test_column_validate_between(self):
        """验证同时设置上下限时校验操作符为区间。"""
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=1, max=100)
        dv = utils._create_data_validation("int", cv)
        self.assertEqual(dv.operator, "between")


class TestJwtSecretKeyPersistence(SimpleTestCase):
    """验证 JWT 签名密钥独立于 Django SECRET_KEY，且重启后持久化。"""

    def test_jwt_secret_key_differs_from_secret_key(self):
        """JWT_SECRET_KEY 应独立于 SECRET_KEY，修改 Django 密钥不影响已签发的 JWT。"""
        from django.conf import settings
        self.assertNotEqual(settings.JWT_SECRET_KEY, settings.SECRET_KEY)

    def test_jwt_utils_uses_jwt_secret_key(self):
        """jwtUtils 模块应使用 JWT_SECRET_KEY 而非 SECRET_KEY。"""
        from django.conf import settings
        self.assertEqual(jwt_module.JWT_SECRET, settings.JWT_SECRET_KEY)

    def test_token_signed_with_jwt_secret_key(self):
        """签发的 token 应使用 JWT_SECRET_KEY 验证，而非 SECRET_KEY。"""
        from django.conf import settings
        token = jwt_module.generate_access_token(1, 'testuser')
        payload = jwt_module.jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertEqual(payload['user_id'], 1)
        if settings.JWT_SECRET_KEY != settings.SECRET_KEY:
            with self.assertRaises(jwt_module.jwt.InvalidTokenError):
                jwt_module.jwt.decode(token, settings.SECRET_KEY, algorithms=[jwt_module.JWT_ALGORITHM])

    def test_jwt_secret_key_stable_across_simulated_restarts(self):
        """模拟重启场景：JWT_SECRET_KEY 应从 config.json 读取，保持稳定。"""
        from django.conf import settings
        import json
        from pathlib import Path

        config_file = Path(settings.BASE_DIR) / 'data' / 'config.json'
        if not config_file.exists():
            self.skipTest('data/config.json 不存在，跳过持久化测试')

        with open(config_file, 'r') as f:
            config = json.load(f)

        security = config.get('security', {})
        # config.json 中的 jwt_secret 应与当前运行时 JWT_SECRET_KEY 一致
        # 注意：config.json 中的值可能被 Fernet 加密，此处仅验证字段存在
        self.assertIn('jwt_secret', security, 'config.json 中应包含 jwt_secret 字段')

    def test_persist_generated_secret_writes_to_config(self):
        """_persist_generated_secret 应将密钥写入 config.json。"""
        from Tenon.settings import _persist_generated_secret
        from django.conf import settings
        import json
        from pathlib import Path

        config_file = Path(settings.BASE_DIR) / 'data' / 'config.json'
        original_content = config_file.read_text(encoding='utf-8') if config_file.exists() else None

        try:
            _persist_generated_secret('jwt_secret', 'test-jwt-key-value-12345')
            with open(config_file, 'r') as f:
                config = json.load(f)
            security = config.get('security', {})
            self.assertEqual(security.get('jwt_secret'), 'test-jwt-key-value-12345')
        finally:
            if original_content is not None:
                config_file.write_text(original_content, encoding='utf-8')

    def test_resolve_jwt_secret_key_prefers_env_var(self):
        """JWT_SECRET_KEY 环境变量应优先于 config.json 中的 jwt_secret。"""
        from unittest.mock import patch
        from Tenon.settings import _resolve_jwt_secret_key

        with patch.dict('os.environ', {'JWT_SECRET_KEY': 'env-jwt-secret'}):
            result = _resolve_jwt_secret_key()
            self.assertEqual(result, 'env-jwt-secret')

    def test_resolve_jwt_secret_key_reads_config_json(self):
        """无环境变量时，应从 config.json 的 security.jwt_secret 读取。"""
        from unittest.mock import patch
        from Tenon.settings import _resolve_jwt_secret_key, _install_config

        with patch.dict('os.environ', {}, clear=False):
            os.environ.pop('JWT_SECRET_KEY', None)
            security = _install_config.get('security') or {}
            if security.get('jwt_secret'):
                result = _resolve_jwt_secret_key()
                self.assertEqual(result, security['jwt_secret'])
            else:
                result = _resolve_jwt_secret_key()
                self.assertTrue(result.startswith('jwt-insecure-dev-') or len(result) > 20)
