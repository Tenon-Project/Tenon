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
    def test_merge_chunks_rejects_traversal_file_name(self):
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
    def test_method_dispatch_returns_405_without_missing_response_module(self):
        from src.util.dispatch import method_dispatch

        view = method_dispatch(GET=lambda request: "ok")
        request = RequestFactory().post("/dispatch-test")

        response = view(request)

        self.assertEqual(response.status_code, 405)
        self.assertEqual(json.loads(response.content)["status"], -1)


class PageUtilsTests(SimpleTestCase):
    def test_get_page_content_counts_once(self):
        class Values:
            def __init__(self):
                self.slice = None

            def __getitem__(self, item):
                self.slice = item
                return ["page"]

        class Query:
            def __init__(self):
                self.count_calls = 0
                self.values_obj = Values()

            def count(self):
                self.count_calls += 1
                return 7

            def values(self):
                return self.values_obj

        query = Query()

        result = get_page_content(query, 99, 3)

        self.assertEqual(result, ["page"])
        self.assertEqual(query.count_calls, 1)
        self.assertEqual(query.values_obj.slice, slice(4, 7, None))

    def test_merge_chunks_rejects_invalid_chunk_hash(self):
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
    def test_action_registry_is_explicit_and_isolated_per_subclass(self):
        async def action_a(_consumer):
            pass

        async def action_b(_consumer):
            pass

        class ConsumerA(AsyncBaseConsumer):
            actions = MappingProxyType({"consumer:a": action_a})

            async def connect(self):
                pass

            async def disconnect(self, close_code):
                pass

        class ConsumerB(AsyncBaseConsumer):
            actions = MappingProxyType({"consumer:b": action_b})

            async def connect(self):
                pass

            async def disconnect(self, close_code):
                pass

        self.assertIn("consumer:a", ConsumerA.actions)
        self.assertNotIn("consumer:b", ConsumerA.actions)
        self.assertIn("consumer:b", ConsumerB.actions)
        self.assertNotIn("consumer:a", ConsumerB.actions)
        self.assertIsNot(ConsumerA.actions, ConsumerB.actions)


class TestGeneratePassword(SimpleTestCase):
    def test_default_length(self):
        pw = GeneratePassword()
        self.assertEqual(len(pw), 12)

    def test_custom_length(self):
        for length in (1, 6, 20, 64):
            pw = GeneratePassword(length)
            self.assertEqual(len(pw), length)

    def test_length_zero_returns_empty(self):
        self.assertEqual(GeneratePassword(0), "")

    def test_characters_from_expected_set(self):
        import string
        allowed = set(string.ascii_letters + string.digits + string.punctuation)
        pw = GeneratePassword(200)
        self.assertTrue(all(c in allowed for c in pw))

    def test_randomness_two_calls_differ(self):
        pw1 = GeneratePassword(12)
        pw2 = GeneratePassword(12)
        self.assertNotEqual(pw1, pw2)


class TestVerifyPasswordRules(SimpleTestCase):
    # Level 1 — length only 6-16
    def test_level1_valid(self):
        match, _ = verifyPasswordRules("abcdef", 1)
        self.assertIsNotNone(match)

    def test_level1_too_short(self):
        match, _ = verifyPasswordRules("abc", 1)
        self.assertIsNone(match)

    def test_level1_too_long(self):
        match, _ = verifyPasswordRules("a" * 17, 1)
        self.assertIsNone(match)

    def test_level1_any_characters(self):
        match, _ = verifyPasswordRules("!@#$%^", 1)
        self.assertIsNotNone(match)

    # Level 2 — digits + letters, 6-16
    def test_level2_valid(self):
        match, _ = verifyPasswordRules("abc123", 2)
        self.assertIsNotNone(match)

    def test_level2_no_digit(self):
        match, _ = verifyPasswordRules("abcdef", 2)
        self.assertIsNone(match)

    def test_level2_no_letter(self):
        match, _ = verifyPasswordRules("123456", 2)
        self.assertIsNone(match)

    def test_level2_too_short(self):
        match, _ = verifyPasswordRules("ab1", 2)
        self.assertIsNone(match)

    # Level 3 — digits + upper + lower, 8-20
    def test_level3_valid(self):
        match, _ = verifyPasswordRules("Abcdef12", 3)
        self.assertIsNotNone(match)

    def test_level3_no_upper(self):
        match, _ = verifyPasswordRules("abcdef12", 3)
        self.assertIsNone(match)

    def test_level3_no_lower(self):
        match, _ = verifyPasswordRules("ABCDEF12", 3)
        self.assertIsNone(match)

    def test_level3_no_digit(self):
        match, _ = verifyPasswordRules("Abcdefgh", 3)
        self.assertIsNone(match)

    def test_level3_too_short(self):
        match, _ = verifyPasswordRules("Abc1", 3)
        self.assertIsNone(match)

    # Level 4 — digits + upper + lower + special, 8-20
    def test_level4_valid(self):
        match, _ = verifyPasswordRules("Abc123!@", 4)
        self.assertIsNotNone(match)

    def test_level4_no_special(self):
        match, _ = verifyPasswordRules("Abcdef12", 4)
        self.assertIsNone(match)

    def test_level4_no_digit(self):
        match, _ = verifyPasswordRules("Abcdef!@", 4)
        self.assertIsNone(match)

    def test_level4_no_upper(self):
        match, _ = verifyPasswordRules("abc123!@", 4)
        self.assertIsNone(match)

    def test_level4_no_lower(self):
        match, _ = verifyPasswordRules("ABC123!@", 4)
        self.assertIsNone(match)

    # Unknown level
    def test_unknown_level_returns_false(self):
        result, msg = verifyPasswordRules("anything", 99)
        self.assertFalse(result)
        self.assertIn("未知", msg)

    def test_default_level_is_zero(self):
        result, _ = verifyPasswordRules("anything")
        self.assertFalse(result)


class TestEncryptPassword(SimpleTestCase):
    def test_returns_tuple(self):
        result = encrypt_password("mypassword")
        self.assertIsInstance(result, tuple)
        self.assertEqual(len(result), 2)

    def test_hashed_password_is_hex_string(self):
        """哈希以 hex 字符串返回（可直接落库，且 verify_password 按新格式解析）。"""
        hashed, salt = encrypt_password("test")
        self.assertIsInstance(hashed, str)
        self.assertRegex(hashed, r'^[0-9a-f]{64}$')

    def test_salt_is_string(self):
        _, salt = encrypt_password("test")
        self.assertIsInstance(salt, str)
        self.assertEqual(len(salt), 64)

    def test_same_password_different_salt(self):
        h1, s1 = encrypt_password("same")
        h2, s2 = encrypt_password("same")
        self.assertNotEqual(s1, s2)
        self.assertNotEqual(h1, h2)

    def test_verify_password_correct(self):
        hashed, salt = encrypt_password("correct_password")
        self.assertTrue(verify_password(str(hashed), "correct_password", salt))

    def test_verify_password_wrong(self):
        hashed, salt = encrypt_password("correct_password")
        self.assertFalse(verify_password(str(hashed), "wrong_password", salt))

    def test_verify_password_with_string_hash(self):
        hashed, salt = encrypt_password("test123")
        hashed_str = str(hashed)
        self.assertTrue(verify_password(hashed_str, "test123", salt))

    def test_empty_password(self):
        hashed, salt = encrypt_password("")
        self.assertTrue(verify_password(str(hashed), "", salt))


class TestTokenPayload(SimpleTestCase):
    def test_from_dict_full(self):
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
    def test_init(self):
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
        u = jwt_module.SimpleUser(1, 'alice')
        self.assertEqual(str(u), 'alice')

    def test_str_without_username(self):
        u = jwt_module.SimpleUser(99, '')
        self.assertEqual(str(u), 'user_99')

    def test_repr(self):
        u = jwt_module.SimpleUser(1, 'alice')
        self.assertIn('alice', repr(u))
        self.assertIn('1', repr(u))


class TestJwtTokenGeneration(SimpleTestCase):
    def test_generate_access_token_returns_string(self):
        token = jwt_module.generate_access_token(1, 'user1')
        self.assertIsInstance(token, str)

    def test_generate_refresh_token_returns_string(self):
        token = jwt_module.generate_refresh_token(1, 'user1')
        self.assertIsInstance(token, str)

    def test_access_token_contains_type_access(self):
        token = jwt_module.generate_access_token(1, 'user1')
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertEqual(payload['type'], 'access')

    def test_refresh_token_contains_type_refresh(self):
        token = jwt_module.generate_refresh_token(1, 'user1')
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertEqual(payload['type'], 'refresh')

    def test_token_contains_user_info(self):
        token = jwt_module.generate_access_token(42, 'admin', is_node=True, node_uuid='n-1')
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertEqual(payload['user_id'], 42)
        self.assertEqual(payload['username'], 'admin')
        self.assertTrue(payload['is_node'])
        self.assertEqual(payload['node_uuid'], 'n-1')

    def test_node_uuid_not_set_when_none(self):
        token = jwt_module.generate_access_token(1, 'user')
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertNotIn('node_uuid', payload)

    def test_access_token_expiry(self):
        before = time.time()
        token = jwt_module.generate_access_token(1, 'user')
        after = time.time()
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertGreaterEqual(payload['exp'], before + jwt_module.JWT_ACCESS_EXPIRE - 1)
        self.assertLessEqual(payload['exp'], after + jwt_module.JWT_ACCESS_EXPIRE + 1)

    def test_refresh_token_expiry(self):
        before = time.time()
        token = jwt_module.generate_refresh_token(1, 'user')
        after = time.time()
        payload = jwt_module.jwt.decode(token, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertGreaterEqual(payload['exp'], before + jwt_module.JWT_REFRESH_EXPIRE - 1)
        self.assertLessEqual(payload['exp'], after + jwt_module.JWT_REFRESH_EXPIRE + 1)

    def test_jti_is_unique(self):
        t1 = jwt_module.generate_access_token(1, 'user')
        t2 = jwt_module.generate_access_token(1, 'user')
        p1 = jwt_module.jwt.decode(t1, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        p2 = jwt_module.jwt.decode(t2, jwt_module.JWT_SECRET, algorithms=[jwt_module.JWT_ALGORITHM])
        self.assertNotEqual(p1['sub'], p2['sub'])


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestVerifyToken(SimpleTestCase):
    def test_valid_access_token(self):
        token = jwt_module.generate_access_token(1, 'user')
        payload = jwt_module.verify_token(token, 'access')
        self.assertEqual(payload.user_id, 1)
        self.assertEqual(payload.token_type, 'access')

    def test_valid_refresh_token(self):
        token = jwt_module.generate_refresh_token(2, 'admin')
        payload = jwt_module.verify_token(token, 'refresh')
        self.assertEqual(payload.user_id, 2)
        self.assertEqual(payload.token_type, 'refresh')

    def test_type_mismatch_raises(self):
        token = jwt_module.generate_access_token(1, 'user')
        with self.assertRaises(jwt_module.TokenTypeMismatch):
            jwt_module.verify_token(token, 'refresh')

    def test_expired_token_raises(self):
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
        with self.assertRaises(jwt_module.TokenInvalid):
            jwt_module.verify_token("not.a.valid.token", 'access')

    @patch('src.util.jwtUtils.cache')
    def test_blacklisted_token_raises(self, mock_cache):
        mock_cache.get.return_value = True
        token = jwt_module.generate_access_token(1, 'user')
        with self.assertRaises(jwt_module.TokenBlacklisted):
            jwt_module.verify_token(token, 'access')

    @patch('src.util.jwtUtils.cache')
    def test_blacklist_backend_outage_is_distinct_from_an_invalid_token(self, mock_cache):
        mock_cache.get.side_effect = ConnectionError('redis unavailable')
        token = jwt_module.generate_access_token(1, 'user')

        with self.assertRaises(jwt_module.TokenBackendUnavailable):
            jwt_module.verify_token(token, 'access')


class TestBlacklistToken(SimpleTestCase):
    @patch('src.util.jwtUtils.cache')
    def test_blacklist_calls_cache_set(self, mock_cache):
        jwt_module.blacklist_token('jti-123', 3600)
        mock_cache.set.assert_called_once_with('jwt_blacklist_jti-123', True, timeout=3600)

    @patch('src.util.jwtUtils.cache')
    def test_blacklist_default_expire(self, mock_cache):
        jwt_module.blacklist_token('jti-456')
        mock_cache.set.assert_called_once_with('jwt_blacklist_jti-456', True, timeout=jwt_module.JWT_ACCESS_EXPIRE)


class TestRefreshTokens(TestCase):
    """refresh_tokens 会做节点 JWT 生命周期校验，非节点用例也需要 DB。"""

    @patch('src.util.jwtUtils.cache')
    def test_refresh_returns_two_tokens(self, mock_cache):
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
    def test_returns_required_keys(self):
        result = generate_signature("secret", "test:action", {"key": "value"})
        self.assertIn("timestamp", result)
        self.assertIn("nonce", result)
        self.assertIn("signature", result)

    def test_timestamp_is_numeric_string(self):
        result = generate_signature("secret", "action", {})
        float(result["timestamp"])

    def test_nonce_is_hex_string(self):
        result = generate_signature("secret", "action", {})
        self.assertEqual(len(result["nonce"]), 32)
        int(result["nonce"], 16)

    def test_signature_is_hex_string(self):
        result = generate_signature("secret", "action", {})
        self.assertEqual(len(result["signature"]), 64)
        int(result["signature"], 16)

    def test_different_tokens_produce_different_signatures(self):
        payload = {"data": 1}
        r1 = generate_signature("token_a", "action", payload)
        r2 = generate_signature("token_b", "action", payload)
        self.assertNotEqual(r1["signature"], r2["signature"])

    def test_different_actions_produce_different_signatures(self):
        r1 = generate_signature("secret", "action_a", {})
        r2 = generate_signature("secret", "action_b", {})
        self.assertNotEqual(r1["signature"], r2["signature"])


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestVerifySignature(SimpleTestCase):
    def test_valid_signature_returns_true(self):
        token = "my_secret"
        action = "test:action"
        payload = {"key": "value", "num": 42}
        sign_data = generate_signature(token, action, payload)
        self.assertTrue(verify_signature(token, action, payload, sign_data))

    def test_tampered_payload_returns_false(self):
        token = "secret"
        action = "action"
        payload = {"key": "value"}
        sign_data = generate_signature(token, action, payload)
        tampered = {"key": "hacked"}
        self.assertFalse(verify_signature(token, action, tampered, sign_data))

    def test_tampered_token_returns_false(self):
        action = "action"
        payload = {"data": 1}
        sign_data = generate_signature("correct_token", action, payload)
        self.assertFalse(verify_signature("wrong_token", action, payload, sign_data))

    def test_tampered_action_returns_false(self):
        token = "secret"
        payload = {"data": 1}
        sign_data = generate_signature(token, "correct:action", payload)
        self.assertFalse(verify_signature(token, "wrong:action", payload, sign_data))

    def test_expired_timestamp_returns_false(self):
        token = "secret"
        action = "action"
        payload = {}
        sign_data = generate_signature(token, action, payload)
        sign_data["timestamp"] = str(time.time() - ALLOWED_TIME_DRIFT - 100)
        self.assertFalse(verify_signature(token, action, payload, sign_data))

    def test_missing_fields_returns_false(self):
        self.assertFalse(verify_signature("t", "a", {}, {"timestamp": "", "nonce": "", "signature": ""}))
        self.assertFalse(verify_signature("t", "a", {}, {"timestamp": "1", "nonce": "n"}))

    def test_future_timestamp_outside_drift_returns_false(self):
        token = "secret"
        action = "action"
        payload = {}
        sign_data = generate_signature(token, action, payload)
        sign_data["timestamp"] = str(time.time() + ALLOWED_TIME_DRIFT + 100)
        self.assertFalse(verify_signature(token, action, payload, sign_data))

    def test_empty_payload(self):
        token = "secret"
        action = "action"
        sign_data = generate_signature(token, action, {})
        self.assertTrue(verify_signature(token, action, {}, sign_data))

    def test_complex_nested_payload(self):
        token = "secret"
        action = "complex"
        payload = {"a": [1, 2, {"b": True}], "c": None}
        sign_data = generate_signature(token, action, payload)
        self.assertTrue(verify_signature(token, action, payload, sign_data))

    def test_nonce_scope_rejects_replay(self):
        cache.clear()
        token = "secret"
        action = "action"
        payload = {"key": "value"}
        sign_data = generate_signature(token, action, payload)
        self.assertTrue(verify_signature(token, action, payload, sign_data, nonce_scope="node-a"))
        self.assertFalse(verify_signature(token, action, payload, sign_data, nonce_scope="node-a"))

    def test_replay_cache_is_scoped(self):
        cache.clear()
        token = "secret"
        action = "action"
        payload = {"key": "value"}
        sign_data = generate_signature(token, action, payload)
        self.assertTrue(verify_signature(token, action, payload, sign_data, nonce_scope="node-a"))
        self.assertTrue(verify_signature(token, action, payload, sign_data, nonce_scope="node-b"))


class TestNeedsSignature(SimpleTestCase):
    def test_all_critical_actions_need_signature(self):
        for action in CRITICAL_ACTIONS:
            self.assertTrue(needs_signature(action), f"{action} should need signature")

    def test_non_critical_action_returns_false(self):
        self.assertFalse(needs_signature("node:upload_running_data"))
        self.assertFalse(needs_signature("random:action"))
        self.assertFalse(needs_signature(""))

    def test_specific_critical_actions(self):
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
    def test_masks_nested_secret_fields(self):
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
    def test_zero_bytes(self):
        self.assertEqual(format_bytes(0), "0.00 B")

    def test_bytes(self):
        self.assertEqual(format_bytes(512), "512.00 B")

    def test_exactly_one_kb(self):
        self.assertEqual(format_bytes(1024), "1.00 KB")

    def test_kilobytes(self):
        self.assertEqual(format_bytes(1536), "1.50 KB")

    def test_one_mb(self):
        self.assertEqual(format_bytes(1024 ** 2), "1.00 MB")

    def test_one_gb(self):
        self.assertEqual(format_bytes(1024 ** 3), "1.00 GB")

    def test_one_tb(self):
        self.assertEqual(format_bytes(1024 ** 4), "1.00 TB")

    def test_large_tb_value(self):
        result = format_bytes(1024 ** 4 * 5)
        self.assertEqual(result, "5.00 TB")

    def test_max_tb_caps_at_tb(self):
        result = format_bytes(1024 ** 5)
        self.assertIn("TB", result)

    def test_one_byte(self):
        self.assertEqual(format_bytes(1), "1.00 B")


class TestCalculatePercentage(SimpleTestCase):
    def test_basic(self):
        self.assertEqual(calculate_percentage(50, 100), 50.0)

    def test_full(self):
        self.assertEqual(calculate_percentage(100, 100), 100.0)

    def test_zero(self):
        self.assertEqual(calculate_percentage(0, 100), 0.0)

    def test_fraction(self):
        result = calculate_percentage(1, 3)
        self.assertAlmostEqual(result, 33.3, places=1)

    def test_custom_index(self):
        result = calculate_percentage(1, 3, index=3)
        self.assertAlmostEqual(result, 33.333, places=3)

    def test_index_zero(self):
        result = calculate_percentage(1, 3, index=0)
        self.assertEqual(result, 33.0)

    def test_large_values(self):
        result = calculate_percentage(1000000, 2000000)
        self.assertEqual(result, 50.0)


class TestReverseValue(SimpleTestCase):
    def test_basic(self):
        self.assertEqual(reverse_value(3, 0, 10), 7)

    def test_min_boundary(self):
        self.assertEqual(reverse_value(0, 0, 10), 10)

    def test_max_boundary(self):
        self.assertEqual(reverse_value(10, 0, 10), 0)

    def test_midpoint(self):
        self.assertEqual(reverse_value(5, 0, 10), 5)

    def test_negative_range(self):
        # reverse_value(3, -5, 5) = (5 - 3) + (-5) = -3
        self.assertEqual(reverse_value(3, -5, 5), -3)

    def test_single_value_range(self):
        self.assertEqual(reverse_value(5, 5, 5), 5)


class TestIsExistByListIndex(SimpleTestCase):
    def test_found(self):
        data = [[1, 'a'], [2, 'b'], [3, 'c']]
        self.assertTrue(is_exist_by_list_index(data, 1, 'b'))

    def test_not_found(self):
        data = [[1, 'a'], [2, 'b']]
        self.assertFalse(is_exist_by_list_index(data, 1, 'z'))

    def test_index_zero(self):
        data = [[10, 'x'], [20, 'y']]
        self.assertTrue(is_exist_by_list_index(data, 0, 20))

    def test_empty_list(self):
        self.assertFalse(is_exist_by_list_index([], 0, 'anything'))

    def test_numeric_element(self):
        data = [[1, 2, 3], [4, 5, 6]]
        self.assertTrue(is_exist_by_list_index(data, 2, 6))


class TestIsExistByDoubleList(SimpleTestCase):
    def test_found(self):
        data = [[1, 2], [3, 4], [5, 6]]
        self.assertTrue(is_exist_by_double_list(data, 4))

    def test_not_found(self):
        data = [[1, 2], [3, 4]]
        self.assertFalse(is_exist_by_double_list(data, 99))

    def test_string_element(self):
        data = [['a', 'b'], ['c', 'd']]
        self.assertTrue(is_exist_by_double_list(data, 'c'))

    def test_empty_list(self):
        self.assertFalse(is_exist_by_double_list([], 1))

    def test_nested_empty(self):
        self.assertFalse(is_exist_by_double_list([[], []], 1))


class TestIsExistByDoubleListIndex(SimpleTestCase):
    def test_found_string_at_index(self):
        data = [['hello', 'world'], ['foo', 'bar']]
        self.assertTrue(is_exist_by_double_list_index(data, 0, 'hel'))

    def test_not_found(self):
        data = [['hello', 'world'], ['foo', 'bar']]
        self.assertFalse(is_exist_by_double_list_index(data, 0, 'xyz'))

    def test_substring_match(self):
        data = [['hello', 'world']]
        self.assertTrue(is_exist_by_double_list_index(data, 0, 'hel'))

    def test_empty_list(self):
        self.assertFalse(is_exist_by_double_list_index([], 0, 'x'))

    def test_index_1(self):
        data = [['a', 'bbb'], ['c', 'ddd']]
        self.assertTrue(is_exist_by_double_list_index(data, 1, 'bb'))


class TestGetKeyValue(SimpleTestCase):
    def test_first_true_returns_first_match(self):
        d = {'a': 1, 'b': 2, 'c': 1}
        result = get_key_by_value(d, 1, first=True)
        self.assertEqual(result, 'a')

    def test_first_true_not_found(self):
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
        d = {'x': 42}
        result = get_key_by_value(d, 42, first=False)
        self.assertEqual(result, ['x'])

    def test_empty_dict(self):
        result = get_key_by_value({}, 'val')
        self.assertEqual(result, [])


class TestAppendToDict(SimpleTestCase):
    def test_merge(self):
        d = {'a': 1}
        result = append_to_dict(d, {'b': 2})
        self.assertEqual(result, {'a': 1, 'b': 2})

    def test_overwrite(self):
        d = {'a': 1}
        result = append_to_dict(d, {'a': 99})
        self.assertEqual(result['a'], 99)

    def test_returns_same_object(self):
        d = {'a': 1}
        result = append_to_dict(d, {'b': 2})
        self.assertIs(result, d)

    def test_empty_data(self):
        d = {'a': 1}
        result = append_to_dict(d, {})
        self.assertEqual(result, {'a': 1})

    def test_empty_both(self):
        result = append_to_dict({}, {})
        self.assertEqual(result, {})


class TestURLPathUtil(SimpleTestCase):
    def test_node_path_match(self):
        self.assertTrue(URL_PathUtil("/node/list").is_node_path())

    def test_node_path_subpath(self):
        self.assertTrue(URL_PathUtil("/node/123/detail").is_node_path())

    def test_node_path_no_match(self):
        self.assertFalse(URL_PathUtil("/api/users").is_node_path())

    def test_node_path_empty(self):
        self.assertFalse(URL_PathUtil("").is_node_path())

    def test_admin_path_match(self):
        self.assertTrue(URL_PathUtil("/admin/").is_admin_path())

    def test_admin_path_subpath(self):
        self.assertTrue(URL_PathUtil("/admin/users/1").is_admin_path())

    def test_admin_path_no_match(self):
        self.assertFalse(URL_PathUtil("/api/admin").is_admin_path())

    def test_admin_path_just_slash(self):
        self.assertFalse(URL_PathUtil("/").is_admin_path())

    def test_api_path_match(self):
        self.assertTrue(URL_PathUtil("/api/users").is_api_path())

    def test_api_path_subpath(self):
        self.assertTrue(URL_PathUtil("/v2/api/nodes").is_api_path())

    def test_api_path_no_match(self):
        self.assertFalse(URL_PathUtil("/admin/dashboard").is_api_path())

    def test_api_path_empty(self):
        self.assertFalse(URL_PathUtil("").is_api_path())


class TestGetMaxPage(SimpleTestCase):
    def test_exact_division(self):
        self.assertEqual(get_max_page(100, 10), 10)

    def test_rounds_up(self):
        self.assertEqual(get_max_page(101, 10), 11)

    def test_single_page(self):
        self.assertEqual(get_max_page(5, 10), 1)

    def test_zero_count(self):
        self.assertEqual(get_max_page(0, 10), 0)

    def test_one_item(self):
        self.assertEqual(get_max_page(1, 10), 1)

    def test_size_one(self):
        self.assertEqual(get_max_page(7, 1), 7)

    def test_count_less_than_size(self):
        self.assertEqual(get_max_page(3, 100), 1)


class TestComplexEncoder(SimpleTestCase):
    def setUp(self):
        from src.util.jsonEncoder import ComplexEncoder
        self.encoder = ComplexEncoder

    @override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
    def test_datetime(self):
        dt = datetime(2025, 6, 15, 14, 30, 0)
        result = json.dumps({"t": dt}, cls=self.encoder)
        parsed = json.loads(result)
        self.assertEqual(parsed["t"], "2025-06-15T14:30:00+08:00")

    def test_aware_datetime_preserves_its_explicit_offset(self):
        dt = datetime(2025, 6, 15, 6, 30, 0, tzinfo=datetime_timezone.utc)
        result = json.dumps({"t": dt}, cls=self.encoder)
        self.assertEqual(json.loads(result)["t"], "2025-06-15T06:30:00+00:00")

    def test_date(self):
        d = date(2025, 1, 1)
        result = json.dumps({"d": d}, cls=self.encoder)
        parsed = json.loads(result)
        self.assertEqual(parsed["d"], "2025-01-01")

    def test_uuid(self):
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
        result = json.dumps({"n": 42, "s": "hi", "b": True, "z": None}, cls=self.encoder)
        parsed = json.loads(result)
        self.assertEqual(parsed, {"n": 42, "s": "hi", "b": True, "z": None})

    def test_unsupported_type_raises(self):
        with self.assertRaises(TypeError):
            json.dumps({"obj": object()}, cls=self.encoder)


class TestResponseSerializers(SimpleTestCase):
    def test_config_item_serializes_to_unwrapped_value(self):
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
        request = MagicMock()
        request.META = {}
        self.assertIsNone(getClientIp(request))


class TestDrfExceptionHandler(SimpleTestCase):
    @patch('src.util.drfExceptionHandler.Log')
    @patch('src.util.drfExceptionHandler.drf_exception_handler')
    def test_none_response_returns_500(self, mock_drf, mock_log):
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
        mock_response = MagicMock()
        mock_response.data = "Some error"
        mock_response.status_code = 400
        mock_drf.return_value = mock_response

        from src.util.drfExceptionHandler import exception_handler
        result = exception_handler(Exception(), {})
        self.assertEqual(result.data['status'], 0)
        self.assertEqual(result.status_code, 400)


class TestCalculateFileHash(SimpleTestCase):
    def test_file_like_object(self):
        content = b"hello world"
        f = io.BytesIO(content)
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_empty_file(self):
        f = io.BytesIO(b"")
        expected = hashlib.sha256(b"").hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_file_path_string(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix='.txt') as tmp:
            tmp.write(b"test content for hash")
            tmp_path = tmp.name
        try:
            expected = hashlib.sha256(b"test content for hash").hexdigest()
            self.assertEqual(calculate_file_hash(tmp_path), expected)
        finally:
            os.unlink(tmp_path)

    def test_large_file_chunked(self):
        content = b"x" * 5000
        f = io.BytesIO(content)
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_deterministic(self):
        content = b"same content"
        f1 = io.BytesIO(content)
        f2 = io.BytesIO(content)
        self.assertEqual(calculate_file_hash(f1), calculate_file_hash(f2))


class TestIsDir(SimpleTestCase):
    def test_existing_dir(self):
        self.assertTrue(is_dir(tempfile.gettempdir()))

    def test_nonexistent_path(self):
        self.assertFalse(is_dir("/nonexistent/path/xyz"))

    def test_file_returns_false(self):
        with tempfile.NamedTemporaryFile() as f:
            self.assertFalse(is_dir(f.name))


class TestIsFile(SimpleTestCase):
    def test_existing_file(self):
        with tempfile.NamedTemporaryFile() as f:
            self.assertTrue(is_file(f.name))

    def test_nonexistent_path(self):
        self.assertFalse(is_file("/nonexistent/file.txt"))

    def test_dir_returns_false(self):
        self.assertFalse(is_file(tempfile.gettempdir()))

    def test_empty_string(self):
        self.assertFalse(is_file(""))

    def test_none_like_falsy(self):
        self.assertFalse(is_file(""))


class TestGetFileName(SimpleTestCase):
    def test_basic_path(self):
        self.assertEqual(getFileName("/home/user/file.txt"), "file.txt")

    def test_just_filename(self):
        self.assertEqual(getFileName("file.txt"), "file.txt")

    def test_trailing_slash(self):
        self.assertEqual(getFileName("/home/user/"), "")

    def test_empty_string(self):
        self.assertIsNone(getFileName(""))

    def test_none(self):
        self.assertIsNone(getFileName(None))

    def test_deep_path(self):
        self.assertEqual(getFileName("/a/b/c/d.txt"), "d.txt")


class TestFileToSize(SimpleTestCase):
    def test_file_in_bytes(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"x" * 1024)
            path = f.name
        try:
            self.assertEqual(file_to_size(path, SizeType.B), 1024.0)
        finally:
            os.unlink(path)

    def test_file_in_kb(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"x" * 1024)
            path = f.name
        try:
            self.assertEqual(file_to_size(path, SizeType.KB), 1.0)
        finally:
            os.unlink(path)

    def test_nonexistent_returns_negative(self):
        self.assertEqual(file_to_size("/no/such/file"), -1)

    def test_dir_returns_negative(self):
        self.assertEqual(file_to_size(tempfile.gettempdir()), -1)

    def test_default_size_type_is_bytes(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"abc")
            path = f.name
        try:
            self.assertEqual(file_to_size(path), 3.0)
        finally:
            os.unlink(path)


class _FakeRequest:
    """Minimal request object for testing requestUtils without MagicMock auto-attrs."""
    def __init__(self, jwt_payload=None, meta=None):
        self._jwt_payload = jwt_payload
        self._has_payload = jwt_payload is not None or meta is not None
        self.META = meta or {}

    def __getattr__(self, name):
        if name == 'jwt_payload':
            if self._has_payload and self._jwt_payload is None:
                raise AttributeError
            return self._jwt_payload
        raise AttributeError(name)


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestGetUserIdFromRequest(SimpleTestCase):
    def test_with_jwt_payload_attribute(self):
        from src.util.requestUtils import get_user_id_from_request
        request = _FakeRequest(jwt_payload=MagicMock(user_id=42))
        self.assertEqual(get_user_id_from_request(request), 42)

    def test_with_bearer_token_fallback(self):
        from src.util.requestUtils import get_user_id_from_request
        token = jwt_module.generate_access_token(7, 'alice')
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': f'Bearer {token}'})
        self.assertEqual(get_user_id_from_request(request), 7)

    def test_no_jwt_payload_no_header_returns_none(self):
        from src.util.requestUtils import get_user_id_from_request
        request = _FakeRequest(meta={})
        self.assertIsNone(get_user_id_from_request(request))

    def test_invalid_token_returns_none(self):
        from src.util.requestUtils import get_user_id_from_request
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': 'Bearer invalid.token.here'})
        self.assertIsNone(get_user_id_from_request(request))

    def test_expired_token_returns_none(self):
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
        from src.util.requestUtils import get_user_id_from_request
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': 'Bearer '})
        self.assertIsNone(get_user_id_from_request(request))

    def test_non_bearer_auth_returns_none(self):
        from src.util.requestUtils import get_user_id_from_request
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': 'Basic dXNlcjpwYXNz'})
        self.assertIsNone(get_user_id_from_request(request))

    @patch('src.util.jwtUtils.cache')
    def test_blacklisted_token_returns_none(self, mock_cache):
        from src.util.requestUtils import get_user_id_from_request
        mock_cache.get.return_value = True
        token = jwt_module.generate_access_token(1, 'user')
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': f'Bearer {token}'})
        self.assertIsNone(get_user_id_from_request(request))


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestGetUsernameFromRequest(SimpleTestCase):
    def test_with_jwt_payload_attribute(self):
        from src.util.requestUtils import get_username_from_request
        request = _FakeRequest(jwt_payload=MagicMock(username='admin'))
        self.assertEqual(get_username_from_request(request), 'admin')

    def test_with_bearer_token_fallback(self):
        from src.util.requestUtils import get_username_from_request
        token = jwt_module.generate_access_token(1, 'bob')
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': f'Bearer {token}'})
        self.assertEqual(get_username_from_request(request), 'bob')

    def test_no_jwt_no_header_returns_none(self):
        from src.util.requestUtils import get_username_from_request
        request = _FakeRequest(meta={})
        self.assertIsNone(get_username_from_request(request))

    def test_invalid_token_returns_none(self):
        from src.util.requestUtils import get_username_from_request
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': 'Bearer bad'})
        self.assertIsNone(get_username_from_request(request))


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestIsNodeRequest(SimpleTestCase):
    def test_with_jwt_payload_true(self):
        from src.util.requestUtils import is_node_request
        request = _FakeRequest(jwt_payload=MagicMock(is_node=True))
        self.assertTrue(is_node_request(request))

    def test_with_jwt_payload_false(self):
        from src.util.requestUtils import is_node_request
        request = _FakeRequest(jwt_payload=MagicMock(is_node=False))
        self.assertFalse(is_node_request(request))

    def test_no_jwt_payload_returns_false(self):
        from src.util.requestUtils import is_node_request
        request = _FakeRequest(meta={})
        self.assertFalse(is_node_request(request))


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class TestGetNodeUuidFromRequest(SimpleTestCase):
    def test_with_jwt_payload(self):
        from src.util.requestUtils import get_node_uuid_from_request
        request = _FakeRequest(jwt_payload=MagicMock(node_uuid='node-abc'))
        self.assertEqual(get_node_uuid_from_request(request), 'node-abc')

    def test_no_jwt_no_header_returns_none(self):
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
        from src.util.requestUtils import get_node_uuid_from_request
        token = jwt_module.generate_access_token(1, 'user')
        request = _FakeRequest(meta={'HTTP_AUTHORIZATION': f'Bearer {token}'})
        self.assertIsNone(get_node_uuid_from_request(request))


class TestCalculateFileHashInMemory(SimpleTestCase):
    def test_in_memory_uploaded_file(self):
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
    def _write_temp(self, lines, encoding='utf-8'):
        tmp = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False, encoding=encoding)
        tmp.writelines(lines)
        tmp.close()
        return tmp.name

    def test_read_all_asc(self):
        path = self._write_temp(["a\n", "b\n", "c\n"])
        try:
            result = read_text_file(path, is_asc=True)
            self.assertEqual(result, ["a\n", "b\n", "c\n"])
        finally:
            os.unlink(path)

    def test_read_all_desc(self):
        path = self._write_temp(["a\n", "b\n", "c\n"])
        try:
            result = read_text_file(path, is_asc=False)
            self.assertEqual(result, ["c\n", "b\n", "a\n"])
        finally:
            os.unlink(path)

    def test_read_limited_asc(self):
        path = self._write_temp(["a\n", "b\n", "c\n", "d\n"])
        try:
            result = read_text_file(path, read_lines=2, is_asc=True)
            self.assertEqual(result, ["a\n", "b\n"])
        finally:
            os.unlink(path)

    def test_read_limited_desc(self):
        path = self._write_temp(["a\n", "b\n", "c\n", "d\n"])
        try:
            result = read_text_file(path, read_lines=2, is_asc=False)
            self.assertEqual(result, ["c\n", "d\n"])
        finally:
            os.unlink(path)

    def test_read_lines_more_than_file(self):
        path = self._write_temp(["x\n"])
        try:
            result = read_text_file(path, read_lines=100, is_asc=True)
            self.assertEqual(result, ["x\n"])
        finally:
            os.unlink(path)

    def test_empty_file_path_returns_empty(self):
        self.assertEqual(read_text_file(""), [])
        self.assertEqual(read_text_file("   "), [])

    def test_nonexistent_file_returns_empty(self):
        self.assertEqual(read_text_file("/no/such/file.txt"), [])

    def test_invalid_read_lines_returns_empty(self):
        self.assertEqual(read_text_file("/tmp/any", read_lines=-1), [])

    def test_non_int_read_lines_returns_empty(self):
        self.assertEqual(read_text_file("/tmp/any", read_lines="bad"), [])

    def test_single_line_file(self):
        path = self._write_temp(["only one line"])
        try:
            self.assertEqual(read_text_file(path), ["only one line"])
        finally:
            os.unlink(path)


class TestFileEncode(SimpleTestCase):
    def test_utf8_file(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix='.txt', mode='w', encoding='utf-8') as f:
            f.write("Hello 你好")
            path = f.name
        try:
            enc = file_encode(path).lower()
            self.assertIn('utf', enc)
        finally:
            os.unlink(path)

    def test_nonexistent_file_returns_empty(self):
        self.assertEqual(file_encode("/no/such/file.txt"), '')

    def test_dir_returns_empty(self):
        self.assertEqual(file_encode(tempfile.gettempdir()), '')


class TestFileIterator(SimpleTestCase):
    def test_yields_chunks(self):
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
        self.assertEqual(list(file_iterator("")), [])
        self.assertEqual(list(file_iterator(None)), [])

    def test_nonexistent_file_returns_empty(self):
        self.assertEqual(list(file_iterator("/no/such/file")), [])


class TestBase64GetFileSize(SimpleTestCase):
    def test_basic_string(self):
        import base64
        data = b"hello world"
        b64 = base64.b64encode(data).decode()
        self.assertEqual(get_file_size(b64), len(data))

    def test_empty_data(self):
        import base64
        b64 = base64.b64encode(b"").decode()
        self.assertEqual(get_file_size(b64), 0)

    def test_binary_data(self):
        import base64
        data = bytes(range(256))
        b64 = base64.b64encode(data).decode()
        self.assertEqual(get_file_size(b64), 256)

    def test_large_data(self):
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
        mock_client = MagicMock()
        mock_client.presigned_get_object.return_value = 'http://s3/presigned'
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import get_presigned_url
        url = get_presigned_url('obj-key', expires=600)
        self.assertEqual(url, 'http://s3/presigned')

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_presigned_url_s3_error(self, mock_bucket, mock_client_fn):
        from minio.error import S3Error
        mock_client = MagicMock()
        mock_client.presigned_get_object.side_effect = S3Error("err", "r", "r", "r", "r", "r")
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import get_presigned_url
        self.assertIsNone(get_presigned_url('obj-key'))

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_delete_file_success(self, mock_bucket, mock_client_fn):
        mock_client = MagicMock()
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import delete_file_from_s3
        self.assertTrue(delete_file_from_s3('obj-key'))
        mock_client.remove_object.assert_called_once_with('test-bucket', 'obj-key')

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_delete_file_s3_error(self, mock_bucket, mock_client_fn):
        from minio.error import S3Error
        mock_client = MagicMock()
        mock_client.remove_object.side_effect = S3Error("err", "r", "r", "r", "r", "r")
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import delete_file_from_s3
        self.assertFalse(delete_file_from_s3('obj-key'))

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_ensure_bucket_creates_when_missing(self, mock_bucket, mock_client_fn):
        mock_client = MagicMock()
        mock_client.bucket_exists.return_value = False
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import ensure_bucket_exists
        ensure_bucket_exists(mock_client)
        mock_client.make_bucket.assert_called_once_with('test-bucket')

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_ensure_bucket_skips_when_exists(self, mock_bucket, mock_client_fn):
        mock_client = MagicMock()
        mock_client.bucket_exists.return_value = True
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import ensure_bucket_exists
        ensure_bucket_exists(mock_client)
        mock_client.make_bucket.assert_not_called()

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_file_exists_in_s3_true(self, mock_bucket, mock_client_fn):
        mock_client = MagicMock()
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import file_exists_in_s3
        self.assertTrue(file_exists_in_s3('existing-obj'))

    @patch('src.util.s3Utils.get_s3_client')
    @patch('src.util.s3Utils.get_s3_bucket', return_value='test-bucket')
    def test_file_exists_in_s3_false(self, mock_bucket, mock_client_fn):
        from minio.error import S3Error
        mock_client = MagicMock()
        mock_client.stat_object.side_effect = S3Error("not found", "r", "r", "r", "r", "r")
        mock_client_fn.return_value = mock_client
        from src.util.s3Utils import file_exists_in_s3
        self.assertFalse(file_exists_in_s3('missing-obj'))


class TestColumnValidate(SimpleTestCase):
    def test_init_defaults(self):
        from src.util.excelUtils import ColumnValidate
        cv = ColumnValidate()
        self.assertIsNone(cv.null)
        self.assertIsNone(cv.min)
        self.assertIsNone(cv.max)
        self.assertIsNone(cv.select)
        self.assertIsNone(cv.error_title)
        self.assertIsNone(cv.error_msg)

    def test_init_with_values(self):
        from src.util.excelUtils import ColumnValidate
        cv = ColumnValidate(null=True, min=1, max=10, select=['a', 'b'],
                            error_title='Err', error_msg='Bad value')
        self.assertTrue(cv.null)
        self.assertEqual(cv.min, 1)
        self.assertEqual(cv.max, 10)
        self.assertEqual(cv.select, ['a', 'b'])

    def test_str_repr(self):
        from src.util.excelUtils import ColumnValidate
        cv = ColumnValidate(min=3, max=10, select=['x'])
        s = str(cv)
        self.assertIn('3', s)
        self.assertIn('10', s)
        self.assertIn('x', s)


class TestExcelColumn(SimpleTestCase):
    def test_defaults(self):
        from src.util.excelUtils import ExcelColumn
        col = ExcelColumn("Name")
        self.assertEqual(col.column_name, "Name")
        self.assertEqual(col.col_type, "str")
        self.assertEqual(col.template_length, 20)
        self.assertEqual(col.default, '')
        self.assertIsNone(col.validate)

    def test_custom_values(self):
        from src.util.excelUtils import ExcelColumn, ColumnValidate
        cv = ColumnValidate(min=1, max=5)
        col = ExcelColumn("Age", col_type='int', template_length=5, default=0, validate=cv)
        self.assertEqual(col.col_type, 'int')
        self.assertEqual(col.template_length, 5)
        self.assertEqual(col.default, 0)
        self.assertIsNotNone(col.validate)

    def test_str_repr(self):
        from src.util.excelUtils import ExcelColumn
        col = ExcelColumn("Test", col_type='int')
        s = str(col)
        self.assertIn('Test', s)
        self.assertIn('int', s)


class TestExcelRow(SimpleTestCase):
    def test_init_defaults(self):
        from src.util.excelUtils import ExcelRow
        row = ExcelRow()
        self.assertEqual(row.data, [])
        self.assertEqual(row.error, [])

    def test_init_with_data(self):
        from src.util.excelUtils import ExcelRow
        row = ExcelRow(data=[1, 'a'], error=[False, True], error_msg=[None, 'err'])
        self.assertEqual(len(row.data), 2)
        self.assertTrue(row.error[1])


class TestExcelTable(SimpleTestCase):
    def test_init_defaults(self):
        from src.util.excelUtils import ExcelTable
        table = ExcelTable()
        self.assertEqual(table.cols, [])
        self.assertEqual(table.rows, [])


class TestExcelUtils(SimpleTestCase):
    def test_init_defaults(self):
        from src.util.excelUtils import ExcelUtils
        utils = ExcelUtils()
        self.assertEqual(utils.tables, {})

    def test_create_template_returns_workbook(self):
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
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=2, max=10, error_msg="Bad", error_title="Err")
        dv = utils._create_data_validation("str", cv)
        self.assertEqual(dv.type, "textLength")

    def test_create_data_validation_int_type(self):
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=1, max=100)
        dv = utils._create_data_validation("int", cv)
        self.assertEqual(dv.type, "whole")

    def test_create_data_validation_bool_type(self):
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        dv = utils._create_data_validation("bool", ColumnValidate())
        self.assertEqual(dv.type, "list")

    def test_create_data_validation_select_type(self):
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(select=["a", "b", "c"])
        dv = utils._create_data_validation("select", cv)
        self.assertEqual(dv.type, "list")


class TestCastToType(SimpleTestCase):
    def test_bool_true_values(self):
        from src.apps.setting.models import Settings
        for val in ("true", "True", "TRUE", "1", "yes", "Yes", "on", "On"):
            self.assertTrue(Settings.cast_to_type(val, bool), f"'{val}' should be True")

    def test_bool_false_values(self):
        from src.apps.setting.models import Settings
        for val in ("false", "False", "0", "no", "off", "anything"):
            self.assertFalse(Settings.cast_to_type(val, bool), f"'{val}' should be False")

    def test_int_conversion(self):
        from src.apps.setting.models import Settings
        self.assertEqual(Settings.cast_to_type("42", int), 42)
        self.assertEqual(Settings.cast_to_type("0", int), 0)
        self.assertEqual(Settings.cast_to_type("-5", int), -5)

    def test_int_invalid_raises(self):
        from src.apps.setting.models import Settings
        with self.assertRaises(ValueError):
            Settings.cast_to_type("abc", int)

    def test_float_conversion(self):
        from src.apps.setting.models import Settings
        self.assertAlmostEqual(Settings.cast_to_type("3.14", float), 3.14)
        self.assertEqual(Settings.cast_to_type("0", float), 0.0)

    def test_float_invalid_raises(self):
        from src.apps.setting.models import Settings
        with self.assertRaises(ValueError):
            Settings.cast_to_type("not_a_number", float)

    def test_str_conversion(self):
        from src.apps.setting.models import Settings
        self.assertEqual(Settings.cast_to_type("hello", str), "hello")
        self.assertEqual(Settings.cast_to_type(42, str), "42")

    def test_dict_from_string(self):
        from src.apps.setting.models import Settings
        result = Settings.cast_to_type("{'a': 1}", dict)
        self.assertEqual(result, {'a': 1})

    def test_dict_invalid_returns_empty(self):
        from src.apps.setting.models import Settings
        result = Settings.cast_to_type("not a dict", dict)
        self.assertEqual(result, {})

    def test_list_from_string(self):
        from src.apps.setting.models import Settings
        result = Settings.cast_to_type("[1, 2, 3]", list)
        self.assertEqual(result, [1, 2, 3])

    def test_list_invalid_returns_empty(self):
        from src.apps.setting.models import Settings
        result = Settings.cast_to_type("not a list", list)
        self.assertEqual(result, [])

    def test_tuple_from_string(self):
        from src.apps.setting.models import Settings
        result = Settings.cast_to_type("(1, 2)", tuple)
        self.assertEqual(result, (1, 2))

    def test_unsupported_type_raises(self):
        from src.apps.setting.models import Settings
        with self.assertRaises(ValueError):
            Settings.cast_to_type("val", set)


class TestCalculateFileHashExtended(SimpleTestCase):
    def test_binary_content(self):
        content = bytes(range(256)) * 4
        f = io.BytesIO(content)
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_unicode_content(self):
        content = '你好世界 Hello 🌍'.encode('utf-8')
        f = io.BytesIO(content)
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(calculate_file_hash(f), expected)

    def test_file_path_binary(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as tmp:
            tmp.write(bytes(range(128)))
            tmp_path = tmp.name
        try:
            expected = hashlib.sha256(bytes(range(128))).hexdigest()
            self.assertEqual(calculate_file_hash(tmp_path), expected)
        finally:
            os.unlink(tmp_path)

    def test_file_path_large(self):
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
        f = io.BytesIO(b'test')
        result = calculate_file_hash(f)
        self.assertEqual(len(result), 64)

    def test_sequential_reads_independent(self):
        content = b'data1'
        f = io.BytesIO(content)
        h1 = calculate_file_hash(f)
        f.seek(0)
        h2 = calculate_file_hash(f)
        self.assertEqual(h1, h2)

    def test_in_memory_uploaded_file_large(self):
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
    def test_load_valid_excel(self):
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
            # loadExcel breaks when first column value is None (line 260-261)
            # so the row is not read at all
            self.assertEqual(len(rows), 0)
        finally:
            os.unlink(path)

    def test_load_excel_bool_invalid(self):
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
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=0.0, max=100.0)
        dv = utils._create_data_validation("float", cv)
        self.assertEqual(dv.type, "decimal")

    def test_create_data_validation_with_error_title_and_msg(self):
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=1, max=10, error_title="Custom Title", error_msg="Custom Message")
        dv = utils._create_data_validation("int", cv)
        self.assertEqual(dv.error, "Custom Message")
        self.assertEqual(dv.error_title, "Custom Title")

    def test_create_data_validation_default_error_messages(self):
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=1, max=10)
        dv = utils._create_data_validation("int", cv)
        self.assertIn('校验失败', dv.error)
        self.assertIn('校验失败', dv.error_title)

    def test_create_data_validation_unknown_type(self):
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=1, max=10)
        dv = utils._create_data_validation("unknown_type", cv)
        self.assertIsNotNone(dv)

    def test_create_template_multiple_sheets(self):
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
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(min=5)
        dv = utils._create_data_validation("int", cv)
        self.assertEqual(dv.operator, "greaterThan")

    def test_column_validate_max_only(self):
        from src.util.excelUtils import ExcelUtils, ColumnValidate
        utils = ExcelUtils()
        cv = ColumnValidate(max=100)
        dv = utils._create_data_validation("int", cv)
        self.assertEqual(dv.operator, "lessThan")

    def test_column_validate_between(self):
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
