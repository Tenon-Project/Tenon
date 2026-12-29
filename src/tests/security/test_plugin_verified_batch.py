"""插件验证批量写入（write_verified_many）安全测试：scope 前缀、摘要校验、配额、重放与并发 CAS 语义。"""
from contextvars import ContextVar
from hashlib import sha256
from threading import Lock
from types import SimpleNamespace

import pytest

from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.plugin_sdk.errors import PluginValidationError


def _entry(data):
    """构造 CAS 条目（key、数据、sha256 摘要）。"""
    digest = sha256(data).hexdigest()
    return (f'cas/{digest[:2]}/{digest}', data, digest)


def test_verified_batch_checks_scope_digest_permissions_and_replay():
    """验证批量写入校验 scope 前缀、摘要一致、写权限、大小限制与重放幂等；已有损坏对象不发放回执。"""
    objects = {}
    permissions = {'plugin.storage.read'}
    validation = []
    lock = Lock()
    invocation = ContextVar('invocation', default=None)
    token = invocation.set('bound-host-context')

    def write(owner, key, data, **kwargs):
        """假写入：校验属主与绑定上下文后加锁写入内存字典。"""
        assert owner == 'example' and invocation.get() == 'bound-host-context'
        with lock:
            assert key not in objects
            objects[key] = data

    def validate(*, content_type, max_size_bytes):
        """假写约束校验：记录最大尺寸并拒绝超单对象配额。"""
        assert content_type == 'application/octet-stream'
        validation.append(max_size_bytes)
        if max_size_bytes > 4096:
            raise PermissionError('single-object quota')

    port = SimpleNamespace(
        _validate_write_constraints=validate,
        head_object=lambda _, key: SimpleNamespace(size_bytes=len(objects[key])) if key in objects else None,
        write_object=write,
        sha256_object=lambda _, key: sha256(objects[key]).hexdigest(),
    )
    plugin = SimpleNamespace(plugin_id='example', context=SimpleNamespace(has_permission=permissions.__contains__))
    adapter = SimpleNamespace(_plugin=plugin, _object_storage_port=lambda: port)

    def batch(*entries):
        """经被测 adapter 调用网关批量写入入口。"""
        return PluginCapabilityGateway._object_storage_write_verified_many(adapter, entries)

    entry = _entry(b'abc')
    try:
        with pytest.raises(PermissionError):
            batch(entry)
        permissions.add('plugin.storage.write')
        with pytest.raises(PermissionError):
            batch(entry, ('plugin/other/' + entry[0], *entry[1:]))
        with pytest.raises(PluginValidationError):
            batch(entry, ('b', b'bad', entry[2]))
        with pytest.raises(PluginValidationError):
            batch(entry, ('guarded/logs/job', *entry[1:]))
        with pytest.raises(PluginValidationError):
            batch(entry, (entry[0], b'bad', sha256(b'bad').hexdigest()))
        with pytest.raises(PluginValidationError):
            batch(*([entry] * 65))
        large = bytes(8 * 1024 * 1024)
        with pytest.raises(PluginValidationError):
            batch(entry, _entry(large))
        with pytest.raises(PermissionError, match='single-object quota'):
            batch(entry, _entry(bytes(4097)))
        assert not objects
        assert batch(entry, entry) == 2
        assert batch(entry) == 1
        assert list(objects.values()) == [b'abc']
        # Existing corrupt bytes, even of the same size, must never get a receipt.
        objects['plugin/example/' + entry[0]] = b'bad'
        with pytest.raises(PluginValidationError, match='已有文件对象内容不匹配'):
            batch(entry)
        assert list(objects.values()) == [b'bad']
        assert validation
    finally:
        invocation.reset(token)


def test_verified_batch_stops_on_partial_failure_and_can_replay_successful_objects():
    """批量写入部分失败即中止且保留已写对象，故障修复后重放补齐剩余写入。"""
    objects = {}
    entries = tuple(_entry(bytes([i])) for i in range(12))
    fail_key = 'plugin/example/' + entries[3][0]
    should_fail = True
    lock = Lock()

    def write(owner, key, data, **kwargs):
        """可配置失败的假写入：指定 key 抛上游错误。"""
        with lock:
            if should_fail and key == fail_key:
                raise RuntimeError('upstream failure')
            assert key not in objects
            objects[key] = data

    port = SimpleNamespace(_validate_write_constraints=lambda **_: None,
        head_object=lambda _, key: SimpleNamespace(size_bytes=len(objects[key])) if key in objects else None,
        write_object=write,
        sha256_object=lambda _, key: sha256(objects[key]).hexdigest())
    plugin = SimpleNamespace(plugin_id='example', context=SimpleNamespace(has_permission=lambda _:True))
    adapter = SimpleNamespace(_plugin=plugin, _object_storage_port=lambda:port)
    with pytest.raises(RuntimeError, match='upstream failure'):
        PluginCapabilityGateway._object_storage_write_verified_many(adapter, entries)
    assert objects and fail_key not in objects
    should_fail = False
    assert PluginCapabilityGateway._object_storage_write_verified_many(adapter, entries) == len(entries)
    assert objects == {'plugin/example/' + key: data for key,data,_ in entries}


def test_two_concurrent_verified_batches_can_only_store_identical_cas_content():
    """两个并发批次写同一 key 只能存下相同 CAS 内容，不同内容被拒绝。"""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    objects={}; barrier=Barrier(2); lock=Lock(); entry=_entry(b'identical')
    key='plugin/example/'+entry[0]
    def head(owner,k):
        """假 HEAD：阻塞至两线程都到达后恒返回对象不存在。"""
        assert k==key
        barrier.wait(timeout=5)
        return None
    def write(owner,k,data,**kwargs):
        """假写入：加锁断言两线程写入内容逐字节一致。"""
        with lock:
            assert objects.setdefault(k,data)==data
    port=SimpleNamespace(_validate_write_constraints=lambda **_:None,head_object=head,write_object=write,
        sha256_object=lambda _,k:sha256(objects[k]).hexdigest())
    plugin=SimpleNamespace(plugin_id='example',context=SimpleNamespace(has_permission=lambda _:True))
    adapter=SimpleNamespace(_plugin=plugin,_object_storage_port=lambda:port)
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies=list(pool.map(lambda _:PluginCapabilityGateway._object_storage_write_verified_many(adapter,(entry,)),range(2)))
    assert replies==[1,1] and objects=={key:b'identical'}
    with pytest.raises(PluginValidationError):
        PluginCapabilityGateway._object_storage_write_verified_many(adapter,((entry[0],b'other',sha256(b'other').hexdigest()),))
    assert objects=={key:b'identical'}
