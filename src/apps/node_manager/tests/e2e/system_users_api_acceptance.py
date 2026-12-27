"""系统用户管理真实 API 验收脚本：直连真实 HTTP 服务验证鉴权、参数校验、幂等、并发与权限边界。"""

import concurrent.futures
import json
import os
import time
import uuid
from urllib.parse import urlsplit

import requests

BASE = os.environ['SM_E2E_BASE_URL'].rstrip('/')
NODE = os.environ['SM_E2E_NODE_UUID']
assert urlsplit(BASE).hostname in {'127.0.0.1', 'localhost'}


def login(name):
    """以指定账户登录并返回携带 JWT 的会话。"""
    session = requests.Session()
    response = session.post(BASE + '/api/auth/login', json={'username': name, 'password': os.environ['SM_E2E_PASSWORD']}, timeout=15)
    assert response.status_code == 200, (response.status_code, response.text[:500])
    session.headers['Authorization'] = 'Bearer ' + response.json()['data']['access']
    return session


def request(session, method, path, body=None, expected=200):
    """发起真实 HTTP 请求并断言状态码，返回响应 data。"""
    response = session.request(method, BASE + path, json=body, timeout=20)
    assert response.status_code == expected, (method, path, response.status_code, response.text[:1000])
    return response.json().get('data')


def wait(session, operation):
    """轮询操作详情直到进入终态；超时抛 AssertionError。"""
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        value = request(session, 'GET', f'/api/nodes/{NODE}/system-users/operations/{operation}')
        if value['status'] in {'succeeded', 'failed', 'timeout'}:
            return value
        time.sleep(0.2)
    raise AssertionError(('operation did not complete', operation, value))


admin = login(os.environ['SM_E2E_ADMIN'])
user = login(os.environ['SM_E2E_USER'])
root = f'/api/nodes/{NODE}/system-users'
prefix = uuid.uuid4().hex[:8]
name = 'e2e_sys_' + prefix
created = False


def query(**filters):
    """提交一次系统用户查询操作并等待成功，返回查询结果。"""
    operation = request(admin, 'POST', root, {'idempotency_key': 'query-' + uuid.uuid4().hex, **filters}, 202)
    result = wait(admin, operation['operation_id'])
    assert result['status'] == 'succeeded', result
    return result['result']


try:
    for body in ({}, {'idempotency_key': 'bad-' + prefix, 'source': 'unknown'},
                 {'idempotency_key': 'bad-' + prefix, 'page': 'abc'},
                 {'idempotency_key': 'bad-' + prefix, 'pageSize': 501},
                 {'idempotency_key': 'bad-' + prefix, 'extra': True}):
        request(admin, 'POST', root, body, 400)
    request(user, 'POST', root, {'idempotency_key': 'denied-' + prefix}, 403)
    response = requests.post(BASE + root, json={'idempotency_key': 'anon-' + prefix}, timeout=10)
    assert response.status_code in {401, 403}, response.status_code
    request(admin, 'POST', f'/api/nodes/{uuid.uuid4()}/system-users', {'idempotency_key': 'missing-' + prefix}, 404)
    print('PASS real HTTP validation, missing resource, anonymous and ordinary-user denial', flush=True)

    payload = {'node_uuid': NODE, 'username': name, 'shell': '/usr/sbin/nologin',
               'tags': ['custom:acceptance'], 'create_home': True, 'note': 'live acceptance', 'idempotency_key': 'create-' + prefix}

    def concurrent_create(_):
        """并发重放同一幂等键的创建请求，返回操作 ID。"""
        return request(admin, 'POST', root + '/operations', payload, 202)['operation_id']

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        operations = list(executor.map(concurrent_create, range(4)))
    assert len(set(operations)) == 1, operations
    operation = wait(admin, operations[0])
    assert operation['status'] == 'succeeded', operation
    created = True
    request(admin, 'POST', root + '/operations', {**payload, 'username': name + 'x'}, 409)
    rows = query(source='managed', tags=['custom:acceptance'], pageSize=1)
    assert rows['total'] >= 1 and len(rows['users']) == 1, rows
    names = [row['username'] for row in query(source='managed', tags=['custom:acceptance'])['users']]
    assert names.count(name) == 1, names
    assert query(source='managed', tags=['custom:does-not-exist'])['users'] == []
    request(user, 'GET', root + '/operations/' + operations[0], expected=403)
    print('PASS concurrent create, same-operation replay, payload conflict, pagination, tag filtering and empty list', flush=True)

    for locked in (True, False):
        op = request(admin, 'PATCH', root + '/operations', {'node_uuid': NODE, 'username': name,
            'locked': locked, 'note': 'updated', 'idempotency_key': 'edit-' + uuid.uuid4().hex}, 202)
        result = wait(admin, op['operation_id'])
        assert result['status'] == 'succeeded', result
        row = next(row for row in query(source='managed')['users'] if row['username'] == name)
        assert row['locked'] is locked and row['note'] == 'updated', row
    bad = request(admin, 'PATCH', root + '/operations', {'node_uuid': NODE, 'username': name,
        'extra_groups': ['sudo'], 'idempotency_key': 'forbidden-' + prefix}, 202)
    assert wait(admin, bad['operation_id'])['status'] == 'failed'
    print('PASS real account update, lock/unlock, persisted note and privileged-group rejection', flush=True)

    deletion = {'node_uuid': NODE, 'username': name, 'remove_home': True, 'idempotency_key': 'delete-' + prefix}
    first = request(admin, 'DELETE', root + '/operations', deletion, 202)
    second = request(admin, 'DELETE', root + '/operations', deletion, 202)
    assert first['operation_id'] == second['operation_id']
    assert wait(admin, first['operation_id'])['status'] == 'succeeded'
    assert name not in [row['username'] for row in query(source='managed')['users']]
    created = False
    print('PASS real delete/home cleanup, idempotent replay and final account absence', flush=True)
    print('SYSTEM-USERS-LIVE-API-PASSED', flush=True)
finally:
    if created:
        result = request(admin, 'DELETE', root + '/operations', {'node_uuid': NODE, 'username': name,
            'remove_home': True, 'idempotency_key': 'final-delete-' + prefix}, 202)
        assert wait(admin, result['operation_id'])['status'] == 'succeeded'
