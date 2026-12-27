"""仅宿主可用的受权受保护制品读取与加密签名分发。"""
from __future__ import annotations
import base64
import hashlib
import json
import re
import time
from collections.abc import Mapping
from .guarded_artifact_input_envelope import (valid_owner,BINDING_FIELDS,CHUNK_BYTES,binding,transfer_id,request_id,seal_input)

REQUEST_PHASES=frozenset({'stage_input_begin','stage_input_chunk','stage_input_finish'})
_PROOF_FIELDS=frozenset({'transfer_id','next_offset','ready','size_bytes','sha256'})
_CORE_FIELDS=frozenset({'job_id','project_id','exec_handle_id','node_uuid','artifact_id','path','offset','next_offset','size_bytes','sha256','chunk_sha256','body_b64','eof'})


def normalize_guarded_input_spec(value,action_name,direction,needs_signature,permissions):
    """校验并归一化受保护输入传输声明规格。

    Args:
        value: 待校验的声明字典（可为 None）。
        action_name: 当前动作名称。
        direction: 传输方向。
        needs_signature: 是否要求签名。
        permissions: 已声明权限集合。

    Returns:
        合法时返回声明字典副本，value 为 None 时返回 None。

    Raises:
        PermissionError: 声明字段、阶段、方向、权限或名称非法时抛出。
    """
    if value is None:return None
    fields={'phase','source_plugin','descriptor_api','chunk_api'}
    if (type(value) is not dict or set(value)!=fields or value['phase'] not in ('begin','chunk','finish')
            or action_name!='stage_input_'+value['phase'] or direction!='panel_to_node' or needs_signature is not True
            or 'node.action.guarded_input' not in set(permissions or ()) or not valid_owner(value['source_plugin'])
            or any(type(value[k]) is not str or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,127}',value[k]) for k in ('descriptor_api','chunk_api'))):
        raise PermissionError('invalid declared guarded input transport')
    return dict(value)


def checked_request(owner,node,action,payload,action_info):
    """校验签名受保护输入请求的阶段、绑定字段与偏移一致性。

    Args:
        owner: 插件标识。
        node: 节点标识。
        action: 当前动作名称。
        payload: 请求载荷。
        action_info: 动作声明信息。

    Returns:
        (公共绑定字段字典, 阶段名) 二元组。

    Raises:
        PermissionError: 请求非法、身份不匹配或偏移不合法时抛出。
    """
    phase=action.removeprefix('stage_input_')
    extra={'offset'} if phase=='chunk' else set()
    if not valid_owner(owner) or action not in REQUEST_PHASES or not action_info.get('needs_signature') or not isinstance(action_info.get('guarded_input'),Mapping) or action_info['guarded_input'].get('phase')!=phase or set(payload)!=BINDING_FIELDS|{'request_id'}|extra:
        raise PermissionError('invalid signed guarded input request')
    common={key:payload[key] for key in BINDING_FIELDS}
    binding(owner,common)
    if common['node_uuid']!=str(node) or payload['request_id']!=request_id(owner,common,phase,payload.get('offset')):
        raise PermissionError('guarded input request identity mismatch')
    if phase=='chunk' and (payload['offset']%CHUNK_BYTES or payload['offset']>=common['size_bytes']):
        raise PermissionError('guarded input request offset mismatch')
    return common,phase


def proof(owner,common,phase,rpc):
    """校验节点 RPC 回执是否为合法的受保护输入证明。

    Args:
        owner: 插件标识。
        common: 公共绑定字段字典。
        phase: 阶段名（begin/chunk/finish）。
        rpc: 节点 RPC 回执映射。

    Returns:
        合法的证明字段字典。

    Raises:
        PermissionError: 回执缺失、字段不匹配或密钥证明非法时抛出。
    """
    action=f'plugin:{owner}:stage_input_{phase}'
    if not isinstance(rpc,Mapping) or rpc.get('ok') is not True or rpc.get('plugin_id')!=owner or rpc.get('action')!=action:
        raise PermissionError('guarded input node proof missing')
    p=rpc.get('result')
    fields=_PROOF_FIELDS|({'public_key'} if phase=='begin' else set())
    if (not isinstance(p,Mapping) or set(p)!=fields or p['transfer_id']!=transfer_id(owner,common)
            or p['size_bytes']!=common['size_bytes'] or p['sha256']!=common['sha256']
            or type(p['next_offset']) is not int or not 0<=p['next_offset']<=common['size_bytes']
            or (p['next_offset']!=common['size_bytes'] and p['next_offset']%CHUNK_BYTES)
            or type(p['ready']) is not bool or p['ready'] and p['next_offset']!=common['size_bytes']):
        raise PermissionError('guarded input node proof invalid')
    if phase=='begin' and (type(p['public_key']) is not str or not re.fullmatch(r'[0-9a-f]{64}',p['public_key'])):
        raise PermissionError('guarded input key proof invalid')
    return dict(p)


def _authorized_descriptor(registry,owner,common,spec):
    """经源插件 API 拉取描述符并确认其归属与文件清单匹配。

    Args:
        registry: 插件调用注册表。
        owner: 插件标识。
        common: 公共绑定字段字典。
        spec: 受保护输入声明规格。

    Returns:
        描述符通过校验时返回 True，否则返回 False。
    """
    try:
        result=registry.call_plugin_api(owner,spec['source_plugin'],spec['descriptor_api'],
            job_id=common['job_id'],exec_handle_id=common['exec_handle_id'],node_uuid=common['node_uuid'])
        expected={'path':common['path'],'size_bytes':common['size_bytes'],'sha256':common['sha256'],
            'guarded_artifact_id':common['artifact_id'],'transfer_protocol':'guarded_chunk_v1'}
        return bool(isinstance(result,Mapping) and result.get('project_id')==common['project_id'] and isinstance(result.get('files'),list) and sum(item==expected for item in result['files'])==1)
    except Exception:
        return False


def _fetch_and_seal(registry,owner,common,offset,key,spec):
    """拉取一个数据块并校验后加密密封，失败时返回 None。

    在原始数据作用域内捕获异常。宿主外层的异常帧绝不会包含明文、base64、
    源异常或调用方提供的公钥。

    Args:
        registry: 插件调用注册表。
        owner: 插件标识。
        common: 公共绑定字段字典。
        offset: 数据块起始偏移。
        key: 用于密封的公钥。
        spec: 受保护输入声明规格。

    Returns:
        含元数据与 sealed_chunk 的字典，校验失败时返回 None。
    """
    try:
        receipt=registry.call_plugin_api(owner,spec['source_plugin'],spec['chunk_api'],
            job_id=common['job_id'],exec_handle_id=common['exec_handle_id'],node_uuid=common['node_uuid'],
            artifact_id=common['artifact_id'],path=common['path'],offset=offset)
        if not isinstance(receipt,Mapping) or set(receipt)!=_CORE_FIELDS or any(receipt[k]!=common[k] for k in ('job_id','project_id','exec_handle_id','node_uuid','artifact_id','path','size_bytes','sha256')):
            return None
        next_offset=min(offset+CHUNK_BYTES,common['size_bytes'])
        if (receipt['offset']!=offset or receipt['next_offset']!=next_offset or type(receipt['eof']) is not bool or receipt['eof']!=(next_offset==common['size_bytes']) or type(receipt['body_b64']) is not str or len(receipt['body_b64'])!=4*((next_offset-offset+2)//3)):
            return None
        raw=base64.b64decode(receipt['body_b64'],validate=True)
        if base64.b64encode(raw).decode('ascii')!=receipt['body_b64'] or len(raw)!=next_offset-offset or hashlib.sha256(raw).hexdigest()!=receipt['chunk_sha256']:
            return None
        metadata={k:receipt[k] for k in ('offset','next_offset','chunk_sha256')}
        return {**metadata,'sealed_chunk':seal_input(owner,common,metadata,raw,key)}
    except Exception:
        return None


def _proof_key(owner,common):
    """构造 begin 证明在缓存中的键名。

    Args:
        owner: 插件标识。
        common: 公共绑定字段字典。

    Returns:
        缓存键字符串。
    """
    return 'guarded-input-proof-v1:'+transfer_id(owner,common)


def _proof_signature(owner,common,rid,values,expires):
    """用 Django 宿主密钥对 begin 证明计算 HMAC 签名。

    采用标准 Django 宿主密钥 HMAC；通用 Redis 缓存不可信。过期时间参与签名，
    密钥轮换只需强制生成一次全新的签名 begin。

    Args:
        owner: 插件标识。
        common: 公共绑定字段字典。
        rid: 请求标识。
        values: 证明字段字典。
        expires: 过期时间戳（秒）。

    Returns:
        十六进制签名字符串。
    """
    from django.utils.crypto import salted_hmac
    material=json.dumps({'owner':owner,'binding':common,'request_id':rid,'proof':values,'expires':expires},
                        sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
    return salted_hmac('tenon.guarded-input.proof.v1',material,algorithm='sha256').hexdigest()


def save_begin_proof(cache,owner,common,rid,rpc):
    """校验 begin 回执后将带签名的证明写入缓存。

    Args:
        cache: 缓存后端。
        owner: 插件标识。
        common: 公共绑定字段字典。
        rid: 请求标识。
        rpc: 节点 RPC 回执。
    """
    try:
        if rpc.get('request_id')!=rid or rid!=request_id(owner,common,'begin'):return
        values=proof(owner,common,'begin',rpc);expires=int(time.time())+300
        cache.set(_proof_key(owner,common),{'proof':values,'expires':expires,
            'signature':_proof_signature(owner,common,rid,values,expires)},timeout=300)
    except Exception:
        # 可通过刷新经过认证的 Node RPC 继续分发。
        return


def _verified_begin_proof(cache,owner,common,rid):
    """从缓存读取并验签 begin 证明，非法或过期时返回 None。

    Args:
        cache: 缓存后端。
        owner: 插件标识。
        common: 公共绑定字段字典。
        rid: 请求标识。

    Returns:
        合法的证明字段字典，校验失败时返回 None。
    """
    try:
        from django.utils.crypto import constant_time_compare
        cached=cache.get(_proof_key(owner,common))
        if not isinstance(cached,Mapping) or set(cached)!={'proof','expires','signature'} or type(cached['expires']) is not int or not int(time.time())<=cached['expires']<=int(time.time())+300:
            return None
        values=cached['proof'];sig=cached['signature']
        if type(sig) is not str or not constant_time_compare(sig,_proof_signature(owner,common,rid,values,cached['expires'])):
            return None
        return proof(owner,common,'begin',{'ok':True,'plugin_id':owner,'action':f'plugin:{owner}:stage_input_begin','request_id':rid,'result':values})
    except Exception:
        return None


def wire_action(adapter,registry,cache,actor,node,action,payload,action_info):
    """为受保护输入动作接线：校验请求、授权描述符并取回加密数据块。

    Args:
        adapter: 节点动作适配器。
        registry: 插件调用注册表。
        cache: 缓存后端。
        actor: 发起调用的主体。
        node: 目标节点。
        action: 当前动作名称。
        payload: 请求载荷。
        action_info: 动作声明信息。

    Returns:
        供节点执行的载荷字典。

    Raises:
        PermissionError: 描述符未授权、begin 契约不符或加密字节不可得时抛出。
    """
    owner=adapter.plugin_id
    common,phase=checked_request(owner,node,action,payload,action_info)
    spec=action_info['guarded_input']
    if phase!='chunk':
        if not _authorized_descriptor(registry,owner,common,spec):
            raise PermissionError('guarded input descriptor not authorized')
        return payload
    begin_action=registry.get_node_action(f'plugin:{owner}:stage_input_begin')
    expected_begin={**spec,'phase':'begin'}
    if not begin_action or begin_action.get('guarded_input')!=expected_begin or not begin_action.get('needs_signature'):
        raise PermissionError('guarded input begin contract mismatch')
    begin_id=request_id(owner,common,'begin')
    begin=_verified_begin_proof(cache,owner,common,begin_id)
    if begin is None:
        reply=adapter.dispatch_node_action(actor,node,f'plugin:{owner}:stage_input_begin',{**common,'request_id':begin_id})
        rpc=reply.get('result') if isinstance(reply,Mapping) else None
        if not isinstance(rpc,Mapping) or rpc.get('request_id')!=begin_id:raise PermissionError('signed input begin unavailable')
        begin=proof(owner,common,'begin',rpc)
    encrypted=_fetch_and_seal(registry,owner,common,payload['offset'],begin['public_key'],spec)
    if encrypted is None:
        raise PermissionError('verified guarded input bytes unavailable')
    return {**common,'request_id':payload['request_id'],**encrypted}


def safe_result(owner,common,phase,rid,rpc):
    """将节点 RPC 回执收敛为安全结果，不保留任意响应或错误细节。

    Args:
        owner: 插件标识。
        common: 公共绑定字段字典。
        phase: 阶段名（begin/chunk/finish）。
        rid: 请求标识。
        rpc: 节点 RPC 回执。

    Returns:
        含 ok、plugin_id、action、request_id 与 result 或 error 的字典。
    """
    # 不保留任意节点响应、错误细节或回显载荷。
    action=f'plugin:{owner}:stage_input_{phase}'
    try:
        if not isinstance(rpc,Mapping) or rpc.get('request_id')!=rid:raise PermissionError('guarded input response identity mismatch')
        values=proof(owner,common,phase,rpc)
        return {'ok':True,'plugin_id':owner,'action':action,'request_id':rid,'result':values}
    except Exception:
        return {'ok':False,'plugin_id':owner,'action':action,'request_id':rid,'error':'guarded input operation not verified'}
