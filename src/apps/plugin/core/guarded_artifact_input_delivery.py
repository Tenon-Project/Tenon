"""Host-only authorized guarded artifact read and encrypted signed delivery."""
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
    if value is None:return None
    fields={'phase','source_plugin','descriptor_api','chunk_api'}
    if (type(value) is not dict or set(value)!=fields or value['phase'] not in ('begin','chunk','finish')
            or action_name!='stage_input_'+value['phase'] or direction!='panel_to_node' or needs_signature is not True
            or 'node.action.guarded_input' not in set(permissions or ()) or not valid_owner(value['source_plugin'])
            or any(type(value[k]) is not str or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,127}',value[k]) for k in ('descriptor_api','chunk_api'))):
        raise PermissionError('invalid declared guarded input transport')
    return dict(value)


def checked_request(owner,node,action,payload,action_info):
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
    try:
        result=registry.call_plugin_api(owner,spec['source_plugin'],spec['descriptor_api'],
            job_id=common['job_id'],exec_handle_id=common['exec_handle_id'],node_uuid=common['node_uuid'])
        expected={'path':common['path'],'size_bytes':common['size_bytes'],'sha256':common['sha256'],
            'guarded_artifact_id':common['artifact_id'],'transfer_protocol':'guarded_chunk_v1'}
        return bool(isinstance(result,Mapping) and result.get('project_id')==common['project_id'] and isinstance(result.get('files'),list) and sum(item==expected for item in result['files'])==1)
    except Exception:
        return False


def _fetch_and_seal(registry,owner,common,offset,key,spec):
    # Catch within raw-data scope. Outer host exception frames never contain
    # plaintext, base64, a source exception, or a caller-supplied public key.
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
    return 'guarded-input-proof-v1:'+transfer_id(owner,common)


def _proof_signature(owner,common,rid,values,expires):
    # Standard Django host-keyed HMAC; generic Redis cache is untrusted.
    # Expiry is signed, and key rotation simply forces a fresh signed begin.
    from django.utils.crypto import salted_hmac
    material=json.dumps({'owner':owner,'binding':common,'request_id':rid,'proof':values,'expires':expires},
                        sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
    return salted_hmac('tenon.guarded-input.proof.v1',material,algorithm='sha256').hexdigest()


def save_begin_proof(cache,owner,common,rid,rpc):
    try:
        if rpc.get('request_id')!=rid or rid!=request_id(owner,common,'begin'):return
        values=proof(owner,common,'begin',rpc);expires=int(time.time())+300
        cache.set(_proof_key(owner,common),{'proof':values,'expires':expires,
            'signature':_proof_signature(owner,common,rid,values,expires)},timeout=300)
    except Exception:
        # Delivery can continue by refreshing the authenticated Node RPC.
        return


def _verified_begin_proof(cache,owner,common,rid):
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
    # Do not retain arbitrary node responses, error details, or echoed payloads.
    action=f'plugin:{owner}:stage_input_{phase}'
    try:
        if not isinstance(rpc,Mapping) or rpc.get('request_id')!=rid:raise PermissionError('guarded input response identity mismatch')
        values=proof(owner,common,phase,rpc)
        return {'ok':True,'plugin_id':owner,'action':action,'request_id':rid,'result':values}
    except Exception:
        return {'ok':False,'plugin_id':owner,'action':action,'request_id':rid,'error':'guarded input operation not verified'}
