from src.plugin_sdk.cache_namespace import CacheKey, CacheRead
from src.plugin_sdk.schedule_demand import EPOCH_KEY, NAMESPACE, PROOF_KEY, valid_idle_proof


def verified_idle(plugin_id: str, job_id: str, *, now_ms: int) -> bool:
    from .manager import plugin_manager
    from .plugin_cache import PluginCacheGateway

    try:
        plugin = plugin_manager.registry.get_plugin(plugin_id)
        if plugin is None:
            return False
        grants = tuple(plugin.context.capability_set.cache_namespaces)
        if not any(grant.name == NAMESPACE and {"get", "set", "delete"} <= grant.operations for grant in grants):
            return False
        gateway = PluginCacheGateway(plugin_id=plugin_id, grants=grants)
        proof = gateway.call(NAMESPACE, "get", CacheRead(key=PROOF_KEY, default=None))
        if type(proof) is not dict:
            return False
        epoch = gateway.call(NAMESPACE, "get", CacheRead(key=EPOCH_KEY, default=None))
        if not valid_idle_proof(proof, epoch, job_id=job_id, now_ms=now_ms):
            return False
        if not any(grant.name == proof["index"] and not grant.sensitive and "get" in grant.operations for grant in grants):
            return False
        active = gateway.call(proof["index"], "get", CacheRead(key=CacheKey({"scope": "active"}), default=None))
        return type(active) is str and active == "[]"
    except Exception:
        return False
