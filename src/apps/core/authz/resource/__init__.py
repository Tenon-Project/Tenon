"""资源授权包：导出资源授权服务、决策类型与缓存失效入口。"""

from src.apps.core.authz.resource.cache import invalidate_resource_authz_cache
from src.apps.core.authz.resource.service import (
    ResourceAuthzService,
    default_resource_authz_service,
)
from src.apps.core.authz.resource.types import (
    CompiledGrant,
    EffectiveResourcePermissions,
    MatchedGrantTrace,
    ResourceDecision,
)

__all__ = [
    "CompiledGrant",
    "EffectiveResourcePermissions",
    "MatchedGrantTrace",
    "ResourceAuthzService",
    "ResourceDecision",
    "default_resource_authz_service",
    "invalidate_resource_authz_cache",
]
