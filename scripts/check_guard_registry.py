"""Guard 注册表一致性检查。

在 CI 中验证 manifest 声明的每个受控操作类型都能构建 registry，且绑定的处理
函数满足必需方法。用法：``python3 scripts/check_guard_registry.py``。
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

_REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(_REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPOSITORY_ROOT))


def main() -> int:
    """执行 Guard 注册表校验并输出 JSON 摘要。

    Returns:
        校验通过返回 ``0``，存在注册表错误返回 ``1``。
    """
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")
    os.environ.setdefault("SKIP_READY_DB_ACCESS", "1")
    import django

    django.setup()

    from src.apps.core.guard.registry import GuardRegistryError, default_guard_registry

    errors: list[str] = []
    kinds: list[dict[str, object]] = []
    try:
        registry = default_guard_registry()
    except GuardRegistryError as exc:
        errors.append(str(exc))
        registry = None
    if registry is not None:
        for kind in registry.kinds.values():
            kinds.append(
                {
                    "id": kind.id,
                    "owner": kind.owner,
                    "base_risk": int(kind.base_risk),
                    "scope_kind": kind.scope_kind,
                    "async_capable": kind.async_capable,
                    "interactive_capable": kind.interactive_capable,
                }
            )
    payload = {
        "status": "ok" if not errors else "error",
        "kinds": kinds,
        "errors": errors,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
