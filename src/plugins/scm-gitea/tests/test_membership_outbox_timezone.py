"""scm-gitea 插件成员 outbox 默认时钟时区测试。"""

import sys
from datetime import timezone
from pathlib import Path


PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))


def test_membership_outbox_default_clock_is_utc_aware():
    """验证成员 outbox worker 的默认时钟为带 UTC 时区的对象。"""
    from backend.services.membership_outbox import MembershipOutboxWorker

    worker = MembershipOutboxWorker(store=object(), membership_service=object(), revoke_credentials=lambda _item: None)

    assert worker._clock().tzinfo is timezone.utc
