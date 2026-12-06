from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest


pytestmark = pytest.mark.skipif(
    os.environ.get("SCM_GITEA_WEBHOOK_E2E") != "1",
    reason="set SCM_GITEA_WEBHOOK_E2E=1 to run the real Gitea webhook delivery E2E",
)


def test_real_gitea_push_updates_binding_and_rejects_invalid_delivery() -> None:
    """A real Gitea push must reach the signed scm-gitea HTTP route."""
    runner = Path(__file__).with_name("run_gitea_webhook_delivery_e2e.py")
    completed = subprocess.run(
        (sys.executable, str(runner)),
        check=False,
        env=os.environ.copy(),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=300,
    )

    assert completed.returncode == 0, completed.stdout[-12000:]
