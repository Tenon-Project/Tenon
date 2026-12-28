"""认证会话并发安全测试：禁用提交与登录设备创建 / 刷新轮换的行锁竞态。"""
from __future__ import annotations

import threading
import uuid

import pytest
from django.db import close_old_connections, connection, transaction
from django.test import RequestFactory

from src.apps.auth.models import UserLoginDevice
from src.apps.auth.services.login_devices import create_login_device, revoke_all_user_sessions
from src.apps.user_manager.models import User
from src.util.jwtUtils import (
    TokenBlacklisted,
    TokenUserDisabled,
    generate_refresh_token,
    refresh_tokens,
)


pytestmark = [pytest.mark.django_db(transaction=True), pytest.mark.security, pytest.mark.postgresql]


def _postgres_only() -> None:
    """仅在 PostgreSQL 下运行（依赖行锁语义），否则跳过。"""
    if connection.vendor != "postgresql":
        pytest.skip("requires PostgreSQL row-lock semantics")


def _user(name: str) -> User:
    """创建一个启用状态的测试用户。"""
    return User.objects.create(
        userName=name,
        realName=name,
        email=f"{name}@example.test",
        password="not-used",
        passwordSalt="not-used",
        disable=False,
    )


def test_disable_commit_wins_over_waiting_login_device_creation() -> None:
    """禁用事务持锁期间，等待中的登录设备创建以禁用失败收场，不落设备。"""
    _postgres_only()
    user = _user(f"disable-login-{uuid.uuid4().hex[:10]}")
    stale_user = User.objects.get(id=user.id)
    disable_locked = threading.Event()
    login_started = threading.Event()
    allow_disable_commit = threading.Event()
    outcomes: list[str] = []
    failures: list[BaseException] = []

    def disable_user() -> None:
        """持用户行锁置禁用标记，等待登录线程到达锁区后再提交。"""
        close_old_connections()
        try:
            with transaction.atomic():
                locked = User.objects.select_for_update().get(id=user.id)
                locked.disable = True
                locked.save(update_fields=["disable"])
                disable_locked.set()
                if not allow_disable_commit.wait(10):
                    raise TimeoutError("login did not reach the locked section")
        except BaseException as exc:
            failures.append(exc)
        finally:
            close_old_connections()

    def create_device() -> None:
        """用过期用户对象尝试创建登录设备，验证被禁用拦截。"""
        close_old_connections()
        try:
            if not disable_locked.wait(10):
                raise TimeoutError("disable transaction did not acquire the user lock")
            login_started.set()
            request = RequestFactory().post("/api/auth/login", REMOTE_ADDR="127.0.0.1")
            create_login_device(
                user=stale_user,
                request=request,
                session_id=str(uuid.uuid4()),
                access_jti=str(uuid.uuid4()),
                refresh_jti=str(uuid.uuid4()),
            )
            outcomes.append("created")
        except TokenUserDisabled:
            outcomes.append("disabled")
        except BaseException as exc:
            failures.append(exc)
        finally:
            close_old_connections()

    disabling = threading.Thread(target=disable_user, daemon=True)
    logging_in = threading.Thread(target=create_device, daemon=True)
    disabling.start()
    assert disable_locked.wait(10)
    logging_in.start()
    assert login_started.wait(10)
    allow_disable_commit.set()
    disabling.join(10)
    logging_in.join(10)

    assert not disabling.is_alive() and not logging_in.is_alive()
    assert failures == []
    assert outcomes == ["disabled"]
    assert User.objects.get(id=user.id).disable is True
    assert UserLoginDevice.objects.filter(user_id=user.id).count() == 0


def test_disable_commit_cannot_be_followed_by_refresh_token_rotation() -> None:
    """禁用提交后刷新令牌轮换被拒绝，会话保持吊销状态且 jti 不被替换。"""
    _postgres_only()
    user = _user(f"disable-refresh-{uuid.uuid4().hex[:10]}")
    session_id = str(uuid.uuid4())
    refresh_jti = str(uuid.uuid4())
    UserLoginDevice.objects.create(
        user=user,
        session_id=session_id,
        device_name="concurrency-test",
        access_jti=str(uuid.uuid4()),
        refresh_jti=refresh_jti,
    )
    refresh = generate_refresh_token(
        user.id,
        user.userName,
        session_id=session_id,
        jti=refresh_jti,
    )
    disable_locked = threading.Event()
    refresh_started = threading.Event()
    allow_disable_commit = threading.Event()
    outcomes: list[str] = []
    failures: list[BaseException] = []

    def disable_user() -> None:
        """持用户行锁置禁用并吊销全部会话，等待刷新线程到达锁区后再提交。"""
        close_old_connections()
        try:
            with transaction.atomic():
                locked = User.objects.select_for_update().get(id=user.id)
                locked.disable = True
                locked.save(update_fields=["disable"])
                revoke_all_user_sessions(
                    user.id,
                    reason=UserLoginDevice.REVOKED_BY_DISABLE,
                )
                disable_locked.set()
                if not allow_disable_commit.wait(10):
                    raise TimeoutError("refresh did not reach the locked section")
        except BaseException as exc:
            failures.append(exc)
        finally:
            close_old_connections()

    def rotate_refresh() -> None:
        """等待禁用锁区后尝试轮换刷新令牌，验证被吊销拦截。"""
        close_old_connections()
        try:
            if not disable_locked.wait(10):
                raise TimeoutError("disable transaction did not acquire the user lock")
            refresh_started.set()
            refresh_tokens(refresh)
            outcomes.append("rotated")
        except (TokenUserDisabled, TokenBlacklisted):
            outcomes.append("revoked")
        except BaseException as exc:
            failures.append(exc)
        finally:
            close_old_connections()

    disabling = threading.Thread(target=disable_user, daemon=True)
    refreshing = threading.Thread(target=rotate_refresh, daemon=True)
    disabling.start()
    assert disable_locked.wait(10)
    refreshing.start()
    assert refresh_started.wait(10)
    allow_disable_commit.set()
    disabling.join(10)
    refreshing.join(10)

    assert not disabling.is_alive() and not refreshing.is_alive()
    assert failures == []
    assert outcomes == ["revoked"]
    session = UserLoginDevice.objects.get(session_id=session_id)
    assert session.revoked_at is not None
    assert session.refresh_jti == refresh_jti
