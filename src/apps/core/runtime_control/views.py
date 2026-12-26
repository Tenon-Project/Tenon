from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from datetime import datetime, timedelta
from uuid import UUID

from django.core.exceptions import ValidationError
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from django.core.cache import cache

from .config import (
    RUNTIME_CONTROL_SECRET_FILE,
    RUNTIME_EVENT_NONCE_TTL_SECONDS,
    RUNTIME_EVENT_ROUTE,
    RUNTIME_HOST_HEARTBEAT_ROUTE,
)
from .events import (
    RuntimeEventDispatchError,
    RuntimeEventError,
    RuntimeEventHandlerUnavailable,
    default_runtime_event_registry,
    parse_runtime_event,
)
from .gateway_client import load_control_secret
from .heartbeat import RuntimeHostHeartbeatService, RuntimeHostCapabilityReportStale
from .models import RuntimeLeaseState, RuntimeLease
from src.util.cache_keys import CACHE_PREFIX_RUNTIME_EVENT_NONCE


_EVENT_PATH = RUNTIME_EVENT_ROUTE
_HOST_HEARTBEAT_PATH = RUNTIME_HOST_HEARTBEAT_ROUTE
_MAXIMUM_BODY_BYTES = 256 * 1024
_NONCE = re.compile(r"^[A-Za-z0-9._:-]{24,128}$")
_SIGNATURE = re.compile(r"^[0-9a-f]{64}$")
_TRAFFIC_TAIL_RETENTION = timedelta(hours=24)
_TRAFFIC_CLOCK_SKEW_MILLISECONDS = 30_000
_VOLUME_USAGE_FIELDS = frozenset(
    {
        "resource_id",
        "lease_id",
        "fencing_epoch",
        "placement_version",
        "event_type",
        "nonce",
        "deadline",
        "payload",
        "host_id",
        "host_instance_id",
    }
)
_PLUGIN_EVENT_FIELDS = _VOLUME_USAGE_FIELDS - {"host_id", "host_instance_id"}


class _AuthenticationFailed(ValueError):
    pass


class _RequestReplayed(RuntimeError):
    pass


def _traffic_window_is_bound_to_lease(event, lease, now) -> bool:
    payload = event.payload
    started = payload.get("window_started_at_ms")
    ended = payload.get("window_ended_at_ms")
    if (
        isinstance(started, bool)
        or not isinstance(started, int)
        or isinstance(ended, bool)
        or not isinstance(ended, int)
        or started < 1
        or ended < started
        or ended - started > int(_TRAFFIC_TAIL_RETENTION.total_seconds() * 1000)
    ):
        return False
    issued_at = int(lease.issued_at.timestamp() * 1000)
    if started < issued_at - _TRAFFIC_CLOCK_SKEW_MILLISECONDS:
        return False
    terminal = now
    if lease.state == RuntimeLeaseState.RELEASED:
        terminal = lease.released_at
    elif lease.state == RuntimeLeaseState.EXPIRED:
        terminal = lease.updated_at
    if terminal is None:
        return False
    return ended <= int(terminal.timestamp() * 1000) + _TRAFFIC_CLOCK_SKEW_MILLISECONDS


def _traffic_lease_is_eligible(lease, event, now) -> bool:
    if lease.state == RuntimeLeaseState.ACTIVE:
        valid_state = lease.expires_at > now and lease.placement.is_current
    elif lease.state == RuntimeLeaseState.REVOKING:
        valid_state = lease.placement.is_current and lease.updated_at >= (
            now - _TRAFFIC_TAIL_RETENTION
        )
    elif lease.state == RuntimeLeaseState.RELEASED:
        valid_state = (
            lease.released_at is not None
            and now - _TRAFFIC_TAIL_RETENTION
            <= lease.released_at
            <= now + timedelta(seconds=30)
        )
    elif lease.state == RuntimeLeaseState.EXPIRED:
        valid_state = (
            lease.expires_at <= now
            and lease.updated_at >= now - _TRAFFIC_TAIL_RETENTION
        )
    else:
        valid_state = False
    return valid_state and _traffic_window_is_bound_to_lease(event, lease, now)


def _volume_lease_is_eligible(lease, event, now) -> bool:
    measured_at = event.payload.get("measured_at")
    if (
        isinstance(measured_at, bool)
        or not isinstance(measured_at, int)
        or measured_at < 1
    ):
        return False
    measured = datetime.fromtimestamp(
        measured_at,
        tz=timezone.get_current_timezone(),
    )
    if not now - _TRAFFIC_TAIL_RETENTION <= measured <= now + timedelta(seconds=30):
        return False
    if measured < lease.issued_at - timedelta(seconds=30):
        return False
    if lease.state in {RuntimeLeaseState.ACQUIRING, RuntimeLeaseState.ACTIVE}:
        terminal = now
        valid_state = lease.expires_at > now and lease.placement.is_current
    elif lease.state == RuntimeLeaseState.REVOKING:
        terminal = lease.updated_at
        valid_state = lease.updated_at >= now - _TRAFFIC_TAIL_RETENTION
    elif lease.state == RuntimeLeaseState.RELEASED:
        terminal = lease.released_at
        valid_state = (
            terminal is not None
            and now - _TRAFFIC_TAIL_RETENTION
            <= terminal
            <= now + timedelta(seconds=30)
        )
    elif lease.state in {RuntimeLeaseState.EXPIRED, RuntimeLeaseState.FAILED}:
        terminal = lease.updated_at
        valid_state = terminal >= now - _TRAFFIC_TAIL_RETENTION
    else:
        return False
    return bool(
        valid_state
        and terminal is not None
        and measured <= terminal + timedelta(seconds=30)
    )


def _failure(error_code: str, status: int) -> JsonResponse:
    return JsonResponse({"ok": False, "error_code": error_code}, status=status)


def _authenticate(request, body: bytes, *, expected_path: str) -> None:
    timestamp_text = request.headers.get("X-SM-Control-Timestamp", "")
    nonce = request.headers.get("X-SM-Control-Nonce", "")
    supplied = request.headers.get("X-SM-Control-Signature", "")
    try:
        timestamp = int(timestamp_text)
    except (TypeError, ValueError) as exc:
        raise _AuthenticationFailed("timestamp is invalid") from exc
    now = int(time.time())
    if abs(now - timestamp) > 30 or not _NONCE.fullmatch(nonce):
        raise _AuthenticationFailed("request binding is invalid")
    if not _SIGNATURE.fullmatch(supplied):
        raise _AuthenticationFailed("signature is invalid")
    digest = hashlib.sha256(body).hexdigest()
    canonical = f"v1\nPOST\n{expected_path}\n{timestamp}\n{nonce}\n{digest}".encode()
    try:
        secret = load_control_secret(RUNTIME_CONTROL_SECRET_FILE)
    except (OSError, ValueError) as exc:
        raise RuntimeError("runtime event secret is unavailable") from exc
    expected = hmac.new(secret, canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, supplied):
        raise _AuthenticationFailed("signature differs")
    nonce_digest = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
    try:
        cache_key = f"{CACHE_PREFIX_RUNTIME_EVENT_NONCE}{nonce_digest}"
        added = cache.add(
            cache_key,
            1,
            timeout=RUNTIME_EVENT_NONCE_TTL_SECONDS,
        )
    except Exception as exc:
        raise RuntimeError("runtime event replay cache is unavailable") from exc
    if not added:
        raise _RequestReplayed("request nonce was replayed")


@csrf_exempt
@require_POST
def runtime_event(request):
    if request.path != _EVENT_PATH:
        return _failure("path_invalid", 404)
    if request.content_type != "application/json":
        return _failure("content_type_invalid", 415)
    try:
        content_length = int(request.headers.get("Content-Length", "0") or "0")
    except ValueError:
        return _failure("payload_invalid", 400)
    if content_length < 1 or content_length > _MAXIMUM_BODY_BYTES:
        return _failure("payload_too_large", 413)
    body = request.body
    if not body or len(body) > _MAXIMUM_BODY_BYTES:
        return _failure("payload_too_large", 413)
    try:
        _authenticate(request, body, expected_path=_EVENT_PATH)
    except _AuthenticationFailed:
        return _failure("authentication_failed", 403)
    except _RequestReplayed:
        return _failure("request_replayed", 409)
    except RuntimeError:
        return _failure("control_secret_unavailable", 503)
    try:
        value = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _failure("payload_invalid", 400)
    if not isinstance(value, dict):
        return _failure("payload_invalid", 400)

    now = timezone.now()
    try:
        lease = RuntimeLease.objects.select_related("placement", "host").filter(
            pk=value.get("lease_id"),
            resource_id=value.get("resource_id"),
        ).first()
    except (TypeError, ValueError, ValidationError):
        return _failure("payload_invalid", 400)
    if lease is None:
        return _failure("binding_stale", 409)
    try:
        event_value = value
        if value.get("event_type") == "volume_usage":
            if set(value) != _VOLUME_USAGE_FIELDS:
                return _failure("payload_invalid", 400)
            try:
                host_id = str(UUID(value["host_id"]))
                host_instance_id = str(UUID(value["host_instance_id"]))
            except (AttributeError, TypeError, ValueError):
                return _failure("payload_invalid", 400)
            if (
                host_id != value["host_id"]
                or host_instance_id != value["host_instance_id"]
                or host_id != str(lease.host_id)
                or host_instance_id != str(lease.host.host_instance_id)
            ):
                return _failure("binding_stale", 409)
            event_value = {
                field: value[field]
                for field in _PLUGIN_EVENT_FIELDS
            }
        event = parse_runtime_event(
            event_value,
            owner_plugin_id=lease.placement.owner_plugin_id,
        )
    except RuntimeEventError:
        return _failure("payload_invalid", 400)
    now_milliseconds = int(now.timestamp() * 1000)
    if (
        lease.placement_version != lease.placement.version
        or lease.host_id != lease.placement.host_id
        or lease.fencing_epoch != event.fencing_epoch
        or lease.placement_version != event.placement_version
        or not now_milliseconds <= event.deadline <= now_milliseconds + 30_000
    ):
        return _failure("binding_stale", 409)
    if event.event_type == "traffic_usage":
        if not _traffic_lease_is_eligible(lease, event, now):
            return _failure("binding_stale", 409)
    elif event.event_type == "volume_usage":
        if not _volume_lease_is_eligible(lease, event, now):
            return _failure("binding_stale", 409)
    elif not (
        lease.state == RuntimeLeaseState.ACTIVE
        and lease.expires_at > now
        and lease.placement.is_current
    ):
        return _failure("binding_stale", 409)
    try:
        data = default_runtime_event_registry.dispatch(event)
    except RuntimeEventHandlerUnavailable:
        return _failure("handler_unavailable", 503)
    except RuntimeEventDispatchError:
        return _failure("handler_failed", 503)
    return JsonResponse({"ok": True, "data": data}, status=200)


@csrf_exempt
@require_POST
def runtime_host_heartbeat(request):
    if request.path != _HOST_HEARTBEAT_PATH:
        return _failure("path_invalid", 404)
    if request.content_type != "application/json":
        return _failure("content_type_invalid", 415)
    body = request.body
    if not body or len(body) > 16 * 1024:
        return _failure("payload_too_large", 413)
    try:
        _authenticate(request, body, expected_path=_HOST_HEARTBEAT_PATH)
    except _AuthenticationFailed:
        return _failure("authentication_failed", 403)
    except _RequestReplayed:
        return _failure("request_replayed", 409)
    except RuntimeError:
        return _failure("control_secret_unavailable", 503)
    try:
        value = json.loads(body)
        data = RuntimeHostHeartbeatService().touch(value)
    except RuntimeHostCapabilityReportStale:
        # The Gateway may refresh this exact mTLS session with a new challenge.
        # Other identity, auth and capability failures must not request re-auth.
        return _failure("capability_report_stale", 409)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return _failure("binding_stale", 409)
    return JsonResponse({"ok": True, "data": data}, status=200)


__all__ = ["runtime_event", "runtime_host_heartbeat"]
