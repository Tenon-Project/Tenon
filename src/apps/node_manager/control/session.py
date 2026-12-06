from __future__ import annotations

import time
from dataclasses import dataclass
from uuid import uuid1


@dataclass(frozen=True)
class PendingRequest:
    action: str
    user_id: int | None
    timestamp: float


class TooManyPendingRequests(RuntimeError):
    def __init__(self, request_id: str):
        super().__init__("too many pending node-control requests")
        self.request_id = request_id


class PendingRequestStore:
    def __init__(self, *, ttl_seconds: int, max_pending: int):
        self._ttl_seconds = ttl_seconds
        self._max_pending = max_pending
        self._items: dict[str, PendingRequest] = {}

    def reset(self) -> None:
        self._items.clear()

    def discard(self, request_id: str | None) -> None:
        if request_id:
            self._items.pop(request_id, None)

    def register(self, *, action: str, payload: dict | None, user_id: int | None) -> dict:
        self.cleanup()
        prepared = dict(payload or {})
        request_id = prepared.get("request_id") or str(uuid1())
        if len(self._items) >= self._max_pending:
            raise TooManyPendingRequests(str(request_id))
        prepared["request_id"] = request_id
        self._items[str(request_id)] = PendingRequest(
            action=action,
            user_id=user_id,
            timestamp=time.time(),
        )
        return prepared

    def cleanup(self) -> None:
        now = time.time()
        expired = [
            request_id
            for request_id, request in self._items.items()
            if now - request.timestamp > self._ttl_seconds
        ]
        for request_id in expired:
            self._items.pop(request_id, None)

    @property
    def items(self) -> dict[str, PendingRequest]:
        return self._items


class NodeControlSession:
    def __init__(self, *, ttl_seconds: int, max_pending: int):
        self.file_requests = PendingRequestStore(ttl_seconds=ttl_seconds, max_pending=max_pending)
        self.docker_requests = PendingRequestStore(ttl_seconds=ttl_seconds, max_pending=max_pending)

    def reset(self) -> None:
        self.file_requests.reset()
        self.docker_requests.reset()

    def complete_file_request(self, request_id: str | None) -> None:
        self.file_requests.discard(request_id)

    def complete_docker_request(self, request_id: str | None) -> None:
        self.docker_requests.discard(request_id)

    def register_file_request(self, *, action: str, payload: dict | None, user_id: int | None) -> dict:
        return self.file_requests.register(action=action, payload=payload, user_id=user_id)

    def register_docker_request(self, *, action: str, payload: dict | None, user_id: int | None) -> dict:
        return self.docker_requests.register(action=action, payload=payload, user_id=user_id)
