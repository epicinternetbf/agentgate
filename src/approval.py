"""Human-in-the-loop approval queue (in-memory; swap for DB in prod)."""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field


@dataclass
class Approval:
    id: str
    action: str
    payload: dict
    rule_id: str | None
    message: str
    status: str = "pending"  # pending | approved | rejected | expired
    created_at: float = field(default_factory=time.time)


class ApprovalQueue:
    def __init__(self, ttl_seconds: int = 900):
        self._items: dict[str, Approval] = {}
        self._lock = threading.Lock()
        self.ttl = ttl_seconds

    def create(self, action: str, payload: dict, rule_id, message: str) -> Approval:
        item = Approval(uuid.uuid4().hex[:12], action, payload, rule_id, message)
        with self._lock:
            self._items[item.id] = item
        return item

    def _expire(self, item: Approval) -> Approval:
        if item.status == "pending" and time.time() - item.created_at > self.ttl:
            item.status = "expired"
        return item

    def get(self, approval_id: str) -> Approval | None:
        with self._lock:
            item = self._items.get(approval_id)
            return self._expire(item) if item else None

    def list(self, status: str | None = None) -> list[Approval]:
        with self._lock:
            items = [self._expire(i) for i in self._items.values()]
        return [i for i in items if status is None or i.status == status]

    def decide(self, approval_id: str, approve: bool) -> Approval | None:
        with self._lock:
            item = self._items.get(approval_id)
            if not item:
                return None
            self._expire(item)
            if item.status == "pending":
                item.status = "approved" if approve else "rejected"
            return item
