"""Firestore read/write budget tracking and chunked WriteBatch commits for Spark limits."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from google.cloud import firestore

DEFAULT_MAX_RUN_READS = 6000
DEFAULT_MAX_RUN_WRITES = 2500
MAX_BATCH_OPERATIONS = 450


class QuotaExceededError(RuntimeError):
    """Raised fail-closed when a run attempts to exceed its Spark read/write budget."""


@dataclass
class _PendingOp:
    kind: str  # "set" | "update" | "delete"
    ref: firestore.DocumentReference
    data: dict[str, Any] | None = None
    merge: bool = False


@dataclass
class QuotaSession:
    """Tracks Firestore reads/writes and flushes writes in batches within Spark budget."""

    db: firestore.Client
    max_reads: int = DEFAULT_MAX_RUN_READS
    max_writes: int = DEFAULT_MAX_RUN_WRITES
    reads: int = 0
    writes: int = 0
    batched_commits: int = 0
    _pending: list[_PendingOp] = field(default_factory=list)

    def record_reads(self, count: int = 1) -> None:
        if count < 0:
            raise ValueError("Read count must be non-negative.")
        projected = self.reads + count
        if projected > self.max_reads:
            raise QuotaExceededError(
                f"Run read budget exceeded: projected {projected} > max {self.max_reads}"
            )
        self.reads = projected

    def get_doc(self, ref: firestore.DocumentReference) -> Any:
        """Read a single document (1 billed read even if missing)."""
        self.record_reads(1)
        return ref.get()

    def stream_collection(
        self, query_or_col: Any, *, count_empty_query: bool = True
    ) -> list[Any]:
        """Stream all docs from a collection/query once and charge accurate Firestore reads."""
        snaps = list(query_or_col.stream())
        charged = len(snaps) if snaps else (1 if count_empty_query else 0)
        self.record_reads(charged)
        return snaps

    def _reserve_write(self, op: _PendingOp) -> None:
        projected = self.writes + 1
        if projected > self.max_writes:
            raise QuotaExceededError(
                f"Run write budget exceeded: projected {projected} > max {self.max_writes}"
            )
        self.writes = projected
        self._pending.append(op)
        if len(self._pending) >= MAX_BATCH_OPERATIONS:
            self.flush()

    def queue_set(
        self, ref: firestore.DocumentReference, data: dict[str, Any], *, merge: bool = False
    ) -> None:
        self._reserve_write(_PendingOp(kind="set", ref=ref, data=data, merge=merge))

    def queue_update(self, ref: firestore.DocumentReference, data: dict[str, Any]) -> None:
        self._reserve_write(_PendingOp(kind="update", ref=ref, data=data))

    def queue_delete(self, ref: firestore.DocumentReference) -> None:
        self._reserve_write(_PendingOp(kind="delete", ref=ref))

    def flush(self, *, on_before_commit: Callable[[int], None] | None = None) -> int:
        """Commit pending operations in Firestore WriteBatch chunks of <= 450 ops."""
        if not self._pending:
            return 0
        committed = 0
        while self._pending:
            chunk = self._pending[:MAX_BATCH_OPERATIONS]
            if on_before_commit is not None:
                on_before_commit(len(chunk))
            batch = self.db.batch()
            for op in chunk:
                if op.kind == "set" and op.data is not None:
                    batch.set(op.ref, op.data, merge=op.merge)
                elif op.kind == "update" and op.data is not None:
                    batch.update(op.ref, op.data)
                elif op.kind == "delete":
                    batch.delete(op.ref)
            batch.commit()
            del self._pending[: len(chunk)]
            committed += len(chunk)
            self.batched_commits += 1
        return committed

    def to_summary(self) -> dict[str, int]:
        return {
            "reads": self.reads,
            "writes": self.writes,
            "batchedCommits": self.batched_commits,
            "maxReads": self.max_reads,
            "maxWrites": self.max_writes,
        }
