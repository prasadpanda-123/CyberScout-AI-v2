"""Shared hash-chained audit writer and verifier (server-side single writer)."""

from __future__ import annotations

import hashlib
import hmac
import json
import random
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from google.api_core.exceptions import Aborted, AlreadyExists, Conflict, FailedPrecondition
from google.cloud import firestore

from packages.schemas.generated.python import AuditHead, AuditLogEntry

GENESIS_HASH = "0" * 64
AUDIT_LOGS_COLLECTION = "audit_logs"
AUDIT_HEAD_COLLECTION = "audit_head"
AUDIT_HEAD_DOC_ID = "current"


@dataclass(frozen=True)
class AuditVerifyResult:
    """Outcome of verifying the hash-chained audit log."""

    valid: bool
    count: int
    head_seq: int
    head_hash: str
    error: str | None = None
    broken_seq: int | None = None


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize payload deterministically for hash computation."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(prev_hash: str, entry_without_hash: dict[str, Any]) -> str:
    """Compute SHA256(prevHash + canonical_json(entry))."""
    material = f"{prev_hash}{canonical_json(entry_without_hash)}".encode()
    return hashlib.sha256(material).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def append_audit_entry(
    db: firestore.Client,
    *,
    actor: str,
    action: str,
    target: str,
    outcome: Literal["success", "failure", "denied"],
    metadata: dict[str, Any] | None = None,
    max_attempts: int = 25,
) -> AuditLogEntry:
    """Append an audit log entry inside a Firestore transaction serialized on audit_head/current."""
    head_ref = db.collection(AUDIT_HEAD_COLLECTION).document(AUDIT_HEAD_DOC_ID)

    @firestore.transactional
    def _write_in_tx(transaction: firestore.Transaction) -> AuditLogEntry:
        head_snap = head_ref.get(transaction=transaction)
        if head_snap.exists:
            head_data = head_snap.to_dict() or {}
            prev_seq = int(head_data["seq"])
            prev_hash = str(head_data["hash"])
        else:
            prev_seq = 0
            prev_hash = GENESIS_HASH

        next_seq = prev_seq + 1
        ts_iso = _utc_now_iso()
        entry_body: dict[str, Any] = {
            "seq": next_seq,
            "ts": ts_iso,
            "actor": actor,
            "action": action,
            "target": target,
            "outcome": outcome,
            "prevHash": prev_hash,
            "metadata": dict(metadata) if metadata is not None else {},
            "schemaVersion": 1,
        }
        entry_hash = compute_entry_hash(prev_hash, entry_body)
        entry_model = AuditLogEntry.model_validate({**entry_body, "hash": entry_hash})
        head_model = AuditHead.model_validate(
            {
                "seq": next_seq,
                "hash": entry_hash,
                "updatedAt": ts_iso,
                "schemaVersion": 1,
            }
        )

        log_ref = db.collection(AUDIT_LOGS_COLLECTION).document(str(next_seq))
        transaction.create(log_ref, entry_model.model_dump(mode="json"))
        transaction.set(head_ref, head_model.model_dump(mode="json"))
        return entry_model

    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        tx = db.transaction(max_attempts=5)
        try:
            result: AuditLogEntry = _write_in_tx(tx)
            return result
        except ValueError as exc:
            cause = exc.__cause__
            if not isinstance(cause, (Aborted, Conflict, FailedPrecondition, AlreadyExists)):
                raise
            last_exc = exc
        except (Aborted, Conflict, FailedPrecondition, AlreadyExists) as exc:
            last_exc = exc
        # Exponential backoff with jitter to serialize heavy concurrent contention.
        delay = min(0.5, 0.02 * (1.25**attempt) + random.uniform(0.0, 0.03))  # noqa: S311
        time.sleep(delay)

    raise RuntimeError(f"Failed to append audit entry after {max_attempts} attempts") from last_exc


def verify_audit_chain(db: firestore.Client) -> AuditVerifyResult:
    """Verify sequence continuity, hash linkage, and head consistency of audit_logs."""
    docs = [
        snap.to_dict() or {}
        for snap in db.collection(AUDIT_LOGS_COLLECTION).order_by("seq").stream()
    ]
    head_snap = db.collection(AUDIT_HEAD_COLLECTION).document(AUDIT_HEAD_DOC_ID).get()

    if not docs:
        if not head_snap.exists:
            return AuditVerifyResult(valid=True, count=0, head_seq=0, head_hash=GENESIS_HASH)
        head_data = head_snap.to_dict() or {}
        if head_data.get("seq") == 0 and hmac.compare_digest(
            str(head_data.get("hash", "")), GENESIS_HASH
        ):
            return AuditVerifyResult(valid=True, count=0, head_seq=0, head_hash=GENESIS_HASH)
        return AuditVerifyResult(
            valid=False,
            count=0,
            head_seq=int(head_data.get("seq", -1)),
            head_hash=str(head_data.get("hash", "")),
            error="audit_head non-empty when audit_logs is empty",
        )

    expected_prev = GENESIS_HASH
    for expected_seq, data in enumerate(docs, start=1):
        seq = data.get("seq")
        if seq != expected_seq:
            return AuditVerifyResult(
                valid=False,
                count=len(docs),
                head_seq=expected_seq - 1,
                head_hash=expected_prev,
                error=f"sequence mismatch: expected {expected_seq}, got {seq}",
                broken_seq=expected_seq,
            )

        stored_prev = str(data.get("prevHash", ""))
        if not hmac.compare_digest(stored_prev, expected_prev):
            return AuditVerifyResult(
                valid=False,
                count=len(docs),
                head_seq=expected_seq - 1,
                head_hash=expected_prev,
                error=f"prevHash mismatch at seq {expected_seq}",
                broken_seq=expected_seq,
            )

        stored_hash = str(data.get("hash", ""))
        body = {k: v for k, v in data.items() if k != "hash"}
        recomputed = compute_entry_hash(expected_prev, body)
        if not hmac.compare_digest(recomputed, stored_hash):
            return AuditVerifyResult(
                valid=False,
                count=len(docs),
                head_seq=expected_seq - 1,
                head_hash=expected_prev,
                error=f"hash mismatch at seq {expected_seq}",
                broken_seq=expected_seq,
            )

        expected_prev = stored_hash

    if not head_snap.exists:
        return AuditVerifyResult(
            valid=False,
            count=len(docs),
            head_seq=len(docs),
            head_hash=expected_prev,
            error="audit_head/current missing",
        )

    head_data = head_snap.to_dict() or {}
    head_seq = int(head_data.get("seq", -1))
    head_hash = str(head_data.get("hash", ""))
    if head_seq != len(docs) or not hmac.compare_digest(head_hash, expected_prev):
        return AuditVerifyResult(
            valid=False,
            count=len(docs),
            head_seq=head_seq,
            head_hash=head_hash,
            error="audit_head/current does not match final audit entry",
            broken_seq=len(docs),
        )

    return AuditVerifyResult(
        valid=True,
        count=len(docs),
        head_seq=head_seq,
        head_hash=head_hash,
    )
