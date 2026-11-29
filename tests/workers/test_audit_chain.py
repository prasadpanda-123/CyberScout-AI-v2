"""Tests for hash-chained audit logging and concurrency safety (test-first)."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from workers.shared.audit import (
    GENESIS_HASH,
    append_audit_entry,
    canonical_json,
    compute_entry_hash,
    verify_audit_chain,
)
from workers.shared.firestore_client import get_firestore_client


def _require_emulator_or_skip() -> None:
    if not os.environ.get("FIRESTORE_EMULATOR_HOST"):
        if os.environ.get("REQUIRE_EMULATOR") == "1":
            pytest.fail("FIRESTORE_EMULATOR_HOST must be set when REQUIRE_EMULATOR=1")
        pytest.skip("FIRESTORE_EMULATOR_HOST not set")


def _clear_audit_collections() -> None:
    db = get_firestore_client()
    for col_name in ("audit_logs", "audit_head"):
        for doc in db.collection(col_name).stream():
            doc.reference.delete()


def test_canonical_json_and_hash_determinism() -> None:
    payload_a = {"b": 2, "a": 1, "nested": {"y": True, "x": "ok"}}
    payload_b = {"nested": {"x": "ok", "y": True}, "a": 1, "b": 2}
    assert canonical_json(payload_a) == canonical_json(payload_b)
    h1 = compute_entry_hash(GENESIS_HASH, payload_a)
    h2 = compute_entry_hash(GENESIS_HASH, payload_b)
    assert h1 == h2
    assert len(h1) == 64


def test_audit_chain_append_and_verify_on_emulator() -> None:
    _require_emulator_or_skip()
    _clear_audit_collections()
    db = get_firestore_client()

    empty_res = verify_audit_chain(db)
    assert empty_res.valid is True
    assert empty_res.count == 0

    e1 = append_audit_entry(
        db,
        actor="admin:u1",
        action="admin.login",
        target="admins/u1",
        outcome="success",
        metadata={"ip": "127.0.0.1"},
    )
    e2 = append_audit_entry(
        db,
        actor="worker:pipeline",
        action="opportunity.demote",
        target="opportunities/opp1",
        outcome="success",
    )

    assert e1.seq == 1
    assert e1.prevHash == GENESIS_HASH
    assert e2.seq == 2
    assert e2.prevHash == e1.hash

    res = verify_audit_chain(db)
    assert res.valid is True
    assert res.count == 2
    assert res.head_seq == 2
    assert res.head_hash == e2.hash


def test_audit_chain_concurrent_writers_remain_valid() -> None:
    _require_emulator_or_skip()
    _clear_audit_collections()
    db = get_firestore_client()

    def _write(idx: int) -> int:
        entry = append_audit_entry(
            db,
            actor=f"worker:{idx}",
            action="concurrent.test",
            target=f"items/{idx}",
            outcome="success",
            metadata={"idx": idx},
        )
        return entry.seq

    total_writers = 10
    with ThreadPoolExecutor(max_workers=5) as pool:
        seqs = list(pool.map(_write, range(total_writers)))

    assert sorted(seqs) == list(range(1, total_writers + 1))

    res = verify_audit_chain(db)
    assert res.valid is True
    assert res.count == total_writers
    assert res.head_seq == total_writers


def test_audit_chain_detects_tampering_and_head_mismatch() -> None:
    _require_emulator_or_skip()
    _clear_audit_collections()
    db = get_firestore_client()

    append_audit_entry(db, actor="a1", action="create", target="t1", outcome="success")
    append_audit_entry(db, actor="a1", action="update", target="t2", outcome="success")
    append_audit_entry(db, actor="a1", action="delete", target="t3", outcome="denied")

    assert verify_audit_chain(db).valid is True

    # Tamper with entry #2's action
    doc2 = db.collection("audit_logs").document("2")
    original_data = doc2.get().to_dict()
    assert original_data is not None
    doc2.update({"action": "tampered.action"})

    res = verify_audit_chain(db)
    assert res.valid is False
    assert res.broken_seq == 2

    # Restore entry #2, tamper with audit_head/current
    doc2.set(original_data)
    assert verify_audit_chain(db).valid is True

    db.collection("audit_head").document("current").update({"hash": "f" * 64})
    res_head = verify_audit_chain(db)
    assert res_head.valid is False
