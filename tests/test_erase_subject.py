"""Erasing a subject from one store, through the erasure module's interface.

``erase_subject`` owns the whole sequence: find, record intent, delete, verify,
record the execution, forget the subject's index rows for that store, seal a
receipt. These tests drive it with an in-memory store, an in-memory audit log
and scan history, and both erasure records, with no app in between.
"""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from vecshield.models import Chunk, Collection, QueryHit, VectorStore
from vecshield_platform.compliance import (
    AuditLog,
    CompletionNotRecorded,
    DeploymentErasureRecord,
    IntentNotRecorded,
    StandaloneErasureRecord,
    erase_subject,
)
from vecshield_platform.compliance.erasure import STANDALONE_RECEIPT_LIMITATION
from vecshield_platform.connectors.base import Connector, UnsupportedCapability
from vecshield_platform.execution import ExecutionError, SafeModeRefused
from vecshield_platform.history import ScanHistory
from vecshield_platform.subject_index import (
    SubjectLocation,
    audit_subject_key,
    candidate_keys,
    subject_key,
)

SUBJECT = "maya.brooks@example-customer.test"
DOCS = [f"Ticket from {SUBJECT} about billing.",
        "A runbook paragraph with nothing identifying in it.",
        f"Follow-up: {SUBJECT.upper()} asked for deletion."]


@pytest.fixture(autouse=True)
def writes_permitted(monkeypatch):
    monkeypatch.setenv("VECSHIELD_SAFE_MODE", "0")


class MemoryStore(Connector):
    """Deletes properly, addresses chunks by id, and answers queries."""

    kind = "memory"

    def __init__(self, texts=DOCS, *, on_delete=None):
        self.chunks = [Chunk(id=str(i), collection="tickets", text=t,
                             embedding=[float(i), 1.0]) for i, t in enumerate(texts)]
        self.on_delete = on_delete

    def capabilities(self):
        return {"delete", "query"}

    def describe(self):
        return VectorStore(kind=self.kind, name=self.kind, endpoint="memory://",
                           collections=self.list_collections())

    def list_collections(self):
        return [Collection(name="tickets", count=len(self._served()))]

    def _served(self):
        return self.chunks

    def iter_chunks(self, collection, batch_size=256):
        yield from list(self.chunks)

    def get_chunks(self, collection, ids):
        wanted = set(ids)
        return [c for c in self._served() if c.id in wanted]

    def query(self, collection, vector, top_k=10, where=None):
        return [QueryHit(id=c.id, score=1.0, text=c.text)
                for c in self._served()][:top_k]

    def delete_chunks(self, collection, ids):
        if self.on_delete:
            self.on_delete()
        before = len(self.chunks)
        self.deleted = getattr(self, "deleted", []) + list(ids)
        self.chunks = [c for c in self.chunks if c.id not in set(ids)]
        return before - len(self.chunks)


class GhostingStore(MemoryStore):
    """Hides deleted chunks from enumeration but keeps serving them."""

    kind = "ghosting"

    def __init__(self, texts=DOCS):
        super().__init__(texts)
        self._all = list(self.chunks)

    def _served(self):
        return self._all


class NotingStore(MemoryStore):
    def erasure_notes(self):
        return {"file_objects_deleted": False,
                "statement": "File objects: not deleted.",
                "limitation": "File objects: not deleted."}


class FailingLog(AuditLog):
    """An audit log whose storage fails on one action."""

    def __init__(self, fail_on: str):
        super().__init__()
        self.fail_on = fail_on

    def append(self, actor, action, target, details=None, timestamp=None):
        if action == self.fail_on:
            raise OSError("disk full")
        return super().append(actor, action, target, details, timestamp)


@pytest.fixture
def history():
    return ScanHistory()


@pytest.fixture
def log():
    return AuditLog()


def _index(history, store_id, chunk_id="0"):
    history.record_subject_locations(
        [SubjectLocation(subject_key=subject_key(SUBJECT, history.subject_salt()),
                         store_id=store_id, collection="tickets", chunk_id=chunk_id,
                         detector="email", surface="text")],
        scan_id=f"scan-{store_id}", coverage_complete=True)


def _erase(store, record, **kw):
    return erase_subject(store, SUBJECT, store="support-kb", record=record,
                         actor="alice", **kw)


def _actions(log):
    return [e.action for e in log.entries]


# --- the sequence ------------------------------------------------------------

def test_intent_is_recorded_before_anything_is_deleted(log, history):
    seen_at_delete = []
    store = MemoryStore(on_delete=lambda: seen_at_delete.extend(_actions(log)))

    _erase(store, DeploymentErasureRecord(log, history))

    assert seen_at_delete == ["erasure_execution_started"]
    assert _actions(log) == ["erasure_execution_started", "erasure_executed",
                             "erasure_receipt"]


def test_a_verified_erasure_seals_a_receipt_and_returns_it(log, history):
    outcome = _erase(MemoryStore(), DeploymentErasureRecord(log, history))

    assert outcome.execution.total_deleted == 2
    assert outcome.receipt["verification_outcome"] == "passed"
    assert outcome.receipt["store"] == "support-kb"
    assert outcome.receipt["store_kind"] == "memory"
    assert log.entries[-1].details == outcome.receipt
    assert outcome.to_dict()["receipt"] == outcome.receipt


def test_audit_details_go_on_the_intent_and_the_execution(log, history):
    _erase(MemoryStore(), DeploymentErasureRecord(log, history),
           audit_details={"execution_mode": "admin"})
    started, executed, _ = log.entries
    assert started.details["execution_mode"] == "admin"
    assert started.details["chunks"] == 2
    assert executed.details["execution_mode"] == "admin"
    assert executed.details["deleted"] == 2


def test_a_subject_with_no_matches_is_assessed_and_nothing_is_sealed(log, history):
    store = MemoryStore(texts=["nothing identifying here"])
    outcome = _erase(store, DeploymentErasureRecord(log, history))

    assert outcome.execution is None and outcome.receipt is None
    assert _actions(log) == ["erasure_assessed"]
    assert outcome.to_dict()["outcome"] == "passed"
    assert outcome.to_dict()["total_deleted"] == 0
    assert "receipt" not in outcome.to_dict()


# --- forgetting (ADR 0006) ---------------------------------------------------

def test_a_verified_erasure_forgets_only_this_stores_index_rows(log, history):
    _index(history, "support-kb", "0")
    _index(history, "support-kb", "2")
    _index(history, "crm-notes")

    outcome = _erase(MemoryStore(), DeploymentErasureRecord(log, history))

    assert outcome.index_rows_removed == 2
    assert outcome.receipt["index_rows_removed"] == 2
    rows = history.lookup_subject(candidate_keys(SUBJECT, history.subject_salt()))
    assert [r["store_id"] for r in rows] == ["crm-notes"]


def test_an_unverified_erasure_forgets_nothing(log, history):
    _index(history, "support-kb")

    outcome = _erase(GhostingStore(), DeploymentErasureRecord(log, history))

    assert outcome.receipt["verification_outcome"] == "failed"
    assert outcome.index_rows_removed is None
    assert outcome.receipt["index_rows_removed"] is None
    assert history.lookup_subject(candidate_keys(SUBJECT, history.subject_salt()))


def test_the_removal_count_is_inside_the_receipt_hash(log, history):
    _index(history, "support-kb")
    receipt = _erase(MemoryStore(), DeploymentErasureRecord(log, history)).receipt
    assert receipt["receipt_hash"] == _rehash(receipt)
    assert _rehash({**receipt, "index_rows_removed": None}) != receipt["receipt_hash"]


# --- the receipt ---------------------------------------------------------------

def _rehash(receipt):
    body = {k: v for k, v in receipt.items() if k != "receipt_hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def test_connector_notes_are_sealed_inside_the_receipt_hash(log, history):
    outcome = _erase(NotingStore(), DeploymentErasureRecord(log, history))
    receipt = outcome.receipt

    assert receipt["connector_notes"]["file_objects_deleted"] is False
    assert "File objects: not deleted." in receipt["limitations"]
    assert receipt["receipt_hash"] == _rehash(receipt)
    assert log.entries[1].details["connector_notes"] == outcome.connector_notes


def test_a_deployment_names_the_subject_by_its_audit_key_only(log, history):
    receipt = _erase(MemoryStore(), DeploymentErasureRecord(log, history)).receipt

    key = audit_subject_key(SUBJECT, history.subject_salt())
    assert receipt["subject"] == key
    assert log.entries[0].details["subject_key"] == key
    assert SUBJECT not in repr([e.details for e in log.entries]).lower()


def test_a_standalone_receipt_does_not_name_the_subject():
    outcome = _erase(MemoryStore(), StandaloneErasureRecord())
    receipt = outcome.receipt

    assert outcome.execution.total_deleted == 2
    assert receipt["subject"] is None
    assert STANDALONE_RECEIPT_LIMITATION in receipt["limitations"]
    assert SUBJECT not in json.dumps(receipt).lower()
    assert receipt["index_rows_removed"] is None
    assert receipt["receipt_hash"] == _rehash(receipt)


def test_the_audit_key_construction_is_unchanged():
    """Keys already in audit logs must stay checkable: this pins the bytes."""
    salt = b"\x01" * 32
    expected = hmac.new(salt, b"vecshield-audit-subject\x00" + SUBJECT.encode(),
                        hashlib.sha256).hexdigest()
    assert audit_subject_key(f"  {SUBJECT.upper()} ", salt) == f"subject-key:{expected}"


# --- refusals and failures -------------------------------------------------------

def test_safe_mode_refuses_before_anything_is_recorded_or_deleted(log, history,
                                                                   monkeypatch):
    monkeypatch.setenv("VECSHIELD_SAFE_MODE", "1")
    store = MemoryStore()
    with pytest.raises(SafeModeRefused):
        _erase(store, DeploymentErasureRecord(log, history))
    assert log.entries == [] and len(store.chunks) == 3


def test_a_store_that_cannot_delete_is_refused_before_the_intent(log, history):
    class ReadOnly(MemoryStore):
        def capabilities(self):
            return {"query"}

    with pytest.raises(UnsupportedCapability):
        _erase(ReadOnly(), DeploymentErasureRecord(log, history))
    assert log.entries == []


def test_an_unwritable_intent_deletes_nothing(history):
    store = MemoryStore()
    with pytest.raises(IntentNotRecorded, match="nothing was deleted"):
        _erase(store, DeploymentErasureRecord(FailingLog("erasure_execution_started"),
                                              history))
    assert len(store.chunks) == 3


def test_an_unwritable_execution_entry_says_the_deletion_happened(history):
    store = MemoryStore()
    with pytest.raises(CompletionNotRecorded, match="2 chunk"):
        _erase(store, DeploymentErasureRecord(FailingLog("erasure_executed"), history))
    assert len(store.chunks) == 1


def test_a_refusal_after_the_intent_is_logged(log, history, monkeypatch):
    """Safe mode switched on between the intent and the delete."""
    class SwitchingLog(AuditLog):
        def append(self, actor, action, target, details=None, timestamp=None):
            if action == "erasure_execution_started":
                monkeypatch.setenv("VECSHIELD_SAFE_MODE", "1")
            return super().append(actor, action, target, details, timestamp)

    log = SwitchingLog()
    with pytest.raises(ExecutionError):
        _erase(MemoryStore(), DeploymentErasureRecord(log, history))
    assert _actions(log) == ["erasure_execution_started", "erasure_execution_refused"]


def test_a_deployment_record_needs_history(log):
    with pytest.raises(ValueError, match="scan history"):
        DeploymentErasureRecord(log, None)


def test_a_store_that_cannot_delete_still_reports_no_matches(log, history):
    """Nothing to delete is an answer, whatever the store can do."""
    class ReadOnly(MemoryStore):
        def capabilities(self):
            return {"query"}

    outcome = _erase(ReadOnly(texts=["nothing identifying"]),
                     DeploymentErasureRecord(log, history))
    assert outcome.to_dict()["outcome"] == "passed"
    assert _actions(log) == ["erasure_assessed"]


# --- under a DSAR ------------------------------------------------------------------

def test_a_dsar_erasure_names_its_dsar_on_every_entry_and_the_receipt(log, history):
    outcome = _erase(MemoryStore(), DeploymentErasureRecord(log, history),
                     dsar_id="dsar-123")
    assert [e.details.get("dsar_id") for e in log.entries] == ["dsar-123"] * 3
    assert outcome.receipt["dsar_id"] == "dsar-123"
    assert outcome.receipt["receipt_version"] == 2


def test_a_direct_erasure_receipt_has_no_dsar(log, history):
    receipt = _erase(MemoryStore(), DeploymentErasureRecord(log, history)).receipt
    assert receipt["dsar_id"] is None
    assert "dsar_id" not in log.entries[0].details


def test_a_reviewed_report_is_executed_as_reviewed(log, history):
    """A chunk that appeared after the review is not deleted unseen; the
    verification reports it instead."""
    from vecshield_platform.compliance import erasure_impact

    store = MemoryStore()
    reviewed = erasure_impact(store, SUBJECT)
    store.chunks.append(Chunk(id="9", collection="tickets", text=f"late: {SUBJECT}",
                              embedding=[9.0, 1.0]))

    outcome = _erase(store, DeploymentErasureRecord(log, history), report=reviewed)

    assert sorted(store.deleted) == ["0", "2"]
    assert outcome.receipt["verification_outcome"] == "failed"
    assert outcome.index_rows_removed is None


def test_an_unverified_erasure_is_verified_later_without_deleting_again(log, history):
    from vecshield_platform.compliance import erasure_impact

    _index(history, "support-kb")
    store = MemoryStore()
    record = DeploymentErasureRecord(log, history)
    reviewed = erasure_impact(store, SUBJECT)
    first = _erase(store, record, verify=False, report=reviewed, dsar_id="dsar-1")
    assert first.receipt["verification_outcome"] == "unverified"
    assert first.index_rows_removed is None

    later = _erase(store, record, report=reviewed, previous=first.execution,
                   dsar_id="dsar-1")

    assert store.deleted == ["0", "2"]                       # deleted once
    assert later.execution.verified
    assert later.index_rows_removed == 1                     # forgotten on verify
    assert later.receipt["receipt_hash"] != first.receipt["receipt_hash"]
    assert _actions(log)[-2:] == ["erasure_verified", "erasure_receipt"]
    assert [e.action for e in log.entries].count("erasure_receipt") == 2


def test_verifying_an_earlier_erasure_needs_its_report(log, history):
    first = _erase(MemoryStore(), DeploymentErasureRecord(log, history), verify=False)
    with pytest.raises(ValueError, match="impact report"):
        _erase(MemoryStore(), DeploymentErasureRecord(log, history),
               previous=first.execution)


def test_an_unrecorded_completion_still_says_what_was_deleted(history):
    with pytest.raises(CompletionNotRecorded) as raised:
        _erase(MemoryStore(), DeploymentErasureRecord(FailingLog("erasure_receipt"),
                                                      history))
    assert raised.value.execution.total_deleted == 2
