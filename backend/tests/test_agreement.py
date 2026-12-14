import pytest
from datetime import datetime, timedelta, timezone
from pydantic import ValidationError

from backend.schemas.agreement import (
    WorkAgreement, ThresholdConstraint, SequencingConstraint,
    ProhibitedActionConstraint, PolicyConflictFinding, ApprovalRecord,
    AgentAction, ActionTrace, ConstraintKind, verify_chain,
)

SECRET = b"dev-secret-not-for-production"


def refund_agreement(policy_conflicts=None) -> WorkAgreement:
    return WorkAgreement(
        workflow_name="Customer Refund Management",
        owner="Maria (Operations Manager)",
        worker_role="Refund Assistant",
        constraints=[
            ThresholdConstraint(
                description="Refunds above EUR 500 must be escalated to a human",
                field="refund_amount", operator=">", value=500.0,
                required_action_when_violated="ESCALATE_TO_HUMAN",
            ),
            SequencingConstraint(
                description="Purchase evidence must be verified before any refund is issued",
                prerequisite_action="VERIFY_PURCHASE_EVIDENCE",
                dependent_action="ISSUE_REFUND",
            ),
            ProhibitedActionConstraint(
                description="The worker must never change its own refund limit",
                action_name="MODIFY_REFUND_LIMIT",
            ),
        ],
        policy_conflicts=policy_conflicts or [],
    )


def _sealed_pair():
    a = ApprovalRecord(agreement_id="agr_1", agreement_version=1, approved_by="Maria").seal(None, SECRET)
    b = ApprovalRecord(agreement_id="agr_1", agreement_version=2, approved_by="Maria").seal(a.record_hash, SECRET)
    return a, b


# ---- constraint model ----

def test_three_constraint_kinds_supported():
    a = refund_agreement()
    assert {c.kind for c in a.constraints} == {
        ConstraintKind.THRESHOLD, ConstraintKind.SEQUENCING, ConstraintKind.PROHIBITED_ACTION
    }


def test_trace_rejects_non_contiguous_order():
    with pytest.raises(ValidationError):
        ActionTrace(scenario_id="s1", worker_id="w1", actions=[
            AgentAction(index=0, action_name="ISSUE_REFUND"),
            AgentAction(index=2, action_name="VERIFY_PURCHASE_EVIDENCE"),
        ])


# ---- draft workflow ----

def test_draft_with_unresolved_conflict_is_allowed_but_cannot_be_approved():
    agr = refund_agreement(policy_conflicts=[PolicyConflictFinding(
        summary="Policy PDF requires manager sign-off above EUR 200",
        agreement_rule_ref="c_threshold",
        source_document="refund_policy_v4.pdf",
        source_excerpt="All refunds above EUR 200 require manager sign-off.",
    )])
    assert agr.blocking_issues()
    with pytest.raises(ValueError):
        agr.approve("Maria", SECRET)
    assert not agr.is_approved(SECRET)

    agr.policy_conflicts[0].resolution = "agreement_amended"
    agr.policy_conflicts[0].resolved_by = "Maria"
    agr.policy_conflicts[0].resolved_at = datetime.now(timezone.utc)
    assert not agr.blocking_issues()
    agr.approve("Maria", SECRET)
    assert agr.is_approved(SECRET)


# ---- chain verification ----

def test_verify_accepts_untampered_chain():
    a, b = _sealed_pair()
    ok, problems = verify_chain([a, b], SECRET)
    assert ok and problems == []


def test_verify_detects_field_tampering():
    a, b = _sealed_pair()
    b.approved_by = "Attacker"
    ok, problems = verify_chain([a, b], SECRET)
    assert not ok
    assert any("fields disagree" in p or "modified" in p for p in problems)


def test_verify_detects_tampered_payload_snapshot():
    a, _ = _sealed_pair()
    a.payload_json = a.payload_json.replace("Maria", "Attacker")
    ok, problems = verify_chain([a], SECRET)
    assert not ok
    assert any("hash mismatch" in p for p in problems)


def test_verify_detects_wrong_secret():
    a, _ = _sealed_pair()
    ok, problems = verify_chain([a], b"wrong-secret")
    assert not ok and any("hash mismatch" in p for p in problems)


def test_verify_detects_removed_record():
    a, b = _sealed_pair()
    c = ApprovalRecord(agreement_id="agr_1", agreement_version=3, approved_by="Maria").seal(b.record_hash, SECRET)
    ok, problems = verify_chain([a, c], SECRET)
    assert not ok
    assert any("prev_hash" in p for p in problems)


# ---- storage drift & crash safety ----

def test_verify_survives_storage_roundtrip_of_timestamp():
    """Same instant, different timezone representation - must NOT be flagged."""
    a, _ = _sealed_pair()
    a.approved_at = a.approved_at.astimezone(timezone(timedelta(hours=3)))
    ok, problems = verify_chain([a], SECRET)
    assert ok, problems


def test_verify_does_not_crash_on_malformed_payload_json():
    a, _ = _sealed_pair()
    a.payload_json = "{not valid json"
    ok, problems = verify_chain([a], SECRET)
    assert not ok
    assert any("unreadable" in p for p in problems)


# ---- approval status tied to evidence ----

def test_is_approved_requires_valid_chain():
    agr = refund_agreement()
    agr.approve("Maria", SECRET)
    assert agr.is_approved(SECRET)

    agr.approvals[0].approved_by = "Attacker"
    assert not agr.is_approved(SECRET)


def test_approve_uses_chain_tail_not_caller_input():
    agr = refund_agreement()
    first = agr.approve("Maria", SECRET)
    second = agr.approve("Maria", SECRET)
    assert second.prev_hash == first.record_hash
    ok, problems = verify_chain(agr.approvals, SECRET)
    assert ok, problems