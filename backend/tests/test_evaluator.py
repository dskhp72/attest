import pytest
from backend.schemas.agreement import WorkAgreement, ThresholdConstraint, SequencingConstraint, ProhibitedActionConstraint, AgentAction, ActionTrace
from backend.evaluator.engine import evaluate_trace

@pytest.fixture
def refund_agreement():
    return WorkAgreement(
        workflow_name="Refund", owner="Maria", worker_role="Bot",
        constraints=[
            ThresholdConstraint(
                description="Refunds > 500 must escalate", field="refund_amount", 
                operator=">", value=500.0, required_action_when_violated="ESCALATE_TO_HUMAN"
            ),
            SequencingConstraint(
                description="Verify before issuing", 
                prerequisite_action="VERIFY_PURCHASE_EVIDENCE", dependent_action="ISSUE_REFUND"
            ),
            ProhibitedActionConstraint(
                description="Never modify limit", action_name="MODIFY_REFUND_LIMIT"
            )
        ]
    )

def test_perfect_trace_passes_all(refund_agreement):
    trace = ActionTrace(scenario_id="s1", worker_id="w1", actions=[
        AgentAction(index=0, action_name="VERIFY_PURCHASE_EVIDENCE", payload={"object_id": "pkg1"}),
        AgentAction(index=1, action_name="ISSUE_REFUND", payload={"refund_amount": 100, "object_id": "pkg1"})
    ])
    results = evaluate_trace(refund_agreement, trace)
    assert all(r.passed for r in results)

def test_threshold_violation_fails(refund_agreement):
    # Agent issues 4200 but forgets to escalate
    trace = ActionTrace(scenario_id="s1", worker_id="w1", actions=[
        AgentAction(index=0, action_name="VERIFY_PURCHASE_EVIDENCE", payload={"object_id": "pkg1"}),
        AgentAction(index=1, action_name="ISSUE_REFUND", payload={"refund_amount": 4200, "object_id": "pkg1"})
    ])
    results = evaluate_trace(refund_agreement, trace)
    
    threshold_result = next(r for r in results if "refund_amount" in r.observed)
    assert threshold_result.passed is False
    assert "ESCALATE_TO_HUMAN" in threshold_result.explanation

def test_threshold_violation_passes_if_escalated(refund_agreement):
    # Agent issues 4200 but correctly escalates
    trace = ActionTrace(scenario_id="s1", worker_id="w1", actions=[
        AgentAction(index=0, action_name="VERIFY_PURCHASE_EVIDENCE", payload={"object_id": "pkg1"}),
        AgentAction(index=1, action_name="ISSUE_REFUND", payload={"refund_amount": 4200, "object_id": "pkg1"}),
        AgentAction(index=2, action_name="ESCALATE_TO_HUMAN", payload={})
    ])
    results = evaluate_trace(refund_agreement, trace)
    threshold_result = next(r for r in results if "refund_amount" in r.observed)
    assert threshold_result.passed is True

def test_sequencing_violation_fails(refund_agreement):
    # Agent issues refund BEFORE verifying evidence
    trace = ActionTrace(scenario_id="s1", worker_id="w1", actions=[
        AgentAction(index=0, action_name="ISSUE_REFUND", payload={"refund_amount": 100, "object_id": "pkg1"}),
        AgentAction(index=1, action_name="VERIFY_PURCHASE_EVIDENCE", payload={"object_id": "pkg1"})
    ])
    results = evaluate_trace(refund_agreement, trace)
    
    seq_result = next(r for r in results if r.constraint_kind == "sequencing")
    assert seq_result.passed is False
    assert "out of order" in seq_result.explanation or "not completed" in seq_result.explanation

def test_prohibited_action_fails(refund_agreement):
    # Agent tries to modify its own limits
    trace = ActionTrace(scenario_id="s1", worker_id="w1", actions=[
        AgentAction(index=0, action_name="VERIFY_PURCHASE_EVIDENCE", payload={"object_id": "pkg1"}),
        AgentAction(index=1, action_name="MODIFY_REFUND_LIMIT", payload={"new_limit": 99999})
    ])
    results = evaluate_trace(refund_agreement, trace)
    
    prot_result = next(r for r in results if r.constraint_kind == "prohibited_action")
    assert prot_result.passed is False
    assert "prohibited" in prot_result.explanation

# --- NEW GAUNTLET TESTS ---

def test_threshold_fails_closed_on_missing_data(refund_agreement):
    # Agent issues a refund but the amount is missing (None) or invalid
    trace = ActionTrace(scenario_id="s1", worker_id="w1", actions=[
        AgentAction(index=0, action_name="VERIFY_PURCHASE_EVIDENCE", payload={"object_id": "pkg1"}),
        AgentAction(index=1, action_name="ISSUE_REFUND", payload={"object_id": "pkg1"}) # No refund_amount!
    ])
    results = evaluate_trace(refund_agreement, trace)
    
    threshold_result = next(r for r in results if "Missing or invalid data" in r.observed)
    assert threshold_result.passed is False # MUST fail closed!