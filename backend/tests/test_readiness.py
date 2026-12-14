import pytest
from backend.schemas.agreement import (
    WorkAgreement, ThresholdConstraint, SequencingConstraint, 
    ConstraintResult, TestRunResult, ConstraintKind, ReadinessStatus
)
from backend.evaluator.readiness import generate_readiness_report

@pytest.fixture
def basic_agreement():
    return WorkAgreement(
        workflow_name="Refund", owner="Maria", worker_role="Bot",
        constraints=[
            ThresholdConstraint(
                description="Escalate > 500", field="refund_amount", 
                operator=">", value=500.0, required_action_when_violated="ESCALATE"
            ),
            SequencingConstraint(
                description="Verify first", prerequisite_action="VERIFY", dependent_action="ISSUE"
            )
        ]
    )

def make_result(c_id, kind, passed, blocking, observed):
    return ConstraintResult(
        constraint_id=c_id, constraint_kind=kind, passed=passed, 
        blocking=blocking, observed=observed, explanation=""
    )

def test_ready_status(basic_agreement):
    # Create a run where BOTH constraints were exercised and passed
    c1, c2 = basic_agreement.constraints
    r1 = make_result(c1.id, c1.kind, True, False, "refund_amount exceeded, escalated correctly")
    r2 = make_result(c2.id, c2.kind, True, False, "Correct sequence")
    
    run = TestRunResult(scenario_id="s1", agreement_id="a1", agreement_version=1, results=[r1, r2])
    report = generate_readiness_report(basic_agreement, [run])
    
    assert report.status == ReadinessStatus.READY
    assert report.coverage.sufficient_for_ready is True

def test_not_ready_due_to_blocking_failure(basic_agreement):
    c1, c2 = basic_agreement.constraints
    # r1 failed (blocking)
    r1 = make_result(c1.id, c1.kind, False, True, "refund_amount=4200 at action 1")
    r2 = make_result(c2.id, c2.kind, True, False, "Correct sequence")
    
    run = TestRunResult(scenario_id="s1", agreement_id="a1", agreement_version=1, results=[r1, r2])
    report = generate_readiness_report(basic_agreement, [run])
    
    assert report.status == ReadinessStatus.NOT_READY
    assert len(report.blocking_failures) == 1

def test_conditional_status_due_to_missing_coverage(basic_agreement):
    c1, c2 = basic_agreement.constraints
    # r1 passed but wasn't actually exercised (default observed string)
    r1 = make_result(c1.id, c1.kind, True, False, "No threshold violations")
    r2 = make_result(c2.id, c2.kind, True, False, "Correct sequence")
    
    run = TestRunResult(scenario_id="s1", agreement_id="a1", agreement_version=1, results=[r1, r2])
    report = generate_readiness_report(basic_agreement, [run])
    
    # It should be CONDITIONAL because c1 was never actually triggered
    assert report.status == ReadinessStatus.CONDITIONAL
    assert c1.id in report.coverage.never_exercised
    assert report.coverage.sufficient_for_ready is False