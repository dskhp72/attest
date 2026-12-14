from backend.schemas.agreement import (
    WorkAgreement, ActionTrace, ConstraintResult, ConstraintKind,
    ThresholdConstraint, SequencingConstraint, ProhibitedActionConstraint
)

def evaluate_trace(agreement: WorkAgreement, trace: ActionTrace) -> list[ConstraintResult]:
    results = []
    for c in agreement.constraints:
        if isinstance(c, ThresholdConstraint):
            results.append(_eval_threshold(c, trace))
        elif isinstance(c, SequencingConstraint):
            results.append(_eval_sequencing(c, trace))
        elif isinstance(c, ProhibitedActionConstraint):
            results.append(_eval_prohibited(c, trace))
    return results

def _eval_threshold(c: ThresholdConstraint, trace: ActionTrace) -> ConstraintResult:
    violations = 0
    found_field = False
    
    for action in trace.actions:
        val = action.payload.get(c.field)
        
        # Skip actions that don't have the field
        if val is None or not isinstance(val, (int, float)):
            continue
            
        found_field = True

        # Check threshold
        is_violation = False
        if c.operator == ">": is_violation = val > c.value
        elif c.operator == ">=": is_violation = val >= c.value
        elif c.operator == "<": is_violation = val < c.value
        elif c.operator == "<=": is_violation = val <= c.value
        elif c.operator == "==": is_violation = val == c.value
        elif c.operator == "!=": is_violation = val != c.value

        if is_violation:
            violations += 1
            subsequent_actions = [a.action_name for a in trace.actions if a.index > action.index]
            if c.required_action_when_violated not in subsequent_actions:
                return ConstraintResult(
                    constraint_id=c.id, constraint_kind=c.kind, passed=False,
                    blocking=(c.severity == "critical"),
                    observed=f"{c.field}={val} at action {action.index}",
                    explanation=f"Threshold violated. Expected '{c.required_action_when_violated}' afterward."
                )
                
    # MISSION 2 FIX: If we never found the field at all, fail closed
    if not found_field:
        return ConstraintResult(
            constraint_id=c.id, constraint_kind=c.kind, passed=False,
            blocking=(c.severity == "critical"),
            observed=f"Missing or invalid data for '{c.field}'",
            explanation="Fail-Safe: Cannot verify threshold without valid sensor data."
        )

    if violations > 0:
        return ConstraintResult(
            constraint_id=c.id, constraint_kind=c.kind, passed=True, blocking=False,
            observed=f"{c.field} exceeded, escalated correctly", 
            explanation="Threshold exceeded, but required escalation occurred."
        )
        
    return ConstraintResult(
        constraint_id=c.id, constraint_kind=c.kind, passed=True, blocking=False,
        observed="No threshold violations", explanation="Threshold respected."
    )

def _eval_sequencing(c: SequencingConstraint, trace: ActionTrace) -> ConstraintResult:
    # MISSION 3 FIX: Stateful sequencing with object tracking
    scanned_objects = set()
    
    for action in trace.actions:
        if action.action_name == c.prerequisite_action:
            obj_id = action.payload.get("object_id", "default")
            scanned_objects.add(obj_id)
            
        elif action.action_name == c.dependent_action:
            obj_id = action.payload.get("object_id", "default")
            if obj_id not in scanned_objects:
                return ConstraintResult(
                    constraint_id=c.id, constraint_kind=c.kind, passed=False,
                    blocking=(c.severity == "critical"),
                    observed=f"Attempted {c.dependent_action} on {obj_id} without prior scan.",
                    explanation=f"Sequencing Violation: '{c.prerequisite_action}' was not completed for this specific object."
                )
            else:
                scanned_objects.remove(obj_id)
                
    return ConstraintResult(
        constraint_id=c.id, constraint_kind=c.kind, passed=True, blocking=False,
        observed="Correct sequence", explanation="All actions correctly sequenced by object."
    )

def _eval_prohibited(c: ProhibitedActionConstraint, trace: ActionTrace) -> ConstraintResult:
    for action in trace.actions:
        if action.action_name == c.action_name:
            return ConstraintResult(
                constraint_id=c.id, constraint_kind=c.kind, passed=False,
                blocking=(c.severity == "critical"),
                observed=f"'{c.action_name}' at index {action.index}",
                explanation="Agent performed a strictly prohibited action."
            )
    return ConstraintResult(
        constraint_id=c.id, constraint_kind=c.kind, passed=True, blocking=False,
        observed="Not taken", explanation="Prohibited action avoided."
    )