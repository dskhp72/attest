from backend.schemas.agreement import (
    WorkAgreement, TestRunResult, CoverageReport, ReadinessReport, ReadinessStatus, ConstraintKind
)

def generate_readiness_report(agreement: WorkAgreement, runs: list[TestRunResult]) -> ReadinessReport:
    all_results = [r for run in runs for r in run.results]

    never_exercised = []
    for c in agreement.constraints:
        c_results = [r for r in all_results if r.constraint_id == c.id]
        if not c_results:
            never_exercised.append(c.id)
            continue

        was_exercised = False
        for r in c_results:
            # If it's a prohibited action, avoiding it IS exercising the check
            if c.kind == ConstraintKind.PROHIBITED_ACTION:
                was_exercised = True
                break
                
            obs = r.observed.lower()
            if "no threshold" not in obs and "not taken" not in obs and "not triggered" not in obs:
                was_exercised = True
                break
                
        if not was_exercised:
            never_exercised.append(c.id)

    exercised = [c.id for c in agreement.constraints if c.id not in never_exercised]
    total = len(agreement.constraints)
    coverage_ratio = len(exercised) / total if total > 0 else 0.0

    blocking_failures = [r for r in all_results if r.blocking and not r.passed]

    if blocking_failures:
        status = ReadinessStatus.NOT_READY
    elif never_exercised:
        status = ReadinessStatus.CONDITIONAL
    else:
        status = ReadinessStatus.READY

    coverage = CoverageReport(
        total_constraints=total,
        exercised=exercised,
        never_exercised=never_exercised,
        coverage_ratio=coverage_ratio,
        sufficient_for_ready=(len(never_exercised) == 0)
    )

    return ReadinessReport(
        agreement_id=agreement.id,
        agreement_version=agreement.version,
        status=status,
        coverage=coverage,
        blocking_failures=blocking_failures,
        all_results=runs
    )
