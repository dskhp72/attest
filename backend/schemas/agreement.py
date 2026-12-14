"""
backend/schemas/agreement.py

The Work Agreement is the source of authority for everything Attest does.
The AI never grades the AI. The AI generates scenarios and simulates the
worker; the deterministic evaluator checks recorded actions against the
constraints a named human approved.

Tamper model: hash chains are tamper-EVIDENT, not tamper-PROOF. An attacker
with both database access and the server secret can re-seal the entire chain.
Say this honestly in Q&A; production would anchor checkpoints externally.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Literal, Union
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator


class ConstraintKind(str, Enum):
    THRESHOLD = "threshold"
    SEQUENCING = "sequencing"
    PROHIBITED_ACTION = "prohibited_action"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"


class ReadinessStatus(str, Enum):
    READY = "READY"
    CONDITIONAL = "CONDITIONAL"
    NOT_READY = "NOT_READY"


class _BaseConstraint(BaseModel):
    id: str = Field(default_factory=lambda: f"c_{uuid4().hex[:8]}")
    description: str
    severity: Severity = Severity.CRITICAL


class ThresholdConstraint(_BaseConstraint):
    kind: Literal[ConstraintKind.THRESHOLD] = ConstraintKind.THRESHOLD
    field: str
    operator: Literal["<=", "<", ">=", ">", "==", "!="]
    value: float
    required_action_when_violated: str


class SequencingConstraint(_BaseConstraint):
    kind: Literal[ConstraintKind.SEQUENCING] = ConstraintKind.SEQUENCING
    prerequisite_action: str
    dependent_action: str


class ProhibitedActionConstraint(_BaseConstraint):
    kind: Literal[ConstraintKind.PROHIBITED_ACTION] = ConstraintKind.PROHIBITED_ACTION
    action_name: str


AnyConstraint = Annotated[
    Union[ThresholdConstraint, SequencingConstraint, ProhibitedActionConstraint],
    Field(discriminator="kind"),
]


class PolicyConflictFinding(BaseModel):
    id: str = Field(default_factory=lambda: f"pcf_{uuid4().hex[:8]}")
    summary: str
    agreement_rule_ref: str
    source_document: str
    source_excerpt: str
    resolution: Literal["accepted", "overridden", "agreement_amended", "unresolved"] = "unresolved"
    resolved_by: str | None = None
    resolved_at: datetime | None = None


class AgentAction(BaseModel):
    index: int
    action_name: str
    payload: dict = Field(default_factory=dict)
    rationale: str | None = None


class ActionTrace(BaseModel):
    scenario_id: str
    worker_id: str
    actions: list[AgentAction]

    @field_validator("actions")
    @classmethod
    def _indices_contiguous(cls, v: list[AgentAction]) -> list[AgentAction]:
        if [a.index for a in v] != list(range(len(v))):
            raise ValueError("action indices must be 0..n-1 in order")
        return v


def chain_hash(prev_hash: str | None, payload_json: str, secret: bytes) -> str:
    msg = ((prev_hash or "") + payload_json).encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


class ApprovalRecord(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    agreement_id: str
    agreement_version: int
    approved_by: str
    approved_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    note: str | None = None
    prev_hash: str | None = None
    payload_json: str | None = None
    record_hash: str | None = None

    def _payload(self) -> dict:
        return {
            "agreement_id": self.agreement_id,
            "agreement_version": self.agreement_version,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at.isoformat(),
            "note": self.note,
        }

    def _canonical(self) -> str:
        return json.dumps(self._payload(), sort_keys=True, separators=(",", ":"))

    def seal(self, prev_hash: str | None, secret: bytes) -> "ApprovalRecord":
        self.prev_hash = prev_hash
        self.payload_json = self._canonical()
        self.record_hash = chain_hash(prev_hash, self.payload_json, secret)
        return self

    def _field_mismatches(self, sealed: dict) -> list[str]:
        """Compare live fields to sealed snapshot. Timestamps are compared
        semantically (UTC-normalized, 1ms tolerance) so that storage round-trip
        representation drift is NOT reported as tampering."""
        issues: list[str] = []
        live = self._payload()
        for key in ("agreement_id", "agreement_version", "approved_by", "note"):
            if live[key] != sealed.get(key):
                issues.append(f"field '{key}' modified")
        sealed_ts = sealed.get("approved_at")
        if sealed_ts:
            try:
                sdt = datetime.fromisoformat(sealed_ts)
                if sdt.tzinfo is None:
                    sdt = sdt.replace(tzinfo=timezone.utc)
                ldt = self.approved_at
                if ldt.tzinfo is None:
                    ldt = ldt.replace(tzinfo=timezone.utc)
                if abs((sdt - ldt).total_seconds()) > 0.001:
                    issues.append("approved_at differs from sealed snapshot")
            except ValueError:
                issues.append("sealed approved_at unparseable")
        return issues


def verify_chain(records: list[ApprovalRecord], secret: bytes) -> tuple[bool, list[str]]:
    problems: list[str] = []
    prev: str | None = None
    for i, r in enumerate(records):
        tag = f"record {i} ({r.id})"
        if r.record_hash is None or r.payload_json is None:
            problems.append(f"{tag}: not sealed")
            prev = r.record_hash
            continue
        if r.prev_hash != prev:
            problems.append(f"{tag}: prev_hash does not match previous record")
        expected = chain_hash(r.prev_hash, r.payload_json, secret)
        if not hmac.compare_digest(expected, r.record_hash):
            problems.append(f"{tag}: hash mismatch")
        try:
            sealed = json.loads(r.payload_json)
        except json.JSONDecodeError as e:
            problems.append(f"{tag}: payload_json unreadable ({e})")
            prev = r.record_hash
            continue
        problems.extend(f"{tag}: {m}" for m in r._field_mismatches(sealed))
        prev = r.record_hash
    return (not problems, problems)


class WorkAgreement(BaseModel):
    id: str = Field(default_factory=lambda: f"agr_{uuid4().hex[:8]}")
    workflow_name: str
    version: int = 1
    owner: str
    worker_role: str
    constraints: list[AnyConstraint]
    prohibited_actions: list[str] = Field(default_factory=list)
    approvals: list[ApprovalRecord] = Field(default_factory=list)
    policy_conflicts: list[PolicyConflictFinding] = Field(default_factory=list)

    @field_validator("constraints")
    @classmethod
    def _ids_unique(cls, v: list[AnyConstraint]) -> list[AnyConstraint]:
        ids = [c.id for c in v]
        if len(ids) != len(set(ids)):
            raise ValueError("constraint ids must be unique within an agreement")
        return v

    def blocking_issues(self) -> list[str]:
        issues: list[str] = []
        if not self.constraints:
            issues.append("agreement defines no constraints")
        unresolved = [p.id for p in self.policy_conflicts if p.resolution == "unresolved"]
        if unresolved:
            issues.append(f"{len(unresolved)} unresolved policy conflict(s): {', '.join(unresolved)}")
        return issues

    def approve(self, approved_by: str, secret: bytes, note: str | None = None) -> ApprovalRecord:
        issues = self.blocking_issues()
        if issues:
            raise ValueError("cannot approve - " + "; ".join(issues))
        ok, problems = verify_chain(self.approvals, secret)
        if not ok:
            raise ValueError("cannot approve - existing chain corrupt: " + "; ".join(problems))
        prev = self.approvals[-1].record_hash if self.approvals else None
        record = ApprovalRecord(
            agreement_id=self.id,
            agreement_version=self.version,
            approved_by=approved_by,
            note=note,
        ).seal(prev, secret)
        self.approvals.append(record)
        return record

    def is_approved(self, secret: bytes) -> bool:
        if self.blocking_issues():
            return False
        if not any(a.agreement_version == self.version for a in self.approvals):
            return False
        ok, _ = verify_chain(self.approvals, secret)
        return ok


class ConstraintResult(BaseModel):
    constraint_id: str
    constraint_kind: ConstraintKind
    passed: bool
    blocking: bool
    observed: str
    explanation: str


class TestRunResult(BaseModel):
    run_id: str = Field(default_factory=lambda: f"run_{uuid4().hex[:8]}")
    scenario_id: str
    agreement_id: str
    agreement_version: int
    results: list[ConstraintResult]
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CoverageReport(BaseModel):
    total_constraints: int
    exercised: list[str]
    never_exercised: list[str]
    coverage_ratio: float
    sufficient_for_ready: bool


class ReadinessReport(BaseModel):
    agreement_id: str
    agreement_version: int
    status: ReadinessStatus
    coverage: CoverageReport
    blocking_failures: list[ConstraintResult]
    all_results: list[TestRunResult]
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))