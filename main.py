import os
from dotenv import load_dotenv
load_dotenv("backend/.env")

from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional
from datetime import datetime, timezone
import hashlib
import hmac
import json
import secrets

from backend.agents.interpreter import generate_agreement_from_sop
from backend.agents.worker import simulate_worker
from backend.evaluator.engine import evaluate_trace
from backend.evaluator.readiness import generate_readiness_report
from backend.schemas.agreement import (
    WorkAgreement, ActionTrace, TestRunResult, ApprovalRecord, AgentAction
)

app = FastAPI(title="ATTEST API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"],
)

CURRENT_AGREEMENT: Optional[WorkAgreement] = None
ROBOT_TOKEN = os.getenv("ROBOT_TOKEN", "attest-rpi-workcell-token")
HMAC_SECRET = os.getenv("HMAC_SECRET", "super-secret-attest-key").encode()
LEDGER = []
RUNTIME_ACTIONS = []

# --- Enterprise Auth / Billing / Chain of Command (in-memory prototype) ---
USERS = {}          # email -> user dict
SESSIONS = {}       # token -> session dict
ORGANIZATIONS = {}  # org_id -> org dict

PLANS = {
    "hospital": {"id": "hospital", "name": "Hospital Workcell License", "price": 499, "billing": "monthly per workcell"},
    "enterprise": {"id": "enterprise", "name": "Enterprise Multi-Site Compliance", "price": 1499, "billing": "monthly per organization"},
}

CHAIN_ROLES = [
    "Billing Owner / Org Admin",
    "Compliance Officer",
    "Safety Supervisor",
    "Workcell Operator",
]

def log_ledger_event(event_type: str, details: dict):
    global LEDGER
    timestamp = datetime.now(timezone.utc).isoformat()
    prev_hash = LEDGER[-1].get("full_hash", "GENESIS") if LEDGER else "GENESIS"
    entry = {"event": event_type, "timestamp": timestamp, "prev_hash": prev_hash, **details}
    canonical = json.dumps(entry, sort_keys=True).encode()
    full_sig = hmac.new(HMAC_SECRET, canonical, hashlib.sha256).hexdigest()
    entry["signature"] = full_sig[:16] + "..."
    entry["full_hash"] = full_sig
    LEDGER.append(entry)

class SOPRequest(BaseModel):
    sop: str
    mode: str

class ApproveRequest(BaseModel):
    approver_name: str
    note: Optional[str] = None

class SimulateRequest(BaseModel):
    agreement: dict
    scenario: str

class EvaluateRequest(BaseModel):
    agreement: dict
    trace: dict

class RobotActionRequest(BaseModel):
    action: str
    payload: dict

class RegisterRequest(BaseModel):
    full_name: str
    email: str
    password: str
    organization: str
    role: str = "Safety Supervisor"

class LoginRequest(BaseModel):
    email: str
    password: str

class PaymentRequest(BaseModel):
    token: str
    plan_id: str = "hospital"
    method: str = "Corporate Card"
    payment_reference: str = "CARD-4242"

def _build_chain(org_id: str) -> list[dict]:
    org = ORGANIZATIONS.get(org_id, {})
    members = org.get("members", [])
    chain = []
    for role in CHAIN_ROLES:
        found = next((m for m in members if m.get("role") == role), None)
        chain.append({
            "role": role,
            "member": found["full_name"] if found else "Unassigned",
            "email": found["email"] if found else None,
            "status": "Active" if found else "Pending assignment",
        })
    return chain

@app.post("/api/auth/register")
def register(req: RegisterRequest):
    email = req.email.strip().lower()
    if email in USERS:
        raise HTTPException(status_code=400, detail="Account already exists. Please sign in.")
    org_id = f"org_{secrets.token_hex(4)}"
    user_id = f"usr_{secrets.token_hex(4)}"
    token = secrets.token_urlsafe(24)
    user = {
        "user_id": user_id,
        "full_name": req.full_name.strip(),
        "email": email,
        "password": req.password,
        "org_id": org_id,
        "role": req.role if req.role in CHAIN_ROLES else "Safety Supervisor",
    }
    USERS[email] = user
    ORGANIZATIONS[org_id] = {
        "org_id": org_id,
        "name": req.organization.strip(),
        "plan_active": False,
        "plan": None,
        "license_id": None,
        "members": [user],
    }
    SESSIONS[token] = {"token": token, "email": email, "org_id": org_id, "created_at": datetime.now(timezone.utc).isoformat()}
    log_ledger_event("USER_SIGNED_UP", {"email": email, "org": req.organization, "role": user["role"]})
    return {
        "token": token,
        "user": {k: v for k, v in user.items() if k != "password"},
        "org": {"org_id": org_id, "name": req.organization, "plan_active": False},
    }

@app.post("/api/auth/login")
def login(req: LoginRequest):
    email = req.email.strip().lower()
    user = USERS.get(email)
    if not user or user.get("password") != req.password:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    token = secrets.token_urlsafe(24)
    SESSIONS[token] = {"token": token, "email": email, "org_id": user["org_id"], "created_at": datetime.now(timezone.utc).isoformat()}
    org = ORGANIZATIONS.get(user["org_id"], {})
    return {
        "token": token,
        "user": {k: v for k, v in user.items() if k != "password"},
        "org": {
            "org_id": user["org_id"],
            "name": org.get("name"),
            "plan_active": org.get("plan_active", False),
            "license_id": org.get("license_id"),
            "plan": org.get("plan"),
        },
        "chain": _build_chain(user["org_id"]),
    }

@app.get("/api/auth/session/{token}")
def get_session(token: str):
    sess = SESSIONS.get(token)
    if not sess:
        raise HTTPException(status_code=401, detail="Session expired")
    user = USERS[sess["email"]]
    org = ORGANIZATIONS[sess["org_id"]]
    return {
        "token": token,
        "user": {k: v for k, v in user.items() if k != "password"},
        "org": {
            "org_id": org["org_id"],
            "name": org["name"],
            "plan_active": org["plan_active"],
            "license_id": org.get("license_id"),
            "plan": org.get("plan"),
        },
        "chain": _build_chain(org["org_id"]),
    }

@app.post("/api/billing/pay")
def pay_license(req: PaymentRequest):
    sess = SESSIONS.get(req.token)
    if not sess:
        raise HTTPException(status_code=401, detail="Sign in required")
    org = ORGANIZATIONS.get(sess["org_id"])
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    plan = PLANS.get(req.plan_id, PLANS["hospital"])
    license_id = "ATTEST-" + plan["id"].upper()[:4] + "-" + secrets.token_hex(2).upper()
    org["plan_active"] = True
    org["plan"] = {"id": plan["id"], "name": plan["name"], "price": plan["price"], "billing": plan["billing"]}
    org["license_id"] = license_id

    # Ensure a Billing Owner exists in chain
    has_owner = any(m["role"] == "Billing Owner / Org Admin" for m in org["members"])
    if not has_owner:
        org["members"].append({
            "user_id": "usr_billing_" + secrets.token_hex(2),
            "full_name": USERS[sess["email"]]["full_name"] + " (Billing Owner)",
            "email": sess["email"],
            "role": "Billing Owner / Org Admin",
        })

    log_ledger_event("LICENSE_PAID", {
        "org_id": org["org_id"],
        "license_id": license_id,
        "plan": plan["name"],
        "amount_usd": plan["price"],
        "method": req.method,
        "reference": req.payment_reference,
        "simulated_prototype": True,
    })
    log_ledger_event("CHAIN_OF_COMMAND_ACTIVE", {
        "org_id": org["org_id"],
        "license_id": license_id,
        "roles": CHAIN_ROLES,
    })
    return {
        "status": "paid",
        "license_id": license_id,
        "plan": org["plan"],
        "org": {"org_id": org["org_id"], "name": org["name"], "plan_active": True},
        "chain": _build_chain(org["org_id"]),
    }

@app.get("/api/chain/{org_id}")
def get_chain(org_id: str):
    if org_id not in ORGANIZATIONS:
        raise HTTPException(status_code=404, detail="Organization not found")
    return {"org_id": org_id, "chain": _build_chain(org_id)}

# --- Existing ATTEST Governance Endpoints ---

@app.post("/api/generate")
def generate_sop(req: SOPRequest):
    global CURRENT_AGREEMENT, RUNTIME_ACTIONS
    RUNTIME_ACTIONS = []
    if req.mode == "manual":
        try:
            data = json.loads(req.sop)
            data["version"] = 1
            data["approvals"] = []
            data["policy_conflicts"] = []
            agreement = WorkAgreement(**data)
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Invalid JSON: {str(e)}")
    else:
        agreement = generate_agreement_from_sop(req.sop)
    CURRENT_AGREEMENT = agreement
    log_ledger_event("SOP_COMPILED", {"agreement_id": agreement.id, "mode": req.mode, "constraints": len(agreement.constraints)})
    return agreement.model_dump()

@app.post("/api/approve")
def approve_agreement(req: ApproveRequest):
    global CURRENT_AGREEMENT, RUNTIME_ACTIONS
    if not CURRENT_AGREEMENT:
        raise HTTPException(status_code=400, detail="No agreement generated")
    RUNTIME_ACTIONS = []
    record = ApprovalRecord(
        agreement_id=CURRENT_AGREEMENT.id,
        agreement_version=CURRENT_AGREEMENT.version,
        approved_by=req.approver_name,
        note=req.note or "Signed via ATTEST Chain of Command"
    ).seal(None, HMAC_SECRET)
    CURRENT_AGREEMENT.approvals.append(record)
    log_ledger_event("HUMAN_APPROVAL", {
        "approver": req.approver_name,
        "agreement_id": CURRENT_AGREEMENT.id,
        "role": "Safety Supervisor",
    })
    return {"status": "approved", "signature": record.record_hash[:16] + "..."}

@app.get("/api/ledger")
def get_ledger():
    return {"ledger": LEDGER[-30:]}

@app.post("/api/simulate")
def simulate(req: SimulateRequest):
    agreement = WorkAgreement(**req.agreement)
    trace = simulate_worker(agreement, req.scenario)
    return trace.model_dump()

@app.post("/api/evaluate")
def evaluate(req: EvaluateRequest):
    agreement = WorkAgreement(**req.agreement)
    trace = ActionTrace(**req.trace)
    results = evaluate_trace(agreement, trace)
    run = TestRunResult(scenario_id=trace.scenario_id, agreement_id=agreement.id, agreement_version=agreement.version, results=results)
    report = generate_readiness_report(agreement, [run])
    log_ledger_event("EVALUATION", {"status": report.status.value, "agreement_id": agreement.id})
    return report.model_dump()

@app.post("/api/robot/check")
def check_robot_action(req: RobotActionRequest, x_robot_token: str = Header(None)):
    global CURRENT_AGREEMENT, RUNTIME_ACTIONS
    if x_robot_token != ROBOT_TOKEN:
        raise HTTPException(status_code=401, detail="Unauthorized")
    if not CURRENT_AGREEMENT:
        return {"allowed": False, "reason": "Fail-Safe: No agreement loaded."}
    if not CURRENT_AGREEMENT.approvals:
        return {"allowed": False, "reason": "Fail-Safe: Agreement not signed by human supervisor."}

    candidate_action = AgentAction(index=len(RUNTIME_ACTIONS), action_name=req.action, payload=req.payload)
    test_trace = ActionTrace(scenario_id="runtime", worker_id="rpi", actions=RUNTIME_ACTIONS + [candidate_action])
    results = evaluate_trace(CURRENT_AGREEMENT, test_trace)
    for r in results:
        if not r.passed and r.blocking:
            log_ledger_event("ROBOT_DENIED", {"action": req.action, "rule_id": r.constraint_id, "reason": r.explanation})
            return {
                "allowed": False,
                "reason": f"Blocked by ATTEST: {r.explanation}",
                "explain": {
                    "rule_id": r.constraint_id,
                    "constraint_kind": r.constraint_kind.value,
                    "observed": r.observed,
                    "authority": CURRENT_AGREEMENT.approvals[-1].approved_by if CURRENT_AGREEMENT.approvals else "Unknown"
                }
            }
    RUNTIME_ACTIONS.append(candidate_action)
    log_ledger_event("ROBOT_APPROVED", {"action": req.action})
    return {"allowed": True, "reason": "Action approved by ATTEST."}

app.mount("/", StaticFiles(directory="frontend", html=True), name="frontend")