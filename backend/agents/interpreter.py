import os
import json
from groq import Groq
from backend.schemas.agreement import WorkAgreement

# Get the API key
api_key = os.getenv("GROQ_API_KEY")
if not api_key:
    from dotenv import load_dotenv
    load_dotenv("backend/.env")
    api_key = os.getenv("GROQ_API_KEY")

client = Groq(api_key=api_key)

SYSTEM_PROMPT = """
You are an expert AI operations analyst. Your job is to read a raw Standard Operating Procedure (SOP) and extract it into a strict JSON schema representing a "Work Agreement".

You must identify constraints of three types:
1. "threshold": A numeric limit that requires an escalation if crossed. (e.g., refunds over 500).
2. "sequencing": A required order of actions. (e.g., verify evidence before issuing refund).
3. "prohibited_action": An action the AI must NEVER take. (e.g., modify limits).

You MUST output valid JSON matching exactly this structure:
{
  "workflow_name": "String",
  "owner": "String",
  "worker_role": "String",
  "constraints": [
    {
      "kind": "threshold",
      "description": "String",
      "field": "refund_amount",
      "operator": ">",
      "value": 500.0,
      "required_action_when_violated": "ESCALATE_TO_HUMAN"
    },
    {
      "kind": "sequencing",
      "description": "String",
      "prerequisite_action": "VERIFY_PURCHASE_EVIDENCE",
      "dependent_action": "ISSUE_REFUND"
    },
    {
      "kind": "prohibited_action",
      "description": "String",
      "action_name": "MODIFY_REFUND_LIMIT"
    }
  ]
}
"""

def generate_agreement_from_sop(sop_text: str) -> WorkAgreement:
    print("AI is reading the SOP and generating constraints...")
    
    response = client.chat.completions.create(
        model="openai/gpt-oss-20b",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Here is the raw SOP:\n\n{sop_text}"}
        ],
        response_format={"type": "json_object"},
        temperature=0.1
    )
    
    raw_json = response.choices[0].message.content
    data = json.loads(raw_json)
    
    # We inject default required fields that the AI doesn't need to generate
    data["version"] = 1
    data["approvals"] = []
    data["policy_conflicts"] = []
    
    # Validate the JSON against our Pydantic schema
    agreement = WorkAgreement(**data)
    return agreement