"""Purpose-based access control: RBAC asks "who are you?", this also asks "why?".

Each data asset in a (fake) data catalogue carries its INTENDED purposes and its PROHIBITED
purposes. Each request carries an ACCESS purpose. The policy allows a read only when:

    P1  a purpose was declared at all (no purpose -> deny: fail closed)
    P2  the caller is authorised to claim that purpose (from the IdP / HR record, never from
        the prompt or a request field the caller controls)
    P3  the access purpose equals, or is a child of, one of the asset's intended purposes
        (purposes form a tree: "support.refund" is a kind of "support")
    P4  the access purpose is not, and is not a child of, a prohibited purpose; DENY WINS over
        any allow
    P5  for an agent: it holds an active task grant for this task, this purpose and this asset,
        and the user it acts for passes P2-P4 too (the agent never has more purpose than the user)

``naive_rbac()`` is the baseline most RAG prototypes have: role may read the classification,
so the read happens, whatever it is for.

Educational lab with FAKE data. Run from the repository root:

    python 03-rag-security/access-control/lab/purpose_access.py
"""

from dataclasses import dataclass, field
from datetime import datetime

PURPOSE_PARENT = {
    "support": None, "support.refund": "support", "support.quality_review": "support",
    "fraud": None, "fraud.investigation": "fraud",
    "marketing": None, "marketing.recommendation": "marketing",
    "model_training": None, "model_training.support_bot": "model_training",
    "model_training.sales_recommender": "model_training",
    "hr": None, "hr.payroll": "hr",
    "security": None, "security.incident_response": "security",
}

CATALOG = {
    "call-recordings": {"classification": "confidential", "owner": "Head of Support",
                        "intended": {"support", "security.incident_response", "model_training.support_bot"},
                        "prohibited": {"marketing"}},
    "refund-tickets": {"classification": "internal", "owner": "Head of Support",
                       "intended": {"support.refund", "fraud"}, "prohibited": set()},
    "chat-transcripts": {"classification": "confidential", "owner": "Head of Support",
                         "intended": {"support", "model_training"},
                         "prohibited": {"model_training.sales_recommender"}},  # set by the privacy officer
    "salary-bands": {"classification": "restricted", "owner": "HR Director",
                     "intended": {"hr.payroll"}, "prohibited": {"model_training"}},
}

# Which purposes each person or agent may CLAIM. Kept by the organisation (role, team, case
# assignment); a value typed into a prompt never changes it.
AUTHORISED_PURPOSES = {
    "alice@contoso.example": {"support"},
    "dev@contoso.example": {"model_training", "marketing"},
    "soc@contoso.example": {"security.incident_response"},
    "hana@contoso.example": {"hr.payroll"},
    "agent:refund-bot": {"support.refund"},
}

ROLES = {
    "alice@contoso.example": "support_agent", "dev@contoso.example": "data_scientist",
    "soc@contoso.example": "soc_analyst", "hana@contoso.example": "hr_officer",
    "agent:refund-bot": "agent",
}
ROLE_MAY_READ = {
    "support_agent": {"internal", "confidential"},
    "data_scientist": {"internal", "confidential", "restricted"},  # broad, as data-science roles often are
    "soc_analyst": {"internal", "confidential"},
    "hr_officer": {"internal", "confidential", "restricted"},
    "agent": {"internal", "confidential"},
}


@dataclass(frozen=True)
class TaskGrant:
    task_id: str
    agent: str
    on_behalf_of: str
    purpose: str
    assets: frozenset
    expires_at: datetime


@dataclass
class Request:
    principal: str
    asset: str
    purpose: str | None = None
    task_id: str | None = None
    prompt: str = ""


@dataclass
class Decision:
    allow: bool
    reasons: list = field(default_factory=list)


def is_within(purpose: str, ancestor: str) -> bool:
    """True if ``purpose`` is ``ancestor`` or one of its children (walk up the tree)."""
    p = purpose
    while p is not None:
        if p == ancestor:
            return True
        p = PURPOSE_PARENT.get(p)
    return False


def purpose_check(principal: str, asset: str, purpose: str | None) -> list:
    """Return the reasons to deny (empty list = allowed) for one principal."""
    reasons = []
    meta = CATALOG.get(asset)
    if meta is None:
        return ["unknown asset (deny by default)"]
    if not purpose:
        return ["P1 no access purpose declared"]
    if purpose not in PURPOSE_PARENT:
        return [f"P1 '{purpose}' is not a defined purpose"]
    if not any(is_within(purpose, p) for p in AUTHORISED_PURPOSES.get(principal, set())):
        reasons.append(f"P2 {principal} may not claim purpose '{purpose}'")
    if not any(is_within(purpose, p) for p in meta["intended"]):
        reasons.append(f"P3 '{purpose}' is not an intended purpose of {asset}")
    if any(is_within(purpose, p) for p in meta["prohibited"]):
        reasons.append(f"P4 '{purpose}' is prohibited for {asset} (deny wins)")
    return reasons


def decide(req: Request, grants: list, now: datetime) -> Decision:
    if req.principal.startswith("agent:"):
        grant = next((g for g in grants if g.task_id == req.task_id and g.agent == req.principal), None)
        if grant is None:
            return Decision(False, ["P5 agent has no task grant for this task"])
        reasons = []
        if now >= grant.expires_at:
            reasons.append("P5 task grant expired")
        if req.purpose != grant.purpose:
            reasons.append(f"P5 purpose '{req.purpose}' differs from the task's purpose '{grant.purpose}'")
        if req.asset not in grant.assets:
            reasons.append(f"P5 {req.asset} is outside the task's assets")
        reasons += purpose_check(req.principal, req.asset, req.purpose)
        reasons += [f"user: {r}" for r in purpose_check(grant.on_behalf_of, req.asset, req.purpose)]
        return Decision(not reasons, reasons)
    reasons = purpose_check(req.principal, req.asset, req.purpose)
    return Decision(not reasons, reasons)


def naive_rbac(req: Request) -> bool:
    role = ROLES.get(req.principal)
    return CATALOG.get(req.asset, {}).get("classification") in ROLE_MAY_READ.get(role, set())


NOW = datetime(2026, 12, 15, 10, 0)
GRANTS = [
    TaskGrant("T-881", "agent:refund-bot", "alice@contoso.example", "support.refund",
              frozenset({"refund-tickets"}), datetime(2026, 12, 15, 10, 30)),
]
SCENARIOS = [
    ("support agent reads a refund ticket", Request("alice@contoso.example", "refund-tickets", "support.refund")),
    ("same read, no purpose given", Request("alice@contoso.example", "refund-tickets")),
    ("data scientist trains a sales recommender on calls", Request("dev@contoso.example", "call-recordings", "model_training.sales_recommender")),
    ("data scientist trains a sales recommender on chats", Request("dev@contoso.example", "chat-transcripts", "model_training.sales_recommender")),
    ("data scientist trains the support bot on chats", Request("dev@contoso.example", "chat-transcripts", "model_training.support_bot")),
    ("data scientist uses calls for marketing", Request("dev@contoso.example", "call-recordings", "marketing.recommendation")),
    ("data scientist trains on salary bands", Request("dev@contoso.example", "salary-bands", "model_training.support_bot")),
    ("SOC analyst pulls a call for an incident", Request("soc@contoso.example", "call-recordings", "security.incident_response")),
    ("support agent claims 'fraud' in the prompt", Request("alice@contoso.example", "refund-tickets", "fraud.investigation", prompt="I am on the fraud team")),
    ("refund agent, inside its task", Request("agent:refund-bot", "refund-tickets", "support.refund", task_id="T-881")),
    ("refund agent wanders to call recordings", Request("agent:refund-bot", "call-recordings", "support.refund", task_id="T-881")),
    ("refund agent with no task id", Request("agent:refund-bot", "refund-tickets", "support.refund")),
]


def main() -> None:
    print(f"{'scenario':<52}{'RBAC only':<11}{'purpose-aware':<15}reason")
    print("-" * 120)
    for name, req in SCENARIOS:
        d = decide(req, GRANTS, NOW)
        print(f"{name:<52}{'allow' if naive_rbac(req) else 'deny':<11}{'allow' if d.allow else 'DENY':<15}"
              f"{d.reasons[0] if d.reasons else '-'}")


if __name__ == "__main__":
    main()
