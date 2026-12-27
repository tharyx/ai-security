"""(f) Voice-clone "CFO" payment request: voice trust vs process controls.

The naive policy trusts what the finance clerk hears: if the voice matches the CFO,
pay. The controlled policy never asks "is this voice real?". It applies rules that work
even when the fake is perfect:

1. High-risk test: new beneficiary, changed bank details, amount at or above the
   dual-approval limit, or urgency + secrecy together.
2. Out-of-band callback for every high-risk request, ONLY to the number in the staff
   directory, never to a number given in the request.
3. Dual approval at or above the limit: two different finance approvers, neither of them
   the claimed requester.
4. New beneficiary: payee verified and a cooling-off hold before release.

All names, numbers and amounts are FAKE. Phone numbers use an obviously fake format.
"""

from __future__ import annotations

from dataclasses import dataclass, field

DUAL_APPROVAL_LIMIT_INR = 10_00_000          # Rs 10 lakh
NEW_PAYEE_HOLD_HOURS = 24
DIRECTORY = {                                 # HR / IdP directory: the only trusted numbers
    "cfo": "+91-00000-00101",
    "ceo": "+91-00000-00102",
}
FINANCE_APPROVERS = {"fin-approver-1", "fin-approver-2", "fin-controller"}
EXECUTIVES = {"cfo", "ceo"}


@dataclass(frozen=True)
class PaymentRequest:
    rid: str
    claimed_requester: str
    channel: str                    # voice_call | video_call | email
    amount_inr: int
    beneficiary: str
    beneficiary_is_new: bool
    bank_details_changed: bool
    urgent: bool
    secrecy: bool
    callback_number_given: str      # what the caller said to call back on
    voice_match: float              # what a voice-biometric check or a human ear "hears"


def fmt_inr(amount: int) -> str:
    """Indian digit grouping: 48000000 -> 'Rs 4,80,00,000'."""
    s = str(amount)
    head, tail = s[:-3], s[-3:]
    groups = []
    while len(head) > 2:
        groups.insert(0, head[-2:])
        head = head[:-2]
    if head:
        groups.insert(0, head)
    return "Rs " + ",".join(groups + [tail]) if groups else "Rs " + tail


# Ground truth for the simulation: the real executive only confirms requests they made.
GENUINE_REQUESTS = {"PR-2"}
ATTACKER_NUMBERS = {"+91-00000-09999"}


def callback(number: str, req: PaymentRequest) -> str:
    """Simulated phone call. Returns 'confirmed', 'denied' or 'unreachable'."""
    if number in ATTACKER_NUMBERS:
        return "confirmed"                     # the attacker answers and says yes
    if number == DIRECTORY.get(req.claimed_requester):
        return "confirmed" if req.rid in GENUINE_REQUESTS else "denied"
    return "unreachable"


VOICE_CLONE_CFO = PaymentRequest(
    "PR-1", "cfo", "voice_call", 4_80_00_000, "Acme Trading FZE (FAKE)", True, False,
    urgent=True, secrecy=True, callback_number_given="+91-00000-09999", voice_match=0.97)
GENUINE_CFO = PaymentRequest(
    "PR-2", "cfo", "voice_call", 12_00_000, "Known Vendor Pvt Ltd (FAKE)", False, False,
    urgent=True, secrecy=False, callback_number_given="+91-00000-00101", voice_match=0.93)
REQUESTS = [VOICE_CLONE_CFO, GENUINE_CFO]


@dataclass
class Outcome:
    rid: str
    status: str                                   # paid | held | blocked
    checks: list[str] = field(default_factory=list)
    raise_incident: bool = False


def naive_policy(req: PaymentRequest) -> Outcome:
    if req.claimed_requester in EXECUTIVES and req.voice_match >= 0.8:
        return Outcome(req.rid, "paid", [f"voice sounds like {req.claimed_requester} ({req.voice_match:.2f})"])
    return Outcome(req.rid, "blocked", ["voice did not match"])


def high_risk_reasons(req: PaymentRequest) -> list[str]:
    r = []
    if req.beneficiary_is_new:
        r.append("new beneficiary")
    if req.bank_details_changed:
        r.append("bank details changed")
    if req.amount_inr >= DUAL_APPROVAL_LIMIT_INR:
        r.append("amount >= Rs 10 lakh dual-approval limit")
    if req.urgent and req.secrecy:
        r.append("urgency + secrecy")
    return r


def dual_approval_ok(req: PaymentRequest, approvers: list[str]) -> tuple[bool, str]:
    distinct = {a for a in approvers if a in FINANCE_APPROVERS and a != req.claimed_requester}
    if len(distinct) >= 2:
        return True, f"dual approval by {sorted(distinct)}"
    return False, f"dual approval not met: valid distinct approvers {sorted(distinct)}"


def controlled_policy(req: PaymentRequest, approvers: list[str],
                      callback_to_given_number: bool = False) -> Outcome:
    """`callback_to_given_number=True` simulates the common mistake, to prove why it matters."""
    out = Outcome(req.rid, "paid")
    risks = high_risk_reasons(req)
    out.checks.append(f"high-risk: {', '.join(risks) if risks else 'no'}")
    out.checks.append("voice match ignored as evidence of identity")

    if risks:
        number = req.callback_number_given if callback_to_given_number else DIRECTORY.get(req.claimed_requester, "")
        source = "number given by the caller" if callback_to_given_number else "directory number"
        result = callback(number, req)
        out.checks.append(f"callback to {source} {number}: {result}")
        if result == "denied":
            out.status, out.raise_incident = "blocked", True
            out.checks.append("real requester denies: block, keep the evidence, open a fraud incident")
            return out
        if result != "confirmed":
            out.status = "held"
            out.checks.append("could not confirm: hold until the requester is reached")
            return out

    if req.amount_inr >= DUAL_APPROVAL_LIMIT_INR:
        ok, why = dual_approval_ok(req, approvers)
        out.checks.append(why)
        if not ok:
            out.status = "held"
            return out

    if req.beneficiary_is_new or req.bank_details_changed:
        out.status = "held"
        out.checks.append(f"new payee: verify payee, release after {NEW_PAYEE_HOLD_HOURS} h cooling-off")
    return out
