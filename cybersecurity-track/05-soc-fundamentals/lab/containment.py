"""Containment state machine: requested -> accepted -> verified (with log proof).

Offline and synthetic. A tool that says "accepted" has not contained anything.
An action is only VERIFIED when a log record, observed after the action was
accepted, shows the expected effect. Rules the tests enforce:

  * You cannot verify without proof, and a tool's own response is not proof.
  * The proof must come from a log, be observed after acceptance, and show the
    effect that matches the action (isolated, disabled, no sign-in after revoke...).
  * An UNKNOWN result (timeout, partial reply) is never repeated. You check the
    target state first. Re-issuing is refused while an action for the same
    target is REQUESTED, ACCEPTED or UNKNOWN.
  * Only a FAILED action (proof shows it did not work) allows a new request.
  * "Contained" means every action is VERIFIED.

Module 14 lesson 04 splits ACCEPTED into accepted and completed; the idea is
the same: the effect is what you verify, not the acknowledgement.

Run the demo:  python soc_operating_model_demo.py
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

REQUESTED, ACCEPTED, UNKNOWN, VERIFIED, FAILED = "REQUESTED", "ACCEPTED", "UNKNOWN", "VERIFIED", "FAILED"
OPEN_STATES = (REQUESTED, ACCEPTED, UNKNOWN)

# action kind -> the effect a log record must show
EXPECTED_EFFECT = {
    "isolate_host": "isolated",
    "disable_user": "account_disabled",
    "revoke_sessions": "no_signin_after_revoke",
    "block_ip": "connections_denied",
    "remove_inbox_rule": "rule_absent",
}
NOT_PROOF_SOURCES = ("tool_response", "api_ack", "ticket_comment")


class Refused(Exception):
    """The state machine refused an unsafe step."""


def _t(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


@dataclass
class Action:
    id: str
    kind: str
    target: str
    state: str = REQUESTED
    requested_at: str = ""
    accepted_at: str = ""
    proof: dict | None = None
    history: list[str] = field(default_factory=list)

    def log(self, msg: str) -> None:
        self.history.append(msg)


class ContainmentBook:
    def __init__(self) -> None:
        self.actions: dict[str, Action] = {}
        self._n = 0

    # -- requests -------------------------------------------------------------
    def request(self, kind: str, target: str, at: str) -> Action:
        if kind not in EXPECTED_EFFECT:
            raise Refused(f"unknown action kind {kind!r}")
        for a in self.actions.values():
            if a.kind == kind and a.target == target and a.state in OPEN_STATES:
                hint = ("result unknown: check the target state first, never repeat"
                        if a.state == UNKNOWN else "an action is already in progress")
                raise Refused(f"{a.id} {kind} {target} is {a.state}: {hint}")
            if a.kind == kind and a.target == target and a.state == VERIFIED:
                raise Refused(f"{a.id} already VERIFIED for {target}")
        self._n += 1
        a = Action(id=f"ACT-{self._n:03d}", kind=kind, target=target, requested_at=at)
        a.log(f"{at} REQUESTED {kind} {target}")
        self.actions[a.id] = a
        return a

    def accept(self, action_id: str, at: str, ref: str) -> Action:
        a = self.actions[action_id]
        if a.state != REQUESTED:
            raise Refused(f"{a.id} is {a.state}, cannot accept")
        a.state, a.accepted_at = ACCEPTED, at
        a.log(f"{at} ACCEPTED by tool ({ref}); not contained yet")
        return a

    def result_unknown(self, action_id: str, at: str, why: str) -> Action:
        a = self.actions[action_id]
        if a.state not in (REQUESTED, ACCEPTED):
            raise Refused(f"{a.id} is {a.state}")
        a.state = UNKNOWN
        a.log(f"{at} UNKNOWN result ({why}); next step: check the target state")
        return a

    # -- proof ----------------------------------------------------------------
    def _check_proof(self, a: Action, proof: dict) -> None:
        for key in ("source", "record_id", "observed_at", "shows"):
            if not proof.get(key):
                raise Refused(f"proof is missing {key!r}")
        if proof["source"] in NOT_PROOF_SOURCES:
            raise Refused(f"{proof['source']} is an acknowledgement, not log proof")
        start = a.accepted_at or a.requested_at
        if _t(proof["observed_at"]) <= _t(start):
            raise Refused("proof was observed before the action took effect")

    def verify(self, action_id: str, proof: dict) -> Action:
        """Record log proof. Matching effect -> VERIFIED; other effect -> FAILED."""
        a = self.actions[action_id]
        if a.state not in (ACCEPTED, UNKNOWN):
            raise Refused(f"{a.id} is {a.state}; only ACCEPTED or UNKNOWN actions can be verified")
        self._check_proof(a, proof)
        a.proof = dict(proof)
        if proof["shows"] == EXPECTED_EFFECT[a.kind]:
            a.state = VERIFIED
            a.log(f"{proof['observed_at']} VERIFIED by {proof['source']} {proof['record_id']}: {proof['shows']}")
        else:
            a.state = FAILED
            a.log(f"{proof['observed_at']} FAILED: {proof['source']} {proof['record_id']} shows {proof['shows']}")
        return a

    check_state = verify  # for an UNKNOWN result, checking the state IS recording proof

    # -- status ---------------------------------------------------------------
    def contained(self) -> bool:
        """True only if the latest action for every (kind, target) is VERIFIED."""
        latest: dict[tuple[str, str], Action] = {}
        for a in self.actions.values():  # insertion order = request order
            latest[(a.kind, a.target)] = a
        return bool(latest) and all(a.state == VERIFIED for a in latest.values())

    def status_lines(self) -> list[str]:
        return [f"{a.id} {a.kind:18} {a.target:22} {a.state}" for a in self.actions.values()]
