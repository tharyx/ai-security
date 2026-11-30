"""A coordinated vulnerability disclosure (CVD) tracker for AI findings.

The life of a report, as a state machine:

    received -> triaged -> confirmed -> mitigated -> published
        |          |           |
        +----------+-----------+--> rejected   (not a vulnerability, out of scope,
                                                model limitation, duplicate)
    confirmed -> published is allowed only when the embargo has expired without a fix
    ("deadline disclosure"); it is flagged ``published_without_fix``.

Internal SLAs (lab policy; set your own and write them down in your CVD policy):

    stage       starts when    Critical  High  Medium  Low   (calendar days)
    triage      received           1       2      5     10
    confirm     triaged            3       7     14     30
    mitigate    confirmed          7      30     60     90

Embargo: by default 90 days after the report was received (a common CVD norm; check
the policy of the programme or coordinator you work with). It can be extended, with a
reason, but never beyond MAX_EMBARGO_DAYS after receipt in this lab policy.

All dates are passed in explicitly (``on=`` / ``today=``) so tests are deterministic.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta
from enum import Enum
from typing import Callable


class State(str, Enum):
    RECEIVED = "received"
    TRIAGED = "triaged"
    CONFIRMED = "confirmed"
    MITIGATED = "mitigated"
    PUBLISHED = "published"
    REJECTED = "rejected"


TRANSITIONS: dict[State, set[State]] = {
    State.RECEIVED: {State.TRIAGED, State.REJECTED},
    State.TRIAGED: {State.CONFIRMED, State.REJECTED},
    State.CONFIRMED: {State.MITIGATED, State.PUBLISHED, State.REJECTED},
    State.MITIGATED: {State.PUBLISHED},
    State.PUBLISHED: set(),
    State.REJECTED: set(),
}

SLA_DAYS: dict[str, dict[str, int]] = {
    "Critical": {"triage": 1, "confirm": 3, "mitigate": 7},
    "High": {"triage": 2, "confirm": 7, "mitigate": 30},
    "Medium": {"triage": 5, "confirm": 14, "mitigate": 60},
    "Low": {"triage": 10, "confirm": 30, "mitigate": 90},
}
# stage name -> (state that starts the clock, state that stops it)
STAGES = {
    "triage": (State.RECEIVED, State.TRIAGED),
    "confirm": (State.TRIAGED, State.CONFIRMED),
    "mitigate": (State.CONFIRMED, State.MITIGATED),
}
DEFAULT_EMBARGO_DAYS = 90
MAX_EMBARGO_DAYS = 120


class TransitionError(ValueError):
    """An illegal move in the state machine, or a publish that breaks the rules."""


@dataclass(frozen=True)
class SlaCheck:
    case_id: str
    stage: str
    started: date
    due: date
    finished: date | None
    breached: bool
    days_over: int


@dataclass
class Case:
    case_id: str
    finding_id: str
    reporter: str
    received: date
    severity: str = "Medium"           # provisional until triage
    state: State = State.RECEIVED
    embargo: date | None = None
    entered: dict[State, date] = field(default_factory=dict)
    history: list[tuple[date, str, str, str]] = field(default_factory=list)
    published_without_fix: bool = False

    def __post_init__(self) -> None:
        if self.severity not in SLA_DAYS:
            raise ValueError(f"unknown severity {self.severity!r}")
        self.entered.setdefault(State.RECEIVED, self.received)
        if self.embargo is None:
            self.embargo = self.received + timedelta(days=DEFAULT_EMBARGO_DAYS)

    # ---- state machine ----
    def advance(self, to: State, on: date, note: str = "") -> None:
        to = State(to)
        if to not in TRANSITIONS[self.state]:
            raise TransitionError(f"{self.case_id}: {self.state.value} -> {to.value} is not allowed")
        if on < self.entered[self.state]:
            raise TransitionError(f"{self.case_id}: {on} is before the case entered {self.state.value}")
        if to is State.PUBLISHED:
            raise TransitionError("use publish(), which runs the embargo and redaction checks")
        self.history.append((on, self.state.value, to.value, note))
        self.state = to
        self.entered[to] = on

    def triage(self, on: date, severity: str, note: str = "") -> None:
        """Set the real severity (for example the AIVSS-style band) and start the confirm clock."""
        if severity not in SLA_DAYS:
            raise ValueError(f"unknown severity {severity!r}")
        self.severity = severity
        self.advance(State.TRIAGED, on, note or f"severity {severity}")

    def extend_embargo(self, new_date: date, reason: str, today: date) -> None:
        if self.state in (State.PUBLISHED, State.REJECTED):
            raise TransitionError("case is closed")
        if not reason.strip():
            raise TransitionError("an embargo extension needs a written reason")
        if new_date <= self.embargo:
            raise TransitionError("an extension must move the date later")
        if new_date > self.received + timedelta(days=MAX_EMBARGO_DAYS):
            raise TransitionError(f"embargo cannot exceed {MAX_EMBARGO_DAYS} days after receipt")
        self.history.append((today, "embargo", new_date.isoformat(), reason))
        self.embargo = new_date

    def publish(self, on: date, advisory_text: str, checker: Callable[[str], list[str]],
                agreed_early: bool = False) -> None:
        """Coordinated publication. Order of checks: redaction, then state, then embargo."""
        problems = checker(advisory_text)
        if problems:
            raise TransitionError(f"{self.case_id}: advisory blocked by redaction check: {problems}")
        if self.state is State.MITIGATED:
            if on < self.embargo and not agreed_early:
                raise TransitionError(f"{self.case_id}: embargo until {self.embargo}; early release needs agreement")
        elif self.state is State.CONFIRMED:
            if on < self.embargo:
                raise TransitionError(f"{self.case_id}: no fix yet and embargo until {self.embargo}")
            self.published_without_fix = True
        else:
            raise TransitionError(f"{self.case_id}: cannot publish from {self.state.value}")
        self.history.append((on, self.state.value, State.PUBLISHED.value,
                             "deadline disclosure, no fix" if self.published_without_fix else "coordinated"))
        self.state = State.PUBLISHED
        self.entered[State.PUBLISHED] = on

    # ---- SLAs ----
    def sla_checks(self, today: date) -> list[SlaCheck]:
        """One check per stage that has started. Rejected cases stop their clocks."""
        checks = []
        for stage, (start_state, end_state) in STAGES.items():
            started = self.entered.get(start_state)
            if started is None:
                continue
            finished = self.entered.get(end_state)
            if finished is None and self.state is State.REJECTED:
                continue
            due = started + timedelta(days=SLA_DAYS[self.severity][stage])
            end = finished or today
            over = (end - due).days
            checks.append(SlaCheck(self.case_id, stage, started, due, finished, over > 0, max(0, over)))
        return checks

    def breaches(self, today: date) -> list[SlaCheck]:
        return [c for c in self.sla_checks(today) if c.breached]

    def days_to_embargo(self, today: date) -> int:
        return (self.embargo - today).days


class Tracker:
    """All open and closed cases, with the views a weekly CVD meeting needs."""

    def __init__(self) -> None:
        self.cases: dict[str, Case] = {}

    def receive(self, case_id: str, finding_id: str, reporter: str, on: date, severity: str = "Medium") -> Case:
        if case_id in self.cases:
            raise ValueError(f"duplicate case id {case_id}")
        case = Case(case_id, finding_id, reporter, on, severity)
        self.cases[case_id] = case
        return case

    def open_breaches(self, today: date) -> list[SlaCheck]:
        return [b for c in self.cases.values() for b in c.breaches(today)]

    def embargoes_due(self, today: date, within_days: int = 14) -> list[Case]:
        """Open cases whose embargo ends soon (or has passed): plan the advisory now."""
        return sorted(
            (c for c in self.cases.values()
             if c.state not in (State.PUBLISHED, State.REJECTED) and c.days_to_embargo(today) <= within_days),
            key=lambda c: c.embargo,
        )
