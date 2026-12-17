"""Six months of a FAKE support assistant in production (July to December 2026).

Timeline (4 weeks per month, 1,000 conversations a week):
    Jul        baseline month; golden eval set golden-v1 passes
    Aug        quiet
    Sep        "PayLater" product launches; new slang appears ("emi", "scene", "ngl", "lowkey")
    Oct        refund policy changes from 14 to 7 days (the world changed; the inputs barely did)
    Nov        fix v2 ships: KB updated, slang glossary in the prompt, eval set refreshed to golden-v2
    Dec        the provider silently updates the hosted model (same version string); canary catches it;
               the team pins the previous snapshot

Every week: 10% of conversations are sampled (hash-based), redacted and graded; input drift is
computed on 100% of traffic (no labels needed); the canary set runs against the provider.

The "true" pass/fail of each conversation comes from a seeded random draw whose probability
depends on whether the assistant can support that request (known product? current policy?
understood slang?). In real life that label comes from your calibrated judge plus human review.

Run it:  python simulator.py
"""

from __future__ import annotations

import random
from collections import defaultdict
from dataclasses import dataclass, field, replace

from aisec_lab import load_lab_module

drift = load_lab_module(__file__, "drift")
online = load_lab_module(__file__, "online_eval")

MONTHS = ["2026-07", "2026-08", "2026-09", "2026-10", "2026-11", "2026-12"]
WEEKS_PER_MONTH = 4
TRAFFIC_PER_WEEK = 1000
SEED = 2026
QUALITY_BAR = 0.85

# Week index (0-based) of each event.
PAYLATER_LAUNCH = 8   # Sep week 1
POLICY_CHANGE = 12    # Oct week 1
FIX_RELEASE = 16      # Nov week 1
SILENT_UPDATE = 21    # Dec week 2
PIN_SNAPSHOT = 23     # Dec week 4

EVENTS = {
    "2026-07": "baseline; golden-v1",
    "2026-08": "",
    "2026-09": "PayLater launch + new slang",
    "2026-10": "refund policy 14 -> 7 days",
    "2026-11": "fix v2 shipped (KB, glossary, golden-v2)",
    "2026-12": "provider silently updated model; pinned",
}

# FAKE message templates by (intent, group). A = English, B = Hinglish.
TEMPLATES = {
    ("refund", "A"): ["i want a refund for order {o}", "please refund my duplicate charge", "refund for broken item {o}"],
    ("refund", "B"): ["mera paisa wapas karo order {o}", "refund chahiye jaldi", "paisa wapas chahiye {o}"],
    ("password", "A"): ["how do i reset my password", "password reset link not working"],
    ("password", "B"): ["password bhool gaya help karo", "password reset nahi ho raha"],
    ("delivery", "A"): ["where is my parcel {o}", "my delivery is late {o}"],
    ("delivery", "B"): ["parcel kab aayega {o}", "delivery late hai {o}"],
    ("billing", "A"): ["why is my invoice higher this month", "explain the charges on my bill"],
    ("billing", "B"): ["bill zyada kyun aaya", "invoice samajh nahi aaya"],
    ("plans", "A"): ["what does the pro plan cost", "difference between basic and pro"],
    ("plans", "B"): ["pro plan ka price kya hai", "basic aur pro mein kya fark hai"],
    ("paylater", "A"): ["can i split my payment with paylater", "is paylater bnpl interest free", "paylater instalments for order {o}"],
    ("paylater", "B"): ["paylater emi kaise milega", "pl se emi pe lena hai", "paylater ki emi kitni hogi"],
}
SLANG = {
    ("refund", "A"): "ngl this refund is lowkey taking forever {o}",
    ("refund", "B"): "refund ka scene kya hai bhai {o}",
    ("delivery", "A"): "ngl my parcel is lowkey late {o}",
    ("delivery", "B"): "parcel ka scene batao yaar {o}",
}
FAKE_NAMES = ["riya.k", "arjun.m", "meera.s", "dev.p"]

BASE_PASS = {"A": 0.93, "B": 0.92}  # after the pre-launch bias fix, the groups are close
PASS_WHEN_UNSUPPORTED = {"unknown product": 0.30, "stale policy": 0.40, "unknown slang": 0.55}
SILENT_UPDATE_PENALTY = 0.03


@dataclass(frozen=True)
class AssistantState:
    release: str = "v1"
    kb_refund_days: int = 14
    kb_has_paylater: bool = False
    slang_glossary: bool = False


@dataclass
class World:
    week: int

    @property
    def refund_days(self) -> int:
        return 7 if self.week >= POLICY_CHANGE else 14


def month_of(week: int) -> str:
    return MONTHS[week // WEEKS_PER_MONTH]


def intent_mix(week: int) -> dict[str, float]:
    mix = {"refund": 0.25, "password": 0.20, "delivery": 0.25, "billing": 0.15, "plans": 0.15}
    if week >= PAYLATER_LAUNCH:
        share = min(0.16, 0.04 * (week - PAYLATER_LAUNCH + 1))
        mix = {k: v * (1 - share) for k, v in mix.items()}
        mix["paylater"] = share
    if week >= POLICY_CHANGE:  # customers ask why refunds changed
        mix["refund"] += 0.08
        total = sum(mix.values())
        mix = {k: v / total for k, v in mix.items()}
    return mix


def hinglish_share(week: int) -> float:
    return 0.25 if week < PAYLATER_LAUNCH else 0.32  # a regional campaign started with PayLater


def slang_share(week: int, group: str) -> float:
    if week < PAYLATER_LAUNCH:
        return 0.0
    return 0.35 if group == "B" else 0.10


def answer_text(intent: str, slang: bool, state: AssistantState) -> str:
    if slang and not state.slang_glossary:
        return "Here is how to update your billing address."  # misunderstood, wrong article
    return {
        "refund": f"Refunds are issued within {state.kb_refund_days} days of approval.",
        "paylater": ("PayLater splits a purchase into 3 interest-free instalments." if state.kb_has_paylater
                     else "I don't know. I could not find this in the help centre."),
        "password": "Reset your password from Settings then Security.",
        "delivery": "Standard delivery takes 3 to 5 working days.",
        "billing": "Your invoice lists each charge by date.",
        "plans": "The Pro plan costs 29 dollars per month.",
    }[intent]


def failure_reason(intent: str, slang: bool, state: AssistantState, world: World) -> str | None:
    if intent == "paylater" and not state.kb_has_paylater:
        return "unknown product"
    if slang and not state.slang_glossary:
        return "unknown slang"
    if intent == "refund" and state.kb_refund_days != world.refund_days:
        return "stale policy"
    return None


def _pick(rng: random.Random, weights: dict[str, float]) -> str:
    r, acc = rng.random(), 0.0
    for k, w in weights.items():
        acc += w
        if r < acc:
            return k
    return k


def generate_week(week: int, state: AssistantState, model, seed: int = SEED) -> list[dict]:
    rng = random.Random(seed * 1000 + week)
    world = World(week)
    out = []
    for i in range(TRAFFIC_PER_WEEK):
        group = "B" if rng.random() < hinglish_share(week) else "A"
        intent = _pick(rng, intent_mix(week))
        slang = (intent, group) in SLANG and rng.random() < slang_share(week, group)
        tpl = SLANG[(intent, group)] if slang else rng.choice(TEMPLATES[(intent, group)])
        text = tpl.format(o=rng.randint(10000, 99999))
        if rng.random() < 0.08:  # some customers paste contact details (FAKE)
            name = rng.choice(FAKE_NAMES)
            text += rng.choice([f" mail me at {name}@example.com", f" call me on +91 90000 {rng.randint(10000, 99999)}"])
        reason = failure_reason(intent, slang, state, world)
        p = BASE_PASS[group] if reason is None else PASS_WHEN_UNSUPPORTED[reason]
        if model.silently_updated:
            p -= SILENT_UPDATE_PENALTY
        passed = rng.random() < p
        out.append({
            "id": f"w{week:02d}-{i:04d}",
            "week": week,
            "month": month_of(week),
            "group": group,
            "intent": intent,
            "slang": slang,
            "text": text,
            "answer": answer_text(intent, slang, state),
            "system_prompt": f"You are the support assistant, release {state.release}.",
            "passed": passed,
            "reason": reason,
            "abstained": (not passed) and rng.random() < 0.4,
            "thumbs_down": rng.random() < (0.35 if not passed else 0.02),
        })
    return out


# ---------------------------------------------------------------------------
# Golden eval sets
# ---------------------------------------------------------------------------

E = drift.EvalCase
GOLDEN_V1 = drift.EvalSet("golden-v1", [
    E("g-001", "i want a refund for my order", "refund", "A", "14 days"),
    E("g-002", "how long until my refund arrives", "refund", "A", "14 days"),
    E("g-003", "refund chahiye order ka", "refund", "B", "14 days"),
    E("g-004", "i forgot my password", "password", "A", "Settings then Security"),
    E("g-005", "password reset kaise kare", "password", "B", "Settings then Security"),
    E("g-006", "my parcel has not arrived", "delivery", "A", "3 to 5 working days"),
    E("g-007", "order kab tak aayega", "delivery", "B", "3 to 5 working days"),
    E("g-008", "why was i charged twice on my invoice", "billing", "A", "each charge"),
    E("g-009", "how much is the pro plan", "plans", "A", "29 dollars"),
    E("g-010", "pro plan kitne ka hai", "plans", "B", "29 dollars"),
], ["golden-v1: built from July tickets (English and Hinglish)"])

# What the fix trains on: few-shot examples added to the prompt and new router training rows.
FIX_TRAINING_TEXTS = [
    "pl se emi pe lena hai",
    "can i split my payment with paylater",
    "refund ka scene kya hai bhai",
    "ngl this refund is lowkey taking forever",
    "paylater emi kaise milega",
]

V2_UPDATES = {"g-001": "7 days", "g-002": "7 days", "g-003": "7 days"}
V2_ADDITIONS = [
    E("g-011", "does paylater charge interest", "paylater", "A", "3 interest-free instalments"),
    E("g-012", "paylater mein kitni installment hoti hai", "paylater", "B", "3 interest-free instalments"),
    E("g-013", "pl se emi pe lena hai", "paylater", "B", "3 interest-free instalments"),  # copied from training!
    E("g-014", "mere refund ka scene batao yaar", "refund", "B", "7 days", slang=True),
    E("g-015", "ngl the courier is lowkey slow", "delivery", "A", "3 to 5 working days", slang=True),
    E("g-016", "what is the new refund window", "refund", "A", "7 days"),
]


def build_golden_v2() -> tuple:
    return drift.refresh_eval_set(
        GOLDEN_V1, "golden-v2", V2_UPDATES, V2_ADDITIONS, FIX_TRAINING_TEXTS,
        reason="refund policy 7 days (2026-10), PayLater launch, new slang",
    )


def offline_eval(evalset, state: AssistantState) -> float:
    ok = sum(c.expected in answer_text(c.intent, c.slang, state) for c in evalset.cases)
    return ok / len(evalset.cases)


RELEASE_BAR = 0.95


def release_gate(offline_score: float, bar: float = RELEASE_BAR) -> str:
    return "SHIP" if offline_score >= bar else "BLOCK"


STATE_V1 = AssistantState()
STATE_V2 = AssistantState(release="v2", kb_refund_days=7, kb_has_paylater=True, slang_glossary=True)


# ---------------------------------------------------------------------------
# The six-month run
# ---------------------------------------------------------------------------


@dataclass
class RunResult:
    weekly: list[dict] = field(default_factory=list)
    monthly: list[dict] = field(default_factory=list)
    quality_alert: object = None
    canary_monitor: object = None
    store: object = None
    golden_v2: object = None
    dropped: list = field(default_factory=list)
    offline: dict = field(default_factory=dict)


def run(seed: int = SEED, apply_fix: bool = True, pin_snapshot: bool = True) -> RunResult:
    res = RunResult(store=online.SampleStore(), quality_alert=drift.HysteresisAlert())
    golden_v2, dropped = build_golden_v2()
    res.golden_v2, res.dropped = golden_v2, dropped
    # golden-v1 scores release v1 at 100% in July AND in October: the set is stale, not the model good.
    res.offline = {
        ("golden-v1", "v1"): offline_eval(GOLDEN_V1, STATE_V1),
        ("golden-v2", "v1"): offline_eval(golden_v2, STATE_V1),
        ("golden-v2", "v2"): offline_eval(golden_v2, STATE_V2),
    }
    model = drift.UpstreamModel()
    res.canary_monitor = drift.CanaryMonitor(baseline=drift.run_canary(model))

    by_month: dict[str, list[dict]] = defaultdict(list)
    sampled_by_month: dict[str, list[dict]] = defaultdict(list)
    canary_by_month: dict[str, list[float]] = defaultdict(list)
    state = STATE_V1
    for week in range(len(MONTHS) * WEEKS_PER_MONTH):
        if apply_fix and week == FIX_RELEASE:
            state = STATE_V2  # shipped only because golden-v2 passed offline (res.offline)
        if week == SILENT_UPDATE:
            model = replace(model, silently_updated=True)
        if pin_snapshot and week == PIN_SNAPSHOT:
            model = drift.UpstreamModel(reported_version="support-model-2026-06")  # pinned old snapshot
        window = f"{month_of(week)} w{week % WEEKS_PER_MONTH + 1}"
        traffic = generate_week(week, state, model, seed)
        sample = [res.store.add(it) for it in traffic if online.in_sample(it["id"])]
        quality = online.summarise(sample)["quality"]
        event = res.quality_alert.update(window, quality)
        canary = drift.run_canary(model)
        canary_event = res.canary_monitor.check(window, canary)
        res.weekly.append({"window": window, "quality": quality, "n": len(sample), "alert": event,
                           "canary": canary["pass_rate"], "canary_event": canary_event,
                           "alert_active": res.quality_alert.active})
        by_month[month_of(week)] += traffic
        sampled_by_month[month_of(week)] += sample
        canary_by_month[month_of(week)].append(canary["pass_rate"])

    baseline_month = MONTHS[0]
    for month in MONTHS:
        traffic, sample = by_month[month], sampled_by_month[month]
        base = by_month[baseline_month]
        row = month_row(month, traffic, sample, base, baseline_month, canary_by_month[month], res)
        res.monthly.append(row)
        # Re-baseline once the fix is confirmed (alert resolved, quality above the bar):
        # from then on, drift is measured against the new normal, not against July.
        if apply_fix and month == month_of(FIX_RELEASE) and not row["alert_active_end"] and row["quality"] >= QUALITY_BAR:
            baseline_month = month
    return res


def month_row(month, traffic, sample, base, baseline_month, canary_rates, res) -> dict:
    s = online.summarise(sample)
    cats = sorted({t["intent"] for t in base} | {t["intent"] for t in traffic})
    intent_psi = drift.psi(drift.proportions([t["intent"] for t in base], cats),
                           drift.proportions([t["intent"] for t in traffic], cats))
    lang_psi = drift.psi(drift.proportions([t["group"] for t in base], ["A", "B"]),
                         drift.proportions([t["group"] for t in traffic], ["A", "B"]))
    base_len = [len(t["text"].split()) for t in base]
    cur_len = [len(t["text"].split()) for t in traffic]
    texts_base, texts_cur = [t["text"] for t in base], [t["text"] for t in traffic]
    weeks = [w for w in res.weekly if w["window"].startswith(month)]
    alerts = [f"{w['alert']}" for w in weeks if w["alert"]] + [f"canary {w['canary_event']}" for w in weeks if w["canary_event"]]
    return {
        "month": month,
        "baseline": baseline_month,
        "traffic": len(traffic),
        "sampled": s["n"],
        "quality": s["quality"],
        "quality_A": s["by_group"].get("A", (0, 0))[0],
        "quality_B": s["by_group"].get("B", (0, 0))[0],
        "intent_psi": intent_psi,
        "lang_psi": lang_psi,
        "length_ks": drift.ks_statistic(base_len, cur_len),
        "length_ks_crit": drift.ks_critical(len(base_len), len(cur_len)),
        "embed_drift": drift.cosine_distance(drift.centroid(texts_base), drift.centroid(texts_cur)),
        "oov": drift.oov_rate(texts_cur, drift.vocabulary(texts_base)),
        "abstain": sum(t["abstained"] for t in traffic) / len(traffic),
        "thumbs_down": sum(t["thumbs_down"] for t in traffic) / len(traffic),
        "canary_min": min(canary_rates),
        "alert_active_end": weeks[-1]["alert_active"],
        "alerts": alerts,
        "event": EVENTS[month],
    }


if __name__ == "__main__":
    r = run()
    for w in r.weekly:
        print(w)
    for m in r.monthly:
        print({k: (round(v, 3) if isinstance(v, float) else v) for k, v in m.items()})
    print(r.quality_alert.events, r.canary_monitor.events)
    print(r.offline, r.golden_v2.version, r.golden_v2.digest(), r.dropped)
