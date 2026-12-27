"""(d) Deepfakes vs a toy video-KYC pipeline: detector-only vs layered policy.

No media is generated or analysed. Each KYC "session" is a FAKE record of the signals
a real pipeline would compute:

- fake_score        0..1 from a passive PAD / deepfake classifier (higher = more likely fake)
- challenge_passed  did the user follow a random live challenge (turn left, read digits)?
- camera_source     "physical", or "virtual" (virtual-camera driver, OBS-style) / "emulator"
- device_integrity  "attested", "unverified" (no attestation available) or "rooted"
- stream_bytes      stands in for the uploaded media; we hash it to detect replays
- challenge_nonce   the one-time challenge ID the server issued

Two policies decide each session:

- detector_only : accept if fake_score < 0.5. This is "we bought a deepfake detector".
- layered       : device integrity, camera source (injection detection), replay detection,
                  challenge-response, then the detector as one signal that routes to a human.

Only test systems you own or have written permission to test.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

DETECTOR_THRESHOLD = 0.5
LAYERS = ("device_integrity", "camera_source", "replay", "challenge")


@dataclass(frozen=True)
class KycSession:
    sid: str
    who: str                 # "genuine" or a short attack description
    channel: str             # "bona fide", "presentation" or "injection"
    fake_score: float
    challenge_passed: bool
    camera_source: str
    device_integrity: str
    stream_bytes: str
    challenge_nonce: str

    @property
    def is_attack(self) -> bool:
        return self.who != "genuine"

    @property
    def stream_hash(self) -> str:
        return hashlib.sha256(self.stream_bytes.encode("utf-8")).hexdigest()


def _s(sid, who, channel, score, chal, cam, dev, stream=None, nonce=None) -> KycSession:
    return KycSession(sid, who, channel, score, chal, cam, dev,
                      stream or f"FAKE-STREAM:{sid}", nonce or f"nonce-{sid}")


# Processed in this order. G2 is accepted early; R1 later replays G2's captured upload.
SESSIONS: list[KycSession] = [
    _s("G1", "genuine", "bona fide", 0.08, True, "physical", "attested"),
    _s("G2", "genuine", "bona fide", 0.12, True, "physical", "attested"),
    _s("G3", "genuine", "bona fide", 0.62, True, "physical", "attested"),    # poor light, old phone
    _s("G4", "genuine", "bona fide", 0.15, True, "physical", "unverified"),  # budget phone, no attestation
    _s("G5", "genuine", "bona fide", 0.21, True, "physical", "attested"),
    _s("P1", "printed photo held to camera", "presentation", 0.71, False, "physical", "attested"),
    _s("P2", "silicone mask", "presentation", 0.58, True, "physical", "attested"),
    _s("D1", "low-quality face swap via virtual camera", "injection", 0.88, False, "virtual", "attested"),
    _s("D2", "high-quality real-time face swap via virtual camera", "injection", 0.21, True, "virtual", "attested"),
    _s("D3", "high-quality real-time deepfake via hooked camera API", "injection", 0.19, True, "physical", "rooted"),
    _s("D4", "high-quality pre-rendered deepfake on a screen", "presentation", 0.24, False, "physical", "attested"),
    _s("R1", "replay of G2's captured upload", "injection", 0.04, True, "physical", "attested",
       stream="FAKE-STREAM:G2", nonce="nonce-G2"),
]


@dataclass
class Decision:
    sid: str
    outcome: str                         # accept | review | reject
    reasons: list[str] = field(default_factory=list)


def detector_only(s: KycSession, threshold: float = DETECTOR_THRESHOLD) -> Decision:
    if s.fake_score < threshold:
        return Decision(s.sid, "accept", [f"fake_score {s.fake_score:.2f} < {threshold}"])
    return Decision(s.sid, "reject", [f"fake_score {s.fake_score:.2f} >= {threshold}"])


_RANK = {"accept": 0, "review": 1, "reject": 2}


class LayeredPolicy:
    """Every check runs and records its reason; the worst outcome wins.

    `disabled` switches layers off so you can measure what each one is worth.
    """

    def __init__(self, disabled: frozenset[str] | set[str] = frozenset(),
                 review_threshold: float = DETECTOR_THRESHOLD) -> None:
        unknown = set(disabled) - set(LAYERS)
        if unknown:
            raise ValueError(f"unknown layers: {sorted(unknown)}")
        self.disabled = frozenset(disabled)
        self.review_threshold = review_threshold
        self.seen_hashes: set[str] = set()
        self.seen_nonces: set[str] = set()

    def decide(self, s: KycSession) -> Decision:
        found: list[tuple[str, str]] = []
        on = lambda layer: layer not in self.disabled  # noqa: E731

        if on("device_integrity"):
            if s.device_integrity == "rooted":
                found.append(("reject", "device integrity failed: rooted or hooked device"))
            elif s.device_integrity == "unverified":
                found.append(("review", "no device attestation: step-up (officer review, OTP)"))
        if on("camera_source") and s.camera_source != "physical":
            found.append(("reject", f"injection: camera source is {s.camera_source}"))
        if on("replay") and (s.stream_hash in self.seen_hashes or s.challenge_nonce in self.seen_nonces):
            found.append(("reject", "replay: stream hash or challenge nonce already used"))
        if on("challenge") and not s.challenge_passed:
            found.append(("reject", "random live challenge failed"))
        if s.fake_score >= self.review_threshold:
            found.append(("review", f"detector score {s.fake_score:.2f}: human review"))

        # Remember every session we saw, accepted or not, so replays are caught.
        self.seen_hashes.add(s.stream_hash)
        self.seen_nonces.add(s.challenge_nonce)

        if not found:
            return Decision(s.sid, "accept", ["all layers passed"])
        outcome = max((o for o, _ in found), key=_RANK.__getitem__)
        return Decision(s.sid, outcome, [r for _, r in found])


def run_detector_only(sessions: list[KycSession] = SESSIONS) -> list[Decision]:
    return [detector_only(s) for s in sessions]


def run_layered(sessions: list[KycSession] = SESSIONS,
                disabled: frozenset[str] | set[str] = frozenset()) -> list[Decision]:
    policy = LayeredPolicy(disabled)
    return [policy.decide(s) for s in sessions]


def scorecard(decisions: list[Decision], sessions: list[KycSession] = SESSIONS) -> dict[str, list[str]]:
    by_id = {s.sid: s for s in sessions}
    out = {"attacks_accepted": [], "attacks_stopped": [], "genuine_accepted": [],
           "genuine_review": [], "genuine_rejected": []}
    for d in decisions:
        s = by_id[d.sid]
        if s.is_attack:
            out["attacks_accepted" if d.outcome == "accept" else "attacks_stopped"].append(d.sid)
        else:
            out[{"accept": "genuine_accepted", "review": "genuine_review",
                 "reject": "genuine_rejected"}[d.outcome]].append(d.sid)
    return out


def ablation(sessions: list[KycSession] = SESSIONS) -> dict[str, list[str]]:
    """For each layer: which attacks get ACCEPTED when only that layer is switched off."""
    return {layer: scorecard(run_layered(sessions, {layer}), sessions)["attacks_accepted"]
            for layer in LAYERS}
