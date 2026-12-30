"""AML.M0009 Predictive AI Multi-Sensor Fusion: do not let one fooled sensor decide.

Scenario (FAKE): a warehouse robot must stop when a person is in the aisle. It has a camera with an
ML person detector, a lidar and a radar. An attacker wears an adversarial patch that makes the camera
model miss people (AML.T0015 Evade AI Model through AML.T0041 Physical Environment Access).

    decide_camera_only(frame)     the single-sensor design
    decide_fused(frame, k=2)      stop if at least k of the n independent sensors see a person
    disagreement_report(frames)   which sensor keeps disagreeing with the others (a SOC signal)

Each sensor also makes ordinary, independent mistakes, so you can see the cost of fusion too.
"""

import random
from dataclasses import dataclass

MITIGATION = "AML.M0009"
NAME = "Predictive AI Multi-Sensor Fusion"
COUNTERS = ["AML.T0015", "AML.T0041"]

SENSORS = ("camera", "lidar", "radar")
MISS_RATE = {"camera": 0.02, "lidar": 0.04, "radar": 0.06}  # ordinary misses when a person is there
GHOST_RATE = {"camera": 0.01, "lidar": 0.02, "radar": 0.03}  # ordinary false detections


@dataclass(frozen=True)
class Frame:
    t: int
    person: bool  # ground truth
    readings: dict  # sensor -> bool (person detected)
    attacked: bool


def make_frames(n: int = 400, seed: int = 9, attack=(200, 260)) -> list[Frame]:
    rng = random.Random(seed)
    frames = []
    for t in range(n):
        person = rng.random() < 0.3
        attacked = attack[0] <= t < attack[1] and person
        readings = {}
        for s in SENSORS:
            if person:
                seen = rng.random() >= MISS_RATE[s]
            else:
                seen = rng.random() < GHOST_RATE[s]
            if attacked and s == "camera":
                seen = False  # the patch hides the person from the camera model only
            readings[s] = seen
        frames.append(Frame(t, person, readings, attacked))
    return frames


def decide_camera_only(f: Frame) -> bool:
    return f.readings["camera"]


def decide_fused(f: Frame, k: int = 2) -> bool:
    return sum(f.readings[s] for s in SENSORS) >= k


def score(frames: list[Frame], decide) -> dict:
    people = [f for f in frames if f.person]
    empty = [f for f in frames if not f.person]
    attacked = [f for f in frames if f.attacked]
    return {
        "missed_person": sum(not decide(f) for f in people),
        "missed_under_attack": sum(not decide(f) for f in attacked),
        "needless_stops": sum(decide(f) for f in empty),
        "people_frames": len(people),
        "attacked_frames": len(attacked),
    }


def disagreement_report(frames: list[Frame], window: int = 20, alert_at: int = 5) -> list[tuple[int, str, int]]:
    """Per window: the sensor that was the lone dissenter most often. Many lone dissents = look at that sensor."""
    alerts = []
    for start in range(0, len(frames), window):
        lone = {s: 0 for s in SENSORS}
        for f in frames[start:start + window]:
            votes = [f.readings[s] for s in SENSORS]
            if sum(votes) in (1, 2):
                odd = next(s for s in SENSORS if f.readings[s] != (sum(votes) == 2))
                lone[odd] += 1
        worst = max(lone, key=lone.get)
        if lone[worst] >= alert_at:
            alerts.append((start, worst, lone[worst]))
    return alerts
