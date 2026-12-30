"""Splunk Search app basics, simulated offline (lesson 04, sections 2.8-2.14).

The Splunk Core Certified User exam asks about things you normally learn by clicking:
the fields sidebar, the timeline, search modes, search job control and `rename`. This
module models the documented rules on the lab's own 173 events (queries/events.csv) so
you can predict what the UI will show before you open a trial instance:

    fields_sidebar()   Selected fields (host, source, sourcetype) and Interesting Fields
                       (fields in at least 20% of events); everything else is under All Fields
    field_summary()    what the field summary window shows: coverage, distinct values,
                       top values with count and percent, and min/max/avg for numbers
    rename()           the rename rules: wildcards need the same number of asterisks, one
                       field cannot get two names, and a missing source field NULLS the target
    discovered_fields() what Fast, Smart and Verbose mode return
    timeline()/zoom()  event counts per time bucket; zooming filters, it does not re-search
    SearchJob          pause, resume, finalize, delete, share, extend; 10-minute default
                       lifetime, 7 days when shared or extended

It is a teaching model, not Splunk. All data is FAKE (RFC 5737 IPs, example names).
Standard library only.

Run:  python cybersecurity-track/06-siem-sentinel-splunk/lab/splunk_ui.py
"""

import csv
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

EVENTS_CSV = Path(__file__).resolve().parent / "queries" / "events.csv"

DEFAULT_FIELDS = ("host", "source", "sourcetype")   # Selected Fields by default
INTERESTING_THRESHOLD = 0.20                         # "in at least 20% of the events"
TRANSFORMING = {"stats", "chart", "timechart", "top", "rare", "eventstats", "streamstats"}

TEN_MINUTES = 10 * 60
SEVEN_DAYS = 7 * 24 * 3600


# ============================================================================ events
def load_events(path=EVENTS_CSV):
    """Read the lab CSV the way the lesson 04 upload does (sourcetype lab_events).

    An empty CSV cell gives no field at all, so coverage differs per field.
    `hostname` stays a normal field: `host` is the uploading machine, as in the upload.
    """
    events = []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            ev = {k: v for k, v in row.items() if v != ""}
            ev["_time"] = ev.pop("ts")
            ev["host"] = "lab-upload.example.com"
            ev["source"] = "events.csv"
            ev["sourcetype"] = "lab_events"
            events.append(ev)
    return events


def _visible(name):
    return not name.startswith("_")


# ============================================================================ fields sidebar
def fields_sidebar(events, selected=DEFAULT_FIELDS, threshold=INTERESTING_THRESHOLD):
    """Return {'selected': [...], 'interesting': [...], 'other': [...]} of (field, distinct).

    Selected fields are always shown. Interesting fields are the other fields present in at
    least `threshold` of the events. The rest are only under "All Fields".
    """
    total = len(events)
    present = Counter()
    values = {}
    for ev in events:
        for name, val in ev.items():
            if not _visible(name):
                continue
            present[name] += 1
            values.setdefault(name, set()).add(val)
    out = {"selected": [], "interesting": [], "other": []}
    for name in sorted(present):
        item = (name, len(values[name]))
        if name in selected:
            out["selected"].append(item)
        elif total and present[name] / total >= threshold:
            out["interesting"].append(item)
        else:
            out["other"].append(item)
    return out


def _number(val):
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def field_summary(events, field, top=10):
    """What clicking a field in the sidebar shows (our layout; labels vary by version)."""
    vals = [ev[field] for ev in events if field in ev]
    counts = Counter(vals)
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:top]
    nums = [_number(v) for v in vals]
    numeric = None
    if vals and all(n is not None for n in nums):
        numeric = {"min": min(nums), "max": max(nums), "avg": round(sum(nums) / len(nums), 2)}
    return {
        "field": field,
        "events_with_field": len(vals),
        "coverage_pct": round(100 * len(vals) / len(events), 1) if events else 0.0,
        "distinct": len(counts),
        "top": [(v, c, round(100 * c / len(vals), 1)) for v, c in ordered],
        "numeric": numeric,
    }


# ============================================================================ rename
def _pattern_regex(pattern):
    return re.compile("^" + "(.*)".join(re.escape(p) for p in pattern.split("*")) + "$")


def rename(events, pairs):
    """Apply `rename old AS new, ...` to every event and return new event dicts.

    Rules from the SPL reference: names with spaces need quotes (here: any string);
    `*` must appear the same number of times on both sides; one field cannot be renamed to
    two names in one command; if the source field is missing and the target exists, the
    target becomes null (rename does not merge: use eval coalesce() for that).
    """
    seen = {}
    for old, new in pairs:
        if old.count("*") != new.count("*"):
            raise ValueError(f"wildcard mismatch: {old!r} AS {new!r}")
        if old in seen and seen[old] != new:
            raise ValueError(f"field {old!r} renamed to two names ({seen[old]!r}, {new!r})")
        seen[old] = new
    out = []
    for ev in events:
        ev = dict(ev)
        for old, new in pairs:
            if "*" not in old:
                if old in ev:
                    ev[new] = ev.pop(old)
                else:
                    ev.pop(new, None)            # missing source -> target is nulled
                continue
            rx = _pattern_regex(old)
            for name in [n for n in ev if rx.match(n)]:
                parts = iter(rx.match(name).groups())
                target = re.sub(r"\*", lambda _m: next(parts), new)
                ev[target] = ev.pop(name)
        out.append(ev)
    return out


# ============================================================================ search modes
def is_transforming(spl):
    """True if any pipeline command is a transforming/reporting command (our subset)."""
    cmds = [seg.strip().split(" ", 1)[0].lower() for seg in spl.split("|")[1:]]
    return any(c in TRANSFORMING for c in cmds)


def discovered_fields(mode, spl, events):
    """Fields a search returns to the sidebar in each search mode.

    fast:    field discovery off; default fields plus fields named in the search
    verbose: every field it can find
    smart:   verbose for event searches, fast for transforming searches (the default mode)
    """
    mode = mode.lower()
    if mode not in {"fast", "smart", "verbose"}:
        raise ValueError(f"unknown search mode {mode!r}")
    every = {n for ev in events for n in ev if _visible(n)}
    if mode == "smart":
        mode = "fast" if is_transforming(spl) else "verbose"
    if mode == "verbose":
        return sorted(every)
    named = {n for n in every if re.search(rf"\b{re.escape(n)}\b", spl)}
    return sorted(set(DEFAULT_FIELDS) | named)


# ============================================================================ timeline
def _ts(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def timeline(events, span_minutes=60):
    """Event count per bucket, like the timeline bars. Returns [(bucket_start, count)]."""
    if span_minutes <= 0 or 1440 % span_minutes:
        raise ValueError("span_minutes must divide a day (for example 10, 30, 60, 120)")
    counts = Counter()
    for ev in events:
        t = _ts(ev["_time"])
        midnight = t.replace(hour=0, minute=0, second=0)
        minutes = (t.hour * 60 + t.minute) // span_minutes * span_minutes
        start = midnight + timedelta(minutes=minutes)
        counts[start.strftime("%Y-%m-%dT%H:%MZ")] += 1
    return sorted(counts.items())


def zoom(events, start, end):
    """Zoom to selection: keep events in [start, end). Filters the same results; no new search."""
    lo, hi = _ts(start), _ts(end)
    return [ev for ev in events if lo <= _ts(ev["_time"]) < hi]


# ============================================================================ search jobs
class SearchJob:
    """A search job with the documented lifetime rules. Time is seconds on a fake clock."""

    def __init__(self, sid, owner, now=0):
        self.sid, self.owner = sid, owner
        self.status = "running"
        self.read = "private"          # jobs are Private by default
        self.lifetime = TEN_MINUTES    # ad hoc search job: 10 minutes
        self.expires = now + self.lifetime
        self.results_kept = True

    def expired(self, now):
        return now >= self.expires

    def _alive(self, now):
        if self.status == "deleted":
            raise RuntimeError("job was deleted")
        if self.expired(now):
            raise RuntimeError("job has expired; you cannot extend or reopen an expired job")

    def pause(self, now):
        self._alive(now)
        if self.status != "running":
            raise RuntimeError(f"cannot pause a {self.status} job")
        self.status = "paused"

    def resume(self, now):
        self._alive(now)
        if self.status != "paused":
            raise RuntimeError(f"cannot resume a {self.status} job")
        self.status = "running"

    def finalize(self, now):
        """Stop the search but keep the results found so far (the Stop / Finalize button)."""
        self._alive(now)
        if self.status not in {"running", "paused"}:
            raise RuntimeError(f"cannot finalize a {self.status} job")
        self.status = "finalized"

    def open(self, now):
        """Opening an active job resets its lifetime (10 minutes or 7 days)."""
        self._alive(now)
        self.expires = now + self.lifetime

    def extend(self, now):
        """Edit Job Settings > Lifetime 7 days."""
        self._alive(now)
        self.lifetime = SEVEN_DAYS
        self.expires = now + SEVEN_DAYS

    def share(self, now):
        """Share: lifetime 7 days and read permission Everyone."""
        self.extend(now)
        self.read = "everyone"

    def delete(self):
        self.status = "deleted"
        self.results_kept = False


# ============================================================================ demo
def _print_sidebar(title, side):
    print(title)
    print("-" * len(title))
    for group in ("selected", "interesting", "other"):
        names = ", ".join(f"{n} ({d})" for n, d in side[group])
        print(f"{group:<12} {names}")


def main():
    events = load_events()
    print(f"Loaded {len(events)} events from queries/events.csv\n")
    _print_sidebar("Fields sidebar (field (distinct values))", fields_sidebar(events))

    s = field_summary(events, "country")
    print(f"\ncountry: in {s['events_with_field']} of {len(events)} events "
          f"({s['coverage_pct']}%), below the 20% line, so it is NOT an interesting field.")
    print("Top values:", ", ".join(f"{v} {c} ({p}%)" for v, c, p in s["top"]))
    b = field_summary(events, "bytes_out")
    print(f"bytes_out is numeric: min {b['numeric']['min']:.0f}, max {b['numeric']['max']:.0f}, "
          f"avg {b['numeric']['avg']}")

    spl = "index=main sourcetype=lab_events action=logon_failure | stats count by src_ip"
    print(f"\nSearch: {spl}")
    for mode in ("fast", "smart", "verbose"):
        f = discovered_fields(mode, spl, events)
        print(f"  {mode:<8} {len(f):>2} fields: {', '.join(f) if len(f) < 8 else ', '.join(f[:7]) + ', ...'}")

    fw = [ev for ev in events if ev["log_source"] == "firewall"][:1]
    renamed = rename(fw, [("src_ip", "Source IP"), ("dst_*", "destination_*")])
    print("\nFirewall event after: rename src_ip AS \"Source IP\", dst_* AS destination_*")
    print("  ", sorted(k for k in renamed[0] if k[0] != "_" and k not in DEFAULT_FIELDS))
    try:
        rename(fw, [("dst_*", "destination")])
    except ValueError as err:
        print("rename dst_* AS destination  ->", err)

    print("\nTimeline (2-hour buckets):")
    for bucket, count in timeline(events, span_minutes=120):
        print(f"  {bucket}  {'#' * (count // 2)} {count}")
    z = zoom(events, "2026-11-10T02:00:00Z", "2026-11-10T04:00:00Z")
    print(f"Zoom to 02:00-04:00 keeps {len(z)} events (no new search runs)")

    job = SearchJob("lab-0001", "alice", now=0)
    job.pause(60)
    job.finalize(120)
    print(f"\nJob {job.sid}: {job.status}, read={job.read}, expires at +{job.expires // 60} min")
    job.share(300)
    print(f"After Share at +5 min: read={job.read}, expires at +{job.expires // 3600} h")
    late = SearchJob("lab-0002", "alice", now=0)
    try:
        late.extend(TEN_MINUTES + 1)
    except RuntimeError as err:
        print(f"Job lab-0002 at +10 min 1 s: {err}")


if __name__ == "__main__":
    main()
