"""Brand / look-alike watch demo (lesson 07). FAKE brand, FAKE feeds, nothing leaves the machine.

From the repository root:
    .venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/brand_watch_demo.py

If BRANDWATCH_URLSCAN_KEY / BRANDWATCH_EXPOSURE_KEY are not set, the demo sets throw-away
random values for this process only, to show that keys are used but never printed.
"""

from __future__ import annotations

import io
import logging
import os
import secrets
import sys
from collections import Counter

import brand_lookalikes as bl
import brand_watch as bw
import brand_watch_fixtures as fx


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")       # the IDN example prints a Cyrillic letter
    brand = fx.BRAND_DOMAINS[0]
    print(f"=== (g) BRAND / LOOK-ALIKE WATCH for {brand} (FAKE feeds, {fx.TODAY}) ===")

    cands = bl.generate(brand)
    per = Counter(c.fuzzer for c in cands)
    print(f"\n1. generated {len(cands)} look-alikes: "
          + ", ".join(f"{k} {v}" for k, v in sorted(per.items())))
    for c in cands:
        if c.fuzzer in ("idn-homoglyph",) and c.display.startswith("е"):
            print(f"   idn example: shown as {c.display!r} -> sent as {c.domain} "
                  f"(mixed script: {bl.is_mixed_script(c.display.split('.')[0])})")
    print("   homoglyph examples:", ", ".join(c.domain for c in cands if c.fuzzer == "homoglyph"))

    for env in bw.KEY_ENV.values():
        if not os.environ.get(env):
            os.environ[env] = "demo-" + secrets.token_hex(16)        # throw-away, this process
    keys, missing = bw.load_keys()
    print("\n2. keys from environment:", ", ".join(repr(k) for k in keys.values()),
          f"| missing: {missing or 'none'}")

    buf = io.StringIO()
    log = logging.getLogger("brandwatch.demo")
    log.propagate = False
    h = logging.StreamHandler(buf)
    h.addFilter(bw.RedactingFilter(list(keys.values())))
    log.addHandler(h)
    log.warning("calling reputation feed with header API-Key=%s", keys["reputation"].reveal())
    print("   log line written:", buf.getvalue().strip())

    rep = bw.run(cands, fx, keys, fx.TODAY, fx.BRAND_DOMAINS, fx.DEFENSIVE_REGISTRATIONS)

    print("\n3. ranked findings (registered look-alikes only)")
    print(f"   {'score':>5} {'tier':<6} {'origin':<14} domain")
    for f in rep.findings:
        shown = f" (shown as {f.display})" if f.display != f.domain else ""
        print(f"   {f.score:>5} {f.tier:<6} {f.origin:<14} {f.domain}{shown}")
        print(f"         why: {'; '.join(f.reasons) or 'no signals'}")
        print(f"         do : {f.action}")
    print(f"   defensive registrations skipped: {rep.defensive}")
    print(f"   unregistered close look-alikes: {len(rep.unregistered_close)} "
          f"(candidates for defensive registration), e.g. {rep.unregistered_close[:3]}")

    print("\n4. infostealer exposure (counts only)")
    for d, e in rep.exposure.items():
        shown = {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in e.items()}
        print(f"   {d}: {shown}")

    print("\n5. privacy gate")
    sent = Counter(feed for feed, _ in rep.outbound)
    print("   sent per feed:", dict(sorted(sent.items())))
    print("   values sent to the exposure feed:",
          sorted({v for feed, v in rep.outbound if feed == "exposure"}))
    print("   CT keyword searches:", sorted({v for feed, v in rep.outbound
                                              if feed == "ct" and "." not in v}))
    gate = bw.PrivacyGate(fx.BRAND_DOMAINS)
    gate.register_public([c.domain for c in cands], "generated")
    for feed, value in (("reputation", "vpn" + ".corp." + brand), ("exposure", "analyst@" + brand),
                        ("rdap", "198.51.100.23"), ("exposure", "examp1ebank.example"),
                        ("ct", "examplebank internal-wiki")):
        try:
            gate.check(feed, value)
            print(f"   SENT    {feed:<10} {value}")
        except bw.PrivacyViolation as err:
            print(f"   REFUSED {feed:<10} {value}: {str(err).split(': ', 1)[1]}")

    secret_values = [k.reveal() for k in keys.values()]
    printed = repr(rep) + buf.getvalue()
    print("   any key value in the report or the log?", any(s in printed for s in secret_values))


if __name__ == "__main__":
    main()
