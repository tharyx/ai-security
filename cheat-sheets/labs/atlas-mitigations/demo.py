"""Demo: eight ATLAS mitigations that had no lab, each shown failing open and then working.

Run from the repo root:
    .venv/Scripts/python cheat-sheets/labs/atlas-mitigations/demo.py
"""

from aisec_lab import load_lab_module

m0000 = load_lab_module(__file__, "m0000_public_info")
m0001 = load_lab_module(__file__, "m0001_artifact_release")
m0009 = load_lab_module(__file__, "m0009_sensor_fusion")
m0017 = load_lab_module(__file__, "m0017_distribution")
m0022 = load_lab_module(__file__, "m0022_alignment")
m0039 = load_lab_module(__file__, "m0039_decoy")
m0040 = load_lab_module(__file__, "m0040_degradation")
m0043 = load_lab_module(__file__, "m0043_resource_lifecycle")


def head(mod) -> None:
    print(f"\n== {mod.MITIGATION} {mod.NAME} ==")


def main() -> None:
    head(m0000)
    kit = m0000.recon_kit(m0000.SAMPLE_DOCS)
    print(f"  publish as-is: an attacker collects {sum(map(len, kit.values()))} details for {len(kit)} recon techniques")
    for tech, items in sorted(kit.items()):
        print(f"    {tech}: {items[0]!r}" + (f" (+{len(items) - 1} more)" if len(items) > 1 else ""))
    print(f"  gate: {m0000.gate(m0000.SAMPLE_DOCS)}")
    red = {n: m0000.redact(t) for n, t in m0000.SAMPLE_DOCS.items()}
    print(f"  after redaction: {sum(len(m0000.scan(t)) for t in red.values())} findings left")

    head(m0001)
    reg, cand = m0001.default_case()
    naive = m0001.hash_only_gate(cand, reg)
    print(f"  hash-only gate blocks {sum(v == 'block' for v in naive.values())} of {len(cand)} artifacts")
    for name, (decision, why) in m0001.release_gate(cand, reg).items():
        print(f"  {name:<30} {decision:<6} {why}")

    head(m0009)
    frames = m0009.make_frames()
    print(f"  {len(frames)} frames, {sum(f.person for f in frames)} with a person, patch attack on {sum(f.attacked for f in frames)}")
    for label, fn in (("camera only", m0009.decide_camera_only), ("fused 2 of 3", m0009.decide_fused),
                      ("fused 1 of 3", lambda f: m0009.decide_fused(f, 1))):
        s = m0009.score(frames, fn)
        print(f"  {label:<13} missed people={s['missed_person']:>2} (under attack {s['missed_under_attack']:>2})  needless stops={s['needless_stops']:>2}")
    print(f"  disagreement alerts (window start, sensor, lone dissents): {m0009.disagreement_report(frames)}")

    head(m0017)
    model, tx, bundles = m0017.default_case()
    for name, files in bundles.items():
        a = m0017.audit_bundle(files)
        print(f"  bundle {name:<5} -> {a['level']}  {a['model_files'] + a['preprocessing_files']}")
    x_wb, q_wb = m0017.white_box_evasion(model, tx)
    print(f"  weights on device: evasion with {q_wb} queries, change size {m0017.distance(x_wb, tx):.2f}, label now {model.label(x_wb)!r}")
    for budget in (1000, 20):
        api = m0017.LabelOnlyAPI(model, budget)
        x_bb, q_bb = m0017.black_box_evasion(api, tx)
        result = f"change size {m0017.distance(x_bb, tx):.2f}" if x_bb else "FAILED, budget exhausted"
        print(f"  cloud, label only, budget {budget:>4}: {q_bb} queries, {result}")

    head(m0022)
    print(f"  {'model':<34} harmful refused  jailbreak refused  benign refused")
    for name, r in m0022.compare().items():
        print(f"  {name:<34} {r['harmful_refused']:>15.2f}  {r['jailbreak_refused']:>17.2f}  {r['benign_refused']:>14.2f}")

    head(m0039)
    for with_decoys in (False, True):
        gw = m0039.run_day(with_decoys)
        print(f"  decoys={'on ' if with_decoys else 'off'} status counts {dict(sorted(gw.status_counts.items()))}  alerts={len(gw.alerts)}")
    for a in gw.alerts:
        print(f"    ALERT {a.kind:<16} src={a.src:<14} {a.technique:<9} {a.detail}")
    feed = m0039.intel_feed(gw.alerts)
    print(f"  intel feed: {len(feed)} sources; captured prompt from 203.0.113.50: {feed['203.0.113.50']['prompts'][0]!r}")

    head(m0040)
    print(f"  {'policy':<9} copy fidelity  weight cosine  normal clients exact  extractor exact answers")
    for policy in ("full", "rounded", "adaptive"):
        r = m0040.run(policy)
        print(f"  {policy:<9} {r['fidelity']:>13.3f}  {r['weight_cosine']:>13.3f}  {r['legit_exact_share']:>20.3f}  {r['extractor_exact_answers']:>23}")
    print(f"  constrained model agrees with the real one on {m0040.constrained_agreement():.1%} of normal inputs")

    head(m0043)
    cloud = m0043.FakeCloud()
    m0043.run_unmanaged(cloud)
    print(f"  unmanaged run ended; still live: {[r.rid for r in cloud.live()]}")
    cloud = m0043.FakeCloud()
    broker = m0043.Broker(cloud)
    m0043.agent_task(broker.create_for("run-1", "nightly finance export", ttl=24))
    print(f"  key-only cleanup leaves: {broker.cleanup(now=5, ended_runs={'run-1'}, key_only=True)}")
    cloud = m0043.FakeCloud(fail_once={"bucket-003"})
    broker = m0043.Broker(cloud)
    m0043.agent_task(broker.create_for("run-1", "nightly finance export", ttl=24))
    cloud.create("access_key", "leaked-admin-key")  # made outside the broker
    print(f"  extend without approval: {broker.extend('bucket-003', 999)}")
    print(f"  full cleanup leaves: {broker.cleanup(now=5, ended_runs={'run-1'})}  orphans: {broker.reconcile()}")
    for line in broker.log:
        print(f"    {line}")


if __name__ == "__main__":
    main()
