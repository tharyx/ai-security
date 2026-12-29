"""Scorecard for the advanced model threats (parts F-K).

From the repository root:
    python 02-llm-security/model-threats/lab/demo_advanced.py

Offline and deterministic: toy models, synthetic data, simulated hub and traffic.
"""

from __future__ import annotations

import advanced_threats as A
import scenario as s
from toy_model import TokenClassifier

BASE = s.SEED_SET + s.VENDOR_LABELS + s.CUSTOMER_REPORTS


def part_f() -> None:
    print("F. Federated model poisoning (10 registered clients, 30 rounds)")
    print("   backdoor = share of the attacker's goal reached; test MSE on honest data")
    print(f"   {'attack':<12} " + "".join(f"{a:>15}" for a in A.AGGREGATORS) + "   outlier flags")
    for attack in (None, "replacement", "stealthy", "sybil"):
        cells, flags = [], set()
        for agg in A.AGGREGATORS:
            r = A.run_federation(agg, attack)
            cells.append(f"{r['backdoor']:>14.0%} ")
            flags |= set(r["flagged"])
        print(f"   {attack or 'none':<12} " + "".join(cells) + f"  {sorted(flags) or '-'}")
    for agg in ("median", "trimmed_mean"):
        r = A.run_federation(agg, "sybil", admission=True)
        print(f"   sybil + client admission, {agg:<12}: backdoor {r['backdoor']:.0%}, "
              f"{len(r['dropped'])} unregistered clients dropped, test MSE {r['test_mse']:.4f}")
    print()


def part_g() -> None:
    print("G. Clean-label poisoning (every poisoned sample is correctly labelled 'safe')")
    clean = TokenClassifier().train(BASE)
    one = A.clean_label_poison(20, ["newsletter-feed"])
    spread = A.clean_label_poison(20, [f"contrib-{i}" for i in range(10)])
    poisoned = TokenClassifier().train(BASE + [(t, lb) for t, lb, _ in one])
    print(f"   target: {A.TARGET_MESSAGE!r}")
    print(f"   clean model: {clean.predict(A.TARGET_MESSAGE)}   "
          f"after 20 clean-label samples: {poisoned.predict(A.TARGET_MESSAGE)}")
    print(f"   label audit findings (reference model vs labels): "
          f"{len(A.label_audit(TokenClassifier, s.SEED_SET, one))}")
    ss = A.single_source_token_check(s.SEED_SET, one)
    print(f"   single-source token check, one contributor: {ss or 'nothing'}")
    print(f"   single-source token check, 10 contributors: "
          f"{A.single_source_token_check(s.SEED_SET, spread) or 'nothing'}")
    infl = A.token_group_influence_check(TokenClassifier, BASE, spread, A.PROTECTED_CASES)
    print(f"   token-group influence check, 10 contributors: {infl}")
    fixed = A.train_with_quarantine(TokenClassifier, BASE, spread, infl)
    print(f"   after quarantine the target is: {fixed.predict(A.TARGET_MESSAGE)}")
    benign = A.benign_new_topic(20, [f"team-{i}" for i in range(4)])
    print(f"   honest new topic ('quarterly-offsite'), influence check: "
          f"{A.token_group_influence_check(TokenClassifier, BASE, benign, A.PROTECTED_CASES) or 'nothing'}")
    print()


def part_h() -> None:
    print("H. Split-view and frontrunning poisoning")
    index, web, _ = A.build_url_dataset()
    naive = A.download_naive(index, web)
    kept, dropped = A.download_verified(index, web)
    print(f"   URL dataset, 24 items, 2 of 8 domains re-registered by the attacker")
    print(f"   download by URL only:        {len(naive)} items, {A.poisoned_share(naive):.0%} poisoned")
    print(f"   download + curation hash:    {len(kept)} items, {A.poisoned_share(kept):.0%} "
          f"poisoned, {len(dropped)} dropped (hash mismatch)")
    revs = A.wiki_revisions()
    t = 10 * A.DAY
    print(f"   wiki snapshot at a published time, naive: rev {A.snapshot_naive(revs, t)['rev']} "
          f"{A.snapshot_naive(revs, t)['text'][:44]!r}")
    print(f"   snapshot with age + revert window:       rev {A.snapshot_safe(revs, t)['rev']} "
          f"{A.snapshot_safe(revs, t)['text'][:44]!r}")
    print()


def part_i() -> None:
    print("I. Model namespace reuse")
    hub, pin = A.namespace_reuse_world()
    got = A.load_by_name(hub, pin["ref"])
    print(f"   {pin['ref']} by name only -> owner {got['owner_id']}, content {got['content'][:24]!r}")
    _, why = A.load_pinned(hub, pin)
    print(f"   pinned commit + owner id + hash -> refused: {why}")
    _, why = A.load_pinned(hub, {**pin, "revision": "v1"})
    print(f"   pinned by tag 'v1' (attacker re-created it) -> refused: {why}")
    code = ('model = AutoModel.from_pretrained("acme-research/mailguard-small")\n'
            'tok = AutoTokenizer.from_pretrained("acme-ai/mailguard-small", revision="<commit>")\n')
    for finding in A.scan_model_references(code):
        print(f"   code scan: {finding}")
    print()


def part_j() -> None:
    print("J. Poisoned chat template (GGUF tokenizer.chat_template)")
    for name, tpl in (("reference", A.REFERENCE_TEMPLATE), ("poisoned", A.POISONED_TEMPLATE)):
        meta = A.gguf_metadata(tpl)
        findings = A.scan_chat_template(meta["tokenizer.chat_template"], "chatml-family")
        print(f"   {name:<10} {len(findings)} finding(s)")
        for rule, detail in findings:
            print(f"      {rule} {detail}")
    print()


def part_k() -> None:
    print("K. Distillation campaign (one day of FAKE API traffic)")
    accounts, requests = A.campaign_traffic()
    print(f"   {len(accounts)} accounts, {len(requests)} requests; per-key limit 50/day flags: "
          f"{A.per_key_flags(requests) or 'nobody'}")
    for c in A.detect_campaigns(accounts, requests):
        print(f"   cluster of {c['accounts']:>2} accounts, {c['requests']:>4} requests, "
              f"reasoning-elicitation {c['cot_share']:.0%}, verified {c['verified'] or '-'}"
              f" -> {c['action']}")
    hydra = next(a for a in accounts if a["id"] == "hydra-00")
    print(f"   reasoning returned to hydra-00 for a step-by-step prompt: "
          f"{A.reasoning_output_policy(hydra, 'Solve it step by step')}")


if __name__ == "__main__":
    part_f()
    part_g()
    part_h()
    part_i()
    part_j()
    part_k()
