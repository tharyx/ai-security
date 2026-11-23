# Guardrail rollout checklist: shadow → warn → block

> Use it for every new soft rule (classifier, model judge) and for any rule whose false-positive rate is unknown. Deterministic hard rules (ACL pre-filter, branch protection, schema validation) can start enforced. Background: [09 · Roles, RACI and operating model](../09-roles-raci-and-operating-model.md#5-rollout-lifecycle-shadow--warn--block). Hands-on: [policy-engine lab](../labs/guardrail-policy-engine/README.md).

Application: ________  Rule: ________  Tier: __  Owner: ________  Approver: ________

## Stage 0: before shadow

- [ ] The rule exists in [`rules/catalog.json`](../rules/catalog.json) with owner and approver roles, per-tier modes, fail mode, evidence and FP notes.
- [ ] The target mode for this tier is agreed (the catalog default or a documented deviation).
- [ ] Decision logging is on (GR-OPS-001): rule id, version, score, action, request id; no raw personal data.
- [ ] A labelled evaluation set is ready: red-team attacks for this rule plus a benign set that looks edgy.
- [ ] The latency budget and the cost per 1,000 calls are known.
- [ ] The fail mode is chosen and tested (cut the detector's network: what happens?).

## Stage 1: shadow (log only, no user impact)

- [ ] It runs on real traffic for at least one representative week (include month-end or peak days if relevant).
- [ ] The SOC or the rule owner labels a sample of fires as true or false positives.
- [ ] Tuning changes (thresholds, allowlists) go through a change request. Re-measure after each one.

**Exit criteria to warn** (defaults; Tier 3 may be stricter):

| Metric | Target |
|---|---|
| Labelled events in the window | >= 20 (more for high-volume apps) |
| False-positive rate (share of fires that were benign) | <= 5 % |
| Detection on the red-team set | >= 80 %, and every miss is added to the regression suite |
| Latency p95 added by the guardrail | <= budget (e.g. 150 ms) |
| Detector errors / timeouts | < 0.5 %, with alerting on GR-OPS-006 |

## Stage 2: warn (the user or developer sees a warning; nothing is stopped)

- [ ] The warning text is reviewed: clear, and no detection details that help attackers.
- [ ] A support or developer feedback channel is open; complaints are tracked as possible false positives.
- [ ] Metrics are re-measured on warn traffic (users change behaviour when warned).
- [ ] The runbook for blocks is ready: who answers "why was I blocked?", and how to raise an exception.

## Stage 3: enforce (block / redact / escalate)

- [ ] The change request is approved. Tier 3 needs **two approvers**.
- [ ] Rollback is tested (one config switch, minutes).
- [ ] SOC detections are updated (GR-OPS-004) and the incident hand-off is tested.
- [ ] The dashboard is live: block rate, FP rate, bypass rate from the latest red-team run, latency, cost, open and expired exceptions.

## After go-live

- [ ] Review at 30 days, then quarterly (see the review cadence in 09).
- [ ] Every confirmed bypass becomes a regression test (GR-PIPE-007) and, if needed, a tuning change.
- [ ] Never relax a Tier 3 block without Risk Owner / CISO approval.
