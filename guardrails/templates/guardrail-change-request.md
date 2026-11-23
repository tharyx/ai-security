# Guardrail change request

> Template for any change to a guardrail rule or its settings in an application policy: mode, rollout stage, threshold or parameters, fail mode, enabling or retiring a rule. For a temporary waiver use the [exception request](exception-request.md) instead. Approval rules: [09 · Roles, RACI and operating model](../09-roles-raci-and-operating-model.md#3-separation-of-duties).

| Field | Value |
|---|---|
| Change id | CHG-____ |
| Application (`app_id`), tier | |
| Rule id | e.g. GR-IN-001 |
| Type of change | mode / rollout stage / threshold or params / fail mode / enable / retire / new catalog rule |
| From → to | e.g. stage `shadow` → `warn`; threshold 1 → 3 |
| Requested by (name, role) | Must be the rule's owner role, the AI Product Owner or the Security Architect |
| Why | The problem this change solves (false positives, missed attacks, latency, a new threat) |
| Evidence | Shadow or warn metrics for the window: events, fires, FP rate, detection rate on the red-team set, latency p95, cost. Link the dashboard or report |
| Exit criteria met? | FP rate <= 5 %, latency p95 <= budget, detection >= 80 % on the red-team set, >= 20 labelled events (or the values in the policy's `rollout_criteria`) |
| Blast radius | Users, apps or pipelines affected; expected change in block/warn volume |
| Rollback | How to revert in minutes (config flag, policy version) |
| Test run | Link to the CI run of the GR-PIPE-007 regression suite |
| SOC informed | yes / no; detections to update |

## Approvals

| Change | Approvers needed |
|---|---|
| Any tier, a change that does not touch `block` (log → warn, shadow → warn, a threshold) | The rule's `approver_role` |
| Tier 3, any change into or out of `block` | Two independent approvers, one with the rule's `approver_role` |
| Tier 3, relaxing a `block` (block → warn / log / off) | Two independent approvers, including **Risk Owner / CISO** |
| A new rule in the catalog | Security Architect (owner of the standard) + the proposed approver role |
| Skipping a stage (shadow → enforce) | Not allowed. Go through warn |

| Approver (name, role) | Decision | Date |
|---|---|---|
| | | |
| | | |

The requester never approves their own change. All decisions go to the tamper-evident audit log (GR-OPS-001).
