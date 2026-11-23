# Guardrail exception request

> Template. Copy it into your ticket or PR. An exception is a **time-boxed, approved, visible** deviation from one guardrail rule for one application. Process and approver rules: [09 · Roles, RACI and operating model](../09-roles-raci-and-operating-model.md#4-exception-process). Rule details: [08 · Rules catalog](../08-rules-catalog.md).

| Field | Value |
|---|---|
| Exception id | EXC-____ (assigned by the tool) |
| Application (`app_id`) and risk tier | e.g. `customer-support-refunds`, Tier 3 |
| Rule id and title | e.g. GR-PIPE-005 Policy as code on the Terraform plan |
| Current mode → requested mode | e.g. `block` → `warn`. It must be weaker. Turning a rule `off` is not an exception; it is a rule change |
| Scope | Exactly what is exempted: resource address, repo, path, user group. Never "the whole app" |
| Reason | Why the rule cannot be met now, in one or two sentences |
| Compensating control(s) | **Required at Tier 2 and 3.** What reduces the risk while the rule is relaxed (IP allowlist + WAF, an extra monitoring rule, manual review) |
| Residual risk | What can still go wrong, and the worst plausible impact |
| Requested by (name, role) | Must not be an approver |
| Start date / expiry date | Maximum duration: Tier 1 = 90 days, Tier 2 = 60 days, Tier 3 = 30 days |
| Exit plan | What will be done before expiry so the rule can be met (ticket link) |
| Linked risk / ticket | e.g. RISK-0042 |

## Approvals

| Tier | Who must approve |
|---|---|
| Tier 1 | The rule's `approver_role` from the catalog (the AI Product Owner accepts the residual risk) |
| Tier 2 | The rule's `approver_role`; **plus Risk Owner / CISO** when the rule's severity is high or critical (otherwise informed) |
| Tier 3 | The rule's `approver_role` **and** Risk Owner / CISO. If the approver role is already Risk Owner / CISO, the second approver is the AI Governance Board |
| Non-waivable | `hard` + `critical` rules at Tier 3 (for example GR-RAG-001 ACL pre-filter, GR-AGT-002 human approval, GR-OUT-002 secret leak). Redesign instead |

| Approver (name, role) | Decision (approve / reject) | Date | Comment |
|---|---|---|---|
| | | | |
| | | | |

## Checks before you submit

- [ ] One rule, one application, one clearly bounded scope.
- [ ] The requester is not listed as an approver (separation of duties).
- [ ] The expiry is within the tier maximum. A renewal is a new request with fresh evidence.
- [ ] The compensating control is live **before** the exception starts, and you can show evidence of it.
- [ ] The SOC knows (GR-OPS-004 detections may change).
- [ ] When it expires, the rule's normal mode comes back **automatically**. Nobody has to remember to switch it back.
