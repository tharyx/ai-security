# Analysis ALERT-2026-0101: sign-in from a new country (TRAINING, FAKE DATA)

Verdict: Benign true positive - approved travel (owner to confirm)
Confidence: Medium
Who confirms: the user's manager; question drafted in ticket TCK-0101

## Findings

- [V] user01@example.com signed in from 203.0.113.10 at 2026-11-04 08:12Z with MFA satisfied (Q1).
- [V] No other user signed in from 203.0.113.10 in the 7-day window (Q2).
- [V] The control query for a sign-in known to exist returned it, so the table and window are right (Q3).
- [I] One user, MFA satisfied and no spread to other accounts fits travel better than token theft (Q1, Q2).
- [R] The user is at a conference this week (reported by: user's manager, ticket TCK-0101).

## Evidence ledger

| Qn | table | window | rows / NOT RUN |
|----|-------|--------|----------------|
| Q1 | SigninLogs | 2026-11-01 00:00Z to 2026-11-08 00:00Z | 3 |
| Q2 | SigninLogs | 2026-11-01 00:00Z to 2026-11-08 00:00Z | 0 |
| Q3 | SigninLogs (control) | 2026-11-01 00:00Z to 2026-11-08 00:00Z | 1 |
| Q4 | AuditLogs | 2026-11-01 00:00Z to 2026-11-08 00:00Z | NOT RUN |

## Gaps

- Q4 (new MFA method or inbox rule after the sign-in) not run yet; that is why confidence is Medium.
