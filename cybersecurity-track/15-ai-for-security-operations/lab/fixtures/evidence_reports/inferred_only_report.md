# Analysis ALERT-2026-0103: rare process on a server (TRAINING, FAKE DATA)

Verdict: Insufficient evidence - needs process tree from the EDR
Confidence: Low

## Findings

- [I] The binary name looks like the backup agent, so it is probably the nightly job (Q1).
- [I] No outbound connection was seen, so nothing left the server (Q2).

## Evidence ledger

| Qn | table | window | rows / NOT RUN |
|----|-------|--------|----------------|
| Q1 | DeviceProcessEvents | 2026-11-05 00:00Z to 2026-11-06 00:00Z | 1 |
| Q2 | DeviceNetworkEvents | 2026-11-05 00:00Z to 2026-11-06 00:00Z | 0 |
