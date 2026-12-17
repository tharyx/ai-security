# PB-02 Password spraying and MFA fatigue

> FAKE lab playbook for an imaginary SOC. Adapt to your own runbooks.

## Scope
Use when one source fails sign-in against many accounts, or when users receive repeated MFA prompts they did not start. ATT&CK: T1110.003, T1621.

## Triage
Count failed and successful sign-ins per source address and per account in the window. Check whether any account succeeded after the failures, and whether the source belongs to a known VPN, proxy or scanner.

## Contain
- Block the source address range at the VPN gateway or identity provider.
- Revoke sessions and reset passwords for any account that signed in successfully from the source.
- Search for MFA approvals that followed a burst of prompts.

## Escalate
Escalate to Tier 2 and the identity team if any account signed in successfully or approved an unexpected MFA prompt.

## Close
Confirm zero successful sign-ins from the source. Record the source with an expiry date and tune the threshold if a business system caused the alert.
