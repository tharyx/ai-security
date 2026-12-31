# Authentication Standard (FAKE, training fixture)

| Field | Value |
|---|---|
| Document ID | STD-IAM-01 |
| Type | standard |
| Version | 1.4 |
| Owner | Head of IAM |
| Approved by | CISO |
| Effective | 2026-03-15 |
| Next review | 2027-03-15 |
| Parent | POL-IAM-01 |
| CSF subcategories | PR.AA-01, PR.AA-02, PR.AA-03, PR.AA-05 |

## Purpose

This standard turns the authentication policy into rules we can measure.

## Scope

All accounts in the corporate directory and in each cloud tenant.

## Requirements

1. Admin accounts must use a phishing-resistant method: a passkey or a FIDO2 key.
2. Staff accounts must use a passkey, or a password of at least 15 characters plus an app prompt with number match.
3. Offer SMS codes only to customers, never to staff.
4. Lock an account for 15 minutes after 10 failed tries.
5. Service accounts must use managed identities or vault-held secrets that rotate every 90 days.

## Exceptions

Use the exception process in POL-IAM-01.
