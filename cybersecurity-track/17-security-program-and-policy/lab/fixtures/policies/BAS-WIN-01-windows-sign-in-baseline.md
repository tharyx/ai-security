# Windows 11 Sign-in Baseline (FAKE, training fixture)

| Field | Value |
|---|---|
| Document ID | BAS-WIN-01 |
| Type | baseline |
| Version | 1.0 |
| Owner | Endpoint Engineering |
| Approved by | Head of IAM |
| Effective | 2026-04-01 |
| Next review | 2027-04-01 |
| Parent | STD-IAM-01 |
| CSF subcategories | PR.PS-01, PR.AA-03 |

## Purpose

The minimum sign-in settings for every company Windows 11 laptop.

## Scope

All Windows 11 devices joined to the company tenant.

## Settings

| Setting | Value |
|---|---|
| Windows Hello for Business | Enabled, PIN of at least 6 digits |
| Account lockout threshold | 10 attempts |
| Account lockout duration | 15 minutes |
| Local admin password | Managed by Windows LAPS |
| Screen lock | After 10 minutes idle |
