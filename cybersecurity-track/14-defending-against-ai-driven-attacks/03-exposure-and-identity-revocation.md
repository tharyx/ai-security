# 03. Exposure and identity: revocation that actually works

> **Module:** 14 · Defending Against AI-Driven Attacks · **Week:** 16–17 · **Time:** ~6 hours
> **You will:** prioritise by exposure first, treat exposed credentials as active access, list every trust path one stolen identity opens, revoke each one with the right off-switch (Entra, SaaS app sessions, AWS STS, OAuth, API keys, service principals, CI/CD), and prove revocation by replay.
> **Certification map:** SC-300 / SC-200 (Entra sessions, Continuous Access Evaluation); AWS Security Specialty (IAM, STS, incident response); Security+ (IAM, vulnerability management); MITRE ATT&CK T1078 (Valid Accounts), T1528 (Steal Application Access Token), T1550 (Use Alternate Authentication Material).
> **Lab:** [`lab/revocation_sim.py`](lab/revocation_sim.py) and [`lab/exposure_first.py`](lab/exposure_first.py).

---

## 1. Why it matters in a SOC / cloud-security job

The most common "we contained it" mistake: the analyst resets the password, deletes the leaked key, closes the ticket, and the attacker is still inside on a token nobody revoked. With AI tooling, an attacker who steals one identity can map and use its trust paths within minutes. You must close them all, and **prove** it.

---

## 2. Understand it

![Revocation across trust paths](../../images/cyb-14-revocation-trust-paths.svg)

### 2.1 Exposure-first prioritisation

[Module 08](../08-vulnerability-management/03-scoring-and-prioritization.md) taught you CVSS + EPSS + KEV + asset context. For AI-speed attacks, ask the attacker's questions in the attacker's order:

1. **Can it be reached from the internet?**
2. **Is it known to be exploited** (CISA KEV) or is a working exploit public?
3. **What privilege does it lead to?** Admin, sensitive data, a normal user, nothing?
4. Only then: **how severe** is the flaw (CVSS)?

And one rule above all: **an exposed credential is active access**, not a finding to schedule. A key committed to a public repo has no CVSS score, but it may already be in use. It goes to P1 and into the revocation playbook below.

The lab's part (c) is a small local version of this idea (it does not import module 08 on purpose).

### 2.2 One identity, many trust paths

When an attacker steals one identity, they rarely hold just a password. They hold whatever that identity has *issued* or *reached*:

| Trust path | What the attacker holds | Survives a password reset? |
|---|---|---|
| Entra ID sign-in | Refresh token, session cookie | Often yes for tokens not tied to the password (for example after MFA or passwordless sign-in, or confidential clients). Microsoft documents which token types a password change revokes; verify for your tenant |
| Resources the user called | Access tokens (JWTs) | Yes until expiry, unless the resource supports Continuous Access Evaluation (CAE) |
| SaaS apps behind SSO | The app's **own** session cookie | Yes. The identity provider cannot reach a session the app issued itself |
| AWS | IAM user access key, and STS sessions created with it | Key: no password involved. STS sessions survive **key deletion** |
| OAuth clients | Refresh tokens held by a third-party app the user consented to | Yes |
| Integrations | Static API keys | Yes |
| CI/CD | Pipeline tokens, secrets in CI variables, cloud OIDC trust | Yes |
| Service principals | Client secrets or certificates, including ones the attacker **added** | Yes |

### 2.3 The right off-switch for each path

| Path | Off-switch | Limits to know |
|---|---|---|
| **Entra user** | "Revoke sessions" (Graph `revokeSignInSessions`): invalidates refresh tokens and session cookies. Disable the account if needed | Existing access tokens stay valid until they expire (often about an hour; verify) **except** at CAE-capable resources, which reject them within minutes after critical events such as revocation, password reset or account disable. Microsoft lists Exchange Online, SharePoint Online, Teams and Graph among CAE-capable services; check the current list |
| **SaaS app session** | The app's own admin "sign out all sessions" or session API | Only works if you know the app keeps its own session. Your service map (lesson 02) should list this |
| **IAM access key** | Deactivate (keep for evidence), then delete after scoping | Temporary credentials already obtained with it keep working until they expire |
| **AWS role sessions (STS)** | Deny policy on the role with `aws:TokenIssueTime` older than "now". The IAM console "Revoke active sessions" button attaches such a policy for you | Sessions can last up to the role's maximum session duration (up to 12 hours). For an IAM user's `GetSessionToken` credentials, apply the same kind of deny on the user |
| **OAuth refresh token** | Token revocation at the authorisation server (RFC 7009 defines the revocation endpoint), and remove the consent grant | Access tokens already issued may stay valid until expiry, depending on the server |
| **API key** | Rotate: new key, update every consumer, delete the old one | No sessions: every copy works until the key is deleted |
| **CI/CD token** | Rotate the token and every secret the pipeline could read; review OIDC trust conditions for attacker-added subjects | Pipelines often hold many secrets. Treat all of them as exposed |
| **Service principal** | Remove secrets/certificates you did not create; review recently added credentials and consents | Attacker-added credentials are classic persistence. Existing access tokens expire on their own |

The AWS deny policy has this shape (the lab prints it from `aws_revoke_sessions_policy`):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Deny", "Action": "*", "Resource": "*",
    "Condition": {"DateLessThan": {"aws:TokenIssueTime": "2026-11-30T10:00:00Z"}}
  }]
}
```

Legitimate workloads that use the same role simply assume it again and get a fresh session issued after the cutoff. The attacker can do the same only if they still hold something that can call `AssumeRole`, which is why you kill the key **and** the sessions.

### 2.4 Prove revocation by test, not by checkbox

A ticket that says "password reset: done" proves that a button was pressed. It does not prove that the attacker is out. After each response:

1. **Replay** each known attacker credential (in a safe, controlled way, from an approved test location) or check the resource logs for its use after the cutoff time.
2. **Check every trust path** in your service map, not only the one in the alert.
3. **Know your residual window**: which tokens cannot be revoked and only expire. State it in the incident record ("non-CAE access tokens may work until 10:45").
4. **Hunt for re-issue**: new keys, new consents, new service-principal secrets, new OIDC trusts created during the window.

> **From DBA to security**
> `ALTER USER ... ACCOUNT LOCK` stops new logons, but existing sessions keep running until you kill them. `REVOKE` of a role does not change a session that already enabled it. You learned to check `V$SESSION` after a lock. The cloud version is the same: lock (password, key), then kill sessions (revoke sessions, TokenIssueTime deny, OAuth revoke), then look again to prove nothing is still connected.

---

## 3. From DBA to security

| Oracle | Identity / cloud |
|---|---|
| Account lock | Password reset / disable user |
| `ALTER SYSTEM KILL SESSION` | Revoke sessions, TokenIssueTime deny |
| Password in a wallet used by a batch job | API key or CI secret used by an integration |
| Proxy user / `GRANT CONNECT THROUGH` | Service principal or role that others can assume |
| Query `V$SESSION` after locking | Replay test and resource logs after revoking |

---

## 4. Hands-on: the revocation simulator and exposure-first prioritiser

```bash
.venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/demo.py
```

The fake estate: one Entra-like user with a refresh token and two access tokens, an HR SaaS app with its own session, an IAM user key plus an STS session for `DataExportRole` (account `111122223333`), a third-party OAuth client, a reporting API key, a CI token and an attacker-added service-principal secret. The attacker holds one credential on each path.

Real output, part (a):

```text
=== (a) REVOCATION COVERAGE: replay every attacker credential at minute +5 ===

--- naive response: reset_password, delete_iam_access_key
  WORKS  rt-mail-sync         needs one of: disable_user, revoke_entra_sessions
  dead   at-mail              killed by reset_password
  WORKS  at-reporting-api     no revocation path; valid until minute 45
  WORKS  sess-hr-saas         needs one of: revoke_app_sessions
  dead   key-ci-deployer      killed by delete_iam_access_key
  WORKS  sts-DataExportRole   needs one of: aws_revoke_role_sessions
  WORKS  oauth-rt-docsync     needs one of: revoke_oauth_refresh_tokens
  WORKS  apikey-reporting     needs one of: rotate_api_keys
  WORKS  ci-token-build       needs one of: rotate_ci_tokens
  WORKS  sp-secret-added      needs one of: remove_sp_credentials
  ticket says: 100% of steps done | replay proves: 20% of credentials dead
  residual window: never closes

--- complete response: reset_password, revoke_entra_sessions, revoke_app_sessions, aws_revoke_role_sessions, delete_iam_access_key, revoke_oauth_refresh_tokens, rotate_api_keys, rotate_ci_tokens, remove_sp_credentials
  dead   rt-mail-sync         killed by revoke_entra_sessions
  dead   at-mail              killed by reset_password
  WORKS  at-reporting-api     no revocation path; valid until minute 45
  dead   sess-hr-saas         killed by revoke_app_sessions
  dead   key-ci-deployer      killed by delete_iam_access_key
  dead   sts-DataExportRole   killed by aws_revoke_role_sessions
  dead   oauth-rt-docsync     killed by revoke_oauth_refresh_tokens
  dead   apikey-reporting     killed by rotate_api_keys
  dead   ci-token-build       killed by rotate_ci_tokens
  dead   sp-secret-added      killed by remove_sp_credentials
  ticket says: 100% of steps done | replay proves: 90% of credentials dead
  residual window: 45 min

  complete response, replay at +60 min: still working = none
```

Real output, part (c):

```text
=== (c) EXPOSURE-FIRST vs CVSS-ONLY ===
#  tier fid asset                inet kev priv  cvss  title
1  P1   F1  VPN-GW-01            yes  yes admin  6.5  CVE-2099-3101 auth bypass
2  P1   F3  repo:reporting-sync  yes  -   data        integration key committed to a repo
3  P2   F4  WEB-01               yes  -   data   7.2  CVE-2099-3103 SSRF
4  P2   F5  DB-ORA-02            -    yes admin  7.8  CVE-2099-3104 privilege escalation
5  P3   F7  JUMP-01              -    -   admin  9.1  CVE-2099-3106 RCE
6  P3   F6  HR-APP-02            -    -   user   5.4  CVE-2099-3105 XSS
7  P3   F2  LAB-OLD-09           -    -   none   9.8  CVE-2099-3102 RCE
CVSS-only order would be: F2 F7 F5 F4 F1 F6 F3
```

### How to read this

- **The naive ticket is 100% done, but only 20% of attacker credentials are dead.** The STS session, the MFA-issued refresh token, the OAuth grant and the attacker's own service-principal secret all survive. Tests `test_naive_response_leaves_sts_session_and_refresh_tokens_usable` and `test_checkbox_coverage_hides_the_gap` lock this in.
- **The complete response leaves one thing working: a plain access token for a non-CAE API.** Nothing can revoke it; it expires at minute 45. That is the residual window you write in the incident record. At +60 nothing works (`test_complete_response_leaves_nothing_after_the_residual_window`).
- **Each path needs its own off-switch.** `test_each_trust_path_needs_its_own_off_switch` removes one action at a time from the complete response and shows that exactly one credential comes back to life.
- **Part (c):** the leaked integration key (F3) has no CVSS score, so CVSS-only ranks it **last**. Exposure-first ranks it **second**, as active access. The isolated 9.8 (F2) drops to the bottom.

### Break it yourself

1. Add a credential `"entra_access_token_plain"` with a 24-hour expiry. Predict the new residual window. What real setting would you change to shrink it? (Token lifetime policy or moving the API to CAE-aware validation, where supported.)
2. Add `"disable_user"` to the naive response. Which credentials die? Which still work, and why does disabling the user not touch them?
3. In `exposure_first.py`, mark F7 (`JUMP-01`) as internet-facing. Predict its new tier before running.

---

## 5. Practice platforms

- In your own Entra test tenant (free developer tenants change often; check Microsoft's current offer): sign in as a test user, then run "Revoke sessions" and watch which apps sign you out at once and which keep working until the token expires.
- In your own AWS sandbox: assume a test role, call `aws sts get-caller-identity`, press "Revoke active sessions" on the role, and call it again. Then delete the key used to assume it and confirm the order matters.
- TryHackMe / HTB: identity and cloud rooms (search "Entra", "Azure AD", "AWS IAM"); Sherlocks with token theft.

---

## 6. Three realistic scenarios

1. **An integration key for the reporting SaaS is found in a public repo.** *Response:* P1. Rotate it now, update the three integrations, search the SaaS audit log for use from unknown IPs, then check what the key could export.
2. **AiTM phishing steals a session cookie; MFA was "on".** *Response:* revoke sessions, check for new MFA methods and mailbox rules, check SaaS apps with their own sessions, and require phishing-resistant MFA for that group.
3. **GuardDuty alert: `DataExportRole` used from an unusual ASN after you deleted the leaked key.** *Response:* the STS session survived. Apply the TokenIssueTime deny, then scope everything that session did in CloudTrail ([cloud IR playbook A](../10-cloud-security/06-cloud-incident-response.md)).

---

## 7. Common mistakes

- Password reset as the whole response.
- Deleting the access key and forgetting the STS sessions it created.
- Forgetting SaaS apps that keep their own sessions after SSO.
- Rotating an API key without updating consumers, causing an outage that makes the business reject the next rotation.
- Not hunting for credentials the attacker **added** (service-principal secrets, new keys, OAuth consents).
- Closing the ticket without a replay check or a stated residual window.

---

## 8. Interview questions

<details><summary><b>Q1. A user's account is compromised. Is a password reset enough?</b></summary>No. Revoke sessions and refresh tokens, check SaaS apps with their own sessions, OAuth consents, MFA methods and mailbox rules, then verify that old tokens no longer work. Access tokens at non-CAE resources may still work until they expire, so note that window.</details>

<details><summary><b>Q2. You deleted a leaked AWS access key. Is the attacker out?</b></summary>Not necessarily. Temporary STS credentials obtained with that key stay valid until expiry. Revoke role sessions with a deny on `aws:TokenIssueTime` (the console "Revoke active sessions"), then check CloudTrail for what those sessions did and for new keys or roles.</details>

<details><summary><b>Q3. What is Continuous Access Evaluation?</b></summary>A Microsoft Entra feature where supporting resources (such as Exchange Online, SharePoint and Teams) re-check critical events like account disable, password reset or session revocation, and reject existing access tokens within minutes instead of waiting for expiry.</details>

<details><summary><b>Q4. How do you revoke an OAuth refresh token?</b></summary>Call the authorisation server's revocation endpoint (RFC 7009) or the provider's admin function, and remove the consent grant so the client cannot get a new one. Then review what the app accessed.</details>

<details><summary><b>Q5. Why treat an exposed credential as active access?</b></summary>Because you cannot know it has not been used. Automated scanners and AI tooling find exposed keys quickly. Rotate first, investigate after.</details>

<details><summary><b>Q6. How do you prove revocation worked?</b></summary>Replay the known attacker credentials in a controlled way, or check resource logs for their use after the cutoff, across every trust path. State the residual window for tokens that only expire.</details>

<details><summary><b>Q7. What persistence do attackers add to identities?</b></summary>New access keys, extra service-principal secrets or certificates, OAuth app consents, new MFA methods, federation or OIDC trust changes, and mailbox forwarding rules.</details>

<details><summary><b>Q8. How is exposure-first different from CVSS-first?</b></summary>It ranks by reachability, known exploitation and reachable privilege before severity. An internet-facing KEV medium or a leaked key beats an isolated critical.</details>

---

## 9. Checklist

- [ ] I can list eight trust paths one identity can open.
- [ ] I know the off-switch and its limit for each path.
- [ ] I ran the simulator and can explain why the naive response is 20% effective.
- [ ] I can write a residual-window sentence for an incident record.
- [ ] I can explain exposure-first ranking with the F3 example.

---

## 10. References

- Microsoft Learn: revoke user access in Microsoft Entra ID; Continuous Access Evaluation; refresh token revocation: https://learn.microsoft.com/entra/
- AWS IAM User Guide: revoking IAM role temporary security credentials (`aws:TokenIssueTime`): https://docs.aws.amazon.com/IAM/latest/UserGuide/
- RFC 7009, OAuth 2.0 Token Revocation: https://www.rfc-editor.org/rfc/rfc7009
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog · FIRST EPSS: https://www.first.org/epss/
- MITRE ATT&CK T1078, T1528, T1550
- **Further reading from your library:** *Enterprise Defense Against AI-Driven Cyberattacks: A CIO and CISO Action Guide* (TedShark Labs), sections "Know the exposure and dependencies" and "Restrict identity and trust".
