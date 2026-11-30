"""Revocation-coverage simulator: does the response actually kill every stolen credential?

A FAKE identity estate (Entra-like user, an SSO app with its own sessions, an AWS
role with live STS sessions, an OAuth client, an API key, a CI token and a
service principal). The attacker holds one credential on each trust path.

We apply a response (a list of action names) at minute 0, then *replay* every
attacker credential at a later minute and record which ones still work.
That replay is the proof. A ticket that says "password reset: done" is not.

Everything is fake: names use `.example`, the AWS account is the documentation
account 111122223333, and no value looks like a real key or token.
All times are minutes relative to the response (negative = issued before it).
"""

from __future__ import annotations

from dataclasses import dataclass, field

ACCOUNT = "111122223333"


@dataclass(frozen=True)
class Credential:
    cred_id: str
    kind: str              # see KILLED_BY below
    trust_path: str        # human-readable path the credential travels
    issued_at: int         # minutes relative to the response
    expires_at: int | None  # absolute minute; None = no expiry (keys, secrets)
    note: str = ""


# Which response action kills which credential kind. This table is the heart of
# the lesson: each trust path has its own off-switch.
KILLED_BY: dict[str, set[str]] = {
    # Refresh token from a non-password sign-in (MFA / passkey / confidential client).
    # Vendor docs say such tokens can survive a password change: verify for your tenant.
    "entra_refresh_token": {"revoke_entra_sessions", "disable_user"},
    # Access token for a CAE-capable resource (for example mail, files, Graph):
    # rejected within minutes after a critical event.
    "entra_access_token_cae": {"revoke_entra_sessions", "reset_password", "disable_user"},
    # Access token for an API that does NOT support CAE: valid until it expires.
    "entra_access_token_plain": set(),
    # Session cookie issued by the SaaS app itself after SSO. Entra cannot reach it.
    "app_session": {"revoke_app_sessions"},
    # Long-lived IAM user access key.
    "aws_access_key": {"delete_iam_access_key"},
    # Temporary STS credentials from AssumeRole: deleting the key that obtained
    # them does nothing. A deny on aws:TokenIssueTime does.
    "aws_sts_session": {"aws_revoke_role_sessions"},
    # Refresh token held by a third-party OAuth client the user consented to.
    "oauth_refresh_token": {"revoke_oauth_refresh_tokens"},
    # Static API key for a reporting service.
    "api_key": {"rotate_api_keys"},
    # CI/CD token stored in a pipeline.
    "ci_token": {"rotate_ci_tokens"},
    # Client secret the attacker ADDED to a service principal (persistence).
    "sp_secret": {"remove_sp_credentials"},
}

ATTACKER_CREDENTIALS: tuple[Credential, ...] = (
    Credential("rt-mail-sync", "entra_refresh_token", "user -> Entra ID -> any Entra app",
               -240, 90 * 24 * 60, "issued after an MFA sign-in; survives a password change"),
    Credential("at-mail", "entra_access_token_cae", "user -> Entra ID -> mail (CAE-capable)",
               -20, 24 * 60, "long-lived because CAE can revoke it"),
    Credential("at-reporting-api", "entra_access_token_plain", "user -> Entra ID -> reporting API (no CAE)",
               -15, 45, "plain access token: lives until expiry"),
    Credential("sess-hr-saas", "app_session", "user -> SSO -> hr.example (own session cookie)",
               -60, 7 * 24 * 60, "app keeps its own 7-day session after SSO"),
    Credential("key-ci-deployer", "aws_access_key", f"IAM user ci-deployer ({ACCOUNT})",
               -30 * 24 * 60, None, "long-lived key leaked from a repo"),
    Credential("sts-DataExportRole", "aws_sts_session", f"key -> sts:AssumeRole -> DataExportRole ({ACCOUNT})",
               -25, 12 * 60 - 25, "obtained WITH the leaked key, 12-hour session"),
    Credential("oauth-rt-docsync", "oauth_refresh_token", "user consent -> docsync.example OAuth client",
               -300, None, "third-party app refresh token"),
    Credential("apikey-reporting", "api_key", "reporting.example static API key",
               -90 * 24 * 60, None, "shared by three integrations"),
    Credential("ci-token-build", "ci_token", "CI/CD project token (build pipeline)",
               -10 * 24 * 60, None, "can push images and read pipeline secrets"),
    Credential("sp-secret-added", "sp_secret", "service principal app-reporting-sync (attacker-added secret)",
               -40, None, "persistence created after initial access"),
)

NAIVE_RESPONSE: tuple[str, ...] = ("reset_password", "delete_iam_access_key")

COMPLETE_RESPONSE: tuple[str, ...] = (
    "reset_password",
    "revoke_entra_sessions",          # Entra revoke sessions (+ CAE for capable resources)
    "revoke_app_sessions",            # app-side logout / session kill
    "aws_revoke_role_sessions",       # deny when aws:TokenIssueTime < now
    "delete_iam_access_key",
    "revoke_oauth_refresh_tokens",    # RFC 7009 revocation + remove the consent grant
    "rotate_api_keys",
    "rotate_ci_tokens",
    "remove_sp_credentials",          # hunt and remove attacker-added secrets
)


def aws_revoke_sessions_policy(cutoff_iso: str) -> dict:
    """The deny policy shape used to kill role sessions issued before `cutoff_iso`.

    AWS's console "Revoke active sessions" attaches an inline policy like this.
    Field names follow AWS IAM policy grammar; check AWS docs for current details.
    """
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": cutoff_iso}},
        }],
    }


@dataclass
class ReplayResult:
    cred_id: str
    kind: str
    works: bool
    reason: str


@dataclass
class Report:
    response: tuple[str, ...]
    at_minute: int
    results: list[ReplayResult] = field(default_factory=list)

    @property
    def still_working(self) -> list[str]:
        return [r.cred_id for r in self.results if r.works]

    @property
    def coverage(self) -> float:
        """Share of attacker credentials proven dead by replay (0..1)."""
        if not self.results:
            return 1.0
        return sum(not r.works for r in self.results) / len(self.results)

    @property
    def checkbox_coverage(self) -> float:
        """What the ticket says: every planned step was marked done (always 1.0 here)."""
        return 1.0 if self.response else 0.0


def replay(cred: Credential, response: tuple[str, ...], at_minute: int) -> ReplayResult:
    """Try to use one attacker credential `at_minute` after the response was applied."""
    if cred.expires_at is not None and at_minute >= cred.expires_at:
        return ReplayResult(cred.cred_id, cred.kind, False, "expired naturally")
    killers = KILLED_BY[cred.kind]
    hit = sorted(killers & set(response))
    if hit:
        return ReplayResult(cred.cred_id, cred.kind, False, f"killed by {hit[0]}")
    if not killers:
        return ReplayResult(cred.cred_id, cred.kind, True,
                            f"no revocation path; valid until minute {cred.expires_at}")
    return ReplayResult(cred.cred_id, cred.kind, True,
                        f"needs one of: {', '.join(sorted(killers))}")


def run(response: tuple[str, ...], at_minute: int = 5,
        creds: tuple[Credential, ...] = ATTACKER_CREDENTIALS) -> Report:
    unknown = set(response) - {a for ks in KILLED_BY.values() for a in ks} - {"reset_password"}
    if unknown:
        raise ValueError(f"unknown response action(s): {sorted(unknown)}")
    report = Report(tuple(response), at_minute)
    report.results = [replay(c, tuple(response), at_minute) for c in creds]
    return report


def residual_window(response: tuple[str, ...],
                    creds: tuple[Credential, ...] = ATTACKER_CREDENTIALS) -> int:
    """Minutes after the response until the LAST attacker credential stops working.

    Returns -1 if something never stops working (no expiry and no kill).
    """
    worst = 0
    for c in creds:
        if KILLED_BY[c.kind] & set(response):
            continue
        if c.expires_at is None:
            return -1
        worst = max(worst, c.expires_at)
    return worst
