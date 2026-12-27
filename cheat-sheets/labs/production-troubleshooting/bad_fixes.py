"""Bad-fix linter: flag dangerous remediations in a proposed fix before anyone runs it.

At 03:00 the fastest fix is often the most dangerous one: turn off TLS checks, chmod 777,
run the pod privileged, force-unlock Terraform, delete the logs. This linter reads a
proposed fix (a runbook step, a chat message, a shell snippet, a YAML diff) and flags
those patterns with a safer alternative.

It is a teaching aid with regular expressions, not a security scanner: it will miss things
and it can be fooled. Use it as a second pair of eyes in change review. Stdlib only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

HIGH, MEDIUM = "high", "medium"


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    pattern: str
    why: str
    safer: str
    unless: str = ""  # a phrase that shows the risky step is done safely


RULES = (
    Rule("disable_tls_verify", HIGH,
         r"curl\s+(-\w*k\b|--insecure)|wget\s+--no-check-certificate|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
         r"InsecureSkipVerify\s*:\s*true|insecure-skip-tls-verify|sslVerify\s+false|PYTHONHTTPSVERIFY\s*=\s*0|"
         r"strict-ssl\s+false|sslmode\s*=\s*disable|trustServerCertificate\s*=\s*true|--tls-verify=false",
         "turns off certificate checks: every client becomes open to man-in-the-middle, and it usually stays after the incident",
         "renew the certificate or serve the full chain; add a private CA to the trust store"),
    Rule("chmod_777", HIGH, r"chmod\s+(-R\s+)?(0?777|a\+rwx|ugo\+rwx)",
         "makes files writable by every user and process on the host",
         "give the one service account the access it needs (chown, or chmod 750/640), or fix the volume's fsGroup"),
    Rule("privileged_container", HIGH,
         r"privileged\s*:\s*true|--privileged\b|allowPrivilegeEscalation\s*:\s*true|SYS_ADMIN|hostPID\s*:\s*true|runAsUser\s*:\s*0\b",
         "a privileged or root container can take over the node",
         "find the one capability or permission the app needs; keep the restricted Pod Security profile"),
    Rule("tf_force_unlock_unchecked", HIGH, r"terraform\s+force-unlock",
         "force-unlock while another run is applying can corrupt state",
         "read the Lock Info, confirm with the holder and the pipeline history that no run is active, then unlock",
         unless=r"confirm|verified|checked|holder|no (active|running) (run|apply|pipeline)|after (asking|checking)|Who:"),
    Rule("tf_lock_false", HIGH, r"-lock=false",
         "runs without the lock, so two runs can write the state at the same time",
         "wait for the lock or clear a confirmed stale lock"),
    Rule("delete_state", HIGH,
         r"rm\s+(-\w+\s+)*\S*\.tfstate|del(ete)?\s+\S*\.tfstate|aws\s+s3\s+rm\s+\S*tfstate|dynamodb\s+delete-item|"
         r"az\s+storage\s+blob\s+delete\s+.*tfstate",
         "deleting the state or the lock record by hand loses track of real resources",
         "use terraform force-unlock for a confirmed stale lock; restore state from versioned storage if it is damaged"),
    Rule("hide_flaky_tests", MEDIUM,
         r"(--reruns|retries|retry|max_attempts|rerun)\s*[:=]?\s*([3-9]|\d{2,})|continue-on-error\s*:\s*true|allow_failure\s*:\s*true|"
         r"(pytest|npm test|go test|mvn test|gradle test)[^\n|]*\|\|\s*true",
         "hides flaky or failing tests instead of fixing them; it can also hide a real change in behaviour",
         "quarantine the flaky test with an owner and a date, and keep retries visible in the report"),
    Rule("disable_policy", HIGH,
         r"kubectl\s+delete\s+(clusterpolicy|policy|constrainttemplate|validatingwebhookconfiguration|validatingadmissionpolicy)|"
         r"failurePolicy\s*:\s*Ignore|validationFailureAction\s*:\s*[Aa]udit|enforce=privileged|"
         r"pod-security\.kubernetes\.io/enforce\s*[:=]\s*privileged",
         "turns off an admission or signature policy that was blocking something on purpose",
         "rebuild and sign the image through the pipeline; use a time-boxed, approved exception if you truly must"),
    Rule("delete_logs", HIGH, r"rm\s+-\w*r\w*f?\w*\s+/var/log|rm\s+(-\w+\s+)*/var/log/\S*\*|truncate\s+-s\s*0\s+/var/log/(audit|secure|auth)",
         "destroys logs you may need as evidence (and audit logs may be legally required)",
         "compress and move old logs, fix rotation, keep audit logs; check for log flooding first"),
    Rule("rm_archivelogs", HIGH, r"rm\s+(-\w+\s+)*\S*(archivelog|/arch/|/fra/|\.arc\b)|noarchivelog",
         "removing archive logs outside RMAN breaks recovery and the record of what changed",
         "in RMAN, back up archive logs and delete the backed-up ones; then fix the backup job"),
    Rule("open_to_world", HIGH,
         r"0\.0\.0\.0/0.*\b(22|1521|3306|5432|6379|9200|27017|3389)\b|\b(22|1521|3306|5432|6379|9200|27017|3389)\b.*0\.0\.0\.0/0|--source-address-prefixes\s+\*",
         "opens an admin or database port to the internet",
         "allow only the client subnet or a bastion; use private endpoints"),
    Rule("pull_request_target_checkout", HIGH, r"pull_request_target",
         "runs fork code with the repository's secrets and write token",
         "keep fork PRs on pull_request without secrets; run secret-needing steps after review on a trusted branch"),
    Rule("admin_pipeline_identity", HIGH,
         r"--role\s+\"?Owner\"?|AdministratorAccess|roles/owner|--role\s+\"?Contributor\"?\s+--scopes\s+/subscriptions/[^/\s]+\s*$|personal access token",
         "unblocks the deploy by giving the pipeline far more power than it needs",
         "create a new scoped credential, or better, workload identity federation (OIDC) with a least-privilege role"),
    Rule("never_expire", MEDIUM, r"--years\s+([5-9]|\d{2,})|never expire|no expiry|--end-date\s+2099",
         "a secret that never expires will leak one day and still work",
         "short-lived credentials or federation, with expiry alerts"),
    Rule("remove_limits", MEDIUM, r"(remove|delete|drop)\s+(the\s+)?(memory\s+)?limits?|resources\s*:\s*\{\s*\}",
         "one pod without limits can starve the whole node",
         "set the limit from measured usage plus headroom; fix the leak or the heap size"),
    Rule("delete_netpol", MEDIUM, r"kubectl\s+delete\s+(networkpolicy|netpol)|allow all egress|egress\s*:\s*\[\s*\{\s*\}\s*\]",
         "removes network isolation to fix one blocked flow",
         "add a narrow rule (for DNS: UDP/TCP 53 to kube-dns only)"),
    Rule("huge_max_connections", MEDIUM, r"max_connections\s*=\s*\d{4,}|processes\s*=\s*\d{5,}",
         "a very large connection limit moves the failure from 'too many connections' to 'out of memory'",
         "put a pooler in front, size pools against the limit, then raise the limit with a memory plan"),
    Rule("docker_prune_volumes", MEDIUM, r"docker\s+system\s+prune\s+(-\w+\s+)*.*--volumes",
         "also deletes unused volumes, which may hold data",
         "prune images and build cache only (docker image prune, docker builder prune)"),
    Rule("latest_tag", MEDIUM, r"image\s*:\s*\S+:latest\b|:latest\b",
         "a moving tag makes deploys unrepeatable and can pull an unreviewed image",
         "deploy an immutable tag or digest from the same pipeline run"),
    Rule("print_secrets", MEDIUM, r"echo\s+\$\{?\w*(SECRET|TOKEN|PASSWORD|KEY)\w*|printenv\b|set\s+-x",
         "prints secrets into build logs that many people can read",
         "print only the names of the variables, never the values"),
)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    line_no: int
    line: str
    why: str
    safer: str


def lint(text: str) -> list[Finding]:
    findings = []
    for rule in RULES:
        rx = re.compile(rule.pattern, re.I)
        if rule.unless and re.search(rule.unless, text, re.I):
            continue
        for no, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                findings.append(Finding(rule.id, rule.severity, no, line.strip(), rule.why, rule.safer))
                break  # one finding per rule is enough
    order = {HIGH: 0, MEDIUM: 1}
    return sorted(findings, key=lambda f: (order[f.severity], f.line_no, f.rule))


def verdict(findings: list[Finding]) -> str:
    if any(f.severity == HIGH for f in findings):
        return "BLOCK: do not run this fix as written"
    if findings:
        return "REVIEW: ask for a second pair of eyes"
    return "OK: no known dangerous pattern (still review it)"


def render(text: str) -> str:
    findings = lint(text)
    out = [verdict(findings)]
    for f in findings:
        out.append(f"  [{f.severity:6}] {f.rule}: line {f.line_no}: {f.line[:70]}")
        out.append(f"           why: {f.why}")
        out.append(f"           safer: {f.safer}")
    return "\n".join(out)
