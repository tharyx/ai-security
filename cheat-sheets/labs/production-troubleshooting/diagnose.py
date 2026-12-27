"""Production troubleshooting: classify FAKE tool output into a known outage pattern.

Input: a pasted terminal transcript (``$ command`` lines followed by their output) or a
raw log. It can hold any mix of FAKE ``kubectl describe pod`` / ``get events`` /
``get nodes`` text, ``df -h`` / ``df -i`` / ``du`` / ``lsof +L1`` output, CI job logs,
``openssl x509 -dates`` output, Terraform lock errors, Oracle alert-log lines, and
session lists as CSV (a ``v$session``-like export or a ``pg_stat_activity``-like export).

Output: a ``Diagnosis`` with the issue, the likely cause, the first checks, the fix and
prevention, the security angle, evidence-specific security flags, and a confidence.

How it decides (deterministic, no ML):
  * Every issue has one rule. A rule looks for signals and returns a score and a cause.
  * Some issues are more specific than others and *suppress* them: a pod whose last
    state says OOMKilled is shown as CrashLoopBackOff too, but the useful answer is
    OOMKilled. An image pull rejected by a signature policy is a control working, not
    a broken registry.
  * Highest score wins. Confidence: high (score >= 9), medium (>= 6), else low, and one
    level lower when the runner-up is within 1 point.

Commands in the catalog are the usual first checks. Flags and output formats change
between versions: verify for your version. All hosts, apps, IDs and numbers are FAKE.
Stdlib only.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
SCENARIOS = FIXTURES / "scenarios"
# Used when a transcript has no `date -u` output. Fixed so that results never depend
# on the day you run the lab.
DEFAULT_NOW = datetime(2026, 12, 27, 3, 0, 0, tzinfo=timezone.utc)

AREAS = ("CI/CD", "Kubernetes", "Infra & cloud", "Oracle (DBA angle)")


# ------------------------------------------------------------------ the catalog


@dataclass(frozen=True)
class Issue:
    id: str
    title: str
    area: str
    symptom: str
    causes: dict  # cause key -> text, most common first
    first_checks: tuple
    fix: str
    prevent: str
    security: str
    do_not: tuple = ()
    control_working: bool = False


def _issue(id, title, area, symptom, causes, checks, fix, prevent, security, do_not=(), control_working=False):
    return Issue(id, title, area, symptom, dict(causes), tuple(checks), fix, prevent, security, tuple(do_not), control_working)


CATALOG: dict[str, Issue] = {}


def _add(issue: Issue) -> None:
    CATALOG[issue.id] = issue


# ---- CI/CD
_add(_issue(
    "ci_works_locally", "Works locally, fails in CI", "CI/CD",
    "The build or tests pass on a laptop and fail in the pipeline.",
    [
        ("runtime_version", "different runtime or tool version on the runner (Python, Node, JDK, Terraform)"),
        ("missing_env_or_secret", "an environment variable or secret the job never received"),
        ("unpinned_dependencies", "unpinned dependencies: the runner resolved a newer version"),
        ("case_sensitive_path", "a path or import whose case differs: macOS/Windows forgive it, Linux runners do not"),
        ("secret_not_in_ci_by_design", "a pull request from a fork: the platform withholds secrets on purpose"),
    ],
    [
        "Print versions at the top of the job: python --version, node -v, terraform version",
        "List which env vars the job received (names only, never values): env | cut -d= -f1 | sort",
        "Compare the lock file in the commit with your local one: git diff origin/main -- '*lock*'",
        "For import errors, compare case: git ls-files | grep -i <name>",
    ],
    "Pin versions, commit the lock file, add the missing variable to the pipeline's secret store, fix the path case.",
    "Build and test inside the same container image on laptops and in CI; fail early with a clear message when a required variable is missing.",
    "A secret that is missing in CI is often the control doing its job: fork PRs and untrusted branches should not get production secrets. "
    "Fix the job design (run secret-needing steps only after review, on trusted branches), not by widening secret access.",
    do_not=("switching a workflow to pull_request_target and checking out the PR head to 'get the secrets back'",
            "printing secrets in the log to debug them"),
))
_add(_issue(
    "ci_flaky_tests", "Flaky tests / random failures", "CI/CD",
    "The same commit fails, then passes on re-run; people press retry without reading the error.",
    [
        ("timing_or_race", "timing: fixed sleeps, short timeouts, race conditions, slow shared runners"),
        ("shared_state_or_order", "tests that depend on order or on shared data in one database"),
        ("real_external_call", "calls to real external services or the internet"),
    ],
    [
        "Which test fails, how often, on which runner: read the last 20 runs of the same commit",
        "Search the failing test for sleep(), shared fixtures, real hostnames and current time",
        "Run it alone and in random order locally: pytest -p randomly / --count (plugins; verify)",
    ],
    "Isolate test data per test, mock external calls, replace sleeps with waits on a condition.",
    "Track flake rate per test, quarantine a flaky test with a named owner and a date, and keep retries visible in reports.",
    "Automatic retries can hide a real change in behaviour, including a tampered dependency or a race an attacker can use. "
    "A flaky security gate (SAST, image scan, policy test) is the most dangerous kind: teams disable it. Quarantine with an owner; never delete the gate.",
    do_not=("raising retries until it goes green", "adding continue-on-error / allow_failure / '|| true' to the test step"),
))
_add(_issue(
    "ci_agent_disk_full", "Build agent disk full", "CI/CD",
    "'No space left on device' on every job that lands on one agent; Docker builds fail.",
    [
        ("docker_images_and_cache", "old Docker images and build cache on a self-hosted agent"),
        ("old_workspaces", "old job workspaces and checkouts never cleaned"),
        ("artifacts_and_logs", "large artifacts and logs kept on the agent"),
    ],
    [
        "df -h on the agent (and df -i for inodes)",
        "docker system df   # how much is reclaimable",
        "du -xsh /var/lib/docker /home/*/work /var/lib/jenkins/workspace 2>/dev/null | sort -h",
    ],
    "Free space on the agent: docker image prune / docker builder prune (check what is in use first), remove old workspaces.",
    "Ephemeral agents that start clean per job, or a scheduled cleanup job, plus a disk alert at 80%.",
    "A shared self-hosted agent that keeps old workspaces also keeps old secrets, tokens and source code on disk, and one job can poison the cache for the next. "
    "Ephemeral agents fix the disk and the cross-job leak at the same time.",
    do_not=("docker system prune -a --volumes on an agent that hosts service containers (data loss)",),
))
_add(_issue(
    "deploy_green_app_broken", "Deploy is green, app is broken", "CI/CD",
    "The pipeline reports success, but users get errors or a blank page.",
    [
        ("missing_config_in_env", "a config value or secret that exists in staging but not in production"),
        ("migration_not_applied", "a database migration that did not run, or ran in the wrong order"),
        ("wrong_image_tag", "the wrong image tag was deployed (for example a moving tag such as latest)"),
        ("no_post_deploy_check", "no health check or smoke test after deploy, so 'rolled out' meant 'started'"),
    ],
    [
        "What changed: the diff, the config, the image digest that is actually running",
        "kubectl rollout history deploy/<name> and kubectl logs deploy/<name> --since=15m",
        "Error rate and latency on the dashboard since the deploy time",
    ],
    "Roll back first (kubectl rollout undo deploy/<name> or redeploy the last good version), then find the cause.",
    "Readiness checks that test real dependencies lightly, smoke tests after deploy, canary or blue/green with automatic rollback on error rate.",
    "'Green pipeline, broken app' is also how a bad or tampered artifact looks. Deploy by digest, check that the running digest is the one the pipeline signed, "
    "and keep the rollback path itself protected (who can roll back, to which versions).",
))

# ---- Kubernetes
_add(_issue(
    "k8s_crashloop", "CrashLoopBackOff", "Kubernetes",
    "The pod starts, exits, and restarts again and again; the restart count climbs.",
    [
        ("missing_config_or_secret", "a missing environment variable, ConfigMap or Secret"),
        ("app_startup_error", "the application throws on startup (bad config value, code bug)"),
        ("dependency_unreachable", "it cannot reach the database or another service at startup"),
        ("wrong_command_or_image", "wrong command, entrypoint or architecture in the image"),
    ],
    [
        "kubectl logs <pod> --previous   # the logs of the run that crashed",
        "kubectl describe pod <pod>   # Last State, Reason, Exit Code, Events",
        "kubectl get events -n <ns> --sort-by=.lastTimestamp",
    ],
    "Fix the config or code that makes it exit. Read the Last State reason first: OOMKilled and probe kills have their own fixes.",
    "Validate config in CI, fail fast with one clear startup error line, alert on restart count.",
    "Do not 'fix' a missing secret by baking it into the image or a ConfigMap. Mount it from the secret store. "
    "A pod that suddenly crashes after an image change can also be a tampered image: check the digest.",
    do_not=("baking the secret into the image", "running the container as root or privileged to get past a permission error"),
))
_add(_issue(
    "k8s_oomkilled", "OOMKilled", "Kubernetes",
    "The container restarts; describe shows Last State: Terminated, Reason: OOMKilled, Exit Code: 137.",
    [
        ("limit_below_usage", "the memory limit is lower than what the app really needs"),
        ("heap_not_fit", "the runtime heap (JVM -Xmx, Node --max-old-space-size) is not set to fit inside the limit"),
        ("memory_leak", "a memory leak: usage climbs steadily until the limit"),
        ("big_requests_or_cache", "large requests, batch jobs or caches that spike memory"),
    ],
    [
        "kubectl describe pod <pod>   # Last State reason and the memory limit",
        "kubectl top pod <pod> --containers   # needs metrics-server",
        "The memory graph over days: a steady climb is a leak, a spike is a big request",
    ],
    "Raise the limit to measured usage plus headroom, or fix the leak. Set the heap clearly below the container limit.",
    "Set requests and limits from measured usage, alert at about 85% of the limit, load-test big inputs.",
    "Memory exhaustion can be caused on purpose: huge uploads, decompression bombs, very large prompts to a model server. "
    "Limit request size at the edge. Never remove the limit to stop the kills: one pod can then starve the whole node.",
    do_not=("removing the memory limit entirely",),
))
_add(_issue(
    "k8s_imagepull", "ImagePullBackOff / ErrImagePull", "Kubernetes",
    "The pod never starts; status ErrImagePull, then ImagePullBackOff.",
    [
        ("tag_not_pushed_or_wrong", "a wrong image name or tag, or the tag was never pushed"),
        ("registry_auth", "no access to the private registry (imagePullSecrets, node identity to ECR/ACR/Artifact Registry)"),
        ("rate_limited", "registry rate limits (public registries)"),
    ],
    [
        "kubectl describe pod <pod>   # the Events line has the exact pull error",
        "Check that the tag or digest exists in the registry",
        "kubectl get secret <pull-secret> -n <ns> and the node's registry role",
    ],
    "Correct the tag, push the image, or fix imagePullSecrets / node registry permissions.",
    "Deploy immutable references (commit SHA tag or digest) produced by the same pipeline run; mirror public images into your own registry.",
    "If the error mentions a signature or a policy, the image was blocked on purpose: see 'policy blocked an unsigned image'. "
    "Never switch to a public mirror or ':latest' to get past a pull error.",
    do_not=("pointing the deployment at an unverified public mirror", "switching to the ':latest' tag"),
))
_add(_issue(
    "policy_blocked_image", "Image blocked by a signature or admission policy (control working)", "Kubernetes",
    "Pods do not start: ErrImagePull mentioning a missing signature, or FailedCreate events saying an admission webhook denied the request.",
    [
        ("unsigned_image_blocked", "the image has no valid signature, so the node or registry policy refused it"),
        ("admission_policy_denied", "an admission policy (Kyverno, Gatekeeper, ValidatingAdmissionPolicy, Pod Security) rejected the pod"),
    ],
    [
        "kubectl get events -n <ns> --sort-by=.lastTimestamp   # FailedCreate with the policy name",
        "Which pipeline built this image, and was its signing step skipped? Check the run that produced the digest",
        "cosign verify <image@digest> with your expected identity (verify flags for your cosign version)",
    ],
    "Do not bypass. Rebuild and sign the image through the normal pipeline, or fix the manifest so it meets the policy.",
    "Make the signing step mandatory in the pipeline, test policies in audit mode before enforce, document a time-boxed break-glass with approval.",
    "This is the control working. Find out why an unsigned image reached production at all: a skipped signing step, a manual push, "
    "or an attacker's image. Treat 'turn the policy off' as a security change that needs approval and an expiry.",
    do_not=("deleting or disabling the policy", "setting failurePolicy: Ignore or switching to audit mode to get the deploy out",
            "excluding the namespace from the policy"),
    control_working=True,
))
_add(_issue(
    "k8s_pending", "Pods stuck in Pending", "Kubernetes",
    "The pod stays Pending and is never scheduled to a node.",
    [
        ("insufficient_resources", "no node has enough free CPU or memory for the pod's requests"),
        ("pvc_unbound", "a PersistentVolumeClaim that is not bound (StorageClass, zone)"),
        ("taint_or_selector", "taints, node selectors or affinity that no node matches"),
        ("autoscaler_max", "the cluster autoscaler hit its maximum, or a cloud quota stopped it"),
    ],
    [
        "kubectl describe pod <pod>   # FailedScheduling: '0/N nodes are available: ...'",
        "kubectl get pvc -n <ns>",
        "kubectl describe nodes | grep -A5 'Allocated resources'",
    ],
    "Right-size the requests, add nodes or let the autoscaler scale, fix the PVC or the selector.",
    "Cluster autoscaler with realistic max sizes, requests based on measurement, capacity dashboards per namespace.",
    "Removing taints or node selectors to 'make it fit' can move a workload onto nodes meant for other trust levels (a system pool, a GPU pool with other tenants). "
    "Check why the taint exists before you tolerate it.",
    do_not=("adding a blanket toleration for every taint",),
))
_add(_issue(
    "probe_misconfig", "Readiness / liveness probe misconfiguration", "Kubernetes",
    "Restarts with exit code 137 or 143 and 'Liveness probe failed' events, or pods Running but never Ready.",
    [
        ("probe_before_app_ready", "liveness starts before the app is ready (no startupProbe, initialDelay too short)"),
        ("wrong_port_or_path", "wrong port or path in the probe"),
        ("probe_checks_dependencies", "the liveness probe checks the database, so one DB blip restarts every pod"),
        ("timeout_too_short", "timeoutSeconds too short for a busy app"),
    ],
    [
        "kubectl describe pod <pod>   # the probe settings line and 'probe failed' events",
        "kubectl logs <pod> --previous   # how long startup really took",
        "kubectl exec <pod> -- wget -qO- localhost:<port><path>   # does the endpoint answer",
    ],
    "Add a startupProbe for slow starters, fix port/path, keep liveness shallow (is the process alive), put dependency checks in readiness.",
    "Review probe settings with the startup time you measure in load tests; alert on probe failures, not only on restarts.",
    "Health endpoints can leak internals (versions, hostnames, connection strings) or be abused to load the app. Keep them minimal and unauthenticated only on the pod network. "
    "Removing probes hides failures instead of fixing them.",
    do_not=("deleting the probes", "exposing a debug /health endpoint that prints config"),
))
_add(_issue(
    "dns_resolution", "DNS resolution failures in the cluster", "Kubernetes",
    "Apps log 'ENOTFOUND', 'no such host' or 'Temporary failure in name resolution'; calls between services fail.",
    [
        ("coredns_down", "CoreDNS pods not running or overloaded"),
        ("networkpolicy_blocks_dns", "a default-deny egress NetworkPolicy that forgot to allow DNS to kube-dns on port 53"),
        ("wrong_name_or_namespace", "the wrong service name or namespace (short names only resolve in the same namespace)"),
        ("upstream_or_ndots", "upstream resolver problems or ndots/search-path lookups multiplying queries"),
    ],
    [
        "kubectl exec -it <pod> -- nslookup kubernetes.default",
        "kubectl -n kube-system get pods -l k8s-app=kube-dns and their logs",
        "kubectl get networkpolicy -A   # anything new with egress rules?",
        "kubectl exec <pod> -- cat /etc/resolv.conf",
    ],
    "Bring CoreDNS back (scale, fix its config), or add an egress rule that allows UDP and TCP 53 to kube-dns only; fix the service name.",
    "Ship NetworkPolicies with a DNS allow rule in the template, monitor CoreDNS errors and latency, use full names for cross-namespace calls.",
    "Keep the default-deny policy and add a narrow DNS rule; do not delete the policy or open all egress. "
    "DNS is also an exfiltration channel (DNS tunnelling), so log queries and allow only the cluster resolver.",
    do_not=("deleting the NetworkPolicy", "allowing all egress to fix DNS"),
))
_add(_issue(
    "node_not_ready", "Node NotReady", "Kubernetes",
    "kubectl get nodes shows NotReady; pods on that node are evicted or stuck Terminating.",
    [
        ("kubelet_stopped", "the kubelet stopped or keeps crashing"),
        ("disk_pressure", "disk pressure on the node (images, logs)"),
        ("memory_pressure", "memory pressure on the node"),
        ("runtime_down", "the container runtime (containerd, CRI-O) is down"),
        ("cni_not_ready", "the network plugin (CNI) is not ready"),
        ("kubelet_cert_expired", "the kubelet's client certificate expired, so it cannot talk to the API server"),
    ],
    [
        "kubectl describe node <node>   # Conditions and the last heartbeat",
        "On the node: systemctl status kubelet containerd",
        "journalctl -u kubelet --since '1 hour ago' --no-pager | tail -50",
        "df -h and free -m on the node",
    ],
    "Fix the cause on the node (restart the runtime, free disk, renew the kubelet certificate); cordon and drain it first if workloads are flapping.",
    "Kubelet certificate rotation on, node-problem-detector, disk and memory alerts per node, managed node pools that replace bad nodes.",
    "A node that goes NotReady together with unknown pods, high CPU or new outbound connections may be compromised (cryptominer, escape). "
    "Cordon it and collect evidence before you reboot or replace it. Do not 'fix' certificate errors with anonymous kubelet auth.",
    do_not=("enabling anonymous auth on the kubelet", "rebooting a possibly compromised node before collecting evidence"),
))

# ---- Infra & cloud
_add(_issue(
    "tf_state_lock", "Terraform state lock", "Infra & cloud",
    "'Error acquiring the state lock', with a lock ID and who holds it.",
    [
        ("active_run", "a colleague or a pipeline is running right now"),
        ("stale_lock_from_crashed_run", "an earlier run crashed or was cancelled and left a stale lock"),
    ],
    [
        "Read the Lock Info: ID, Who, Operation, Created",
        "Check running pipelines and ask the holder before touching anything",
        "Only after confirming the lock is stale: terraform force-unlock <LOCK_ID>",
    ],
    "Wait if a run is active. Only for a confirmed stale lock: terraform force-unlock <LOCK_ID>, then run plan to check the state.",
    "Remote state with locking (verify the options for your backend and version), applies only from the pipeline, small states per environment.",
    "Force-unlocking while another apply runs can corrupt state, and corrupted state can delete real resources on the next apply. "
    "A lock held by an identity you do not recognise means someone outside the pipeline has write access to state: that is a finding.",
    do_not=("terraform force-unlock without confirming the holder", "running with -lock=false",
            "deleting the state file or the lock record by hand"),
))
_add(_issue(
    "tls_cert_expired", "TLS certificate expired", "Infra & cloud",
    "Browsers say 'Your connection is not private'; API clients fail TLS, all at the same moment.",
    [
        ("not_renewed", "a manually managed certificate nobody renewed"),
        ("auto_renewal_failing", "auto-renewal failing silently (ACME DNS/HTTP challenge broken, permissions)"),
        ("expiring_soon", "not expired yet, but close: renew now"),
    ],
    [
        "openssl s_client -connect <host>:443 -servername <host> </dev/null 2>/dev/null | openssl x509 -noout -enddate",
        "Where is it served from? Load balancer, ingress secret, app keystore",
        "kubectl describe certificate -n <ns> (cert-manager) or the renewal job logs",
    ],
    "Renew and deploy the certificate where it is served, then confirm the new notAfter date from outside.",
    "Automatic renewal (cert-manager, ACM, Key Vault) plus an inventory and an alert 30 days before any expiry.",
    "Never 'fix' an expired certificate by turning off verification in clients (curl -k, verify=False, InsecureSkipVerify). "
    "That opens every client to man-in-the-middle and usually stays after the incident.",
    do_not=("disabling TLS verification in clients", "installing a self-signed certificate and telling users to click through"),
))
_add(_issue(
    "tls_trust_chain", "TLS fails, certificate not expired (chain or name)", "Infra & cloud",
    "TLS errors such as 'unable to get local issuer certificate', but the certificate dates are fine.",
    [
        ("missing_intermediate", "the server does not send the intermediate certificate"),
        ("hostname_mismatch", "the name does not match the certificate's SAN list"),
        ("untrusted_root", "a private CA the client does not trust"),
    ],
    [
        "openssl s_client -connect <host>:443 -servername <host> -showcerts </dev/null   # count the certificates sent",
        "Read 'Verify return code' at the end of the s_client output",
        "openssl x509 -noout -ext subjectAltName (OpenSSL 1.1.1+; verify)",
    ],
    "Serve the full chain (leaf + intermediate), fix the SAN list, or add the private CA to the client's trust store.",
    "Test the chain from outside after every certificate change; use the provider's full-chain file.",
    "Same rule as expiry: fix the chain on the server or the trust store on the client. Do not disable verification.",
    do_not=("disabling TLS verification in clients",),
))
_add(_issue(
    "db_conn_exhausted", "Database connections exhausted", "Infra & cloud",
    "'Too many connections' / 'too many clients' errors or timeouts under load, often right after the app scaled out.",
    [
        ("pool_size_x_replicas_too_big", "pods x pool size per pod is bigger than the database's max connections"),
        ("connection_leak", "a connection leak: sessions left idle in transaction or never returned"),
        ("slow_queries", "slow queries hold connections for a long time"),
        ("connection_flood_one_source", "one client opens most of the connections (bug, misused tool, or abuse)"),
    ],
    [
        "Postgres: select state, count(*) from pg_stat_activity group by state;",
        "Postgres: select client_addr, application_name, count(*) from pg_stat_activity group by 1,2 order by 3 desc;",
        "Pool size per pod x replicas (HPA max), and the slow query log",
    ],
    "Lower the pool size per pod or cap replicas, end stuck sessions, fix slow queries.",
    "A pooler or proxy (PgBouncer, RDS Proxy; verify for your platform), pool size planned against max connections, alert at 80% of max.",
    "Exhausting connections is a cheap denial of service. A flood from one unknown client or a reporting account is a security question, not only a capacity one: "
    "check who it is, and use per-user connection limits. Raising max_connections without a plan only moves the failure to memory.",
    do_not=("raising max_connections to a very large number without a memory plan", "opening the database port to 0.0.0.0/0 while debugging"),
))
_add(_issue(
    "server_disk_full", "Server disk full", "Infra & cloud",
    "The app cannot write files or logs, the database stops, 'No space left on device'.",
    [
        ("logs_without_rotation", "logs growing without rotation"),
        ("deleted_file_held_open", "a deleted file still held open by a process, so df stays full while du looks small"),
        ("old_backups_or_core_dumps", "old backups, dumps or core files"),
        ("docker_images", "container images and layers"),
        ("inodes_exhausted", "inodes, not bytes: millions of small files (df -h looks fine, df -i is at 100%)"),
    ],
    [
        "df -h and df -i",
        "du -xsh /var/* 2>/dev/null | sort -h   (then go one level deeper)",
        "lsof +L1   # deleted but still open files",
    ],
    "Free space safely: compress or move old logs, restart (or truncate the open handle of) the process holding a deleted file, extend the volume if needed.",
    "logrotate, ship logs to a central store, disk alerts at 80% and 90%, separate volumes for logs and data.",
    "A full disk can be an attack: log flooding to stop audit logging or hide activity, or to cause a denial of service. "
    "Check whether one source produced most of the lines before you delete anything, and never wipe logs you may need as evidence.",
    do_not=("rm -rf /var/log/*", "deleting logs that may be evidence before copying them"),
))
_add(_issue(
    "expired_credentials", "Expired or rotated secrets / service-principal credentials", "Infra & cloud",
    "Deploys that worked yesterday fail with 401/403 or an 'expired' or 'invalid client' error.",
    [
        ("sp_secret_expired", "the service principal's client secret or certificate expired"),
        ("rotated_not_updated", "the secret was rotated but the pipeline variable still holds the old value"),
        ("oidc_federation_mismatch", "a federated (OIDC) trust whose subject no longer matches the branch, environment or repo"),
        ("session_token_expired", "a short-lived session token expired mid-job"),
    ],
    [
        "Read the exact error code in the job log (for example an Entra AADSTS code or an AWS ExpiredToken; verify the meaning at source)",
        "az ad app credential list --id <appId> -o table   # endDateTime (Azure; verify)",
        "aws sts get-caller-identity   # which identity the job really has (AWS)",
    ],
    "Create a new credential, store it in the secret store the pipeline reads, and remove the old one; or fix the federated credential's subject.",
    "Workload identity federation (OIDC) instead of long-lived secrets, an inventory of credential expiry dates with alerts, rotation that updates consumers automatically.",
    "An expired secret is rotation working. Do not unblock the deploy with a personal token or an owner-level key: that breaks least privilege and leaves a long-lived secret behind. "
    "Check the sign-in logs for the old credential too: a rotated secret should not be used any more.",
    do_not=("using a personal access token or your own admin login in the pipeline", "giving the pipeline identity Owner/AdministratorAccess",
            "setting the new secret to never expire"),
))
_add(_issue(
    "cloud_quota", "Cloud quota or limit reached", "Infra & cloud",
    "Scale-out or terraform apply fails with QuotaExceeded / LimitExceeded; the autoscaler cannot add nodes.",
    [
        ("cloud_vcpu_quota", "a regional vCPU or VM-family quota is reached"),
        ("namespace_resourcequota", "a Kubernetes ResourceQuota on the namespace is reached"),
        ("regional_capacity", "the provider has no capacity for that size in that zone right now"),
    ],
    [
        "Read the quota name, the current limit and the usage in the error",
        "Azure: az vm list-usage --location <region> -o table · AWS: Service Quotas console or CLI · GCP: gcloud compute regions describe <region> (verify)",
        "Who is using the capacity now: list instances and the identities that created them",
    ],
    "Request a quota increase, move to another VM family or region, or free unused capacity; for ResourceQuota, change the quota through the normal review.",
    "Track usage against quotas, request increases before big events, alert at 80% of each quota.",
    "A quota you hit without a reason can be stolen credentials running cryptominers. Check the audit log (CloudTrail, Activity Log) for who created the instances "
    "before you ask for more quota. Quotas are also a guardrail: they cap the damage of a leaked key.",
    do_not=("asking for a huge quota increase without checking who is using the current one",),
))

# ---- Oracle
_add(_issue(
    "oracle_ora_00020", "ORA-00020: maximum number of processes exceeded", "Oracle (DBA angle)",
    "New connections fail with ORA-00020 (or ORA-00018 for sessions); existing sessions keep working.",
    [
        ("idle_sessions_leak_or_pool_too_big", "application pools that open far more sessions than they use, or leak them (many INACTIVE sessions idle for hours)"),
        ("connection_storm", "a connection storm after a restart or failover"),
        ("connection_flood_one_source", "one machine or program opening most sessions (bug, misused tool, or abuse)"),
    ],
    [
        "select resource_name, current_utilization, max_utilization, limit_value from v$resource_limit where resource_name in ('processes','sessions');",
        "select machine, program, status, count(*) from v$session where type = 'USER' group by machine, program, status order by 4 desc;",
        "The alert log around the first ORA-00020",
    ],
    "End leaked idle sessions (with the app owner), lower or fix the app pool; raise PROCESSES only with a memory plan (it needs a restart; verify for your version).",
    "Pool sizes planned against PROCESSES, a profile with IDLE_TIME or resource-manager limits, alert at 80% of v$resource_limit.",
    "A session flood from one machine is a denial-of-service and a brute-force signal. Check failed logons in the unified audit trail for the same source "
    "before you just raise the limit.",
    do_not=("raising PROCESSES to a huge value without checking memory", "killing sessions blindly, including background or replication sessions"),
))
_add(_issue(
    "oracle_ora_01555", "ORA-01555: snapshot too old", "Oracle (DBA angle)",
    "A long query or export fails after running for a long time with ORA-01555.",
    [
        ("query_longer_than_undo_retention", "the query ran longer than undo is kept (undo_retention or undo tablespace too small)"),
        ("undo_tablespace_too_small", "the undo tablespace is too small to honour undo_retention under the current load"),
        ("fetch_across_commit", "a loop that fetches from a cursor and commits inside the loop"),
    ],
    [
        "The alert log line gives the SQL ID and the query duration",
        "select max(maxquerylen), max(tuned_undoretention) from v$undostat;",
        "show parameter undo_retention, and the undo tablespace size and autoextend",
    ],
    "Size undo for the longest query you must support, tune the query, run big reports on a standby or at a quiet time, remove commits inside fetch loops.",
    "Monitor the longest query against tuned undo retention; consider RETENTION GUARANTEE only with enough undo space (verify behaviour for your version).",
    "Who runs a multi-hour full read of a sensitive table at 02:00 from a desktop tool? A long query is sometimes bulk data theft. Check the session's user, machine and program "
    "in the audit trail before you only add undo space.",
))
_add(_issue(
    "oracle_archivelog_full", "Archive log destination full (archiver stuck)", "Oracle (DBA angle)",
    "The database hangs for changes; the alert log shows ORA-00257 and/or ORA-19815 / ORA-19809.",
    [
        ("archivelog_backups_failing", "archive log backups are failing, so nothing is ever deleted from the recovery area"),
        ("fra_too_small", "db_recovery_file_dest_size too small for the redo volume"),
        ("redo_burst", "a burst of redo (bulk load, mass update or delete) filled it faster than usual"),
    ],
    [
        "select * from v$recovery_area_usage;",
        "select name, space_limit, space_used, space_reclaimable from v$recovery_file_dest;",
        "Check the last successful archive log backup in the RMAN job log",
    ],
    "In RMAN, back up the archive logs and delete the backed-up ones (for example: backup archivelog all delete input), or raise db_recovery_file_dest_size temporarily; then fix the backup job.",
    "Alert on recovery-area usage at 80%, on a failed archivelog backup, and on log switches per hour above baseline.",
    "Never delete archive logs with rm at OS level: RMAN loses track, recovery breaks, and you destroy the forensic record of what changed. "
    "A sudden redo burst can be a mass update or delete, even ransomware inside the database: check the audit trail.",
    do_not=("rm of archive log files at OS level", "turning off archivelog mode to stop the problem"),
))
_add(_issue(
    "oracle_listener", "Listener down or service not registered", "Oracle (DBA angle)",
    "Clients fail with ORA-12541 (no listener) or ORA-12514 (listener does not know the service).",
    [
        ("listener_not_running", "the listener process is not running (host reboot without autostart, crash)"),
        ("service_not_registered", "the listener runs but the database service is not registered with it"),
        ("network_or_firewall", "a network or firewall problem between client and listener (ORA-12170 timeouts)"),
    ],
    [
        "lsnrctl status and lsnrctl services",
        "tnsping <alias> from the client host",
        "In the database: show parameter local_listener, then alter system register;",
    ],
    "Start the listener (lsnrctl start) or register the service (check local_listener, alter system register); fix the client's connect string or the firewall rule.",
    "Listener and database autostart after reboot, a synthetic connection check every minute, connect strings managed in one place.",
    "When restoring connectivity, do not open port 1521 to 0.0.0.0/0. Keep listener hardening (no remote admin, valid node checking, network encryption). "
    "An unexpected listener restart or a new service registration is worth a look in the listener log.",
    do_not=("opening port 1521 to the internet", "turning off valid node checking"),
))

UNKNOWN = _issue(
    "unknown", "No known pattern matched", "-",
    "The evidence did not match any pattern in this catalog.",
    [("collect_more", "not enough evidence: collect describe, logs, events and metrics")],
    ["Go back to the response loop: impact, what changed, logs, metrics"],
    "Escalate with what you collected.", "Add the new pattern to the catalog after the incident.",
    "Keep the evidence you collected; you may need it.",
)


# ------------------------------------------------------------------ parsing helpers

_SIZE = {"": 1, "B": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4, "P": 1024**5}


def parse_size(text: str) -> float:
    """'31G' -> bytes. Accepts Ki/Mi/Gi too."""
    m = re.fullmatch(r"\s*([\d.]+)\s*([KMGTPB]?)(i?B?)\s*", text, re.I)
    if not m:
        return 0.0
    return float(m.group(1)) * _SIZE[m.group(2).upper()]


def split_blocks(text: str) -> list[tuple[str, str]]:
    """Split a transcript into (command, output) pairs. Lines starting with '$ ' are commands."""
    blocks, cmd, buf = [], "", []
    for line in text.splitlines():
        if line.startswith("$ "):
            if cmd or any(b.strip() for b in buf):
                blocks.append((cmd, "\n".join(buf)))
            cmd, buf = line[2:].strip(), []
        else:
            buf.append(line)
    blocks.append((cmd, "\n".join(buf)))
    return blocks


def block_output(blocks, cmd_pattern: str) -> str:
    """All output of commands whose command line matches the pattern."""
    rx = re.compile(cmd_pattern)
    return "\n".join(out for cmd, out in blocks if rx.search(cmd))


def parse_df(output: str) -> list[dict]:
    """Rows of `df -h` or `df -i`. kind is 'bytes' or 'inodes'."""
    rows, kind = [], None
    for line in output.splitlines():
        if line.startswith("Filesystem"):
            kind = "inodes" if "IUse%" in line or "Inodes" in line else "bytes"
            continue
        parts = line.split()
        if kind and len(parts) >= 6 and parts[4].endswith("%"):
            pct = parts[4].rstrip("%")
            rows.append({"fs": parts[0], "mount": parts[5], "pct": int(pct) if pct.isdigit() else 0, "kind": kind,
                         "used": parts[2], "size": parts[1]})
    return rows


def parse_du(output: str) -> list[tuple[float, str]]:
    rows = []
    for line in output.splitlines():
        m = re.match(r"^\s*([\d.]+[KMGTP]?)\s+(/\S*)", line)
        if m:
            rows.append((parse_size(m.group(1)), m.group(2)))
    return sorted(rows, reverse=True)


_DATE_FORMATS = ("%a %b %d %H:%M:%S %Z %Y", "%a %b %d %H:%M:%S UTC %Y")


def parse_now(blocks) -> datetime | None:
    out = block_output(blocks, r"^date\b").strip()
    if not out:
        return None
    line = re.sub(r"\s+", " ", out.splitlines()[0].strip())
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(line, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_openssl_date(value: str) -> datetime | None:
    value = re.sub(r"\s+", " ", value.strip())
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_cert(text: str) -> dict:
    cert = {}
    m = re.search(r"^notAfter=(.+)$", text, re.M)
    if m:
        cert["not_after"] = parse_openssl_date(m.group(1))
    m = re.search(r"^notBefore=(.+)$", text, re.M)
    if m:
        cert["not_before"] = parse_openssl_date(m.group(1))
    m = re.search(r"Verify return code:\s*(\d+)\s*\(([^)]*)\)", text)
    if m:
        cert["verify_code"], cert["verify_text"] = int(m.group(1)), m.group(2)
    m = re.search(r"^subject=.*CN\s*=\s*([^,\s]+)", text, re.M)
    if m:
        cert["cn"] = m.group(1)
    return cert


def parse_tf_lock(text: str) -> dict:
    lock = {}
    for key in ("ID", "Path", "Operation", "Who", "Version", "Created"):
        m = re.search(rf"^[\s│|]*{key}:\s+(.+?)\s*$", text, re.M)
        if m:
            lock[key.lower()] = m.group(1)
    if "created" in lock:
        m = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", lock["created"])
        if m:
            lock["created_at"] = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return lock


def parse_session_csv(text: str) -> dict | None:
    """Find a session CSV in the text. Returns {'flavour': 'postgres'|'oracle', 'rows': [...]}."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        low = line.lower()
        flavour = None
        if low.startswith("pid,") and ",state" in low:
            flavour = "postgres"
        elif low.startswith("sid,") and ",status" in low:
            flavour = "oracle"
        if not flavour:
            continue
        body = [line]
        for nxt in lines[i + 1:]:
            if not nxt.strip() or nxt.startswith(("$ ", "#", "(")):
                break
            body.append(nxt)
        rows = list(csv.DictReader(io.StringIO("\n".join(body))))
        return {"flavour": flavour, "rows": [{k.strip().lower(): (v or "").strip() for k, v in r.items()} for r in rows]}
    return None


def parse_int_after(text: str, pattern: str) -> int | None:
    m = re.search(pattern, text, re.M | re.I)
    return int(m.group(1)) if m else None


def top_share(rows: list[dict], key: str) -> tuple[str, int, float]:
    counts: dict[str, int] = {}
    for r in rows:
        counts[r.get(key, "")] = counts.get(r.get(key, ""), 0) + 1
    if not counts:
        return "", 0, 0.0
    name, n = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0]
    return name, n, n / len(rows)


# ------------------------------------------------------------------ evidence + rules


@dataclass
class Evidence:
    text: str
    blocks: list
    now: datetime


@dataclass
class Candidate:
    issue: str
    score: int
    cause: str
    evidence: list = field(default_factory=list)
    flags: list = field(default_factory=list)
    extra: dict = field(default_factory=dict)


def _has(ev: Evidence, pattern: str, flags=re.I | re.M) -> re.Match | None:
    return re.search(pattern, ev.text, flags)


def _line(ev: Evidence, pattern: str) -> str:
    m = re.search(rf"^.*(?:{pattern}).*$", ev.text, re.I | re.M)
    return m.group(0).strip(" │|") if m else ""


CI_CONTEXT = r"(##\[(error|group)\]|^Run |/home/runner/|/_work/|jenkins/workspace|github\.event|gitlab-runner|^#\d+ \[|^#\d+ ERROR|runner@|docker system df)"


def r_ci_works_locally(ev):
    if not _has(ev, CI_CONTEXT):
        return None
    pats = {
        "secret_not_in_ci_by_design": r"fork=true",
        "case_sensitive_path": r"No module named '[^']*[A-Z][^']*'|Cannot find module '[^']*[A-Z]",
        "runtime_version": r"is incompatible with this module|requires a different Python|engine \"node\" is incompatible|unsupported class file major version",
        "missing_env_or_secret": r"KeyError: '[A-Z_]+'|environment variable \S+ (is )?(not set|required)|Input required and not supplied",
        "unpinned_dependencies": r"ImportError: cannot import name|has no attribute .* \(most likely due to a version",
    }
    hits = [k for k, p in pats.items() if _has(ev, p)]
    if not hits:
        return None
    # Dict order puts the fork-PR case first: a secret missing on a fork PR is by design,
    # so it outranks the generic "missing variable" cause.
    cause = hits[0]
    evidence = [_line(ev, pats[h]) for h in hits]
    # A second, confirming piece of evidence (the file list, the fork flag) raises the score.
    confirmed = bool(block_output(ev.blocks, r"ls-files")) or cause == "secret_not_in_ci_by_design"
    return Candidate("ci_works_locally", 8 + confirmed, cause, evidence)


def r_flaky(ev):
    reruns = len(re.findall(r"\bRERUN\b|Retrying \(attempt|passed on retry|attempt \d+/\d+ failed", ev.text, re.I))
    hist = block_output(ev.blocks, r"history|runs")
    history_flips = len(re.findall(r"\bfail(ed)?\b", hist, re.I)) and len(re.findall(r"\bpass(ed)?\b", hist, re.I))
    if not reruns and not history_flips:
        return None
    score = 7 + (1 if reruns >= 2 else 0) + (1 if history_flips else 0)
    if _has(ev, r"Timeout|timed out|sleep\(|deadline"):
        cause = "timing_or_race"
    elif _has(ev, r"Connection refused|Name or service not known|api\.[a-z]+\.(com|io)"):
        cause = "real_external_call"
    else:
        cause = "shared_state_or_order"
    return Candidate("ci_flaky_tests", score, cause, [f"{reruns} rerun/retry markers", _line(ev, r"RERUN|Retrying")])


def _disk_rows(ev):
    df = parse_df(block_output(ev.blocks, r"^df\b") or ev.text)
    return [r for r in df if r["kind"] == "bytes"], [r for r in df if r["kind"] == "inodes"]


def r_disk(ev):
    nospace = _has(ev, r"no space left on device")
    bytes_rows, inode_rows = _disk_rows(ev)
    full_bytes = [r for r in bytes_rows if r["pct"] >= 95]
    full_inodes = [r for r in inode_rows if r["pct"] >= 95]
    if not (nospace or full_bytes or full_inodes):
        return None
    evidence = [_line(ev, "no space left on device")] if nospace else []
    evidence += [f"df: {r['mount']} {r['pct']}% ({r['kind']})" for r in full_bytes + full_inodes]
    ci = _has(ev, r"docker system df|/home/runner|/_work/|jenkins/workspace|^#\d+ ERROR|buildkit|runner@")
    if ci:
        cause = "docker_images_and_cache" if _has(ev, r"Build Cache|Images\s+\d+") else "old_workspaces"
        return Candidate("ci_agent_disk_full", 9, cause, evidence)
    flags = []
    lsof = block_output(ev.blocks, r"^lsof")
    du = parse_du(block_output(ev.blocks, r"^du\b"))
    if full_inodes and not full_bytes:
        cause = "inodes_exhausted"
    elif "(deleted)" in lsof:
        cause = "deleted_file_held_open"
        evidence.append(_line(ev, r"\(deleted\)"))
    elif du and re.search(r"backup|dump|core|\.rman|\.dmp", du[0][1], re.I):
        cause = "old_backups_or_core_dumps"
    elif du and "/var/lib/docker" in du[0][1]:
        cause = "docker_images"
    else:
        cause = "logs_without_rotation"
    if du:
        evidence.append(f"du: largest {du[0][1]}")
    # Evidence-specific security flag: one source wrote most of the log lines.
    uniq = block_output(ev.blocks, r"uniq -c")
    counts = [(int(m.group(1)), m.group(2)) for m in re.finditer(r"^\s*(\d+)\s+(\S+)", uniq, re.M)]
    total = parse_int_after(uniq, r"^\s*total\s+(\d+)") or sum(c for c, _ in counts)
    if counts and total:
        top_n, top_src = max(counts)
        if top_src != "total" and top_n / total >= 0.8:
            flags.append(f"one source ({top_src}) wrote {top_n / total:.0%} of the log lines: check for log flooding "
                         "(an attack that fills the disk or buries other activity) before deleting anything")
    confirmed = cause != "logs_without_rotation" or any("/log" in path for _, path in du[:1])
    return Candidate("server_disk_full", 8 + confirmed, cause, evidence, flags)


def r_deploy_green(ev):
    if not _has(ev, r"successfully rolled out|deploy\S* (to \S+ )?succeeded|deployment succeeded|release .* succeeded"):
        return None
    m = re.search(r"5xx\S*\s+before=([\d.]+)%\s+after=([\d.]+)%", ev.text)
    broken = (m and float(m.group(2)) > 3 * max(float(m.group(1)), 0.1)) or _has(ev, r"^\S*\s*ERROR\b|HTTP 5\d\d|blank page")
    if not broken:
        return None
    if _has(ev, r"relation \"?\S+\"? does not exist|no such table|Unknown column|column \S+ does not exist|ORA-00942"):
        cause = "migration_not_applied"
    elif _has(ev, r"not set|missing (config|setting)|undefined (config|env)"):
        cause = "missing_config_in_env"
    elif _has(ev, r":latest|unexpected version|image tag"):
        cause = "wrong_image_tag"
    else:
        cause = "no_post_deploy_check"
    evidence = [_line(ev, r"successfully rolled out|succeeded")]
    if m:
        evidence.append(f"5xx ratio {m.group(1)}% -> {m.group(2)}% after deploy")
    evidence.append(_line(ev, r"ERROR"))
    return Candidate("deploy_green_app_broken", 9, cause, [e for e in evidence if e])


def _pod(ev):
    t = ev.text
    pod = {}
    m = re.search(r"Last State:\s+Terminated\s*\n\s+Reason:\s+(\w+)\s*\n\s+Exit Code:\s+(\d+)", t)
    if m:
        pod["last_reason"], pod["exit_code"] = m.group(1), int(m.group(2))
    m = re.search(r"State:\s+Waiting\s*\n\s+Reason:\s+(\w+)", t)
    if m:
        pod["waiting_reason"] = m.group(1)
    m = re.search(r"Restart Count:\s+(\d+)", t)
    if m:
        pod["restarts"] = int(m.group(1))
    return pod


def r_crashloop(ev):
    if not _has(ev, r"CrashLoopBackOff|Back-off restarting failed container"):
        return None
    pod = _pod(ev)
    prev = block_output(ev.blocks, r"logs .*--previous|logs .*-p\b") or ev.text
    if re.search(r"(not set|not found|missing|is required|no such file).*|(ConfigMap|Secret) \S+ not found", prev, re.I) and \
            re.search(r"env|config|secret|variable|\.ya?ml|\.properties", prev, re.I):
        cause = "missing_config_or_secret"
    elif re.search(r"connection refused|could not connect|timeout.*(db|database|5432|1521)|unknown host", prev, re.I):
        cause = "dependency_unreachable"
    elif re.search(r"exec format error|executable file not found|command not found", prev, re.I):
        cause = "wrong_command_or_image"
    else:
        cause = "app_startup_error"
    evidence = [f"waiting reason {pod.get('waiting_reason', 'CrashLoopBackOff')}, last reason {pod.get('last_reason', '?')}, "
                f"exit code {pod.get('exit_code', '?')}, restarts {pod.get('restarts', '?')}"]
    line = _line(ev, r"not set|not found|is required|FATAL|panic|Exception")
    if line:
        evidence.append(line)
    return Candidate("k8s_crashloop", 7 + (2 if cause != "app_startup_error" else 0), cause, evidence)


def r_oom(ev):
    if not _has(ev, r"Reason:\s+OOMKilled|\bOOMKilled\b"):
        return None
    t = ev.text
    xmx = re.search(r"-Xmx(\d+)([mg])", t, re.I)
    limit = re.search(r"Limits:\s*\n(?:\s+\S+:\s+\S+\s*\n)*?\s+memory:\s+(\S+)", t)
    cause = "limit_below_usage"
    evidence = [_line(ev, r"OOMKilled")]
    if xmx and limit:
        heap = int(xmx.group(1)) * (1024**3 if xmx.group(2).lower() == "g" else 1024**2)
        if heap >= parse_size(limit.group(1)) * 0.8:
            cause = "heap_not_fit"
            evidence.append(f"heap -Xmx{xmx.group(1)}{xmx.group(2)} vs memory limit {limit.group(1)}")
    elif _has(ev, r"steady climb|leak"):
        cause = "memory_leak"
    return Candidate("k8s_oomkilled", 10, cause, evidence)


def r_probe(ev):
    if not _has(ev, r"(Liveness|Readiness|Startup) probe failed"):
        return None
    score = 8 + (1 if _has(ev, r"failed liveness probe, will be restarted") else 0)
    t = ev.text
    started = re.search(r"Started .* in ([\d.]+) seconds", t)
    delay = re.search(r"Liveness:.*delay=(\d+)s.*period=(\d+)s.*#failure=(\d+)", t)
    if started and delay and float(started.group(1)) > int(delay.group(1)) + int(delay.group(2)) * int(delay.group(3)) \
            and not re.search(r"^\s+Startup:", t, re.M):
        cause = "probe_before_app_ready"
    elif _has(ev, r"statuscode: 404|connection refused"):
        cause = "wrong_port_or_path"
    elif _has(ev, r"Liveness:.*/(health/)?(deep|db|ready|dependencies)"):
        cause = "probe_checks_dependencies"
    elif _has(ev, r"context deadline exceeded|Client.Timeout"):
        cause = "timeout_too_short"
    else:
        cause = "probe_before_app_ready"
    evidence = [_line(ev, r"probe failed"), _line(ev, r"Liveness:")]
    if started:
        evidence.append(f"app startup took {started.group(1)} s")
    return Candidate("probe_misconfig", score, cause, [e for e in evidence if e])


def r_policy_block(ev):
    sig = _has(ev, r"signature.*(required|rejected|verification failed|no signature|not signed|no matching signatures)|"
                   r"(required|rejected|no).*signature")
    adm = _has(ev, r"admission webhook \S+ denied the request|denied by \S*(policy|ValidatingAdmissionPolicy)|violates PodSecurity")
    if not (sig or adm):
        return None
    cause = "admission_policy_denied" if adm else "unsigned_image_blocked"
    evidence = [_line(ev, r"signature|admission webhook|denied|violates PodSecurity")]
    flags = ["control working: the policy blocked this image or pod on purpose. Find out how an unsigned or non-compliant artifact "
             "reached a production deploy; do not disable the policy to ship"]
    return Candidate("policy_blocked_image", 11, cause, evidence, flags)


def r_imagepull(ev):
    if not _has(ev, r"ErrImagePull|ImagePullBackOff|Failed to pull image"):
        return None
    if _has(ev, r"not found|manifest unknown|NotFound"):
        cause = "tag_not_pushed_or_wrong"
    elif _has(ev, r"unauthorized|authentication required|pull access denied|403 Forbidden|no basic auth"):
        cause = "registry_auth"
    elif _has(ev, r"toomanyrequests|rate limit"):
        cause = "rate_limited"
    else:
        return Candidate("k8s_imagepull", 7, "tag_not_pushed_or_wrong", [_line(ev, r"Failed to pull image|ErrImagePull")])
    return Candidate("k8s_imagepull", 9, cause, [_line(ev, r"Failed to pull image|ErrImagePull")])


def r_pending(ev):
    if not _has(ev, r"FailedScheduling|nodes are available"):
        return None
    if _has(ev, r"unbound (immediate )?PersistentVolumeClaims"):
        cause = "pvc_unbound"
    elif _has(ev, r"Insufficient (cpu|memory|nvidia)"):
        cause = "insufficient_resources"
    elif _has(ev, r"untolerated taint|had taint|didn't match Pod's node (affinity|selector)"):
        cause = "taint_or_selector"
    elif _has(ev, r"max node group size reached|quota"):
        cause = "autoscaler_max"
    else:
        cause = "insufficient_resources"
    return Candidate("k8s_pending", 9, cause, [_line(ev, r"nodes are available")])


def r_dns(ev):
    if not _has(ev, r"\bENOTFOUND\b|\bgetaddrinfo\b|Temporary failure in name resolution|no such host|NXDOMAIN|server can't find|"
                    r"no servers could be reached|i/o timeout.*:53\b"):
        return None
    dns_pods = block_output(ev.blocks, r"kube-dns|coredns")
    netpol = block_output(ev.blocks, r"networkpolic")
    if dns_pods and re.search(r"coredns\S*\s+\d/\d\s+(CrashLoopBackOff|Error|Pending|ContainerCreating)|coredns\S*\s+0/\d", dns_pods):
        cause = "coredns_down"
    elif _has(ev, r"no servers could be reached|i/o timeout.*:53") and re.search(r"deny|egress", netpol, re.I):
        cause = "networkpolicy_blocks_dns"
    elif _has(ev, r"NXDOMAIN|server can't find"):
        cause = "wrong_name_or_namespace"
    else:
        cause = "upstream_or_ndots"
    return Candidate("dns_resolution", 8 + (cause != "upstream_or_ndots"), cause, [_line(ev, r"ENOTFOUND|no servers could be reached|NXDOMAIN|no such host"),
                                                     _line(ev, r"deny") if netpol else ""])


def r_node(ev):
    nodes = block_output(ev.blocks, r"get nodes")
    if not (re.search(r"\bNotReady\b", nodes) or _has(ev, r"Kubelet stopped posting node status|NodeNotReady")):
        return None
    if _has(ev, r"x509: certificate has expired|certificate has expired or is not yet valid"):
        cause = "kubelet_cert_expired"
    elif _has(ev, r"DiskPressure\s+True"):
        cause = "disk_pressure"
    elif _has(ev, r"MemoryPressure\s+True"):
        cause = "memory_pressure"
    elif _has(ev, r"container runtime is down|containerd.*(not running|inactive)|PLEG is not healthy"):
        cause = "runtime_down"
    elif _has(ev, r"NetworkPluginNotReady|cni plugin not initialized"):
        cause = "cni_not_ready"
    else:
        cause = "kubelet_stopped"
    return Candidate("node_not_ready", 10, cause, [_line(ev, r"NotReady"), _line(ev, r"x509|Pressure\s+True|runtime|cni")])


def r_tf_lock(ev):
    if not _has(ev, r"Error acquiring the state lock"):
        return None
    lock = parse_tf_lock(ev.text)
    created = lock.get("created_at")
    age_min = (ev.now - created).total_seconds() / 60 if created else None
    cause = "stale_lock_from_crashed_run" if (age_min is not None and age_min >= 60) else "active_run"
    evidence = [f"lock {lock.get('id', '?')} held by {lock.get('who', '?')} for {lock.get('operation', '?')}",
                _age(age_min)]
    flags = []
    if lock.get("who") and not re.search(r"runner|pipeline|ci|agent|svc|automation", lock["who"], re.I):
        flags.append(f"the lock holder {lock['who']} is not a pipeline identity: someone runs terraform against shared state "
                     "from outside the pipeline; confirm it is expected and review who can write state")
    return Candidate("tf_state_lock", 10, cause, evidence, flags, {"lock": lock, "age_min": age_min})


def _age(minutes: float | None) -> str:
    if minutes is None:
        return "lock age unknown (no `date -u` in the transcript)"
    return f"lock age: {minutes:.0f} min" if minutes < 120 else f"lock age: {minutes / 60:.0f} h"


def r_tls(ev):
    cert = parse_cert(ev.text)
    expired_text = _has(ev, r"certificate has expired|certificate expired|CERT_HAS_EXPIRED")
    chain_text = _has(ev, r"unable to get local issuer certificate|unable to verify the first certificate|"
                          r"self.signed certificate in certificate chain|Hostname mismatch|doesn't match|does not match")
    not_after = cert.get("not_after")
    if not (not_after or expired_text or chain_text or "verify_code" in cert):
        return None
    days_left = (not_after - ev.now).total_seconds() / 86400 if not_after else None
    evidence = []
    if not_after:
        evidence.append(f"notAfter {not_after:%Y-%m-%d %H:%M} UTC, {days_left:+.1f} days from {ev.now:%Y-%m-%d %H:%M} UTC")
    if "verify_code" in cert:
        evidence.append(f"Verify return code: {cert['verify_code']} ({cert['verify_text']})")
    if (days_left is not None and days_left < 0) or (days_left is None and expired_text) or cert.get("verify_code") == 10:
        cause = "auto_renewal_failing" if _has(ev, r"challenge|ACME|acme|Order .* failed|renewal .* failed") else "not_renewed"
        return Candidate("tls_cert_expired", 10, cause, evidence, extra={"days_left": days_left})
    if chain_text or cert.get("verify_code") in (2, 19, 20, 21):
        if _has(ev, r"Hostname mismatch|doesn't match|does not match"):
            cause = "hostname_mismatch"
        elif _has(ev, r"self.signed certificate in certificate chain") or cert.get("verify_code") == 19:
            cause = "untrusted_root"
        else:
            cause = "missing_intermediate"
        return Candidate("tls_trust_chain", 9, cause, evidence, extra={"days_left": days_left})
    if days_left is not None and days_left <= 30:
        return Candidate("tls_cert_expired", 5, "expiring_soon", evidence, extra={"days_left": days_left})
    return None


def r_db_conn(ev):
    sessions = parse_session_csv(ev.text)
    error = _has(ev, r"too many clients already|remaining connection slots are reserved|too many connections")
    if not (error or (sessions and sessions["flavour"] == "postgres")):
        return None
    rows = sessions["rows"] if sessions and sessions["flavour"] == "postgres" else []
    max_conn = parse_int_after(ev.text, r"^\s*max_connections\s*\n[-\s]*\n\s*(\d+)") or parse_int_after(ev.text, r"max_connections\D+(\d+)")
    used = len(rows)
    evidence = [_line(ev, r"too many clients|too many connections")] if error else []
    if rows and max_conn:
        evidence.append(f"{used} of {max_conn} connections in use ({used / max_conn:.0%})")
    if not error and not (rows and max_conn and used >= 0.9 * max_conn):
        return None
    flags = []
    cause = "pool_size_x_replicas_too_big"
    if rows:
        src, n, share = top_share(rows, "client_addr")
        app = next((r.get("application_name", "") for r in rows if r.get("client_addr") == src), "")
        states = {s: sum(1 for r in rows if r.get("state") == s) / len(rows) for s in ("idle", "idle in transaction", "active")}
        clients = len({r.get("client_addr") for r in rows})
        if share >= 0.7:
            cause = "connection_flood_one_source"
            flags.append(f"one client ({src}, application '{app or '-'}', user '{_user_of(rows, src)}') "
                         f"holds {n} of {used} connections: confirm who it is; this pattern is also a denial of service")
        elif states["idle in transaction"] >= 0.3:
            cause = "connection_leak"
        elif states["active"] >= 0.5:
            cause = "slow_queries"
        elif states["idle"] >= 0.6 and clients >= 3:
            cause = "pool_size_x_replicas_too_big"
            evidence.append(f"{clients} client addresses, {states['idle']:.0%} idle: pools are bigger than the work")
    return Candidate("db_conn_exhausted", 9, cause, [e for e in evidence if e], flags)


def _user_of(rows, src):
    return next((r.get("usename", "?") for r in rows if r.get("client_addr") == src), "?")


def r_ora20(ev):
    if not _has(ev, r"ORA-00020|ORA-00018"):
        return None
    sessions = parse_session_csv(ev.text)
    rows = sessions["rows"] if sessions and sessions["flavour"] == "oracle" else []
    limit = parse_int_after(ev.text, r"^processes\s+integer\s+(\d+)") or parse_int_after(ev.text, r"ORA-00020: maximum number of processes \((\d+)\)")
    evidence = [_line(ev, r"ORA-00020|ORA-00018")]
    flags = []
    cause = "connection_storm"
    if rows:
        evidence.append(f"{len(rows)} user sessions" + (f" vs processes={limit}" if limit else ""))
        machine, n, share = top_share(rows, "machine")
        inactive_long = sum(1 for r in rows if r.get("status") == "INACTIVE" and int(r.get("last_call_et") or 0) >= 3600)
        if share >= 0.7:
            cause = "connection_flood_one_source"
            flags.append(f"one machine ({machine}) holds {n} of {len(rows)} sessions: check the unified audit trail for failed "
                         "logons from it; this is also a denial-of-service pattern")
        elif inactive_long / len(rows) >= 0.5:
            cause = "idle_sessions_leak_or_pool_too_big"
            evidence.append(f"{inactive_long} sessions INACTIVE for an hour or more")
    return Candidate("oracle_ora_00020", 10, cause, evidence, flags)


def r_ora1555(ev):
    if not _has(ev, r"ORA-01555"):
        return None
    dur = parse_int_after(ev.text, r"Query Duration=(\d+)")
    ret = parse_int_after(ev.text, r"^undo_retention\s+integer\s+(\d+)")
    if _has(ev, r"fetch across commit|commit inside (the )?(fetch )?loop"):
        cause = "fetch_across_commit"
    elif dur and ret and dur > ret:
        cause = "query_longer_than_undo_retention"
    else:
        cause = "undo_tablespace_too_small"
    evidence = [_line(ev, r"ORA-01555")]
    if dur:
        evidence.append(f"query ran {dur} s" + (f", undo_retention {ret} s" if ret else ""))
    flags = []
    prog = re.search(r"PROGRAM=(\S+)", ev.text)
    machine = re.search(r"MACHINE=(\S+)", ev.text)
    if prog and re.search(r"sqldeveloper|toad|sqlplus|dbeaver|expdp", prog.group(1), re.I) and (dur or 0) >= 3600:
        flags.append(f"a {dur // 3600} h read from a desktop tool ({prog.group(1)} on {machine.group(1) if machine else '?'}): "
                     "confirm who ran it and why; long ad-hoc full reads can be bulk data theft")
    return Candidate("oracle_ora_01555", 10, cause, evidence, flags)


def r_ora_arch(ev):
    if not _has(ev, r"ORA-00257|ORA-19815|ORA-19809|ORA-16038|archiver error"):
        return None
    flags = []
    if _has(ev, r"RMAN-\d+|backup .*fail|FAILED"):
        cause = "archivelog_backups_failing"
    elif _has(ev, r"log switches|redo burst"):
        cause = "redo_burst"
    else:
        cause = "fra_too_small"
    switches = re.search(r"(\d+) log switches.*baseline (\d+)", ev.text)
    if switches and int(switches.group(1)) >= 5 * max(int(switches.group(2)), 1):
        cause = "redo_burst" if cause != "archivelog_backups_failing" else cause
        flags.append(f"{switches.group(1)} log switches in an hour vs a baseline of {switches.group(2)}: check the audit trail for a mass update or delete")
    return Candidate("oracle_archivelog_full", 11, cause, [_line(ev, r"ORA-00257|ORA-19815"), _line(ev, r"RMAN-\d+|log switches")], flags)


def r_ora_listener(ev):
    if _has(ev, r"ORA-12514|TNS-12514|listener does not currently know of service"):
        cause = "service_not_registered"
    elif _has(ev, r"ORA-12541|TNS-12541|TNS:no listener"):
        cause = "listener_not_running"
    elif _has(ev, r"ORA-12170|TNS-12535|Connect timeout"):
        cause = "network_or_firewall"
    else:
        return None
    return Candidate("oracle_listener", 10, cause, [_line(ev, r"ORA-125\d\d|TNS-125\d\d"), _line(ev, r"supports no services|Linux Error")])


def r_creds(ev):
    pats = {
        "sp_secret_expired": r"AADSTS7000222|client secret (keys )?.*(are|is) expired|secret has expired",
        "oidc_federation_mismatch": r"AADSTS700213|AADSTS70021|No matching federated identity record",
        "session_token_expired": r"ExpiredToken|security token included in the request is expired",
        "rotated_not_updated": r"AADSTS7000215|Invalid client secret|InvalidClientTokenId|SignatureDoesNotMatch",
    }
    hits = [k for k, p in pats.items() if _has(ev, p)]
    if not hits:
        return None
    return Candidate("expired_credentials", 9, hits[0], [_line(ev, pats[hits[0]])])


def r_quota(ev):
    pats = {
        "namespace_resourcequota": r"exceeded quota: \S+, requested",
        "cloud_vcpu_quota": r"exceeding approved \S+ (Cores )?quota|QuotaExceeded|VcpuLimitExceeded|Quota '\S+' exceeded|vCPU limit",
        "regional_capacity": r"InsufficientInstanceCapacity|ZONE_RESOURCE_POOL_EXHAUSTED|AllocationFailed|SkuNotAvailable",
    }
    hits = [k for k, p in pats.items() if _has(ev, p)]
    if not hits:
        return None
    ev_line = _line(ev, pats[hits[0]])
    m = re.search(r"Current Limit: (\d+), Current Usage: (\d+), Additional Required: (\d+)", ev.text)
    evidence = [ev_line[:220]]
    if m:
        evidence.append(f"limit {m.group(1)}, in use {m.group(2)}, asked for {m.group(3)} more")
    return Candidate("cloud_quota", 9, hits[0], evidence)


RULES = [r_ci_works_locally, r_flaky, r_disk, r_deploy_green, r_crashloop, r_oom, r_probe, r_policy_block, r_imagepull,
         r_pending, r_dns, r_node, r_tf_lock, r_tls, r_db_conn, r_ora20, r_ora1555, r_ora_arch, r_ora_listener, r_creds, r_quota]

# More specific findings hide less specific ones when both fire on the same evidence.
SUPPRESSES = {
    "k8s_oomkilled": {"k8s_crashloop"},
    "probe_misconfig": {"k8s_crashloop"},
    "policy_blocked_image": {"k8s_imagepull", "k8s_crashloop"},
    "node_not_ready": {"tls_cert_expired", "tls_trust_chain", "k8s_pending", "server_disk_full"},
    "oracle_archivelog_full": {"server_disk_full"},
    "ci_agent_disk_full": {"ci_works_locally", "ci_flaky_tests"},
    "deploy_green_app_broken": {"ci_works_locally"},
    "expired_credentials": {"ci_works_locally"},
    "cloud_quota": {"k8s_pending"},
    "oracle_ora_00020": {"db_conn_exhausted"},
}


# ------------------------------------------------------------------ the result


@dataclass
class Diagnosis:
    issue: str
    title: str
    area: str
    likely_cause: str
    likely_cause_text: str
    first_check: str
    first_checks: list
    fix: str
    prevent: str
    security_note: str
    security_flags: list
    confidence: str
    score: int
    control_working: bool
    evidence: list
    alternatives: list

    def summary(self) -> dict:
        """The short answer: issue, likely cause, first check, fix, security note, confidence."""
        return {"issue": self.issue, "likely_cause": self.likely_cause_text, "first_check": self.first_check,
                "fix": self.fix, "security_note": self.security_note, "confidence": self.confidence}

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, default=str)


def _confidence(score: int, runner_up: int | None) -> str:
    levels = ["low", "medium", "high"]
    level = 2 if score >= 9 else 1 if score >= 6 else 0
    if runner_up is not None and runner_up >= score - 1:
        level = max(0, level - 1)
    return levels[level]


def fired(text: str, now: datetime | None = None) -> list[Candidate]:
    """Every rule that matched, before more specific findings hide less specific ones."""
    blocks = split_blocks(text)
    ev = Evidence(text=text, blocks=blocks, now=now or parse_now(blocks) or DEFAULT_NOW)
    return [c for c in (rule(ev) for rule in RULES) if c]


def candidates(text: str, now: datetime | None = None) -> list[Candidate]:
    found = fired(text, now)
    hidden = set()
    for c in found:
        hidden |= SUPPRESSES.get(c.issue, set())
    order = list(CATALOG)
    return sorted([c for c in found if c.issue not in hidden], key=lambda c: (-c.score, order.index(c.issue)))


def diagnose(text: str, now: datetime | None = None) -> Diagnosis:
    found = candidates(text, now)
    if not found:
        best, issue = Candidate("unknown", 0, "collect_more"), UNKNOWN
    else:
        best, issue = found[0], CATALOG[found[0].issue]
    runner_up = found[1].score if len(found) > 1 else None
    checks = list(issue.first_checks)
    if best.issue == "tf_state_lock" and best.cause == "active_run":
        fix = "Wait for the active run to finish (or ask its owner). Do not force-unlock a lock that a live run holds."
    elif best.issue == "tf_state_lock":
        fix = ("The lock looks stale. First confirm with the holder and the pipeline history that no run is active; only then "
               "terraform force-unlock <LOCK_ID>, and run plan to check the state. Force-unlocking a live run can corrupt state.")
    else:
        fix = issue.fix
    return Diagnosis(
        issue=best.issue, title=issue.title, area=issue.area, likely_cause=best.cause,
        likely_cause_text=issue.causes.get(best.cause, best.cause), first_check=checks[0], first_checks=checks,
        fix=fix, prevent=issue.prevent, security_note=issue.security, security_flags=list(best.flags),
        confidence=_confidence(best.score, runner_up) if found else "low", score=best.score,
        control_working=issue.control_working, evidence=[e for e in best.evidence if e],
        alternatives=[(c.issue, c.score) for c in found[1:]],
    )


def diagnose_file(path) -> Diagnosis:
    return diagnose(Path(path).read_text(encoding="utf-8"))


def scenario_paths() -> list[Path]:
    return sorted(SCENARIOS.glob("*.txt"))


def expected() -> dict:
    return json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
