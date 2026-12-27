# Lab: Production troubleshooting (diagnose the outage, refuse the dangerous fix)

> **Cheat sheet:** [06 DevOps production issues](../../06-devops-production-issues.md). This lab turns its outage catalog into a classifier you can feed pasted tool output.
> **Builds on (linked, not rebuilt):** [06-ai-devsecops Kubernetes admission control](../../../06-ai-devsecops/kubernetes/README.md#24-admission-control-the-cluster-side-gate) (why a signed-image policy blocks pods) · [06-ai-devsecops runtime and incident response](../../../06-ai-devsecops/runtime-security/README.md#27-runtime-detection-meets-incident-response) · [cybersecurity-track 12 incident reports](../../../cybersecurity-track/12-soft-skills/02-incident-reports-and-case-notes.md#24-blameless-language) (blameless wording) · [cybersecurity-track 12 STAR stories](../../../cybersecurity-track/12-soft-skills/05-interviews-star-stories.md#21-star)

**Time:** 45-60 minutes. **Tests:** 105, all offline. Stdlib + `aisec_lab` only. Deterministic.

Every transcript, host, app, IP address, lock ID, person and number is **FAKE**. IP addresses come from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and private 10.x addresses. Tool output is shortened and simplified; real output differs between versions, so **verify for your version** before you build a real parser on it.

## Goal

At 03:00 you paste what you see into a chat, and someone answers "it's X, run Y". This lab builds that "someone" as a small, rule-based classifier, and then adds the two things people skip at 03:00:

1. **Diagnose:** from pasted `kubectl describe pod` / `get events` / `get nodes`, `df -h` / `df -i` / `du` / `lsof +L1`, CI job logs, `openssl x509 -dates`, a Terraform lock error, Oracle alert-log lines, or a session list as CSV (`v$session`-like or `pg_stat_activity`-like), return **{issue, likely cause, first check, fix, security note, confidence}**.
2. **Do not be fooled:** red herrings such as a pod that *says* CrashLoopBackOff but was OOMKilled, an exit code 137 that was a liveness kill, or an ImagePullBackOff that is really a **signature policy working** ("control working, don't bypass").
3. **Refuse the dangerous fix:** a linter that flags `curl -k`, `chmod 777`, `privileged: true`, `terraform force-unlock` without checking the holder, deleting state or logs, `rm` of archive logs, `pull_request_target`, an Owner role for the pipeline, and retries that hide flaky tests.
4. **Close the loop:** a runbook generator, a blameless postmortem generator (timeline, impact, TTD/TTM/TTR, root cause, actions with owners) and a STAR interview answer from the same incident.

## How the classifier decides

| Step | What happens | Why |
|---|---|---|
| Split | The text is split into `$ command` blocks, so a rule can read "the output of `du`" or "the output of `kubectl get nodes`" | A transcript mixes many tools; the command tells you how to read the output |
| Rules | One rule per issue looks for signals (regex plus a few parsed numbers: df percentages, lock age, cert dates, session counts) and returns a score and a cause | Simple and explainable; every decision has an evidence line |
| Suppress | A more specific finding hides a less specific one: `OOMKilled` and `probe_misconfig` hide `CrashLoopBackOff`; a signature policy hides `ImagePullBackOff`; `node_not_ready` hides a TLS-expiry match on the kubelet's certificate; ORA-00257 hides "disk full" | The status column is the symptom; the last termination reason or the policy message is the cause |
| Pick | Highest score wins. Confidence is high at score 9+, medium at 6-8, low below, and one level lower when the runner-up is within 1 point | Close calls should not sound certain |
| Flags | Some rules add **evidence-specific security flags**: one IP wrote 97% of the log lines, one client holds 84 of 96 DB connections, a Terraform lock held from a laptop, a 4-hour read from a desktop tool behind ORA-01555 | The general security note is the same every time; the flag is about this evidence |
| Dates | Expiry and lock age use the `date -u` output in the transcript; without it, a fixed `DEFAULT_NOW` (2026-12-27 03:00 UTC) | Results never depend on the day you run the lab |

## The scenarios (32 files in `fixtures/scenarios/`)

| Area | Scenarios | Red herrings (RH) |
|---|---|---|
| CI/CD | case-sensitive import, fork PR without secrets, flaky test with reruns, agent disk full, deploy green but app broken | **RH:** the fork PR's missing secret is the platform protecting secrets on purpose |
| Kubernetes | CrashLoopBackOff (missing config), OOMKilled, ImagePullBackOff (tag missing), Pending (memory, PVC), liveness kills a slow start, DNS blocked by a NetworkPolicy, node NotReady | **RH:** OOMKilled behind a CrashLoopBackOff status; missing-config crash whose logs mention memory; exit 137 that is a liveness kill; unsigned image rejected at pull; admission webhook denial; kubelet cert expiry that is not a website cert |
| Infra & cloud | stale and active Terraform locks, expired TLS cert (ACME failing), disk full (log flood, deleted-open file, inodes), expired service-principal secret, cloud vCPU quota, Postgres connections (pool too big, one-source flood) | **RH:** TLS fails but the cert is valid (missing intermediate); active lock must not be force-unlocked; disk "full" at 41% (inodes); one client flooding the DB, not the pool |
| Oracle | ORA-00020 (idle sessions), ORA-01555 (query longer than undo retention), archive destination full (backups failing), listener down, service not registered | **RH:** ORA-12514 means the listener runs; the service is not registered |
| Noise | uptime and `systemctl is-active` | must return `unknown`, low confidence |

`expected.json` holds the right answer for each file and, for red herrings, the wrong answers it invites (`"not": [...]`). The three CSV-heavy fixtures are generated by `make_fixtures.py`, and a test checks that it reproduces them byte for byte.

## Steps

1. **Run the demo** (below). Read the classification table first: 32 of 32 right, with every red herring marked `RH`.
2. **Look under the hood of a red herring.** Section 3 shows that the CrashLoopBackOff rule *did* fire on the OOMKilled pod (score 7), but the OOMKilled rule (score 10) suppressed it. Open `fixtures/scenarios/07-*.txt`: the heap is `-Xmx768m` inside a `512Mi` limit, so the cause is "heap does not fit", not "raise the limit".
3. **Control working.** Open `09-*.txt` and `10-*.txt`. Both are pods that never start, but the answer is `policy_blocked_image` with `control_working: true` and the fix "Do not bypass". Then run the linter on the fix someone will propose: `kubectl delete clusterpolicy verify-image-signatures` (BLOCK).
4. **Same error, different advice.** Compare `16-tf-lock-stale.txt` and `17-tf-lock-active.txt`: the stale lock gets "confirm with the holder, then force-unlock, then plan"; the 4-minute-old lock gets "wait", plus a flag because the holder is a laptop, not the pipeline.
5. **Break it.** Copy `13-k8s-liveness-kills-slow-start.txt`, change `Reason: Error` to `Reason: OOMKilled` and re-run `dx.diagnose_file(path)`. The answer flips to OOMKilled. Then change `Started SearchApplication in 47.9 seconds` to `4.9 seconds` in the original: the cause changes from "probe before app ready" to "wrong port or path" (the `connection refused` line).
6. **Lint your own fix.** Write the fix you would really type for scenario 20 (disk full with a log flood) and run `print(bf.render(text))`. Does it copy the log before cleaning it? Does it block the flooding source?
7. **Write your own postmortem.** Copy `fixtures/incident-db-connections.json`, replace it with a real incident of yours (FAKE names), and run `print(rp.postmortem(rp.load_incident(path)))`. Fix every review warning. Then run `rp.star(...)` and practise saying it in two minutes.

## Run

```text
.venv/Scripts/python cheat-sheets/labs/production-troubleshooting/demo.py
.venv/Scripts/python -m pytest cheat-sheets/labs/production-troubleshooting -q -p no:cacheprovider
```

## Real demo output

Sections 1, 2, 3 and 5 in full; section 4 (the runbook) and the postmortem in section 6 are long, so only the STAR answer is shown. Run the demo to see all of it.

```text
== 1. Classify every scenario ==
  scenario                                   issue                    likely cause                       conf   ok
  01-ci-case-sensitive-import                ci_works_locally         case_sensitive_path                high   yes
  02-ci-fork-pr-missing-secret               ci_works_locally         secret_not_in_ci_by_design         high   yes RH
  03-ci-flaky-timeout                        ci_flaky_tests           timing_or_race                     high   yes
  04-ci-agent-disk-full                      ci_agent_disk_full       docker_images_and_cache            high   yes
  05-deploy-green-app-broken                 deploy_green_app_broken  migration_not_applied              high   yes
  06-k8s-crashloop-missing-config            k8s_crashloop            missing_config_or_secret           high   yes RH
  07-k8s-oomkilled-shown-as-crashloop        k8s_oomkilled            heap_not_fit                       high   yes RH
  08-k8s-imagepull-tag-missing               k8s_imagepull            tag_not_pushed_or_wrong            high   yes
  09-k8s-unsigned-image-blocked-on-pull      policy_blocked_image     unsigned_image_blocked             high   yes RH
  10-k8s-admission-denied-unsigned           policy_blocked_image     admission_policy_denied            high   yes RH
  11-k8s-pending-insufficient-memory         k8s_pending              insufficient_resources             high   yes
  12-k8s-pending-pvc-unbound                 k8s_pending              pvc_unbound                        high   yes
  13-k8s-liveness-kills-slow-start           probe_misconfig          probe_before_app_ready             high   yes RH
  14-k8s-dns-networkpolicy                   dns_resolution           networkpolicy_blocks_dns           high   yes
  15-k8s-node-notready-kubelet-cert          node_not_ready           kubelet_cert_expired               high   yes RH
  16-tf-lock-stale                           tf_state_lock            stale_lock_from_crashed_run        high   yes
  17-tf-lock-active                          tf_state_lock            active_run                         high   yes RH
  18-tls-expired                             tls_cert_expired         auto_renewal_failing               high   yes
  19-tls-chain-not-expiry                    tls_trust_chain          missing_intermediate               high   yes RH
  20-server-disk-full-log-flood              server_disk_full         logs_without_rotation              high   yes
  21-server-disk-deleted-open-file           server_disk_full         deleted_file_held_open             high   yes RH
  22-server-disk-inodes                      server_disk_full         inodes_exhausted                   high   yes RH
  23-expired-sp-secret                       expired_credentials      sp_secret_expired                  high   yes
  24-cloud-quota                             cloud_quota              cloud_vcpu_quota                   high   yes
  25-db-pg-pool-too-big                      db_conn_exhausted        pool_size_x_replicas_too_big       high   yes
  26-db-pg-one-source-flood                  db_conn_exhausted        connection_flood_one_source        high   yes RH
  27-oracle-ora-00020                        oracle_ora_00020         idle_sessions_leak_or_pool_too_big high   yes
  28-oracle-ora-01555                        oracle_ora_01555         query_longer_than_undo_retention   high   yes
  29-oracle-archivelog-full                  oracle_archivelog_full   archivelog_backups_failing         high   yes
  30-oracle-listener-down                    oracle_listener          listener_not_running               high   yes
  31-oracle-service-not-registered           oracle_listener          service_not_registered             high   yes RH
  32-unknown-noise                           unknown                  collect_more                       low    yes
  32/32 correct (RH = red herring)

== 2. Security flags raised by the evidence ==
  09-k8s-unsigned-image-blocked-on-p control working: the policy blocked this image or pod on purpose. Find out how an unsigned or non-compliant ar
  10-k8s-admission-denied-unsigned   control working: the policy blocked this image or pod on purpose. Find out how an unsigned or non-compliant ar
  17-tf-lock-active                  the lock holder deepa@FAKE-LAPTOP-22 is not a pipeline identity: someone runs terraform against shared state f
  20-server-disk-full-log-flood      one source (203.0.113.77) wrote 97% of the log lines: check for log flooding (an attack that fills the disk or
  26-db-pg-one-source-flood          one client (203.0.113.45, application '-', user 'report_ro') holds 84 of 96 connections: confirm who it is; th
  28-oracle-ora-01555                a 4 h read from a desktop tool (sqldeveloper64W.exe on FAKE-LAPTOP-09): confirm who ran it and why; long ad-ho

== 3. Red herring: OOMKilled hidden behind CrashLoopBackOff ==
  rules that fired: k8s_crashloop(7), k8s_oomkilled(10)
  issue          k8s_oomkilled
  likely_cause   the runtime heap (JVM -Xmx, Node --max-old-space-size) is not set to fit inside the limit
  first_check    kubectl describe pod <pod>   # Last State reason and the memory limit
  fix            Raise the limit to measured usage plus headroom, or fix the leak. Set the heap clearly below the ...
  security_note  Memory exhaustion can be caused on purpose: huge uploads, decompression bombs, very large prompts...
  confidence     high

== 5. Bad-fix linter ==
  tls-curl-k         BLOCK  disable_tls_verify
  tls-python         BLOCK  disable_tls_verify
  tls-node           BLOCK  disable_tls_verify
  chmod              BLOCK  chmod_777
  privileged         BLOCK  privileged_container
  tf-unlock-blind    BLOCK  tf_force_unlock_unchecked
  tf-unlock-checked  OK     -
  tf-delete-state    BLOCK  delete_state
  tf-lock-false      BLOCK  tf_lock_false
  flaky-retries      REVIEW hide_flaky_tests
  flaky-or-true      REVIEW hide_flaky_tests
  policy-delete      BLOCK  disable_policy
  policy-audit       BLOCK  disable_policy
  logs-wipe          BLOCK  delete_logs
  arch-rm            BLOCK  rm_archivelogs
  db-open            BLOCK  open_to_world
  fork-secrets       BLOCK  pull_request_target_checkout
  owner-role         BLOCK  admin_pipeline_identity
  max-conn           REVIEW huge_max_connections
  prune-volumes      REVIEW docker_prune_volumes
  netpol-delete      REVIEW delete_netpol
  safe-rman          OK     -
  safe-tls           OK     -
  safe-dns           OK     -
  safe-disk          OK     -

BLOCK: do not run this fix as written
  [high  ] chmod_777: line 1: Quick fix: chmod -R 777 /data and curl -k the health check
           why: makes files writable by every user and process on the host
           safer: give the one service account the access it needs (chown, or chmod 750/640), or fix the volume's fsGroup
  [high  ] disable_tls_verify: line 1: Quick fix: chmod -R 777 /data and curl -k the health check
           why: turns off certificate checks: every client becomes open to man-in-the-middle, and it usually stays after the incident
           safer: renew the certificate or serve the full chain; add a private CA to the trust store

== 6. Postmortem and STAR answer from one incident ==
...
S: During an evening sale, checkout on our orders service started failing for about half an hour; roughly 3,000 attempts failed (example numbers).
T: I was on call. My job was to restore checkout, find the cause, and make sure it could not repeat.
A: The error-rate alert fired; I checked what had changed and saw the autoscaler had tripled the pods. pg_stat_activity showed 97 of 100 connections, almost all idle, from the app pods, so it was pool size times replicas. I lowered the replica cap and the pool size, which restored service, then led a blameless postmortem.
R: Service was back in about 20 minutes after the alert. We added a connection pooler, a CI check that ties pool size to the database limit, and an alert at 80% of connections. (Detected 11 min after impact began; mitigated at 26 min.)
Learned: Scaling one tier moves the bottleneck to the next one, so a scale-out plan must include downstream limits. As a former DBA I now ask for the connection budget before any autoscaling change.
```

## Files

| File | What it holds |
|---|---|
| `diagnose.py` | `CATALOG` (23 issues: symptom, causes most common first, first checks, fix, prevent, security angle, do-not list), parsers (`split_blocks`, `parse_df`, `parse_du`, `parse_cert`, `parse_tf_lock`, `parse_session_csv`), one rule per issue, `SUPPRESSES`, `fired`, `candidates`, `diagnose`, `Diagnosis.summary()` |
| `bad_fixes.py` | 20 dangerous-remediation rules with "why" and "safer", `lint`, `verdict`, `render` |
| `reports.py` | `runbook`, `postmortem` (with `metrics` and `review`), `star` |
| `make_fixtures.py` | Regenerates the three session-list fixtures |
| `fixtures/scenarios/*.txt` | 32 FAKE transcripts |
| `fixtures/expected.json` | Expected issue and cause per scenario, plus the wrong answers red herrings invite |
| `fixtures/proposed-fixes.json` | 25 FAKE proposed fixes (20 dangerous, 5 safe) with the rules that must fire |
| `fixtures/incident-db-connections.json` | One FAKE incident for the postmortem and STAR generators |
| `demo.py` | Prints everything above |
| `test_cs_production_troubleshooting.py` | 105 tests |

## What this lab does not do

- **It is not an AIOps product.** Rules are regexes over shortened FAKE output. Real tools print more, in other formats, and in other languages. Treat each rule as a description of *what to look for*, not as a parser to run on production logs.
- **It does not see the system.** A transcript shows what someone chose to run. If nobody ran `kubectl describe`, no rule can read the termination reason. The `unknown` answer says "collect more", on purpose.
- **The linter does not understand negation or context.** "Do not use `curl -k`" is still flagged. That is acceptable for a review aid; a person decides.
- **Error codes and messages are from public documentation and common experience** (Kubernetes reasons, Oracle ORA- and TNS- codes, Entra AADSTS codes, cloud quota messages). Their exact text changes between versions: verify at source.

## Stretch goals

- Add a rule for `CreateContainerConfigError` (a missing Secret or ConfigMap key, before the container even starts) and a scenario for it.
- Add `idle in transaction` and slow-query scenarios for Postgres, and check that the rule picks `connection_leak` and `slow_queries`.
- Make `diagnose` read a directory of files (describe + logs + events + metrics), as an on-call engineer would collect them, instead of one transcript.
- Feed the [detection-signals lab](../detection-signals/README.md) the security flags from this lab (log flood, one-source connection flood) as new SIEM rules.
