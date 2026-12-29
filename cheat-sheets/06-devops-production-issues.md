# Cheat Sheet: DevOps Production Issues That Keep Coming (and Their Security Angle)

Symptom → likely cause → first check → fix and prevent → **security angle**. This started from a widely shared set of free notes on the 12 outages DevOps engineers meet again and again (four in CI/CD, four in Kubernetes, four in infra and cloud). This page rewrites them in its own words and adds **nine more** you will meet in a cloud security or SOC job: DNS failures inside the cluster, expired or rotated credentials, probe misconfiguration, node NotReady, cloud quota errors, and four Oracle problems seen from the DBA chair. Every row gets a security angle, because the fastest 03:00 fix is often the one that switches off a control. The [production-troubleshooting lab](labs/production-troubleshooting/) classifies **32 FAKE transcripts** (13 of them red herrings), lints dangerous fixes and writes the postmortem.

## In one minute

- **Most outages repeat.** Learn the symptom, the first check and the fix for about 20 patterns and you can handle most 03:00 pages and most "tell me about an outage" questions.
- **Restore first, explain second.** Roll back, scale or fail over to stop the harm, *then* find the root cause. A perfect diagnosis during a 40-minute outage is worse than a rollback at minute 8.
- **The status column is the symptom, not the cause.** `CrashLoopBackOff` can be OOMKilled, a probe kill or a missing secret. `ImagePullBackOff` can be a missing tag or a **signature policy doing its job**. Read the last termination reason and the event message.
- **Every outage has a security question.** Is it an attack (log flooding, a connection flood, a quota burned by stolen keys)? Is a control working (no secrets for fork PRs, an unsigned image blocked, a rotated secret)? Will my fix weaken a control (`curl -k`, `chmod 777`, `privileged: true`, force-unlock, deleting logs)?
- **Write it down blamelessly.** A postmortem with a real root cause, owned actions and one new alert is what stops the repeat. It is also your interview answer.

![Production issues: the response loop, 21 issues in four areas with the first check, what counts as "control working", and the fixes never to use](../images/cs-production-issues.svg)

> **DBA analogy.** You already know this job. An archiver stuck at 02:00, ORA-00020 after an app release, a listener that did not come back after patching: you checked the alert log, freed space through RMAN (never `rm`), told the bridge what you saw, and added a space alert afterwards. Kubernetes and pipelines are new tables with the same habits: read the log before you act, restore service, keep the evidence, fix the cause, add the alert.

**How to read the commands.** They are the usual first checks on Linux, Kubernetes, Terraform, OpenSSL, PostgreSQL and Oracle. Flags, output formats and error text change between versions and platforms: **verify for your version** before you put a command in a runbook. Error codes (Kubernetes reasons, ORA-/TNS- codes, Entra AADSTS codes, cloud quota messages) are the ones commonly documented; confirm them at source.

## Contents

1. [The outage response loop](#1-the-outage-response-loop)
2. [CI/CD pipelines](#2-cicd-pipelines) (4)
3. [Kubernetes](#3-kubernetes) (8, including "control working")
4. [Infra and cloud](#4-infra-and-cloud) (6)
5. [Oracle from the DBA angle](#5-oracle-from-the-dba-angle) (4)
6. [Fixes that make it worse](#6-fixes-that-make-it-worse)
7. [Blameless postmortem template](#7-blameless-postmortem-template)
8. ["Ever had an outage?" with STAR](#8-ever-had-an-outage-with-star)
9. [Scenario: the 02:40 page](#9-scenario-the-0240-page)
10. [Corrections and hedges](#10-corrections-and-hedges)
11. [Hands-on](#11-hands-on)
12. [Interview quick-fire](#12-interview-quick-fire)

## The one-page map

| # | Issue | You see | First check | Fix + prevent | Security angle | Lab id |
|---|---|---|---|---|---|---|
| 1 | Works locally, fails in CI | Green on the laptop, red in the pipeline | Versions, env var *names*, lock file | Pin, commit lock file, same container locally and in CI | A secret missing on a fork PR is the control working | `ci_works_locally` |
| 2 | Flaky tests | Passes on re-run | Which test, how often, which runner | Isolate data, mock, wait on conditions; quarantine with owner | Retries can hide tampering; flaky security gates get disabled | `ci_flaky_tests` |
| 3 | Build agent disk full | "No space left on device" on one agent | `df -h`, `docker system df` | Prune images/cache; ephemeral agents | Shared agents keep old secrets and can poison caches | `ci_agent_disk_full` |
| 4 | Deploy green, app broken | Success in CI, errors for users | What changed; logs; error rate since deploy | **Roll back first**; smoke tests, canary, auto-rollback | Deploy by digest; a "bad build" may be a tampered one | `deploy_green_app_broken` |
| 5 | CrashLoopBackOff | Restart count climbing | `kubectl logs --previous`, `describe` | Fix config/code; fail fast with a clear error | Don't bake secrets into images to "fix" it | `k8s_crashloop` |
| 6 | OOMKilled | Exit 137, reason OOMKilled | `describe` Last State, `kubectl top` | Limit from measured usage; heap below limit | Memory exhaustion can be caused on purpose; never remove limits | `k8s_oomkilled` |
| 7 | ImagePullBackOff | Pod never starts | `describe` → the pull error event | Fix tag, push, fix pull secret; immutable tags | No public mirrors or `:latest` as a workaround | `k8s_imagepull` |
| 7a | Blocked by signature policy | Pull "signature required" or admission denied | `get events`: which policy, which image | **Do not bypass**: sign it through the pipeline | **Control working.** Ask how an unsigned image got this far | `policy_blocked_image` |
| 8 | Pods Pending | Never scheduled | `describe` → FailedScheduling message | Right-size requests, autoscaler, fix PVC/selector | Don't tolerate every taint: pools separate trust levels | `k8s_pending` |
| 9 | Probe misconfiguration | Exit 137/143 after "probe failed" | Probe settings vs real startup time | startupProbe; shallow liveness; deps in readiness | Health endpoints can leak internals | `probe_misconfig` |
| 10 | DNS failures in-cluster | ENOTFOUND, "no such host" | `nslookup` in the pod; CoreDNS; NetworkPolicies | Fix CoreDNS or add a narrow port-53 rule | Keep default-deny; DNS is an exfil channel | `dns_resolution` |
| 11 | Node NotReady | Node NotReady, pods evicted | `describe node`, `journalctl -u kubelet` | Fix kubelet/runtime/disk; cordon and drain | Unexpected NotReady + odd pods: collect evidence first | `node_not_ready` |
| 12 | Terraform state lock | "Error acquiring the state lock" | Read Lock Info; ask the holder | Wait; force-unlock only a **confirmed** stale lock | Force-unlock can corrupt state; unknown holder = finding | `tf_state_lock` |
| 13 | TLS certificate expired | "Not private" for everyone at once | `openssl ... x509 -noout -enddate` | Renew and deploy; auto-renew; alert at 30 days | **Never** disable verification | `tls_cert_expired` |
| 14 | DB connections exhausted | "Too many clients" after scale-out | Sessions by state and client | Pool × replicas < max; pooler; alert at 80% | A connection flood is a cheap DoS | `db_conn_exhausted` |
| 15 | Server disk full | App/DB stops writing | `df -h`, `df -i`, `du`, `lsof +L1` | Rotate, move, restart holder; alerts at 80/90% | Log flooding hides activity; keep the evidence | `server_disk_full` |
| 16 | Expired/rotated credential | 401/403, "secret expired" | Error code; credential end date | New scoped credential; better, OIDC federation | Rotation is working; no personal or Owner tokens | `expired_credentials` |
| 17 | Cloud quota reached | QuotaExceeded on scale-out | Quota name, limit, usage; who uses it | Request increase; other family/region | Unexpected usage may be cryptomining with stolen keys | `cloud_quota` |
| 18 | ORA-00020 max processes | New logons fail | `v$resource_limit`, sessions by machine | Fix pools/leaks; raise PROCESSES with a plan | Session flood = DoS or brute force | `oracle_ora_00020` |
| 19 | ORA-01555 snapshot too old | Long query fails late | Query duration vs undo retention | Size undo; tune; no commits in fetch loops | Who runs a 4-hour full read at 02:00? | `oracle_ora_01555` |
| 20 | Archive destination full | DB hangs for changes, ORA-00257 | `v$recovery_area_usage`, RMAN job log | RMAN backup + delete input; fix backup job | Never `rm` archive logs; a redo burst may be a mass change | `oracle_archivelog_full` |
| 21 | Listener down / service not registered | ORA-12541 or ORA-12514 | `lsnrctl status` / `services` | Start listener or register service | Never open 1521 to the internet | `oracle_listener` |

Rows 1-8 and 12-15 follow the original notes (rewritten); rows 7a, 9-11 and 16-21 are added here. Row 7a is not an outage but looks like one, which is why it has its own row.

---

## 1. The outage response loop

Five steps, in this order. The order is the lesson: people who start at step 4 at 03:00 make outages longer.

| Step | Goal | Do | Avoid | Security question |
|---|---|---|---|---|
| **1. Detect** | Know before users tell you | Alerts on symptoms users feel (error rate, latency) plus a few causes (disk, certs, connections, quota) | Alerting on everything; nobody reads it | Did a security alert fire at the same time? |
| **2. Triage** | Size it and find what changed | Who is affected and since when? Deploys, config, infra, certificates, credentials in the last hours. Open a channel, name an incident lead | Debugging alone in silence | Is anything here unusual for an outage: unknown clients, new identities, odd hours? |
| **3. Mitigate** | Stop the harm | Roll back, scale, fail over, block a flooding source, renew a certificate | Waiting for the root cause before acting | Does the mitigation weaken a control? If yes, get approval and an expiry |
| **4. Fix** | Remove the cause | The real change: code, config, capacity, process | Calling the mitigation the fix | Was the cause also exploitable? |
| **5. Postmortem** | Make it not repeat | Blameless review, timeline, root cause, owned actions, **one new alert or check** | "Human error" as a root cause | Add a short security review section (section 7) |

**The first 15 minutes, in practice.** Acknowledge the page, so nobody else starts in parallel. Post one line in the incident channel ("looking at checkout 5xx, update in 15 min"). Check impact and the change log before running anything that changes state. Choose a mitigation you can undo. Write times down as you go: the timeline is much harder to rebuild the next day. Post short updates on a fixed rhythm, even when the update is "no change yet". Hand over properly if your shift ends. Etiquette and escalation are in [on-call etiquette](../cybersecurity-track/12-soft-skills/03-escalation-handover-and-on-call.md#23-on-call-etiquette).

**It is the same loop as security incident response.** NIST SP 800-61 calls it detect, respond (contain, eradicate), recover and improve ([NIST 800-61 in plain words](../cybersecurity-track/05-soc-fundamentals/05-incident-response-nist-800-61.md#21-nist-sp-800-61-rev-3-in-plain-words)). One difference matters: in a security incident you often **contain before you restore** and you **preserve evidence** before you clean up. When an outage might be an attack (sections 3.8, 4.3, 4.4 and 4.6 show how to spot that), switch to the security playbook and bring the security on-call in.

---

## 2. CI/CD pipelines

### 2.1 Works locally, fails in CI
- **Symptom:** the build or the tests pass on a laptop and fail on the runner.
- **Likely causes (most common first):** a different runtime or tool version; an environment variable or secret the job never got; unpinned dependencies that resolved to a newer version; a path or import whose case differs (macOS and Windows forgive it, Linux does not); a fork pull request that gets no secrets.
- **First checks:**
  ```bash
  python --version; node -v; terraform version      # print them at the top of every job
  env | cut -d= -f1 | sort                            # names only, never values
  git ls-files | grep -i <module-name>                # does the case match the import?
  ```
- **Fix:** pin versions, commit the lock file, add the missing variable to the pipeline's secret store, fix the case of the path.
- **Prevent:** build and test in the **same container image** locally and in CI; fail early with one clear line when a required variable is missing.
- **Security angle:** a secret that is missing in CI is often the **control working**. Platforms withhold secrets from pull requests opened from forks on purpose (GitHub does this for `pull_request` from forks; verify the rules for your platform). The wrong fix is switching the trigger to `pull_request_target` and checking out the PR code: that runs untrusted code with your secrets and a write token. Run secret-needing steps only on trusted branches, after review.
- **Learn:** [GitHub Actions attack paths](../06-ai-devsecops/cicd/README.md#25-github-actions-attack-paths) · [Secrets in version control](../devsecops-course/13-secrets-management/02-cloud-secret-managers-and-version-control.md#2-version-control-systems-and-secrets) · lab `ci_works_locally` (scenarios 01 and 02)

### 2.2 Flaky tests / random failures
- **Symptom:** the same commit fails, then passes when someone presses retry. After a few weeks, everybody presses retry without reading.
- **Likely causes:** timing (fixed sleeps, short timeouts, races, slow shared runners); tests that depend on order or share one database; calls to real external services.
- **First checks:** the last 10-20 runs of **the same commit**: which test, which runner, what error. Search the test for `sleep`, the current time, shared fixtures and real hostnames. Run it alone and in random order.
- **Fix:** isolate test data per test, mock external services, wait for a condition instead of sleeping.
- **Prevent:** measure the flake rate per test; quarantine a flaky test with a named owner and a date; keep retries visible in the report.
- **Security angle:** automatic retries can hide a real change in behaviour: a dependency that now does something different, a race an attacker can use. The worst flaky test is a **security gate** (SAST, image scan, policy test), because the team will eventually disable it. Quarantine the test; never delete the gate.
- **Learn:** [The AI release gate](../06-ai-devsecops/cicd/README.md#26-the-ai-release-gate) · lab `ci_flaky_tests` (scenario 03)

### 2.3 Build agent disk full
- **Symptom:** every job that lands on one self-hosted agent fails with "no space left on device"; Docker builds fail first.
- **Likely causes:** old images and build cache; old workspaces; big artifacts and logs kept on the agent.
- **First checks:**
  ```bash
  df -h; df -i
  docker system df                         # how much is reclaimable
  du -xsh /var/lib/docker /home/*/work 2>/dev/null | sort -h
  ```
- **Fix:** `docker image prune` and `docker builder prune` (check what is in use first), remove old workspaces. Avoid `--volumes` on an agent that also runs service containers.
- **Prevent:** **ephemeral agents** that start clean for every job, or a scheduled cleanup, plus a disk alert at 80%.
- **Security angle:** a long-lived shared agent also keeps old checkouts, tokens and credentials on disk, and one job can poison the build cache for the next. Ephemeral agents fix the disk and the cross-job leak together.
- **Learn:** [Trust, registries and CI/CD](../devsecops-course/11-defending-containers-at-scale/04-trust-registries-and-cicd.md#4-devops-cicd-integration) · lab `ci_agent_disk_full` (scenario 04)

### 2.4 Deploy is green, app is broken
- **Symptom:** the pipeline says success; users get errors or a blank page.
- **Likely causes:** config or a secret that exists in staging but not in production; a database migration that did not run; the wrong image tag; no check after deploy, so "rolled out" only meant "started".
- **First checks:** what changed (diff, config, the **digest** actually running); `kubectl rollout history` and `kubectl logs deploy/<name> --since=15m`; the error rate since the deploy time.
- **Fix:** **roll back first** (`kubectl rollout undo deploy/<name>` or redeploy the last good version), then find the cause.
- **Prevent:** readiness checks that lightly touch real dependencies, smoke tests after deploy, canary or blue/green with automatic rollback on error rate, migrations as a required pipeline step.
- **Security angle:** a green pipeline with a broken app is also what a tampered artifact looks like. Deploy by digest, check that the running digest is the one your pipeline signed, and protect the rollback path too (who may roll back, to which versions).
- **Learn:** [Deployment approvals and environment protection](../06-ai-devsecops/cicd/README.md#27-deployment-approvals-and-environment-protection) · [SBOM, provenance and signatures](../06-ai-devsecops/cicd/README.md#24-ai-bom-sbom-provenance-and-signatures) · lab `deploy_green_app_broken` (scenario 05)

---

## 3. Kubernetes

Always start with the same three commands: `kubectl describe pod <pod>` (state, **last state reason**, exit code, events), `kubectl logs <pod> --previous` (the run that crashed), and `kubectl get events -n <ns> --sort-by=.lastTimestamp`. Exit codes above 128 are 128 + a signal number: **137 = SIGKILL** (OOM killer or a kill after failed probes), **143 = SIGTERM**. Background: [Kubernetes in the container course](../devsecops-course/09-container-fundamentals/04-orchestration-and-alternatives.md#5-kubernetes) and [what can go wrong with a model-serving pod](../06-ai-devsecops/kubernetes/README.md#21-what-can-go-wrong-with-a-model-serving-pod).

### 3.1 CrashLoopBackOff
- **Symptom:** the pod starts, exits, waits, starts again; the restart count climbs and the wait between restarts grows (up to a few minutes; verify for your version).
- **Likely causes:** a missing environment variable, ConfigMap or Secret; an exception on startup; a database or service it cannot reach at startup; the wrong command, entrypoint or CPU architecture.
- **First checks:** `kubectl logs <pod> --previous`; `kubectl describe pod <pod>` and read **Last State: Reason** first. If it says `OOMKilled`, go to 3.2; if the events say a probe failed, go to 3.5.
- **Fix:** fix the config or code that makes it exit.
- **Prevent:** validate config in CI; log one clear error line on startup and exit non-zero; alert on restart count.
- **Security angle:** do not "fix" a missing secret by baking it into the image or a ConfigMap; mount it from the secret store. Do not run as root or privileged to get past a permission error. A crash right after an image change can also be a tampered image: compare digests.
- **Learn:** [Secrets management for AI apps](../06-ai-devsecops/runtime-security/README.md#22-secrets-management-for-ai-applications) · lab `k8s_crashloop` (scenario 06 is a red herring: its logs mention memory, but it is a missing variable)

### 3.2 OOMKilled
- **Symptom:** `kubectl describe` shows `Last State: Terminated, Reason: OOMKilled, Exit Code: 137`. The STATUS column may still say `CrashLoopBackOff`.
- **Likely causes:** a limit lower than real usage; a runtime heap (JVM `-Xmx`, Node `--max-old-space-size`) that does not fit inside the limit; a leak (steady climb); big requests, batches or caches (spikes).
- **First checks:** the limit and the last state in `describe`; `kubectl top pod <pod> --containers` (needs metrics-server); the memory graph over days.
- **Fix:** raise the limit to measured usage plus headroom, or fix the leak. Set the heap clearly **below** the container limit, because the JVM also uses memory outside the heap.
- **Prevent:** requests and limits from measurement, an alert at about 85% of the limit, load tests with large inputs.
- **Security angle:** memory exhaustion can be caused on purpose (huge uploads, decompression bombs, very long prompts to a model server). Cap request size at the edge. Never remove the limit: one pod without limits can starve every other pod on the node.
- **Learn:** [Model endpoint runtime attack surface](../06-ai-devsecops/runtime-security/README.md#21-the-runtime-attack-surface-of-a-model-endpoint) · lab `k8s_oomkilled` (scenario 07: status says CrashLoopBackOff, cause is a 768 MB heap in a 512 MiB limit)

### 3.3 ImagePullBackOff / ErrImagePull
- **Symptom:** the pod never starts: `ErrImagePull`, then `ImagePullBackOff` while the kubelet waits between tries.
- **Likely causes:** a wrong name or tag, or a tag never pushed; no access to the private registry (`imagePullSecrets`, or the node's identity for ECR/ACR/Artifact Registry); registry rate limits on public images.
- **First checks:** the `Failed to pull image` event in `kubectl describe pod` has the exact error (`not found`, `unauthorized`, `toomanyrequests`); check the tag or digest in the registry.
- **Fix:** correct the tag, push the image, fix the pull secret or the node role.
- **Prevent:** deploy immutable references (the commit SHA tag or the digest) produced by the same pipeline run; mirror public base images into your own registry.
- **Security angle:** never switch to an unverified public mirror or to `:latest` to get past a pull error. If the error mentions a **signature or a policy**, read 3.4.
- **Learn:** [Images, Dockerfiles and registries](../devsecops-course/09-container-fundamentals/03-images-dockerfile-and-registries.md) · [Registry security](../devsecops-course/11-defending-containers-at-scale/04-trust-registries-and-cicd.md#3-registry-security) · lab `k8s_imagepull` (scenario 08)

### 3.4 Blocked by a signature or admission policy (control working)
- **What it looks like:** pods do not start, and someone calls it an outage. Two shapes:
  - With an **admission controller** (Kyverno `verifyImages`, Sigstore policy-controller, Gatekeeper, ValidatingAdmissionPolicy, Pod Security Admission), the pod is usually **never created**. You see `FailedCreate` on the ReplicaSet with "admission webhook ... denied the request" and the policy name.
  - With **node- or registry-side signature checks** (for example a container runtime signature policy), the pull itself fails, so it shows up as `ErrImagePull` with text like "a signature was required".
- **First checks:** `kubectl get events -n <ns> --sort-by=.lastTimestamp`: which policy, which image? Which pipeline run built that digest, and did its signing step run? `cosign verify <image@digest>` with your expected identity (verify flags for your cosign version).
- **Fix: do not bypass.** Rebuild and sign through the normal pipeline, or fix the manifest so it meets the policy.
- **Prevent:** make signing a required pipeline step; test new policies in audit mode before enforcing; document a break-glass exception that needs approval and expires.
- **Security angle:** this is the **control working**. The real question is how an unsigned or non-compliant image reached a production deploy: a skipped signing step, a hand-pushed "hotfix" tag, or an attacker's image. Deleting the policy, setting `failurePolicy: Ignore` or excluding the namespace "until tomorrow" is a security change and needs the same approval as any other.
- **Learn:** [Admission control: the cluster-side gate](../06-ai-devsecops/kubernetes/README.md#24-admission-control-the-cluster-side-gate) · [Content trust and integrity checks](../devsecops-course/11-defending-containers-at-scale/04-trust-registries-and-cicd.md#1-content-trust-and-integrity-checks-dct-is-retired) · [Supply-chain attacks (cheat sheet 03)](03-attacks-and-detection-signals.md#53-supply-chain-attacks) · lab `policy_blocked_image` (scenarios 09 and 10)

### 3.5 Pods stuck in Pending
- **Symptom:** the pod is Pending and never gets a node.
- **Likely causes:** no node has enough free CPU or memory for the **requests**; a PersistentVolumeClaim that is not bound (StorageClass, zone); taints, node selectors or affinity that no node matches; the cluster autoscaler hit its maximum or a cloud quota (4.6).
- **First checks:** `kubectl describe pod` → the `FailedScheduling` message, which says why for each node ("0/3 nodes are available: 3 Insufficient memory"); `kubectl get pvc`; `kubectl describe nodes` → Allocated resources.
- **Fix:** right-size requests, add nodes or let the autoscaler scale, fix the PVC or the selector.
- **Prevent:** autoscaler with realistic maximums, requests from measurement, a capacity dashboard per namespace.
- **Security angle:** taints and node pools often separate trust levels (system pool, GPU pool shared with other tenants, PCI pool). Adding a blanket toleration to "make it fit" can put a workload where it must not run. Ask why the taint exists.
- **Learn:** lab `k8s_pending` (scenarios 11 and 12)

### 3.6 Readiness / liveness probe misconfiguration
- **Symptom:** restarts with exit code 137 or 143 and `Liveness probe failed` / `failed liveness probe, will be restarted` events; or pods Running but never Ready, so the Service sends them no traffic.
- **Likely causes:** liveness starts before the app is ready (no `startupProbe`, delay too short); wrong port or path; a liveness probe that checks the database, so one database blip restarts every pod at once; `timeoutSeconds` too short for a busy app.
- **First checks:** the `Liveness:` line in `describe` (delay, timeout, period, failure threshold) against the real startup time in `kubectl logs --previous`; call the endpoint from inside the pod.
- **Fix:** add a `startupProbe` for slow starters; keep liveness shallow ("is the process alive?"); put dependency checks in readiness.
- **Prevent:** set probe values from startup times measured in load tests; alert on probe failures, not only on restarts.
- **Security angle:** health endpoints can leak versions, hostnames or connection details, and expensive ones can be used to load the app. Keep them minimal. Deleting the probes hides the failure instead of fixing it.
- **Learn:** lab `probe_misconfig` (scenario 13 is a red herring: exit 137 after liveness kills, **not** OOM)

### 3.7 DNS resolution failures in the cluster
- **Symptom:** apps log `ENOTFOUND`, `EAI_AGAIN`, `no such host` or "Temporary failure in name resolution"; calls between services fail while the services themselves are fine.
- **Likely causes:** CoreDNS pods down or overloaded; a new **default-deny egress NetworkPolicy** that forgot to allow DNS; the wrong service name or namespace (a short name only resolves inside the same namespace); upstream resolver problems, or the pod's `ndots` setting multiplying lookups.
- **First checks:**
  ```bash
  kubectl exec -it <pod> -- nslookup kubernetes.default
  kubectl -n kube-system get pods -l k8s-app=kube-dns      # and their logs
  kubectl get networkpolicy -A                             # anything new with egress rules?
  kubectl exec <pod> -- cat /etc/resolv.conf
  ```
  "connection timed out; no servers could be reached" points at the network path (policy); `NXDOMAIN` points at the name.
- **Fix:** bring CoreDNS back, or add an egress rule that allows UDP and TCP 53 **to kube-dns only**; fix the name.
- **Prevent:** put a DNS allow rule in your NetworkPolicy template; monitor CoreDNS errors and latency; use full names for cross-namespace calls.
- **Security angle:** keep the default-deny policy and add the narrow rule; deleting the policy or allowing all egress undoes the isolation. DNS is also an exfiltration channel, so allow only the cluster resolver and log queries.
- **Learn:** [DNS tunnelling (cheat sheet 03)](03-attacks-and-detection-signals.md#32-dns-tunnelling--gap-now-with-a-per-domain-lab-rule) · lab `dns_resolution` (scenario 14)

### 3.8 Node NotReady
- **Symptom:** `kubectl get nodes` shows `NotReady`; conditions say "Kubelet stopped posting node status"; pods on it are evicted after a while or stuck Terminating.
- **Likely causes:** the kubelet stopped or keeps crashing; disk or memory pressure; the container runtime is down; the network plugin is not ready; the kubelet's client certificate **expired**, so it cannot talk to the API server.
- **First checks:** `kubectl describe node <node>` (conditions, last heartbeat); on the node: `systemctl status kubelet containerd`, `journalctl -u kubelet --since "1 hour ago" --no-pager | tail -50`, `df -h`, `free -m`.
- **Fix:** fix the cause on the node (restart the runtime, free disk, renew the kubelet certificate); cordon and drain first if workloads flap.
- **Prevent:** kubelet certificate rotation on (verify for your distribution), node-problem-detector, per-node disk and memory alerts, managed node pools that replace bad nodes.
- **Security angle:** a node that goes NotReady together with unknown pods, high CPU or new outbound connections may be compromised (a cryptominer, a container escape). **Cordon it and collect evidence before you reboot or replace it.** Do not "fix" certificate errors by enabling anonymous kubelet auth.
- **Learn:** [Incident response in containers](../devsecops-course/12-container-security-monitoring/01-monitoring-logs-and-incident-response.md#3-incident-response-in-containers) · [Daemon, host and kernel hardening](../devsecops-course/11-defending-containers-at-scale/03-daemon-host-and-kernel-hardening.md) · lab `node_not_ready` (scenario 15 is a red herring: "certificate has expired" in the kubelet log is not a website certificate)

---

## 4. Infra and cloud

### 4.1 Terraform state lock
- **Symptom:** "Error acquiring the state lock", with a lock ID, who holds it, the operation and when it was created.
- **Likely causes:** a colleague or a pipeline is running right now; an earlier run crashed or was cancelled and left a stale lock.
- **First checks:** read the Lock Info (ID, Who, Operation, Created). Look at running pipelines. **Ask the holder** before touching anything.
- **Fix:** wait if a run is active. Only for a **confirmed stale** lock: `terraform force-unlock <LOCK_ID>`, then `terraform plan` to check the state is what you expect.
- **Prevent:** remote state with locking (the options differ by backend and Terraform version; verify), applies only from the pipeline, one small state per environment and component.
- **Security angle:** force-unlocking while another apply runs can corrupt state, and corrupted state can destroy real resources on the next apply. Never run with `-lock=false`, never delete the state file or the lock record by hand. A lock held by an identity you do not recognise (a laptop, a personal account) means someone has write access to shared state outside the pipeline: that is a finding, even if this time it was harmless.
- **Learn:** [Terraform: the plan is the truth](../06-ai-devsecops/terraform/README.md#22-root-cause-the-plan-is-the-truth) · [IaC and configuration management](../devsecops-course/08-iac-configuration-and-compliance-as-code/01-iac-and-configuration-management.md#4-security-of-iac-itself) · lab `tf_state_lock` (scenario 16 stale, scenario 17 active: "wait", plus a laptop-holder flag)

### 4.2 TLS certificate expired
- **Symptom:** browsers say the connection is not private; API clients fail TLS; everything breaks at the same minute.
- **Likely causes:** a manually managed certificate nobody renewed; auto-renewal failing silently (an ACME DNS or HTTP challenge that broke, a permission that was removed).
- **First checks:**
  ```bash
  openssl s_client -connect host:443 -servername host </dev/null 2>/dev/null | openssl x509 -noout -enddate
  kubectl describe certificate <name> -n <ns>        # cert-manager: why did renewal fail?
  ```
  If the dates are fine but clients still fail, read the `Verify return code` at the end of `s_client`: a missing intermediate (codes 20/21) or a name mismatch is a different problem with a different fix (serve the full chain, fix the SAN list).
- **Fix:** renew and deploy where the certificate is actually served (load balancer, ingress secret, keystore), then confirm the new `notAfter` **from outside**.
- **Prevent:** automatic renewal (cert-manager, ACM, Key Vault), an inventory of every certificate, and an alert 30 days before expiry. Public certificate lifetimes are being cut in steps over the next few years (a 2025 CA/Browser Forum decision; verify the dates), so manual renewal will not keep up.
- **Security angle:** **never** fix an expired or broken certificate by turning off verification (`curl -k`, `verify=False`, `InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`). It opens every client to man-in-the-middle and it usually survives the incident. Teaching a team that clicking through warnings is normal is the second harm.
- **Learn:** [Network encryption and listener hardening](../cybersecurity-track/11-database-security/02-oracle-security-controls.md#27-network-encryption-and-listener-hardening) (TLS on the database side) · lab `tls_cert_expired` (scenario 18) and `tls_trust_chain` (scenario 19, valid certificate, missing intermediate)

### 4.3 Database connections exhausted
- **Symptom:** "too many connections" / "sorry, too many clients already", or connection timeouts under load, often right after the app scaled out.
- **Likely causes:** pods × pool size per pod is larger than the database's limit; a leak (sessions idle in transaction, never returned); slow queries holding connections; one client opening most connections.
- **First checks (PostgreSQL):**
  ```sql
  SHOW max_connections;
  SELECT state, count(*) FROM pg_stat_activity GROUP BY state;
  SELECT client_addr, usename, application_name, count(*) FROM pg_stat_activity GROUP BY 1, 2, 3 ORDER BY 4 DESC;
  ```
  Then multiply: HPA **max** replicas × pool size per pod. (Oracle: see 5.1.)
- **Fix:** lower the pool size per pod or cap replicas; end stuck sessions; fix slow queries.
- **Prevent:** a pooler or proxy in front (PgBouncer, RDS Proxy and similar; verify for your platform), pool sizes planned against the limit, an alert at 80% of max connections that names the top client.
- **Security angle:** exhausting connections is a cheap denial of service, and a flood from one unknown client or a reporting account is a security question first. Use per-user connection limits. Raising `max_connections` a lot without a plan only moves the failure to memory, and never open the database port wider "to test".
- **Learn:** [Database activity monitoring and the SIEM](../cybersecurity-track/11-database-security/03-activity-monitoring-and-siem.md) · [DDoS (cheat sheet 03)](03-attacks-and-detection-signals.md#46-ddos) · lab `db_conn_exhausted` (scenario 25 pool too big; scenario 26 one source holds 84 of 96 connections)

### 4.4 Server disk full
- **Symptom:** the app cannot write, logs stop, the database halts, "No space left on device".
- **Likely causes:** logs without rotation; a deleted file still held open by a process (`df` says full, `du` looks small); old backups, dumps or core files; container images; **inodes**, not bytes (millions of small files: `df -h` looks fine, `df -i` is at 100%).
- **First checks:**
  ```bash
  df -h; df -i
  du -xsh /var/* 2>/dev/null | sort -h          # then one level deeper
  lsof +L1                                      # deleted but still open
  ```
- **Fix:** free space safely: compress or move old logs, restart (or release the handle of) the process holding a deleted file, extend the volume if needed.
- **Prevent:** logrotate, central log shipping, alerts at 80% and 90%, separate volumes for logs and data.
- **Security angle:** a full disk can be the attack. Log flooding fills the disk to stop audit logging or to bury other activity. Before deleting, check whether **one source** wrote most of the lines (`awk '{print $1}' access.log | sort | uniq -c | sort -rn | head`), copy what you may need as evidence, then block the source. `rm -rf /var/log/*` destroys evidence and may break a legal retention duty.
- **Learn:** [Story 1 in STAR stories: disk full at night](../cybersecurity-track/12-soft-skills/05-interviews-star-stories.md#story-1-pressure-and-availability-disk-full-at-night--incident-response) · [Monitoring Docker events and logs](../devsecops-course/12-container-security-monitoring/01-monitoring-logs-and-incident-response.md#2-monitoring-docker-events-and-logs) · lab `server_disk_full` (scenarios 20 log flood, 21 deleted-but-open, 22 inodes)

### 4.5 Expired or rotated secrets and service-principal credentials
- **Symptom:** a deploy that worked yesterday fails with 401/403, "invalid client" or an "expired" message, though nothing changed in the repo.
- **Likely causes:** the service principal's client secret or certificate expired; a secret was rotated but the pipeline variable still holds the old value; a federated (OIDC) trust whose subject no longer matches the branch, environment or repository; a short-lived token that expired mid-job.
- **First checks:** the exact error code in the job log (for example an Entra `AADSTS` code or an AWS `ExpiredToken`; look the code up at source). Then the credential's end date: `az ad app credential list --id <appId> -o table` (Azure), `aws sts get-caller-identity` to see which identity the job really has (AWS). Verify commands for your CLI version.
- **Fix:** create a new credential, store it where the pipeline reads it, remove the old one; or fix the federated credential's subject.
- **Prevent:** workload identity federation (OIDC) instead of long-lived secrets; an inventory of credential end dates with alerts; rotation that updates the consumers automatically.
- **Security angle:** an expired secret is **rotation working**. Do not unblock the deploy with a personal access token, your own admin login or an Owner / AdministratorAccess role for the pipeline, and do not create the replacement with "never expires". After rotation, check the sign-in logs for any use of the old credential.
- **Learn:** [What to do after a secret leak](../devsecops-course/13-secrets-management/02-cloud-secret-managers-and-version-control.md#what-to-do-after-a-leak-the-order-matters) · [Cloud identity](../cybersecurity-track/10-cloud-security/02-cloud-identity.md) · [API token abuse (cheat sheet 03)](03-attacks-and-detection-signals.md#42-api-token-abuse--gap-0-hits-by-name-before) · lab `expired_credentials` (scenario 23)

### 4.6 Cloud quota or limit reached
- **Symptom:** a scale-out, a node pool resize or `terraform apply` fails with `QuotaExceeded`, `VcpuLimitExceeded` or "exceeding approved ... quota"; the autoscaler cannot add nodes and pods stay Pending.
- **Likely causes:** a regional vCPU or VM-family quota; a Kubernetes `ResourceQuota` on the namespace; the provider has no capacity for that size in that zone right now (a different error, a different fix).
- **First checks:** the quota name, limit and current usage in the error; the usage view (`az vm list-usage --location <region> -o table`, the AWS Service Quotas console, `gcloud compute regions describe <region>`; verify); **who** created the capacity that is in use.
- **Fix:** request an increase, use another VM family or region, or free unused capacity.
- **Prevent:** track usage against quotas, request increases before planned events, alert at 80% of each quota.
- **Security angle:** a quota you hit "for no reason" can be stolen credentials running cryptominers. Check the control-plane audit log (CloudTrail, Activity Log) for who launched the instances **before** you ask for more. Quotas are also a guardrail: they cap what a leaked key can spend.
- **Learn:** [Cloud logging and detection](../cybersecurity-track/10-cloud-security/03-cloud-logging-and-detection.md) · [Cloud misconfiguration (cheat sheet 03)](03-attacks-and-detection-signals.md#44-cloud-misconfiguration) · lab `cloud_quota` (scenario 24)

---

## 5. Oracle from the DBA angle

Your old job, seen through the same loop. The error text changed in newer releases (21c and 23ai print longer, friendlier messages for some codes), so match on the **code**, and verify views and parameters for your version.

### 5.1 ORA-00020: maximum number of processes exceeded
- **Symptom:** new connections fail with ORA-00020 (or ORA-00018 for sessions); existing sessions keep working, so some users say "it's fine".
- **Likely causes:** application pools that open far more sessions than they use, or leak them (hundreds of INACTIVE sessions idle for hours); a connection storm after a restart or failover; one machine or program opening most sessions.
- **First checks:**
  ```sql
  SELECT resource_name, current_utilization, max_utilization, limit_value
    FROM v$resource_limit WHERE resource_name IN ('processes', 'sessions');
  SELECT machine, program, status, count(*) FROM v$session
   WHERE type = 'USER' GROUP BY machine, program, status ORDER BY 4 DESC;
  ```
- **Fix:** end leaked idle sessions together with the app owner; fix the pool size; raise `PROCESSES` only with a memory plan (it is a static parameter, so it needs a restart; verify for your version).
- **Prevent:** pool sizes planned against `PROCESSES`, a profile with `IDLE_TIME` or Resource Manager limits, an alert at 80% of `v$resource_limit`.
- **Security angle:** a session flood from one machine is a denial-of-service and a brute-force signal: look for failed logons from the same source in the unified audit trail before you just raise the limit. Do not kill sessions blindly (background, replication or backup sessions).
- **Learn:** [Unified Auditing](../cybersecurity-track/11-database-security/02-oracle-security-controls.md#23-unified-auditing) · lab `oracle_ora_00020` (scenario 27)

### 5.2 ORA-01555: snapshot too old
- **Symptom:** a long report or export fails after hours with ORA-01555.
- **Likely causes:** the query ran longer than undo is kept (`undo_retention` too low or the undo tablespace too small for the load); a loop that fetches from a cursor and commits inside the loop.
- **First checks:** the alert log line gives the SQL ID and `Query Duration`; `SELECT max(maxquerylen), max(tuned_undoretention) FROM v$undostat;`; `show parameter undo_retention` and the undo tablespace size and autoextend.
- **Fix:** size undo for the longest query you must support; tune the query; run big reports on a standby or at a quiet time; remove commits inside fetch loops.
- **Prevent:** watch the longest query against tuned undo retention; `RETENTION GUARANTEE` only with enough undo space (it can make DML fail instead; verify).
- **Security angle:** who runs a four-hour full read of a customer table at 02:00 from a desktop SQL tool? A long query is sometimes **bulk data theft**. Check the user, machine and program in ASH or the audit trail before you only add undo.
- **Learn:** [Insider threats, the DBA angle (cheat sheet 03)](03-attacks-and-detection-signals.md#55-insider-threats--gap-extra-depth-the-dba-angle) · lab `oracle_ora_01555` (scenario 28 raises that flag)

### 5.3 Archive log destination full (archiver stuck)
- **Symptom:** the database hangs for every change; the alert log shows ORA-00257 (archiver error) and often ORA-19815 / ORA-19809 for the fast recovery area.
- **Likely causes:** archive log backups failing, so nothing is ever deleted from the recovery area; `db_recovery_file_dest_size` too small for the redo volume; a burst of redo from a bulk load or a mass update.
- **First checks:** `SELECT * FROM v$recovery_area_usage;`, `SELECT name, space_limit, space_used, space_reclaimable FROM v$recovery_file_dest;`, and the last successful archive log backup in the RMAN job log.
- **Fix:** in RMAN, back up the archive logs and delete the backed-up ones (for example `BACKUP ARCHIVELOG ALL DELETE INPUT;`), or raise `db_recovery_file_dest_size` for a while; then repair the backup job.
- **Prevent:** alerts on recovery-area usage at 80%, on any failed archivelog backup, and on log switches per hour far above baseline.
- **Security angle:** never delete archive logs with `rm` at OS level: RMAN loses track, recovery breaks, and you destroy the record of what changed. A sudden redo burst can be a mass update or delete, or ransomware-style encryption inside the database: check the audit trail. Turning off archivelog mode to "stop the problem" removes point-in-time recovery.
- **Learn:** [Backup security and the RMAN bridge](../cybersecurity-track/11-database-security/05-backup-security.md#24-the-rman-bridge-what-you-already-do-in-security-words) · lab `oracle_archivelog_full` (scenario 29)

### 5.4 Listener down or service not registered
- **Symptom:** clients fail with ORA-12541 (no listener) or ORA-12514 (the listener does not know the service); ORA-12170 is a timeout on the way.
- **Likely causes:** the listener is not running (a host reboot without autostart, a crash); the listener runs but the database service never registered (`local_listener` wrong, instance down); a network or firewall change.
- **First checks:** `lsnrctl status` and `lsnrctl services`; `tnsping <alias>` from the client host; in the database `show parameter local_listener`, then `ALTER SYSTEM REGISTER;`.
- **Fix:** start the listener, or fix registration; fix the client's connect string or the firewall rule.
- **Prevent:** listener and database autostart after reboot, a synthetic connection check every minute, connect strings managed in one place.
- **Security angle:** do not restore connectivity by opening port 1521 to `0.0.0.0/0` or by turning off valid node checking. An unexpected listener restart or a new service registration is worth a look in the listener log.
- **Learn:** [Listener hardening](../cybersecurity-track/11-database-security/02-oracle-security-controls.md#27-network-encryption-and-listener-hardening) · lab `oracle_listener` (scenario 30 down; scenario 31 is a red herring: the listener runs, the service is not registered)

---

## 6. Fixes that make it worse

Each of these "works" at 03:00, and each one leaves a hole that outlives the incident. The lab's `bad_fixes.py` linter flags all of them.

| Tempting fix | Why it is dangerous | Do this instead |
|---|---|---|
| `curl -k`, `verify=False`, `InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0` | Every client open to man-in-the-middle; it stays | Renew the certificate, serve the full chain, add a private CA to the trust store |
| `chmod -R 777` | Any user or process can change the files | Give the one service account access (`chown`, 750/640, `fsGroup`) |
| `privileged: true`, `runAsUser: 0` | The container can take over the node | Find the one capability the app needs; keep the restricted Pod Security profile |
| `terraform force-unlock` without asking; `-lock=false`; `rm *.tfstate` | Two writers, corrupted state, destroyed resources | Read Lock Info, confirm with the holder, unlock, then plan |
| More retries, `continue-on-error`, `\|\| true` on tests | Hides flaky tests and real changes | Quarantine with an owner and a date |
| Delete the signature policy, `failurePolicy: Ignore`, audit mode "for now" | Unsigned images run in production | Sign through the pipeline; approved, expiring exception if truly needed |
| `rm -rf /var/log/*` | Destroys evidence and audit trails | Copy, compress, rotate; block the flooding source |
| `rm` of archive logs | Breaks recovery and the change record | RMAN backup + delete input |
| Open 22/1521/5432 to `0.0.0.0/0` | Admin or DB port on the internet | Allow the client subnet or a bastion; private endpoints |
| `pull_request_target` to give fork PRs secrets | Untrusted code runs with your secrets | Secret steps only on trusted branches after review |
| Owner / AdministratorAccess or a personal token for the pipeline | Far more power than the job needs | New scoped credential, or OIDC federation |
| Delete the NetworkPolicy / allow all egress | Removes isolation | One narrow allow rule |
| Remove memory limits | One pod starves the node | Limit from measured usage; fix the heap or the leak |

---

## 7. Blameless postmortem template

Write it within two working days, while people remember. **Blameless** means you look for the gap in the system or the process that let a normal person make a normal mistake; it does not mean nobody is accountable for the actions. The lab's `reports.postmortem()` builds this from a JSON incident and warns about blame words, actions without owners or dates, and a missing "detect" action.

```text
Title:            <what users saw, in one line>
Incident / Sev:   INC-... · SEV-1/2/3 · service · status (draft/final)
Summary:          2-3 sentences: what happened, why, how it ended
Impact:           users or requests affected, duration, SLO / error budget, money, data (lost? exposed?)
Metrics:          time to detect · acknowledge · mitigate · resolve (from impact start)
Timeline:         time · phase (start, detect, acknowledge, triage, mitigate, resolve) · what happened · source
Root cause:       the system or process gap. Not "human error": ask why the error was possible and not caught
Contributing:     what made it worse or slower (no alert, unclear runbook, missing pooler, ...)
What went well:   keep these
Security review:  was any part caused or used by an attacker? any control weakened during the response,
                  and has it been restored? evidence kept where?
Actions:          # · type (prevent / detect / mitigate / process) · action · owner · due date
                  At least one prevent and one detect action. Every action has an owner and a date.
```

| Write | Not |
|---|---|
| "The deploy pipeline allowed production deploys without the migration step." | "Ravi forgot the migration." |
| "No alert existed on connection usage, so the first signal came from customers." | "The DBA team should have noticed." |
| "The runbook did not say how to confirm a lock is stale." | "Careless force-unlock." |

More on blameless wording: [Blameless language](../cybersecurity-track/12-soft-skills/02-incident-reports-and-case-notes.md#24-blameless-language) and the [incident report template](../cybersecurity-track/12-soft-skills/templates/incident-report.md).

---

## 8. "Ever had an outage?" with STAR

Never answer "no": it sounds like you never ran production. Pick one real incident and tell it in about two minutes with **STAR**, with real numbers and a clear "what I changed afterwards". The STAR method and five DBA stories (one is an archiver-stuck night) are already in [Interviews: STAR stories](../cybersecurity-track/12-soft-skills/05-interviews-star-stories.md#21-star); use the [STAR worksheet](../cybersecurity-track/12-soft-skills/templates/star-story-worksheet.md) to draft yours.

| Part | Say | About |
|---|---|---|
| **S**ituation | What broke, when, who was affected, for how long | 2 sentences |
| **T**ask | Your role: on call, incident lead, the DBA pulled in | 1 sentence |
| **A**ction | How it was detected, your first checks, the mitigation (often a rollback), how you found the root cause | 3-4 sentences, "I", not "we", for your own part |
| **R**esult | Time to restore, users affected, **what changed so it cannot repeat** (the part interviewers weigh most) | 2 sentences |
| Learned | One lesson you now apply | 1 sentence |

**Example built on the lab's FAKE incident** (database connections exhausted after a scale-out; change every detail to your own true story, never claim what you did not do):

> **S:** During an evening sale, checkout on our orders service failed for about half an hour; roughly 3,000 attempts failed (example numbers). **T:** I was on call and had to restore checkout and stop it repeating. **A:** The error-rate alert fired. I checked what had changed and saw the autoscaler had tripled the pods. `pg_stat_activity` showed 97 of 100 connections in use, almost all idle, from the app pods, so the cause was pool size times replicas. I capped the replicas and lowered the pool size, which restored service, and then ran a blameless postmortem. **R:** Service was back about 20 minutes after the alert. We added a connection pooler, a CI check that ties pool size to the database limit, and an alert at 80% of connections. **Learned:** scaling one tier moves the bottleneck to the next, so I now ask for the connection budget before any autoscaling change.

**Add the security sentence** if you are interviewing for a security role: "We also checked that every connection came from our own pods with the app user, because the same pattern is a cheap denial of service." It shows you think about both availability and attack.

**Avoid:** blaming a colleague or another team; a story with no numbers; a story that ends at the fix with no prevention; an outage you caused and hid.

---

## 9. Scenario: the 02:40 page

*FAKE scenario, walked through with the loop. It mixes three rows of the map on purpose.*

**02:40.** The alert says checkout 5xx at 18%. You acknowledge and post "on it, update by 02:55". **What changed?** The change log shows a deploy at 02:10 (new image for `checkout`) and a NetworkPolicy change at 02:05 by the platform team.

**02:44, triage.** `kubectl get pods -n shop`: half the new `checkout` pods are `CrashLoopBackOff`. A junior engineer in the channel says "OOM, raise the memory". You run `kubectl describe pod` and read **Last State: Reason: Error, Exit Code: 1**, not OOMKilled. `kubectl logs --previous` shows `getaddrinfo EAI_AGAIN payments.payments.svc.cluster.local` at startup, then exit. So the crash is a symptom; the cause is DNS (3.7), and the 02:05 default-deny egress policy is the change that lines up.

**02:49, mitigate.** Two options: roll back the deploy (it did not cause this) or fix the policy. You ask the platform team to add the narrow rule (UDP/TCP 53 to kube-dns) instead of deleting the policy. Someone proposes `kubectl delete networkpolicy default-deny-egress`: you decline, because that removes isolation for the whole namespace (section 6).

**02:58, resolve.** DNS resolves, the pods start, 5xx drops under 0.5%. You post the update with times.

**Next day, postmortem.** Root cause: the NetworkPolicy template had no DNS rule and was applied without a test in a staging namespace. Actions: DNS allow rule in the template (prevent), a synthetic DNS check per namespace (detect), a policy test step in the platform pipeline (prevent). Security review: confirms the default-deny is still in place and that no other egress was opened during the response.

---

## 10. Corrections and hedges

> **Read the original notes with these corrections:**
> - **"ImagePullBackOff → fix the tag or the pull secret" misses the control case.** A signature policy can block an image on purpose; with an admission controller you usually see `FailedCreate`, not ImagePullBackOff (3.4).
> - **Exit code 137 is not always OOM.** It is SIGKILL; the kubelet also kills after failed liveness probes. Read the termination **reason** (3.6).
> - **`df` full and `du` small** usually means a deleted file still open (`lsof +L1`); **"no space" at 41%** means inodes (`df -i`) (4.4).
> - **TLS errors are not always expiry.** A missing intermediate or a SAN mismatch looks the same to users (4.2).
> - **Terraform locking options changed** between versions and backends (for example, newer S3-backend versions can lock without a separate DynamoDB table; verify for your version).
> - **"Raise the limit" is half an answer** for OOMKilled and for connection exhaustion: fix the heap or the pool sizing first.
>
> **Hedges for what this page adds:**
> - **Error codes and messages** (Kubernetes reasons, ORA-/TNS-, AADSTS, quota errors) are from public documentation and common experience; text changes between versions, and Oracle 21c/23ai reworded several messages. Match on the code and verify at source.
> - **Oracle parameters and views** (`PROCESSES`, `undo_retention`, `v$resource_limit`, `v$undostat`, `v$recovery_area_usage`) behave slightly differently across versions and in multitenant (CDB/PDB) setups.
> - **CI platform rules** about secrets on fork pull requests and `pull_request_target` are GitHub's; GitLab, Azure Pipelines and Jenkins have their own equivalents. Check your platform's documentation.
> - **Certificate lifetime changes** (CA/Browser Forum, 2025) roll out in steps over several years; verify the current maximum.
> - **Tool names** (cert-manager, Kyverno, Gatekeeper, PgBouncer, RDS Proxy, node-problem-detector) are examples, not endorsements.

---

## 11. Hands-on

The [production-troubleshooting lab](labs/production-troubleshooting/) (stdlib only, 105 tests, all FAKE data):

- `diagnose.py` reads a pasted transcript and returns **issue, likely cause, first check, fix, security note and confidence** for 23 issues. It parses FAKE `kubectl describe` / events / nodes output, `df` / `du` / `lsof`, CI logs, `openssl x509` dates, Terraform lock errors, Oracle alert-log lines, and `v$session`-like and `pg_stat_activity`-like CSV.
- **32 scenarios, 13 red herrings:** OOMKilled behind CrashLoopBackOff, a missing-config crash whose logs mention memory, exit 137 from a liveness kill, an unsigned image rejected at pull and at admission (**control working, don't bypass**), a kubelet certificate expiry that is not a website certificate, a valid certificate with a missing intermediate, disk "full" at 41% (inodes), and more.
- **Evidence-specific security flags:** one IP wrote 97% of the log lines; one client holds 84 of 96 DB connections; a Terraform lock held from a laptop; a 4-hour read from a desktop tool behind ORA-01555.
- `bad_fixes.py` flags 20 dangerous remediations (section 6) with a safer alternative; `reports.py` writes a runbook, a blameless postmortem and a STAR answer.

```text
== 1. Classify every scenario ==   (excerpt of the real demo output)
  scenario                                   issue                    likely cause                       conf   ok
  07-k8s-oomkilled-shown-as-crashloop        k8s_oomkilled            heap_not_fit                       high   yes RH
  09-k8s-unsigned-image-blocked-on-pull      policy_blocked_image     unsigned_image_blocked             high   yes RH
  13-k8s-liveness-kills-slow-start           probe_misconfig          probe_before_app_ready             high   yes RH
  17-tf-lock-active                          tf_state_lock            active_run                         high   yes RH
  22-server-disk-inodes                      server_disk_full         inodes_exhausted                   high   yes RH
  26-db-pg-one-source-flood                  db_conn_exhausted        connection_flood_one_source        high   yes RH
  32/32 correct (RH = red herring)
```

Related labs: [Kubernetes admission scorecard](../06-ai-devsecops/kubernetes/README.md#4-hands-on-lab) · [Terraform checker](../06-ai-devsecops/terraform/README.md#4-hands-on-lab) · [detection-signals](labs/detection-signals/) (turn the lab's security flags into SIEM rules) · [Cloud incident response](../cybersecurity-track/10-cloud-security/06-cloud-incident-response.md)

---

## 12. Interview quick-fire

<details><summary><b>A pod is in CrashLoopBackOff. Walk me through it.</b></summary>

Three commands first: `kubectl describe pod` to read the **last state reason**, exit code and events; `kubectl logs --previous` to see the run that crashed; `kubectl get events` for the namespace. The reason decides the path: OOMKilled → memory limits and heap; "probe failed, will be restarted" → probe settings against real startup time; reason Error with a clear log line → usually a missing variable, ConfigMap or Secret, or a dependency it cannot reach at startup. If it started right after a deploy and users are affected, roll back first and debug the new version in staging. I would not fix a missing secret by baking it into the image.
</details>

<details><summary><b>Is exit code 137 always an out-of-memory kill?</b></summary>

No. 137 means the process got SIGKILL (128 + 9). The kernel OOM killer is one sender, and `describe` then says `Reason: OOMKilled`. The kubelet also kills containers that fail their liveness probe, and then the reason is usually `Error`, with "failed liveness probe, will be restarted" in the events. Raising memory would not help the second case; a startupProbe or a longer delay would. Read the reason and the events, not just the number.
</details>

<details><summary><b>The pipeline is green but users see errors. What do you do first?</b></summary>

Restore service: roll back to the last good version, because a green pipeline only proves the pods started. Then compare what changed: the image digest actually running, config and secrets per environment, and whether migrations ran. To prevent it: smoke tests after deploy, readiness checks that touch real dependencies lightly, canary or blue/green with automatic rollback on error rate, and migrations as a required step. From the security side, I also check that the running digest is the one our pipeline signed, because "green but broken" is what a tampered artifact looks like too.
</details>

<details><summary><b>Terraform says the state is locked. When is force-unlock safe?</b></summary>

Only when you have confirmed the lock is stale. Read the Lock Info (who, what operation, when), check the pipeline history and ask the holder. If a run is active, wait. If the run was cancelled or crashed, `terraform force-unlock <LOCK_ID>`, then `terraform plan` to check the state is what you expect. Never `-lock=false`, never delete the state file or the lock record by hand. If the holder is a laptop or a personal account, I raise it: applies against shared state should come from the pipeline.
</details>

<details><summary><b>The certificate expired at 03:00 and a developer wants to set verify=False until it is fixed. Your answer?</b></summary>

No. Turning off verification makes every client accept any certificate, including an attacker's, and these "temporary" changes tend to stay. The fix is to renew and deploy the certificate where it is served and confirm the new expiry date from outside. If auto-renewal failed, fix the challenge (DNS or HTTP) and the alerting. Afterwards: an inventory of certificates, auto-renewal everywhere, and an alert 30 days before expiry. If the problem is a missing intermediate instead of expiry, serve the full chain; the answer to verify=False is still no.
</details>

<details><summary><b>After the app scaled out, the database says "too many connections". Diagnose and fix it. (DBA angle welcome.)</b></summary>

Count sessions by state and by client: in Postgres `pg_stat_activity`, in Oracle `v$session` and `v$resource_limit`. If most connections are idle and come from many app pods, it is pool size times replicas: lower the pool per pod or cap replicas to restore service, then put a pooler in front and add a CI check that ties HPA max × pool size to the database limit, plus an alert at 80%. If many sessions are "idle in transaction", it is a leak; if they are active and long, slow queries. If one unknown client holds most of them, treat it as a possible denial of service: identify it, check failed logons, and use per-user limits. I would not just raise `max_connections` or `PROCESSES`, because that moves the failure to memory.
</details>

<details><summary><b>ImagePullBackOff, and the event says "a signature was required". What do you do?</b></summary>

Nothing is broken: a signature policy blocked an image that is not signed by our pipeline. That is the control working. I find out which image and digest, which pipeline produced it, and why it was not signed: a skipped step, a hand-pushed hotfix tag, or an image we did not build. The fix is to rebuild and sign it through the pipeline. Disabling the policy, setting `failurePolicy: Ignore` or excluding the namespace is a security change that needs approval and an expiry. With an admission controller you usually see `FailedCreate` on the ReplicaSet instead of ImagePullBackOff, which is worth knowing.
</details>

<details><summary><b>"Have you ever had a production outage?"</b></summary>

Yes, and I answer with STAR in about two minutes: the situation with real numbers, my role, what I did (detection, first checks, the mitigation, usually a rollback, then the root cause), and the result, especially what we changed so it cannot repeat. I pick a true story of my own (for an ex-DBA, an archiver stuck at night is a good one; in a cloud role, something like a connection-exhaustion incident after a scale-out) and describe the timeline, the blameless postmortem and the new alert. I never blame a colleague, and I add one sentence on the security check we did, because outages and attacks often look alike.
</details>

---

## References

- Kubernetes documentation: debug pods and running pods, configure liveness/readiness/startup probes, resource management for pods and containers, debugging DNS resolution, node status and node-problem-detector, admission controllers. https://kubernetes.io/docs/
- Terraform documentation: state locking, `terraform force-unlock`, backend configuration (verify locking options per backend and version). https://developer.hashicorp.com/terraform/docs
- OpenSSL manual pages (`s_client`, `x509`); cert-manager documentation (certificate renewal and troubleshooting). https://www.openssl.org/docs/ · https://cert-manager.io/docs/
- CA/Browser Forum Baseline Requirements and the 2025 ballot on shorter TLS certificate lifetimes (verify current dates). https://cabforum.org/
- PostgreSQL documentation: `pg_stat_activity`, connection settings (`max_connections`, reserved connections). https://www.postgresql.org/docs/
- Oracle Database documentation: Error Messages reference (ORA-00020, ORA-00257, ORA-01555, ORA-12514, ORA-12541, ORA-19815), Administrator's Guide (undo management, processes and sessions), Backup and Recovery User's Guide (fast recovery area, RMAN), Net Services Administrator's Guide (listener). Verify for your release. https://docs.oracle.com/en/database/
- GitHub Actions documentation: using secrets, events that trigger workflows (`pull_request` from forks, `pull_request_target`) and the security hardening guide. https://docs.github.com/actions
- Microsoft Entra error codes (AADSTS) and workload identity federation; AWS STS and Service Quotas; Azure and Google Cloud quota documentation. Verify codes and commands at source.
- Google SRE book: *Postmortem Culture: Learning from Failure* and *Emergency Response* (free online). https://sre.google/books/
- NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management* (2025). https://csrc.nist.gov/pubs/sp/800/61/r3/final
- Repo pages this sheet links instead of repeating: [06-ai-devsecops Kubernetes](../06-ai-devsecops/kubernetes/README.md) · [runtime security](../06-ai-devsecops/runtime-security/README.md) · [CI/CD](../06-ai-devsecops/cicd/README.md) · [Terraform](../06-ai-devsecops/terraform/README.md) · [container fundamentals](../devsecops-course/09-container-fundamentals/README.md) · [defending containers at scale](../devsecops-course/11-defending-containers-at-scale/README.md) · [container security monitoring](../devsecops-course/12-container-security-monitoring/README.md) · [secrets management](../devsecops-course/13-secrets-management/README.md) · [SOC fundamentals](../cybersecurity-track/05-soc-fundamentals/README.md) · [SIEM: detection engineering](../cybersecurity-track/06-siem-sentinel-splunk/02-detection-engineering.md#21-the-detection-lifecycle) · [database security](../cybersecurity-track/11-database-security/README.md) · [soft skills](../cybersecurity-track/12-soft-skills/README.md)

[Cheat sheets home](README.md) · Previous: [05 Enterprise AI controls ecosystem](05-enterprise-ai-controls-ecosystem.md) · Next: [07 AI security decision tree by asset](07-ai-security-decision-tree-by-asset.md)
